// port-lint: source client/ech.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.client.ech

import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.cmp.max
import io.github.kotlinmania.rustlang.core.num.saturatingSub
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustls.client.clientconn.ClientConfig
import io.github.kotlinmania.rustls.client.tls13.fillInPskBinder
import io.github.kotlinmania.rustls.commonstate.CommonState
import io.github.kotlinmania.rustls.crypto.SecureRandom
import io.github.kotlinmania.rustls.crypto.hpke.EncapsulatedSecret
import io.github.kotlinmania.rustls.crypto.hpke.Hpke
import io.github.kotlinmania.rustls.crypto.hpke.HpkePublicKey
import io.github.kotlinmania.rustls.crypto.hpke.HpkeSealer
import io.github.kotlinmania.rustls.crypto.hpke.HpkeSuite
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.enums.CipherSuite.TLS_EMPTY_RENEGOTIATION_INFO_SCSV
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.error.EncryptedClientHelloError
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.error.PeerIncompatible
import io.github.kotlinmania.rustls.error.PeerMisbehaved
import io.github.kotlinmania.rustls.hashhs.HandshakeHash
import io.github.kotlinmania.rustls.hashhs.HandshakeHashBuffer
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.base.PayloadU16
import io.github.kotlinmania.rustls.msgs.codec.Reader
import io.github.kotlinmania.rustls.msgs.enums.ExtensionType
import io.github.kotlinmania.rustls.msgs.enums.HpkeKem
import io.github.kotlinmania.rustls.msgs.handshake.ClientExtensions
import io.github.kotlinmania.rustls.msgs.handshake.ClientHelloPayload
import io.github.kotlinmania.rustls.msgs.handshake.EchConfigContents
import io.github.kotlinmania.rustls.msgs.handshake.EchConfigPayload
import io.github.kotlinmania.rustls.msgs.handshake.Encoding
import io.github.kotlinmania.rustls.msgs.handshake.EncryptedClientHello
import io.github.kotlinmania.rustls.msgs.handshake.EncryptedClientHelloOuter
import io.github.kotlinmania.rustls.msgs.handshake.HandshakeMessagePayload
import io.github.kotlinmania.rustls.msgs.handshake.HandshakePayload
import io.github.kotlinmania.rustls.msgs.handshake.HelloRetryRequest
import io.github.kotlinmania.rustls.msgs.handshake.HpkeKeyConfig
import io.github.kotlinmania.rustls.msgs.handshake.HpkeSymmetricCipherSuite
import io.github.kotlinmania.rustls.msgs.handshake.PresharedKeyBinder
import io.github.kotlinmania.rustls.msgs.handshake.PresharedKeyOffer
import io.github.kotlinmania.rustls.msgs.handshake.Random
import io.github.kotlinmania.rustls.msgs.handshake.ServerHelloPayload
import io.github.kotlinmania.rustls.msgs.handshake.ServerNamePayload
import io.github.kotlinmania.rustls.msgs.message.Message
import io.github.kotlinmania.rustls.msgs.message.MessagePayload
import io.github.kotlinmania.rustls.msgs.persist.Retrieved
import io.github.kotlinmania.rustls.msgs.persist.Tls13ClientSessionValue
import io.github.kotlinmania.rustls.tls13.Tls13CipherSuite
import io.github.kotlinmania.rustls.tls13.keyschedule.KeyScheduleEarly
import io.github.kotlinmania.rustls.tls13.keyschedule.KeyScheduleHandshakeStart
import io.github.kotlinmania.rustls.tls13.keyschedule.serverEchHrrConfirmationSecret
import io.github.kotlinmania.rustls.warn
import kotlin.experimental.or

/**
 * Controls how Encrypted Client Hello (ECH) is used in a client handshake.
 */
public sealed class EchMode {
    /**
     * ECH is enabled and the ClientHello will be encrypted based on the provided
     * configuration.
     */
    public data class Enable(public var value: EchConfig) : EchMode()
    /**
     * No ECH configuration is available but the client should act as though it were.
     *
     * This is an anti-ossification measure, sometimes referred to as "GREASE"[^0].
     * [^0]: <https://www.rfc-editor.org/rfc/rfc8701>
     */
    public data class Grease(public var value: EchGreaseConfig) : EchMode()

    /**
     * Returns true if the ECH mode will use a FIPS approved HPKE suite.
     */
    public open fun fips(): Boolean =
        when (this) {
            is Enable -> {
                val (echConfig) = this as Enable
                echConfig.suite.fips()
            }
            is Grease -> {
                val (greaseConfig) = this as Grease
                greaseConfig.suite.fips()
            }
        }

    public companion object {
        public fun from(config: EchConfig): EchMode = EchMode.Enable(config)

        public fun from(config: EchGreaseConfig): EchMode = EchMode.Grease(config)
    }
}

/**
 * Configuration for performing encrypted client hello.
 *
 * Note: differs from the protocol-encoded EchConfig (`EchConfigMsg`).
 */
public open class EchConfig(
    /**
     * The selected EchConfig.
     */
    public var config: EchConfigPayload,
    /**
     * An HPKE instance corresponding to a suite from the `config` we have selected as
     * a compatible choice.
     */
    public var suite: Hpke,
) {
    public open fun clone(): EchConfig = EchConfig(config, suite)

    public open fun state(serverName: ServerName, config: ClientConfig): Result<EchState, Error> = EchState.new(this, serverName.clone(), config.clientAuthCertResolver.hasCerts(), config.provider.secureRandom, config.enableSni)

    /**
     * Compute the HPKE `SetupBaseS` `info` parameter for this ECH configuration.
     *
     * See <https://datatracker.ietf.org/doc/html/draft-ietf-tls-esni-17#section-6.1>.
     */
    public open fun hpkeInfo(): List<UByte> {
        val info = ArrayList<UByte>(128)
        // "tls ech" || 0x00 || ECHConfig
        info.addAll("tls ech\u0000".encodeToByteArray())
        this.config.encode(info)
        return info
    }

    public companion object {
        /**
         * Construct an EchConfig by selecting a ECH config from the provided bytes that is compatible
         * with one of the given HPKE suites.
         *
         * The config list bytes should be sourced from a DNS-over-HTTPS lookup resolving the `HTTPS`
         * resource record for the host name of the server you wish to connect via ECH,
         * and extracting the ECH configuration from the `ech` parameter. The extracted bytes should
         * be base64 decoded to yield the `EchConfigListBytes` you provide to rustls.
         *
         * One of the provided ECH configurations must be compatible with the HPKE provider's supported
         * suites or an error will be returned.
         *
         * See the [ech.client.rs] example for a complete example of fetching ECH configs from DNS.
         *
         * [ech.client.rs]: https://github.com/rustls/rustls/blob/main/examples/src/bin/ech-client.rs
         */
        public fun new(echConfigList: EchConfigListBytes, hpkeSuites: List<Hpke>): Result<EchConfig, Error> {
            val echConfigs =
                when (val tryResult = Vec.read(Reader.init(echConfigList)).mapErr({
                    Error.InvalidEncryptedClientHello(EncryptedClientHelloError.InvalidConfigList)
                })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<EchConfig, Error>(tryResult.errValue()) }
            // Note: we name the index var _i because if the log feature is disabled
            // it is unused.
            for ((i, config) in echConfigs.iter().mapIndexed { index, item -> Pair(index, item) }) {
                val contents1 =
                    when (config) {
                        is EchConfigPayload.V18 -> {
                            val (contents) = config
                            contents
                        }
                        is EchConfigPayload.Unknown -> {
                            warn("ECH config {} has unsupported version {:?}", i + 1, version)
                            continue
                            // Unsupported version.
                        }
                    }
                if (contents1.hasUnknownMandatoryExtension() || contents1.hasDuplicateExtension()) {
                    warn("ECH config has duplicate, or unknown mandatory extensions: {contents:?}")
                    continue
                    // Unsupported, or malformed extensions.
                }
                val keyConfig = contents1.keyConfig
                for (cipherSuite in keyConfig.symmetricCipherSuites) {
                    if (cipherSuite.aeadId.tagLen() == null) {
                        continue
                        // Unsupported EXPORT_ONLY AEAD cipher suite.
                    }
                    val suite = HpkeSuite(kem = keyConfig.kemId, sym = cipherSuite)
                    when (val matchVal = hpkeSuites.indexOf({ hpke -> hpke.suite() == suite }).takeIf { it >= 0 }) {
                        null -> {}
                        else -> {
                            val hpke = matchVal
                            return Result.Ok<EchConfig, Error>(EchConfig(config = config.clone(), suite = hpke))
                        }
                    }
                }
            }
            return Result.Err<EchConfig, Error>(EncryptedClientHelloError.NoCompatibleConfig.into())
        }
    }
}

/**
 * Configuration for GREASE Encrypted Client Hello.
 */
public open class EchGreaseConfig(
    public var suite: Hpke,
    public var placeholderKey: HpkePublicKey,
) {
    public open fun clone(): EchGreaseConfig = EchGreaseConfig(suite, placeholderKey)

    /**
     * Build a GREASE ECH extension based on the Note configuration.
     *
     * See <https://datatracker.ietf.org/doc/html/draft-ietf-tls-esni-18#name-grease-ech> for
     * more information.
     */
    public open fun greaseExt(secureRandom: SecureRandom, innerName: ServerName, outerHello: ClientHelloPayload): Result<EncryptedClientHello, Error> {
        // Pick a random config id.
        var configId: UByteArray = UByteArray(1) { 0u.toUByte() }
        when (val tryResult = secureRandom.fill(configId)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<EncryptedClientHello, Error>(tryResult.errValue()) }
        val suite = this.suite.suite()
        // Construct a dummy ECH state - we don't have a real ECH config from a server since
        // this is for GREASE.
        val greaseState = when (val tryResult = EchState.new(EchConfig(config = EchConfigPayload.v18(EchConfigContents(keyConfig = HpkeKeyConfig(configId = configId[0], kemId = HpkeKem.DhkemP256HkdfSha256, publicKey = PayloadU16.new(this.placeholderKey.value.clone()), symmetricCipherSuites = mutableListOf(suite.sym)), maximumNameLength = 0u.toUByte(), publicName = DnsName.tryFrom("filler").unwrap(), extensions = Vec.default())), suite = this.suite), innerName, false, secureRandom, false)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<EncryptedClientHello, Error>(tryResult.errValue()) }
        // Construct an inner hello using the outer hello - this allows us to know the size of
        // dummy payload we should use for the GREASE extension.
        val encodedInnerHello = greaseState.encodeInnerHello(outerHello, null, null)
        // Generate a payload of random data equivalent in length to a real inner hello.
        val payloadLen = encodedInnerHello.size + suite.sym.aeadId.tagLen().unwrap()
        var payload = MutableList(payloadLen) { 0 }
        when (val tryResult = secureRandom.fill(payload)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<EncryptedClientHello, Error>(tryResult.errValue()) }
        // Return the GREASE extension.
        return Result.Ok<EncryptedClientHello, Error>(EncryptedClientHello.Outer(EncryptedClientHelloOuter(cipherSuite = suite.sym, configId = configId[0], enc = PayloadU16.new(greaseState.enc.value), payload = PayloadU16.new(payload))))
    }

    public companion object {
        /**
         * Construct a GREASE ECH configuration.
         *
         * This configuration is used when the client wishes to offer ECH to prevent ossification,
         * but doesn't have a real ECH configuration to use for the remote server. In this case
         * a Note or "GREASE"[^0] extension is used.
         *
         * Returns an error if the HPKE provider does not support the given suite.
         *
         * [^0]: <https://www.rfc-editor.org/rfc/rfc8701>
         */
        public fun new(suite: Hpke, placeholderKey: HpkePublicKey): EchGreaseConfig = EchGreaseConfig(suite = suite, placeholderKey = placeholderKey)
    }
}

/**
 * An enum representing ECH offer status.
 */
public sealed class EchStatus {
    /**
     * ECH was not offered - it is a normal TLS handshake.
     */
    public data object NotOffered : EchStatus()
    /**
     * GREASE ECH was sent. This is not considered offering ECH.
     */
    public data object Grease : EchStatus()
    /**
     * ECH was offered but we do not yet know whether the offer was accepted or rejected.
     */
    public data object Offered : EchStatus()
    /**
     * ECH was offered and the server accepted.
     */
    public data object Accepted : EchStatus()
    /**
     * ECH was offered and the server rejected.
     */
    public data object Rejected : EchStatus()

    public fun rustEquals(other: EchStatus): Boolean = this == other

    private fun kmDiscriminant(): Int =
        when (this) {
        NotOffered -> 0
        Grease -> 1
        Offered -> 2
        Accepted -> 3
        Rejected -> 4
        }

    public fun toByte(): Byte = kmDiscriminant().toByte()

    public fun toUByte(): UByte = kmDiscriminant().toUByte()

    public fun toShort(): Short = kmDiscriminant().toShort()

    public fun toUShort(): UShort = kmDiscriminant().toUShort()

    public fun toInt(): Int = kmDiscriminant()

    public fun toUInt(): UInt = kmDiscriminant().toUInt()

    public fun toLong(): Long = kmDiscriminant().toLong()

    public fun toULong(): ULong = kmDiscriminant().toULong()
}

/**
 * Contextual data for a TLS client handshake that has offered encrypted client hello (ECH).
 */
public open class EchState(
    // The public DNS name from the ECH configuration we've chosen - this is included as the SNI
    // value for the "outer" client hello. It can only be a DnsName, not an IP address.
    public var outerName: DnsName,
    // If we're resuming in the inner hello, this is the early key schedule to use for encrypting
    // early data if the ECH offer is accepted.
    public var earlyDataKeySchedule: KeyScheduleEarly?,
    // A random value we use for the inner hello.
    public var innerHelloRandom: Random,
    // A transcript buffer maintained for the inner hello. Once ECH is confirmed we switch to
    // using this transcript for the handshake.
    public var innerHelloTranscript: HandshakeHashBuffer,
    // A source of secure random data.
    public var secureRandom: SecureRandom,
    // An HPKE sealer context that can be used for encrypting ECH data.
    public var sender: HpkeSealer,
    // The ID of the ECH configuration we've chosen - this is included in the outer ECH extension.
    public var configId: UByte,
    // The private server name we'll use for the inner protected hello.
    public var innerName: ServerName,
    // The advertised maximum name length from the ECH configuration we've chosen - this is used
    // for padding calculations.
    public var maximumNameLength: UByte,
    // A supported symmetric cipher suite from the ECH configuration we've chosen - this is
    // included in the outer ECH extension.
    public var cipherSuite: HpkeSymmetricCipherSuite,
    // A secret encapsulated to the public key of the remote server. This is included in the
    // outer ECH extension for non-retry outer hello messages.
    public var enc: EncapsulatedSecret,
    // Whether the inner client hello should contain a server name indication (SNI) extension.
    public var enableSni: Boolean,
    // The extensions sent in the inner hello.
    public var sentExtensions: List<ExtensionType>,
) {
    /**
     * Construct a ClientHelloPayload offering ECH.
     *
     * An outer hello, with a protected inner hello for the `innerName` will be returned, and the
     * ECH context will be updated to reflect the inner hello that was offered.
     *
     * If `retryReq` is `Some`, then the outer hello will be constructed for a hello retry request.
     *
     * If `resuming` is `Some`, then the inner hello will be constructed for a resumption handshake.
     */
    public open fun echHello(outerHello: ClientHelloPayload, retryReq: HelloRetryRequest?, resuming: Retrieved<Tls13ClientSessionValue>?): Result<ClientHelloPayload, Error> {
        fun outerHelloExt(ctx: EchState, enc: List<UByte>, payload: List<UByte>): EncryptedClientHello = EncryptedClientHello.Outer(EncryptedClientHelloOuter(cipherSuite = ctx.cipherSuite, configId = ctx.configId, enc = PayloadU16.new(enc), payload = PayloadU16.new(payload)))
        // Construct the encoded inner hello and update the transcript.
        val encodedInnerHello = this.encodeInnerHello(outerHello, retryReq, resuming)
        // Complete the ClientHelloOuterAAD with an ech extension, the payload should be a Note
        // of size L, all zeroes. L == length of encrypting encoded client hello inner w/ the selected
        // HPKE AEAD. (sum of plaintext + tag length, typically).
        val payloadLen = encodedInnerHello.size + this.cipherSuite.aeadId.tagLen().unwrap()
        // Outer hello's created in response to a hello retry request omit the enc value.
        val enc =
            when (retryReq != null) {
                true -> Vec.default()
                false -> this.enc.value.clone()
            }
        // The outer handshake is not permitted to resume a session. If we're resuming in the
        // inner handshake we remove the PSK extension from the outer hello, replacing it
        // with a GREASE PSK to implement the "ClientHello Malleability Mitigation" mentioned
        // in 10.12.3.
        when (val matchVal = outerHello.presharedKeyOffer.asMut()) {
            null -> {}
            else -> {
                val pskOffer = matchVal
                when (val tryResult = this.greasePsk(pskOffer)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ClientHelloPayload, Error>(tryResult.errValue()) }
            }
        }
        // To compute the encoded AAD we add a Note extension with an empty payload.
        outerHello.encryptedClientHello = outerHelloExt(this, enc.clone(), MutableList(payloadLen) { 0u.toUByte() })
        // Next we compute the proper extension payload.
        val payload = when (val tryResult = this.sender.seal(outerHello.getEncoding(), encodedInnerHello)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ClientHelloPayload, Error>(tryResult.errValue()) }
        // And then we replace the Note extension with the real one.
        outerHello.encryptedClientHello = outerHelloExt(this, enc, payload)
        return Result.Ok<ClientHelloPayload, Error>(outerHello)
    }

    /**
     * Confirm whether an ECH offer was accepted based on examining the server hello.
     */
    public open fun confirmAcceptance(ks: KeyScheduleHandshakeStart, serverHello: ServerHelloPayload, serverHelloEncoded: Payload, hash: Any): Result<EchAccepted?, Error> {
        // Start the inner transcript hash now that we know the hash algorithm to use.
        val innerTranscript = this.innerHelloTranscript.startHash(hash)
        // Fork the transcript that we've started with the inner hello to use for a confirmation step.
        // We need to preserve the original innerTranscript to use if this confirmation succeeds.
        val confirmationTranscript = innerTranscript.clone()
        // Add the server hello confirmation - this is computed by altering the received
        // encoding rather than reencoding it.
        confirmationTranscript.addMessage(EchState.serverHelloConf(serverHello, serverHelloEncoded))
        // Derive a confirmation secret from the inner hello random and the confirmation transcript.
        val derived = ks.serverEchConfirmationSecret(this.innerHelloRandom.value.asRef(), confirmationTranscript.currentHash())
        // Check that first 8 digits of the derived secret match the last 8 digits of the original
        // server random. This match signals that the server accepted the ECH offer.
        // Indexing safety: Random is [0; 32] by construction.
        return when (ConstantTimeEq.ctEq(derived.asRef(), ((serverHello.random.value).sliceArray(24 until serverHello.random.value.size)).asRef()).into()) {
            true -> {
                Result.Ok<EchAccepted?, Error>(EchAccepted(transcript = innerTranscript, random = this.innerHelloRandom, sentExtensions = this.sentExtensions))
            }
            false -> {
                Result.Ok<EchAccepted?, Error>(null)
            }
        }
    }

    public open fun confirmHrrAcceptance(hrr: HelloRetryRequest, cs: Tls13CipherSuite, common: CommonState): Result<Boolean, Error> {
        // The client checks for the "encryptedClientHello" extension.
        val echConf2 =
            run {
                val matchVal = hrr.encryptedClientHello
                when {
                    // If none is found, the server has implicitly rejected ECH.
                    matchVal == null -> { return Result.Ok<Boolean, Error>(false) }
                    // Otherwise, if it has a length other than 8, the client aborts the
                    // handshake with a "decodeError" alert.
                    matchVal != null && matchVal.bytes().len() != 8 -> {
                        val echConf = matchVal
                        return Result.Err<Boolean, Error>(common.sendFatalAlert(AlertDescription.DecodeError, PeerMisbehaved.IllegalHelloRetryRequestWithInvalidEch))
                    }
                    else -> {
                        val echConf1 = matchVal
                        echConf1
                    }
                }
            }
        // Otherwise the client computes hrrAcceptConfirmation as described in Section
        // 7.2.1
        val confirmationTranscript = this.innerHelloTranscript.clone()
        val confirmationTranscript1 = confirmationTranscript.startHash(cs.common.hashProvider)
        confirmationTranscript1.rollupForHrr()
        confirmationTranscript1.addMessage(EchState.helloRetryRequestConf(hrr))
        val derived = serverEchHrrConfirmationSecret(cs.hkdfProvider, this.innerHelloRandom.value, confirmationTranscript1.currentHash())
        return when (ConstantTimeEq.ctEq(derived.asRef(), echConf2.bytes()).into()) {
            true -> {
                Result.Ok<Boolean, Error>(true)
            }
            false -> {
                Result.Ok<Boolean, Error>(false)
            }
        }
    }

    /**
     * Update the ECH context inner hello transcript based on a received hello retry request message.
     *
     * This will start the in-progress transcript using the given `hash`, convert it into an HRR
     * buffer, and then add the hello retry message `m`.
     */
    public open fun transcriptHrrUpdate(hash: Any, m: Message) {
        val innerTranscript = this.innerHelloTranscript.clone().startHash(hash)
        val innerTranscriptBuffer = innerTranscript.intoHrrBuffer()
        innerTranscriptBuffer.addMessage(m)
        this.innerHelloTranscript = innerTranscriptBuffer
    }

    // 5.1 "Encoding the ClientHelloInner"
    public open fun encodeInnerHello(outerHello: ClientHelloPayload, retryreq: HelloRetryRequest?, resuming: Retrieved<Tls13ClientSessionValue>?): List<UByte> {
        // Start building an inner hello using the outerHello as a template.
        var innerHello = ClientHelloPayload(clientVersion = outerHello.clientVersion, sessionId = outerHello.sessionId, compressionMethods = outerHello.compressionMethods.clone(), extensions = ClientExtensions.default(), random = this.innerHelloRandom, cipherSuites = outerHello.cipherSuites.iter().filter({ cs -> cs != TLS_EMPTY_RENEGOTIATION_INFO_SCSV }).cloned().collect())
        innerHello.orderSeed = outerHello.orderSeed
        // The inner hello will always have an inner variant of the ECH extension added.
        // See Section 6.1 rule 4.
        innerHello.encryptedClientHello = EncryptedClientHello.Inner
        val innerSni =
            run {
                val matchVal = this.innerName
                when {
                    // The inner hello only gets a SNI value if enableSni is true and the inner name
                    // is a domain name (not an IP address).
                    matchVal is ServerName.DnsName && this.enableSni -> {
                        val (dnsName) = matchVal
                        dnsName
                    }
                    else -> null
                }
            }
        // Now we consider each of the outer hello's extensions - we can either:
        // 1. Omit the extension if it isn't appropriate (e.g. is a TLS 1.2 extension).
        // 2. Add the extension to the inner hello as-is.
        // 3. Compress the extension, by collecting it into a list of to-be-compressed
        // extensions we'll handle separately.
        val outerExtensions = outerHello.usedExtensionsInEncodingOrder()
        val compressedExts = ArrayList<UByte>(outerExtensions.len())
        for (ext in outerExtensions) {
            // Some outer hello extensions are only useful in the context where a TLS 1.3
            // connection allows TLS 1.2. This isn't the case for ECH so we skip adding them
            // to the inner hello.
            if (when (ext) {
                ExtensionType.ExtendedMasterSecret, ExtensionType.SessionTicket, ExtensionType.ECPointFormats -> true
                else -> false
            }) {
                continue
            }
            if (ext == ExtensionType.ServerName) {
                // We may want to replace the outer hello SNI with our own inner hello specific SNI.
                if (innerSni != null) {
                    val sniValue = innerSni
                    innerHello.serverName = ServerNamePayload.from(sniValue)
                }
                // We don't want to add, or compress, the SNI from the outer hello.
                continue
            }
            // Compressed extensions need to be put aside to include in one contiguous block.
            // Uncompressed extensions get added directly to the inner hello.
            if (ext.echCompress()) {
                compressedExts.add(ext)
            }
            innerHello.cloneOne(outerHello, ext)
        }
        // We've added all the uncompressed extensions. Now we need to add the contiguous
        // block of to-be-compressed extensions.
        innerHello.contiguousExtensions = compressedExts.toMutableList()
        // Note which extensions we're sending in the inner hello. This may differ from
        // the outer hello (e.g. the inner hello may omit SNI while the outer hello will
        // always have the ECH cover name in SNI).
        this.sentExtensions = innerHello.collectUsed()
        // If we're resuming, we need to update the PSK binder in the inner hello.
        when (val matchVal1 = resuming) {
            null -> {}
            else -> {
                val resuming1 = matchVal1
                val chp = HandshakeMessagePayload(HandshakePayload.ClientHello(innerHello))
                // Retain the early key schedule we get from processing the binder.
                this.earlyDataKeySchedule = fillInPskBinder(resuming1, this.innerHelloTranscript, chp)
                // fillInPskBinder works on an owned HandshakeMessagePayload, so we need to
                // extract our inner hello back out of it to retain ownership.
                innerHello = when (val matchVal2 = chp.value) {
                    is HandshakePayload.ClientHello -> {
                        val (chp1) = matchVal2
                        chp1
                    }
                    // Safety: we construct the HMP above and know its type unconditionally.
                    else -> error("unreachable")
                }
            }
        }
        // Encode the inner hello according to the rules required for ECH. This differs
        // from the standard encoding in several ways. Notably this is where we will
        // replace the block of contiguous to-be-compressed extensions with a marker.
        val encodedHello = innerHello.echInnerEncoding(compressedExts)
        // Calculate padding
        // maxNameLen = L
        val maxNameLen = this.maximumNameLength
        val maxNameLen1 =
            if (maxNameLen > 0u.toUByte()) {
                maxNameLen
            } else {
                255
            }
        val paddingLen =
            when (val matchVal3 = this.innerName) {
                is ServerName.DnsName -> {
                    val (name) = matchVal3
                    // name.len() = D
                    // max(0, L - D)
                    max(0, maxNameLen1.saturatingSub(name.asRef().len().toUByte()).toInt())
                }
                else -> {
                    // L + 9
                    // "This is the length of a "serverName" extension with an L-byte name."
                    // We widen to Int here to avoid overflowing u8 + u8.
                    maxNameLen1.toInt() + 9
                }
            }
        // Let L be the length of the EncodedClientHelloInner with all the padding computed so far
        // Let N = 31 - ((L - 1) % 32) and add N bytes of padding.
        val paddingLen1 = 31 - ((encodedHello.len() + paddingLen - 1) % 32)
        encodedHello.extend(MutableList(paddingLen1) { 0 })
        // Construct the inner hello message that will be used for the transcript.
        val innerHelloMsg =
            Message(version = when (retryreq) {
                // "... other than an initial ClientHello (i.e., one not
                // generated after a HelloRetryRequest), where it MAY also be
                // 0x0301 for compatibility purposes"
                //
                // (retryreq == None means we're in the "initial ClientHello" case)
                null -> ProtocolVersion.Tlsv10
                // <https://datatracker.ietf.org/doc/html/rfc8446#section-5.1>:
                // "This value MUST be set to 0x0303 for all records generated
                // by a TLS 1.3 implementation ..."
                else -> ProtocolVersion.Tlsv12
            }, payload = MessagePayload.handshake(HandshakeMessagePayload(HandshakePayload.ClientHello(innerHello))))
        // Update the inner transcript buffer with the inner hello message.
        this.innerHelloTranscript.addMessage(innerHelloMsg)
        return encodedHello
    }

    // See https://datatracker.ietf.org/doc/html/draft-ietf-tls-esni-18#name-grease-psk
    public open fun greasePsk(pskOffer: PresharedKeyOffer): Result<Unit, Error> {
        for (ident in pskOffer.identities.iterMut()) {
            // "For each PSK identity advertised in the ClientHelloInner, the
            // client generates a random PSK identity with the same length."
            when (val tryResult = this.secureRandom.fill(ident.identity.first)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
            // "It also generates a random, 32-bit, unsigned integer to use as
            // the obfuscatedTicketAge."
            val ticketAge = UByteArray(4) { 0u.toUByte() }
            when (val tryResult = this.secureRandom.fill(ticketAge)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
            ident.obfuscatedTicketAge = run { val bytesTmp0 = ticketAge; ((bytesTmp0[0].toUInt() shl 24) or (bytesTmp0[1].toUInt() shl 16) or (bytesTmp0[2].toUInt() shl 8) or bytesTmp0[3].toUInt()) }
        }
        // "Likewise, for each inner PSK binder, the client generates a random string
        // of the same length."
        pskOffer.binders = when (val tryResult = pskOffer.binders.iter().map(closure1@{ oldBinder ->
            // We can't access the wrapped binder PresharedKeyBinder's PayloadU8 mutably,
            // so we construct new PresharedKeyBinder's from scratch with the same length.
            var newBinder = MutableList(oldBinder.asRef().len()) { 0 }
            when (val tryResult = this.secureRandom.fill(newBinder)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure1 Result.Err(tryResult.errValue()) }
            Result.Ok<PresharedKeyBinder, Error>(PresharedKeyBinder.from(newBinder))
        }).collect<Result>()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
        return Result.Ok<Unit, Error>(Unit)
    }

    public companion object {
        public fun new(config: EchConfig, innerName: ServerName, clientAuthEnabled: Boolean, secureRandom: SecureRandom, enableSni: Boolean): Result<EchState, Error> {
            val configContents = config.config ?: // the public EchConfig.new() constructor ensures we only have supported
// configurations.
error("ECH config version mismatch")
            val keyConfig = configContents.keyConfig
            // Encapsulate a secret for the server's public key, and set up a sender context
            // we can use to seal messages.
            val (enc, sender) = when (val tryResult = config.suite.setupSealer(config.hpkeInfo(), HpkePublicKey(keyConfig.publicKey.first.clone()))) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<EchState, Error>(tryResult.errValue()) }
            // Start a new transcript buffer for the inner hello.
            var innerHelloTranscript = HandshakeHashBuffer.new()
            if (clientAuthEnabled) {
                innerHelloTranscript.setClientAuthEnabled()
            }
            return Result.Ok<EchState, Error>(EchState(secureRandom = secureRandom, sender = sender, configId = keyConfig.configId, innerName = innerName, outerName = configContents.publicName.clone(), maximumNameLength = configContents.maximumNameLength, cipherSuite = config.suite.suite().sym, enc = enc, innerHelloRandom = when (val tryResult = Random.new(secureRandom)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<EchState, Error>(tryResult.errValue()) }, innerHelloTranscript = innerHelloTranscript, earlyDataKeySchedule = null, enableSni = enableSni, sentExtensions = mutableListOf()))
        }

        public fun serverHelloConf(serverHello: ServerHelloPayload, serverHelloEncoded: Payload): Message {
            // The confirmation is computed over the server hello, which has had
            // its `random` field altered to zero the final 8 bytes.
            //
            // nb. we don't require that we can round-trip a `ServerHelloPayload`, to
            // allow for efficiency in its in-memory representation.  That means
            // we operate here on the received encoding, as the confirmation needs
            // to be computed on that.
            var encoded = serverHelloEncoded.clone().intoVec()
            encoded[SERVER_HELLO_ECH_CONFIRMATION_SPAN].fill(0x00)
            return Message(version = ProtocolVersion.Tlsv13, payload = MessagePayload.Handshake(encoded = Payload.Owned(encoded), parsed = HandshakeMessagePayload(HandshakePayload.ServerHello(serverHello.clone()))))
        }

        public fun helloRetryRequestConf(retryReq: HelloRetryRequest): Message = EchState.echConfMessage(HandshakeMessagePayload(HandshakePayload.HelloRetryRequest(retryReq.clone())))

        public fun echConfMessage(hmp: HandshakeMessagePayload): Message {
            val hmpEncoded = mutableListOf()
            hmp.payloadEncode(hmpEncoded, Encoding.EchConfirmation)
            return Message(version = ProtocolVersion.Tlsv13, payload = MessagePayload.Handshake(encoded = Payload.new(hmpEncoded), parsed = hmp))
        }
    }
}

/**
 * The last eight bytes of the ServerHello's random, taken from a Handshake message containing it.
 *
 * This has:
 * - a HandshakeType (1 byte),
 * - an exterior length (3 bytes),
 * - the legacyVersion (2 bytes), and
 * - the balance of the random field (24 bytes).
 */
public val SERVER_HELLO_ECH_CONFIRMATION_SPAN: IntRange = (1 + 3 + 2 + 24) until (1 + 3 + 2 + 32)

/**
 * Returned from EchState.checkAcceptance when the server has accepted the ECH offer.
 *
 * Holds the state required to continue the handshake with the inner hello from the ECH offer.
 */
public open class EchAccepted(
    public var transcript: HandshakeHash,
    public var random: Random,
    public var sentExtensions: List<ExtensionType>,
) {
    public companion object
}

public fun fatalAlertRequired(retryConfigs: List<EchConfigPayload>?, common: CommonState): Error = common.sendFatalAlert(AlertDescription.EncryptedClientHelloRequired, PeerIncompatible.ServerRejectedEncryptedClientHello(retryConfigs))
