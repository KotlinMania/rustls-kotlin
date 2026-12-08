// port-lint: source tls13/key_schedule.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.tls13.keyschedule

import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustls.commonstate.CommonState
import io.github.kotlinmania.rustls.commonstate.Side
import io.github.kotlinmania.rustls.crypto.SharedSecret
import io.github.kotlinmania.rustls.crypto.cipher.AeadKey
import io.github.kotlinmania.rustls.crypto.cipher.Iv
import io.github.kotlinmania.rustls.crypto.cipher.MessageDecrypter
import io.github.kotlinmania.rustls.crypto.cipher.Tls13AeadAlgorithm
import io.github.kotlinmania.rustls.crypto.hash.Output
import io.github.kotlinmania.rustls.crypto.hmac.Tag
import io.github.kotlinmania.rustls.crypto.tls13.Hkdf
import io.github.kotlinmania.rustls.crypto.tls13.HkdfExpander
import io.github.kotlinmania.rustls.crypto.tls13.OkmBlock
import io.github.kotlinmania.rustls.crypto.tls13.OutputLengthError
import io.github.kotlinmania.rustls.crypto.tls13.expand
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.keylog.KeyLog
import io.github.kotlinmania.rustls.msgs.message.Message
import io.github.kotlinmania.rustls.quic.Secrets
import io.github.kotlinmania.rustls.suites.ConnectionTrafficSecrets
import io.github.kotlinmania.rustls.suites.PartiallyExtractedSecrets
import io.github.kotlinmania.rustls.tls13.Tls13CipherSuite
import io.github.kotlinmania.rustls.tls13.keyschedule.SecretKind.*

// Key schedule maintenance for TLS1.3

// We express the state of a contained KeySchedule using these
// typestates.  This means we can write code that cannot accidentally
// (e.g.) encrypt application data using a KeySchedule solely constructed
// with an empty or trivial secret, or extract the wrong kind of secrets
// at a given point.

/**
 * The "early secret" stage of the key schedule WITH a PSK.
 *
 * This is only useful when you need to use one of the binder
 * keys, the "clientEarlyTrafficSecret", or
 * "earlyExporterMasterSecret".
 *
 * See [KeySchedulePreHandshake] for more information.
 */
public open class KeyScheduleEarly(
    public var ks: KeySchedule,
) {
    /**
     * Computes the `clientEarlyTrafficSecret` and writes it
     * to `common`.
     *
     * `hsHash` is `Transcript - Hash(ClientHello)`.
     *
     * ```text
     * Derive-Secret(., "c e traffic", ClientHello)
     *               = clientEarlyTrafficSecret
     * ```
     */
    public open fun clientEarlyTrafficSecret(hsHash: Output, keyLog: KeyLog, clientRandom: UByteArray, common: CommonState) {
        val clientEarlyTrafficSecret = this.ks.deriveLoggedSecret(SecretKind.ClientEarlyTrafficSecret, hsHash.asRef(), keyLog, clientRandom)
        when (common.side) {
            Side.Client -> this.ks.setEncrypter(clientEarlyTrafficSecret, common)
            Side.Server -> this.ks.setDecrypter(clientEarlyTrafficSecret, common)
        }
        if (common.isQuic()) {
            // If 0-RTT should be rejected, this will be clobbered by ExtensionProcessing
            // before the application can see.
            common.quic.earlySecret = clientEarlyTrafficSecret
        }
    }

    public open fun resumptionPskBinderKeyAndSignVerifyData(hsHash: Output): Tag {
        val resumptionPskBinderKey = this.ks.deriveForEmptyHash(SecretKind.ResumptionPskBinderKey)
        return this.ks.signVerifyData(resumptionPskBinderKey, hsHash)
    }

    public companion object {
        public fun new(suite: Tls13CipherSuite, secret: List<UByte>): KeyScheduleEarly = KeyScheduleEarly(ks = KeySchedule.new(suite, secret))
    }
}

/**
 * The "early secret" stage of the key schedule.
 *
 * Call [KeySchedulePreHandshake.new] to create it without
 * a PSK, or use [From.KeyScheduleEarly] to create it with
 * a PSK.
 *
 * ```text
 *          0
 *          |
 *          v
 * PSK -> HKDF-Extract = Early Secret
 *          |
 *          +-----> Derive-Secret(., "ext binder" | "res binder", "")
 *          |                     = binderKey
 *          |
 *          +-----> Derive-Secret(., "c e traffic", ClientHello)
 *          |                     = clientEarlyTrafficSecret
 *          |
 *          +-----> Derive-Secret(., "e exp master", ClientHello)
 *          |                     = earlyExporterMasterSecret
 *          v
 *    Derive-Secret(., "derived", "")
 * ```
 */
public open class KeySchedulePreHandshake(
    public var ks: KeySchedule,
) {
    /**
     * `sharedSecret` is the "(EC)DHE" secret input to
     * "HKDF-Extract":
     *
     * ```text
     * (EC)DHE -> HKDF-Extract = Handshake Secret
     * ```
     */
    public open fun intoHandshake(sharedSecret: SharedSecret): KeyScheduleHandshakeStart {
        this.ks.inputSecret(sharedSecret.secretBytes())
        return KeyScheduleHandshakeStart(ks = this.ks)
    }

    public companion object {
        /**
         * Creates a key schedule without a PSK.
         */
        public fun new(suite: Tls13CipherSuite): KeySchedulePreHandshake = KeySchedulePreHandshake(ks = KeySchedule.newWithEmptySecret(suite))

        /**
         * Creates a key schedule with a PSK.
         */
        public fun from(structArg0: KeyScheduleEarly): KeySchedulePreHandshake {
            val ks = structArg0.ks
            return KeySchedulePreHandshake(ks = ks)
        }
    }
}

/**
 * KeySchedule during handshake.
 *
 * Created by [KeySchedulePreHandshake].
 */
public open class KeyScheduleHandshakeStart(
    public var ks: KeySchedule,
) {
    public open fun deriveClientHandshakeSecrets(earlyDataEnabled: Boolean, hsHash: Output, suite: Tls13CipherSuite, keyLog: KeyLog, clientRandom: UByteArray, common: CommonState): KeyScheduleHandshake {
        check(common.side == Side.Client)
        // Suite might have changed due to resumption
        this.ks.inner = suite.into()
        val new = this.intoHandshake(hsHash, keyLog, clientRandom, common)
        // Decrypt with the peer's key, encrypt with our own key
        new.ks.setDecrypter(new.serverHandshakeTrafficSecret, common)
        if (!earlyDataEnabled) {
            // Set the client encryption key for handshakes if early data is not used
            new.ks.setEncrypter(new.clientHandshakeTrafficSecret, common)
        }
        return new
    }

    public open fun deriveServerHandshakeSecrets(hsHash: Output, keyLog: KeyLog, clientRandom: UByteArray, common: CommonState): KeyScheduleHandshake {
        check(common.side == Side.Server)
        val new = this.intoHandshake(hsHash, keyLog, clientRandom, common)
        // Set up to encrypt with handshake secrets, but decrypt with earlyData keys.
        // If not doing earlyData after all, this is corrected later to the handshake
        // keys (now stored in keySchedule).
        new.ks.setEncrypter(new.serverHandshakeTrafficSecret, common)
        return new
    }

    public open fun serverEchConfirmationSecret(clientHelloInnerRandom: List<UByte>, hsHash: Output): UByteArray {
        //
        // Per ietf-tls-esni-17 section 7.2:
        // <https://datatracker.ietf.org/doc/html/draft-ietf-tls-esni-17#section-7.2>
        // acceptConfirmation = HKDF-Expand-Label(
        // HKDF-Extract(0, ClientHelloInner.random),
        // "ech accept confirmation",
        // transcriptEchConf,8)
        //
        return hkdfExpandLabel(this.ks.suite.hkdfProvider.extractFromSecret(null, clientHelloInnerRandom).asRef(), SecretKind.ServerEchConfirmationSecret.toBytes(), hsHash.asRef())
    }

    public open fun intoHandshake(hsHash: Output, keyLog: KeyLog, clientRandom: UByteArray, common: CommonState): KeyScheduleHandshake {
        // Use an empty handshake hash for the initial handshake.
        val clientSecret = this.ks.deriveLoggedSecret(SecretKind.ClientHandshakeTrafficSecret, hsHash.asRef(), keyLog, clientRandom)
        val serverSecret = this.ks.deriveLoggedSecret(SecretKind.ServerHandshakeTrafficSecret, hsHash.asRef(), keyLog, clientRandom)
        if (common.isQuic()) {
            common.quic.hsSecrets = Secrets.new(clientSecret.clone(), serverSecret.clone(), this.ks.suite, this.ks.suite.quic.unwrap(), common.side, common.quic.version)
        }
        return KeyScheduleHandshake(ks = this.ks, clientHandshakeTrafficSecret = clientSecret, serverHandshakeTrafficSecret = serverSecret)
    }

    public companion object
}

public open class KeyScheduleHandshake(
    public var ks: KeySchedule,
    public var clientHandshakeTrafficSecret: OkmBlock,
    public var serverHandshakeTrafficSecret: OkmBlock,
) {
    public open fun signServerFinish(hsHash: Output): Tag = this.ks.signFinish(this.serverHandshakeTrafficSecret, hsHash)

    public open fun setHandshakeEncrypter(common: CommonState) {
        check(common.side == Side.Client)
        this.ks.setEncrypter(this.clientHandshakeTrafficSecret, common)
    }

    public open fun setHandshakeDecrypter(skipRequested: Int?, common: CommonState) {
        check(common.side == Side.Server)
        val secret = this.clientHandshakeTrafficSecret
        when (skipRequested) {
            null -> this.ks.setDecrypter(secret, common)
            else -> {
                val maxEarlyDataSize = skipRequested
                common.recordLayer.setMessageDecrypterWithTrialDecryption(this.ks.deriveDecrypter(this.clientHandshakeTrafficSecret), maxEarlyDataSize)
            }
        }
    }

    public open fun intoTrafficWithClientFinishedPending(hsHash: Output, keyLog: KeyLog, clientRandom: UByteArray, common: CommonState): KeyScheduleTrafficWithClientFinishedPending {
        check(common.side == Side.Server)
        val beforeFinished = KeyScheduleBeforeFinished.new(this.ks, hsHash, keyLog, clientRandom)
        val (clientSecret, serverSecret) = Pair(beforeFinished.currentClientTrafficSecret, beforeFinished.currentServerTrafficSecret)
        beforeFinished.ks.setEncrypter(serverSecret, common)
        if (common.isQuic()) {
            common.quic.trafficSecrets = Secrets.new(clientSecret.clone(), serverSecret.clone(), beforeFinished.ks.suite, beforeFinished.ks.suite.quic.unwrap(), common.side, common.quic.version)
        }
        return KeyScheduleTrafficWithClientFinishedPending(handshakeClientTrafficSecret = this.clientHandshakeTrafficSecret, beforeFinished = beforeFinished)
    }

    public open fun intoPreFinishedClientTraffic(preFinishedHash: Output, handshakeHash: Output, keyLog: KeyLog, clientRandom: UByteArray): Pair<KeyScheduleClientBeforeFinished, Tag> {
        val beforeFinished = KeyScheduleBeforeFinished.new(this.ks, preFinishedHash, keyLog, clientRandom)
        val tag = beforeFinished.ks.signFinish(this.clientHandshakeTrafficSecret, handshakeHash)
        return Pair(KeyScheduleClientBeforeFinished(beforeFinished), tag)
    }

    public companion object
}

/**
 * Keys derived (but not installed) before client's Finished message.
 */
public open class KeyScheduleBeforeFinished(
    public var ks: KeySchedule,
    public var currentClientTrafficSecret: OkmBlock,
    public var currentServerTrafficSecret: OkmBlock,
    public var currentExporterSecret: OkmBlock,
) {
    public open fun intoTraffic(hsHash: Output): Pair<KeyScheduleTraffic, KeyScheduleResumption> {
        val ks = this.ks
        val currentClientTrafficSecret = this.currentClientTrafficSecret
        val currentServerTrafficSecret = this.currentServerTrafficSecret
        val currentExporterSecret = this.currentExporterSecret
        val resumptionMasterSecret = ks.derive(SecretKind.ResumptionMasterSecret, hsHash.asRef())
        return Pair(KeyScheduleTraffic(ks = ks.inner, currentClientTrafficSecret = currentClientTrafficSecret, currentServerTrafficSecret = currentServerTrafficSecret, currentExporterSecret = currentExporterSecret), KeyScheduleResumption(ks = ks.inner, resumptionMasterSecret = resumptionMasterSecret))
    }

    public companion object {
        public fun new(ks: KeySchedule, hsHash: Output, keyLog: KeyLog, clientRandom: UByteArray): KeyScheduleBeforeFinished {
            ks.inputEmpty()
            val currentClientTrafficSecret = ks.deriveLoggedSecret(SecretKind.ClientApplicationTrafficSecret, hsHash.asRef(), keyLog, clientRandom)
            val currentServerTrafficSecret = ks.deriveLoggedSecret(SecretKind.ServerApplicationTrafficSecret, hsHash.asRef(), keyLog, clientRandom)
            val currentExporterSecret = ks.deriveLoggedSecret(SecretKind.ExporterMasterSecret, hsHash.asRef(), keyLog, clientRandom)
            return KeyScheduleBeforeFinished(ks = ks, currentClientTrafficSecret = currentClientTrafficSecret, currentServerTrafficSecret = currentServerTrafficSecret, currentExporterSecret = currentExporterSecret)
        }
    }
}

/**
 * Client-side key schedule before the finished message is sent.
 *
 * This differs from `KeyScheduleTrafficWithClientFinishedPending` because
 * none of the final traffic secrets are installed yet.  After the finished
 * message is sent, `intoTraffic()` does that.
 */
public open class KeyScheduleClientBeforeFinished(
    public var value: KeyScheduleBeforeFinished,
) {
    public var field0: KeyScheduleBeforeFinished
        get() = value
        set(v) {
            value = v
        }

    public open fun intoTraffic(common: CommonState, hsHash: Output): Pair<KeyScheduleTraffic, KeyScheduleResumption> {
        val next = this.value
        check(common.side == Side.Client)
        val (clientSecret, serverSecret) = Pair(next.currentClientTrafficSecret, next.currentServerTrafficSecret)
        next.ks.setDecrypter(serverSecret, common)
        next.ks.setEncrypter(clientSecret, common)
        if (common.isQuic()) {
            common.quic.trafficSecrets = Secrets.new(clientSecret.clone(), serverSecret.clone(), next.ks.suite, next.ks.suite.quic.unwrap(), common.side, common.quic.version)
        }
        return next.intoTraffic(hsHash)
    }

    public companion object
}

/**
 * KeySchedule during traffic stage, retaining the ability to calculate the client's
 * finished verifyData. The traffic stage key schedule can be extracted from it
 * through signing the client finished hash.
 */
public open class KeyScheduleTrafficWithClientFinishedPending(
    public var handshakeClientTrafficSecret: OkmBlock,
    public var beforeFinished: KeyScheduleBeforeFinished,
) {
    public open fun updateDecrypter(common: CommonState) {
        check(common.side == Side.Server)
        this.beforeFinished.ks.setDecrypter(this.handshakeClientTrafficSecret, common)
    }

    public open fun signClientFinish(hsHash: Output, common: CommonState): Pair<KeyScheduleBeforeFinished, Tag> {
        check(common.side == Side.Server)
        val tag = this.beforeFinished.ks.signFinish(this.handshakeClientTrafficSecret, hsHash)
        // Install keying to read future messages.
        this.beforeFinished.ks.setDecrypter(this.beforeFinished.currentClientTrafficSecret, common)
        return Pair(this.beforeFinished, tag)
    }

    public companion object
}

/**
 * KeySchedule during traffic stage.  All traffic & exporter keys are guaranteed
 * to be available.
 */
public open class KeyScheduleTraffic(
    public var ks: KeyScheduleSuite,
    public var currentClientTrafficSecret: OkmBlock,
    public var currentServerTrafficSecret: OkmBlock,
    public var currentExporterSecret: OkmBlock,
) {
    public open fun updateEncrypterAndNotify(common: CommonState) {
        val secret = this.nextApplicationTrafficSecret(common.side)
        common.enqueueKeyUpdateNotification()
        this.ks.setEncrypter(secret, common)
    }

    public open fun requestKeyUpdateAndUpdateEncrypter(common: CommonState): Result<Unit, Error> {
        when (val tryResult = common.checkAlignedHandshake()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
        common.sendMsgEncrypt(Message.buildKeyUpdateRequest().into())
        val secret = this.nextApplicationTrafficSecret(common.side)
        this.ks.setEncrypter(secret, common)
        return Result.Ok<Unit, Error>(Unit)
    }

    public open fun updateDecrypter(common: CommonState) {
        val secret = this.nextApplicationTrafficSecret(common.side.peer())
        this.ks.setDecrypter(secret, common)
    }

    public open fun nextApplicationTrafficSecret(side: Side): OkmBlock {
        val current =
            when (side) {
                Side.Client -> this.currentClientTrafficSecret
                Side.Server -> this.currentServerTrafficSecret
            }
        val secret = this.ks.deriveNext(current)
        current = secret.clone()
        return secret
    }

    public open fun exportKeyingMaterial(out: MutableList<UByte>, label: List<UByte>, context: List<UByte>?): Result<Unit, Error> = this.ks.exportKeyingMaterial(this.currentExporterSecret, out, label, context)

    public open fun refreshTrafficSecret(side: Side): Result<ConnectionTrafficSecrets, Error> {
        val secret = this.nextApplicationTrafficSecret(side)
        val (key, iv) = expandSecret(secret, this.ks.suite.hkdfProvider, this.ks.suite.aeadAlg.keyLen())
        return Result.Ok<ConnectionTrafficSecrets, Error>(when (val tryResult = this.ks.suite.aeadAlg.extractKeys(key, iv)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ConnectionTrafficSecrets, Error>(tryResult.errValue()) })
    }

    public open fun extractSecrets(side: Side): Result<PartiallyExtractedSecrets, Error> {
        val (clientKey, clientIv) = expandSecret(this.currentClientTrafficSecret, this.ks.suite.hkdfProvider, this.ks.suite.aeadAlg.keyLen())
        val (serverKey, serverIv) = expandSecret(this.currentServerTrafficSecret, this.ks.suite.hkdfProvider, this.ks.suite.aeadAlg.keyLen())
        val clientSecrets = when (val tryResult = this.ks.suite.aeadAlg.extractKeys(clientKey, clientIv)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<PartiallyExtractedSecrets, Error>(tryResult.errValue()) }
        val serverSecrets = when (val tryResult = this.ks.suite.aeadAlg.extractKeys(serverKey, serverIv)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<PartiallyExtractedSecrets, Error>(tryResult.errValue()) }
        val (tx, rx) =
            when (side) {
                Side.Client -> Pair(clientSecrets, serverSecrets)
                Side.Server -> Pair(serverSecrets, clientSecrets)
            }
        return Result.Ok<PartiallyExtractedSecrets, Error>(PartiallyExtractedSecrets(tx = tx, rx = rx))
    }

    public companion object
}

public open class KeyScheduleResumption(
    public var ks: KeyScheduleSuite,
    public var resumptionMasterSecret: OkmBlock,
) {
    public open fun deriveTicketPsk(nonce: List<UByte>): OkmBlock = this.ks.deriveTicketPsk(this.resumptionMasterSecret, nonce)

    public companion object
}

public fun expandSecret(secret: OkmBlock, hkdf: Hkdf, aeadKeyLen: Int): Pair<AeadKey, Iv> {
    val expander = hkdf.expanderForOkm(secret)
    return Pair(hkdfExpandLabelAeadKey(expander.asRef(), aeadKeyLen, "key".encodeToByteArray().map { it.toUByte() }, listOf()), hkdfExpandLabel(expander.asRef(), "iv".encodeToByteArray().map { it.toUByte() }, listOf()))
}

/**
 * This is the TLS1.3 key schedule.  It stores the current secret and
 * the type of hash.  This isn't used directly; but only through the
 * typestates.
 */
public open class KeySchedule(
    public var current: HkdfExpander,
    public var inner: KeyScheduleSuite,
) {
    /**
     * Input the empty secret.
     *
     * RFC 8446: "If a given secret is not available, then the
     * 0-value consisting of a string of Hash.length bytes set
     * to zeros is used."
     */
    public open fun inputEmpty() {
        val salt = this.deriveForEmptyHash(SecretKind.DerivedSecret)
        this.current = this.suite.hkdfProvider.extractFromZeroIkm(salt.asRef())
    }

    /**
     * Input the given secret.
     */
    public open fun inputSecret(secret: List<UByte>) {
        val salt = this.deriveForEmptyHash(SecretKind.DerivedSecret)
        this.current = this.suite.hkdfProvider.extractFromSecret(salt.asRef(), secret)
    }

    /**
     * Derive a secret of given `kind`, using current handshake hash `hsHash`.
     *
     * More specifically
     * ```text
     *    Derive-Secret(., "derived", Messages)
     * ```
     * where `hsHash` is `Messages`.
     */
    public open fun derive(kind: SecretKind, hsHash: List<UByte>): OkmBlock = hkdfExpandLabelBlock(this.current.asRef(), kind.toBytes(), hsHash)

    public open fun deriveLoggedSecret(kind: SecretKind, hsHash: List<UByte>, keyLog: KeyLog, clientRandom: UByteArray): OkmBlock {
        val output = this.derive(kind, hsHash)
        val logLabel = (kind.logLabel() ?: error("not a loggable secret"))
        if (keyLog.willLog(logLabel)) {
            keyLog.log(logLabel, clientRandom, output.asRef())
        }
        return output
    }

    /**
     * Derive a secret of given `kind` using the hash of the empty string
     * for the handshake hash.
     *
     * More specifically:
     * ```text
     * Derive-Secret(., Label, "")
     * ```
     * where `kind` is `Label`.
     *
     * Useful only for the following `SecretKind`s:
     * - `SecretKind.ExternalPskBinderKey`
     * - `SecretKind.ResumptionPSKBinderKey`
     * - `SecretKind.DerivedSecret`
     */
    public open fun deriveForEmptyHash(kind: SecretKind): OkmBlock {
        val hp = this.suite.common.hashProvider
        val emptyHash = hp.algorithm().hashForEmptyInput().unwrapOrElse({ hp.start().finish() })
        return this.derive(kind, emptyHash.asRef())
    }

    public open fun deref(): KeyScheduleSuite = this.inner

    public companion object {
        public fun new(suite: Tls13CipherSuite, secret: List<UByte>): KeySchedule = KeySchedule(current = suite.hkdfProvider.extractFromSecret(null, secret), inner = suite.into())

        /**
         * Creates a key schedule without a PSK.
         */
        public fun newWithEmptySecret(suite: Tls13CipherSuite): KeySchedule = KeySchedule(current = suite.hkdfProvider.extractFromZeroIkm(null), inner = suite.into())
    }
}

/**
 * This is a component part of `KeySchedule`, and groups operations
 * that do not depend on the root key schedule secret.
 */
public open class KeyScheduleSuite(
    public var suite: Tls13CipherSuite,
) {
    public open fun clone(): KeyScheduleSuite = KeyScheduleSuite(suite)

    public open fun setEncrypter(secret: OkmBlock, common: CommonState) {
        val expander = this.suite.hkdfProvider.expanderForOkm(secret)
        val key = deriveTrafficKey(expander.asRef(), this.suite.aeadAlg)
        val iv = deriveTrafficIv(expander.asRef())
        common.recordLayer.setMessageEncrypter(this.suite.aeadAlg.encrypter(key, iv), this.suite.common.confidentialityLimit)
    }

    public open fun setDecrypter(secret: OkmBlock, common: CommonState) {
        common.recordLayer.setMessageDecrypter(this.deriveDecrypter(secret))
    }

    public open fun deriveDecrypter(secret: OkmBlock): MessageDecrypter {
        val expander = this.suite.hkdfProvider.expanderForOkm(secret)
        val key = deriveTrafficKey(expander.asRef(), this.suite.aeadAlg)
        val iv = deriveTrafficIv(expander.asRef())
        return this.suite.aeadAlg.decrypter(key, iv)
    }

    /**
     * Sign the finished message consisting of `hsHash` using a current
     * traffic secret.
     *
     * See RFC 8446 section 4.4.4.
     */
    public open fun signFinish(baseKey: OkmBlock, hsHash: Output): Tag = this.signVerifyData(baseKey, hsHash)

    /**
     * Sign the finished message consisting of `hsHash` using the key material
     * `baseKey`.
     *
     * See RFC 8446 section 4.4.4.
     */
    public open fun signVerifyData(baseKey: OkmBlock, hsHash: Output): Tag {
        val expander = this.suite.hkdfProvider.expanderForOkm(baseKey)
        val hmacKey = hkdfExpandLabelBlock(expander.asRef(), "finished".encodeToByteArray().map { it.toUByte() }, listOf())
        return this.suite.hkdfProvider.hmacSign(hmacKey, hsHash.asRef())
    }

    /**
     * Derive the next application traffic secret, returning it.
     */
    public open fun deriveNext(baseKey: OkmBlock): OkmBlock {
        val expander = this.suite.hkdfProvider.expanderForOkm(baseKey)
        return hkdfExpandLabelBlock(expander.asRef(), "traffic upd".encodeToByteArray().map { it.toUByte() }, listOf())
    }

    /**
     * Derive the PSK to use given a resumptionMasterSecret and
     * ticketNonce.
     */
    public open fun deriveTicketPsk(rms: OkmBlock, nonce: List<UByte>): OkmBlock {
        val expander = this.suite.hkdfProvider.expanderForOkm(rms)
        return hkdfExpandLabelBlock(expander.asRef(), "resumption".encodeToByteArray().map { it.toUByte() }, nonce)
    }

    public open fun exportKeyingMaterial(currentExporterSecret: OkmBlock, out: MutableList<UByte>, label: List<UByte>, context: List<UByte>?): Result<Unit, Error> {
        val secret = run {
            val hEmpty = this.suite.common.hashProvider.hash(listOf())
            val expander = this.suite.hkdfProvider.expanderForOkm(currentExporterSecret)
            hkdfExpandLabelBlock(expander.asRef(), label, hEmpty.asRef())
        }
        val hContext = this.suite.common.hashProvider.hash(run { val optRecv0 = context; val optDefault0 = listOf(); optRecv0 ?: optDefault0 })
        val expander1 = this.suite.hkdfProvider.expanderForOkm(secret)
        return hkdfExpandLabelSlice(expander1.asRef(), "exporter".encodeToByteArray().map { it.toUByte() }, hContext.asRef(), out).mapErr({ Error.General("exporting too much".toString()) })
    }

    public companion object {
        public fun from(suite: Tls13CipherSuite): KeyScheduleSuite = KeyScheduleSuite(suite = suite)
    }
}

/**
 * [HKDF-Expand-Label] where the output is an AEAD key.
 *
 * [HKDF-Expand-Label]: <https://www.rfc-editor.org/rfc/rfc8446#section-7.1>
 */
public fun deriveTrafficKey(expander: HkdfExpander, aeadAlg: Tls13AeadAlgorithm): AeadKey = hkdfExpandLabelAeadKey(expander, aeadAlg.keyLen(), "key".encodeToByteArray().map { it.toUByte() }, listOf())

/**
 * [HKDF-Expand-Label] where the output is an IV.
 *
 * [HKDF-Expand-Label]: <https://www.rfc-editor.org/rfc/rfc8446#section-7.1>
 */
public fun deriveTrafficIv(expander: HkdfExpander): Iv = hkdfExpandLabel(expander, "iv".encodeToByteArray().map { it.toUByte() }, listOf())

/**
 * [HKDF-Expand-Label] where the output length is a compile-time constant, and therefore
 * it is infallible.
 *
 * [HKDF-Expand-Label]: <https://www.rfc-editor.org/rfc/rfc8446#section-7.1>
 */
public inline fun <reified T> hkdfExpandLabel(expander: HkdfExpander, label: List<UByte>, context: List<UByte>, n: Int): T = hkdfExpandLabelInner(expander, label, context, n, { e, info -> expand(e, info, n) })

/**
 * [HKDF-Expand-Label] where the output is one block in size.
 */
public fun hkdfExpandLabelBlock(expander: HkdfExpander, label: List<UByte>, context: List<UByte>): OkmBlock =
    hkdfExpandLabelInner(expander, label, context, expander.hashLen(), { e, info ->
        e.expandBlock(info)
    })

/**
 * [HKDF-Expand-Label] where the output is an AEAD key.
 */
public fun hkdfExpandLabelAeadKey(expander: HkdfExpander, keyLen: Int, label: List<UByte>, context: List<UByte>): AeadKey =
    hkdfExpandLabelInner(expander, label, context, keyLen, { e, info ->
        val key: AeadKey = expand(e, info)
        key.withLength(keyLen)
    })

/**
 * [HKDF-Expand-Label] where the output is a slice.
 *
 * This can fail because HKDF-Expand is limited in its maximum output length.
 */
public fun hkdfExpandLabelSlice(expander: HkdfExpander, label: List<UByte>, context: List<UByte>, output: MutableList<UByte>): Result<Unit, OutputLengthError> =
    hkdfExpandLabelInner(expander, label, context, output.size, { e, info ->
        e.expandSlice(info, output)
    })

public fun serverEchHrrConfirmationSecret(hkdfProvider: Hkdf, clientHelloInnerRandom: List<UByte>, hsHash: Output): UByteArray {
    //
    // Per ietf-tls-esni-17 section 7.2.1:
    // <https://datatracker.ietf.org/doc/html/draft-ietf-tls-esni-17#section-7.2.1>
    // hrrAcceptConfirmation = HKDF-Expand-Label(
    // HKDF-Extract(0, ClientHelloInner1.random),
    // "hrr ech accept confirmation",
    // transcriptHrrEchConf,
    // 8)
    //
    return hkdfExpandLabel(hkdfProvider.extractFromSecret(null, clientHelloInnerRandom).asRef(), SecretKind.ServerEchHrrConfirmationSecret.toBytes(), hsHash.asRef())
}

public fun <T> hkdfExpandLabelInner(expander: HkdfExpander, label: List<UByte>, context: List<UByte>, n: Int, f: (HkdfExpander, List<List<UByte>>) -> T): T {
    val LABEL_PREFIX: List<UByte> = "tls13 ".encodeToByteArray().map { it.toUByte() }
    val outputLen = UShort.toBeBytes(n.toUShort())
    val labelLen = UByte.toBeBytes((LABEL_PREFIX.len() + label.size).toUByte())
    val contextLen = UByte.toBeBytes(context.size.toUByte())
    val info = listOf(outputLen, labelLen, LABEL_PREFIX, label, contextLen, context)
    return f(expander, info)
}

/**
 * The kinds of secret we can extract from `KeySchedule`.
 */
public sealed class SecretKind {
    public data object ResumptionPskBinderKey : SecretKind()
    public data object ClientEarlyTrafficSecret : SecretKind()
    public data object ClientHandshakeTrafficSecret : SecretKind()
    public data object ServerHandshakeTrafficSecret : SecretKind()
    public data object ClientApplicationTrafficSecret : SecretKind()
    public data object ServerApplicationTrafficSecret : SecretKind()
    public data object ExporterMasterSecret : SecretKind()
    public data object ResumptionMasterSecret : SecretKind()
    public data object DerivedSecret : SecretKind()
    public data object ServerEchConfirmationSecret : SecretKind()
    public data object ServerEchHrrConfirmationSecret : SecretKind()

    public fun rustEquals(other: SecretKind): Boolean = this == other

    private fun kmDiscriminant(): Int =
        when (this) {
        ResumptionPskBinderKey -> 0
        ClientEarlyTrafficSecret -> 1
        ClientHandshakeTrafficSecret -> 2
        ServerHandshakeTrafficSecret -> 3
        ClientApplicationTrafficSecret -> 4
        ServerApplicationTrafficSecret -> 5
        ExporterMasterSecret -> 6
        ResumptionMasterSecret -> 7
        DerivedSecret -> 8
        ServerEchConfirmationSecret -> 9
        ServerEchHrrConfirmationSecret -> 10
        }

    public fun toByte(): Byte = kmDiscriminant().toByte()

    public fun toUByte(): UByte = kmDiscriminant().toUByte()

    public fun toShort(): Short = kmDiscriminant().toShort()

    public fun toUShort(): UShort = kmDiscriminant().toUShort()

    public fun toInt(): Int = kmDiscriminant()

    public fun toUInt(): UInt = kmDiscriminant().toUInt()

    public fun toLong(): Long = kmDiscriminant().toLong()

    public fun toULong(): ULong = kmDiscriminant().toULong()

    public open fun toBytes(): List<UByte> =
        when (this) {
            ResumptionPskBinderKey -> "res binder".encodeToByteArray()
            ClientEarlyTrafficSecret -> "c e traffic".encodeToByteArray()
            ClientHandshakeTrafficSecret -> "c hs traffic".encodeToByteArray()
            ServerHandshakeTrafficSecret -> "s hs traffic".encodeToByteArray()
            ClientApplicationTrafficSecret -> "c ap traffic".encodeToByteArray()
            ServerApplicationTrafficSecret -> "s ap traffic".encodeToByteArray()
            ExporterMasterSecret -> "exp master".encodeToByteArray()
            ResumptionMasterSecret -> "res master".encodeToByteArray()
            DerivedSecret -> "derived".encodeToByteArray()
            // https://datatracker.ietf.org/doc/html/draft-ietf-tls-esni-18#section-7.2
            ServerEchConfirmationSecret -> "ech accept confirmation".encodeToByteArray()
            // https://datatracker.ietf.org/doc/html/draft-ietf-tls-esni-18#section-7.2.1
            ServerEchHrrConfirmationSecret -> "hrr ech accept confirmation".encodeToByteArray()
        }

    public open fun logLabel(): String? {
        return when (this) {
            ClientEarlyTrafficSecret -> "CLIENT_EARLY_TRAFFIC_SECRET"
            ClientHandshakeTrafficSecret -> "CLIENT_HANDSHAKE_TRAFFIC_SECRET"
            ServerHandshakeTrafficSecret -> "SERVER_HANDSHAKE_TRAFFIC_SECRET"
            ClientApplicationTrafficSecret -> "CLIENT_TRAFFIC_SECRET_0"
            ServerApplicationTrafficSecret -> "SERVER_TRAFFIC_SECRET_0"
            ExporterMasterSecret -> "EXPORTER_SECRET"
            else -> {
                return null
            }
        }
    }
}
