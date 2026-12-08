// port-lint: source client/tls13.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.client.tls13

import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.mem.RustMutableReference
import io.github.kotlinmania.rustlang.core.num.saturatingAdd
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.slice.splitFirst
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustls.check.inappropriateHandshakeMessage
import io.github.kotlinmania.rustls.client.clientconn.ClientConfig
import io.github.kotlinmania.rustls.client.clientconn.ClientConnectionData
import io.github.kotlinmania.rustls.client.clientconn.ClientSessionStore
import io.github.kotlinmania.rustls.client.common.ClientAuthDetails
import io.github.kotlinmania.rustls.client.common.ClientHelloDetails
import io.github.kotlinmania.rustls.client.common.ServerCertDetails
import io.github.kotlinmania.rustls.client.ech.EchState
import io.github.kotlinmania.rustls.client.ech.EchStatus
import io.github.kotlinmania.rustls.client.ech.fatalAlertRequired
import io.github.kotlinmania.rustls.client.hs.ClientContext
import io.github.kotlinmania.rustls.client.hs.ClientHelloInput
import io.github.kotlinmania.rustls.client.hs.ClientSessionValue
import io.github.kotlinmania.rustls.client.hs.NextState
import io.github.kotlinmania.rustls.client.hs.NextStateOrError
import io.github.kotlinmania.rustls.client.hs.processAlpnProtocol
import io.github.kotlinmania.rustls.client.hs.processClientCertTypeExtension
import io.github.kotlinmania.rustls.client.hs.processServerCertTypeExtension
import io.github.kotlinmania.rustls.commonstate.CommonState
import io.github.kotlinmania.rustls.commonstate.HandshakeFlightTls13
import io.github.kotlinmania.rustls.commonstate.HandshakeKind
import io.github.kotlinmania.rustls.commonstate.KxState
import io.github.kotlinmania.rustls.commonstate.Protocol
import io.github.kotlinmania.rustls.commonstate.Side
import io.github.kotlinmania.rustls.commonstate.State
import io.github.kotlinmania.rustls.compress.CertCompressor
import io.github.kotlinmania.rustls.compress.DecompressionFailed
import io.github.kotlinmania.rustls.conn.ConnectionRandoms
import io.github.kotlinmania.rustls.conn.kernel.Direction
import io.github.kotlinmania.rustls.conn.kernel.KernelContext
import io.github.kotlinmania.rustls.conn.kernel.KernelState
import io.github.kotlinmania.rustls.crypto.ActiveKeyExchange
import io.github.kotlinmania.rustls.crypto.SharedSecret
import io.github.kotlinmania.rustls.crypto.hmac.Tag
import io.github.kotlinmania.rustls.crypto.signer.CertifiedKey
import io.github.kotlinmania.rustls.crypto.signer.Signer
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.HandshakeType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.enums.SignatureScheme
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.error.InvalidMessage
import io.github.kotlinmania.rustls.error.PeerIncompatible
import io.github.kotlinmania.rustls.error.PeerMisbehaved
import io.github.kotlinmania.rustls.hashhs.HandshakeHash
import io.github.kotlinmania.rustls.hashhs.HandshakeHashBuffer
import io.github.kotlinmania.rustls.keylog.KeyLog
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.base.PayloadU8
import io.github.kotlinmania.rustls.msgs.ccs.ChangeCipherSpecPayload
import io.github.kotlinmania.rustls.msgs.codec.Reader
import io.github.kotlinmania.rustls.msgs.enums.ExtensionType
import io.github.kotlinmania.rustls.msgs.enums.KeyUpdateRequest
import io.github.kotlinmania.rustls.msgs.handshake.CERTIFICATE_MAX_SIZE_LIMIT
import io.github.kotlinmania.rustls.msgs.handshake.CertificatePayloadTls13
import io.github.kotlinmania.rustls.msgs.handshake.ClientExtensions
import io.github.kotlinmania.rustls.msgs.handshake.EchConfigPayload
import io.github.kotlinmania.rustls.msgs.handshake.HandshakeMessagePayload
import io.github.kotlinmania.rustls.msgs.handshake.HandshakePayload
import io.github.kotlinmania.rustls.msgs.handshake.KeyShareEntry
import io.github.kotlinmania.rustls.msgs.handshake.NewSessionTicketPayloadTls13
import io.github.kotlinmania.rustls.msgs.handshake.PresharedKeyBinder
import io.github.kotlinmania.rustls.msgs.handshake.PresharedKeyIdentity
import io.github.kotlinmania.rustls.msgs.handshake.PresharedKeyOffer
import io.github.kotlinmania.rustls.msgs.handshake.ServerExtensions
import io.github.kotlinmania.rustls.msgs.handshake.ServerHelloPayload
import io.github.kotlinmania.rustls.msgs.message.Message
import io.github.kotlinmania.rustls.msgs.message.MessagePayload
import io.github.kotlinmania.rustls.msgs.persist.Retrieved
import io.github.kotlinmania.rustls.msgs.persist.Tls13ClientSessionValue
import io.github.kotlinmania.rustls.suites.ConnectionTrafficSecrets
import io.github.kotlinmania.rustls.suites.PartiallyExtractedSecrets
import io.github.kotlinmania.rustls.tls13.Tls13CipherSuite
import io.github.kotlinmania.rustls.tls13.constructClientVerifyMessage
import io.github.kotlinmania.rustls.tls13.constructServerVerifyMessage
import io.github.kotlinmania.rustls.tls13.keyschedule.KeyScheduleEarly
import io.github.kotlinmania.rustls.tls13.keyschedule.KeyScheduleHandshake
import io.github.kotlinmania.rustls.tls13.keyschedule.KeySchedulePreHandshake
import io.github.kotlinmania.rustls.tls13.keyschedule.KeyScheduleResumption
import io.github.kotlinmania.rustls.tls13.keyschedule.KeyScheduleTraffic
import io.github.kotlinmania.rustls.verify.DigitallySignedStruct
import io.github.kotlinmania.rustls.verify.FinishedMessageVerified
import io.github.kotlinmania.rustls.verify.HandshakeSignatureValid
import io.github.kotlinmania.rustls.verify.ServerCertVerified
import io.github.kotlinmania.rustls.warn

// Extensions we expect in plaintext in the ServerHello.
public var ALLOWED_PLAINTEXT_EXTS: List<ExtensionType> = listOf(ExtensionType.KeyShare, ExtensionType.PreSharedKey, ExtensionType.SupportedVersions)

// Only the intersection of things we offer, and those disallowed
// in TLS1.3
public var DISALLOWED_TLS13_EXTS: List<ExtensionType> = listOf(ExtensionType.ECPointFormats, ExtensionType.SessionTicket, ExtensionType.RenegotiationInfo, ExtensionType.ExtendedMasterSecret)

/**
 * `earlyDataKeySchedule` is `Some` if we sent the
 * "earlyData" extension to the server.
 */
public fun handleServerHello(cx: ClientContext, serverHello: ServerHelloPayload, randoms: ConnectionRandoms, suite: Tls13CipherSuite, transcript: HandshakeHash, earlyDataKeySchedule: KeyScheduleEarly?, ourKeyShare: ActiveKeyExchange, serverHelloMsg: Message, echState: EchState?, input: ClientHelloInput): NextStateOrError {
    var transcript1 = transcript
    when (val tryResult = validateServerHello(cx.common, serverHello)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
    val theirKeyShare =
        when (val tryResult = serverHello.keyShare.asRef().okOrElse({
            cx.common.sendFatalAlert(AlertDescription.MissingExtension, PeerMisbehaved.MissingKeyShare)
        })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
    val config = input.config
    val resuming = input.resuming
    var sentTls13FakeCcs = input.sentTls13FakeCcs
    var hello = input.hello
    val serverName = input.serverName
    var resumingSession =
        when {
            resuming != null && resuming.value is ClientSessionValue.Tls13 -> {
                val (value) = resuming.value as ClientSessionValue.Tls13
                value
            }
            else -> null
        }
    val ourKeyShare1 =
        when (val tryResult = KeyExchangeChoice.new(config, cx, ourKeyShare, theirKeyShare).mapErr({
            cx.common.sendFatalAlert(AlertDescription.IllegalParameter, PeerMisbehaved.WrongGroupForKeyShare)
        })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
    val keySchedulePreHandshake =
        run {
            val matchVal = Pair(serverHello.presharedKey, earlyDataKeySchedule)
            when {
                matchVal.first != null && matchVal.second != null -> {
                    val selectedPsk = matchVal.first
                    val earlyKeySchedule = matchVal.second
                    when {
                        resumingSession != null -> {
                            val resuming1 = resumingSession
                            val resumingSuite = suite.canResumeFrom(resuming1.suite()) ?: return Result.Err(cx.common.sendFatalAlert(AlertDescription.IllegalParameter, PeerMisbehaved.ResumptionOfferedWithIncompatibleCipherSuite))
                            // If the server varies the suite here, we will have encrypted early data with
                            // the wrong suite.
                            if (cx.data.earlyData.isEnabled() && resumingSuite != suite) {
                                return Result.Err(cx.common.sendFatalAlert(AlertDescription.IllegalParameter, PeerMisbehaved.EarlyDataOfferedWithVariedCipherSuite))
                            }
                            if (selectedPsk != 0) {
                                return Result.Err(cx.common.sendFatalAlert(AlertDescription.IllegalParameter, PeerMisbehaved.SelectedInvalidPsk))
                            }
                        }
                        else -> {
                            return Result.Err(PeerMisbehaved.SelectedUnofferedPsk.into())
                        }
                    }
                    KeySchedulePreHandshake.from(earlyKeySchedule)
                }
                else -> {
                    // Discard the early data key schedule.
                    cx.data.earlyData.rejected()
                    cx.common.earlyTraffic = false
                    resumingSession.take()
                    KeySchedulePreHandshake.new(suite)
                }
            }
        }
    cx.common.kxState.complete()
    val sharedSecret =
        when (val tryResult = ourKeyShare1.complete(theirKeyShare.payload.first).mapErr({ err ->
            cx.common.sendFatalAlert(AlertDescription.IllegalParameter, err)
        })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
    var keySchedule = keySchedulePreHandshake.intoHandshake(sharedSecret)
    // If we have ECH state, check that the server accepted our offer.
    if (echState != null) {
        val echState1 = echState
        val serverHelloEncoded = serverHelloMsg ?: error("ServerHello is a handshake message")
        cx.data.echStatus = when (val matchVal1 = when (val tryResult = echState1.confirmAcceptance(keySchedule, serverHello, serverHelloEncoded, suite.common.hashProvider)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }) {
            // The server rejected our ECH offer.
            null -> EchStatus.Rejected
            // The server accepted our ECH offer, so complete the inner transcript with the
            // server hello message, and switch the relevant state to the copies for the
            // inner client hello.
            else -> {
                val accepted = matchVal1
                accepted.transcript.addMessage(serverHelloMsg)
                transcript1 = accepted.transcript
                randoms.client = accepted.random.first
                hello.sentExtensions = accepted.sentExtensions
                EchStatus.Accepted
            }
        }
    }
    // Remember what KX group the server liked for next time.
    config.resumption.store.setKxHint(serverName.clone(), theirKeyShare.group)
    // If we change keying when a subsequent handshake message is being joined,
    // the two halves will have different record layer protections.  Disallow this.
    when (val tryResult = cx.common.checkAlignedHandshake()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
    val hashAtClientRecvdServerHello = transcript1.currentHash()
    val keySchedule1 = keySchedule.deriveClientHandshakeSecrets(cx.data.earlyData.isEnabled(), hashAtClientRecvdServerHello, suite, config.keyLog, randoms.client, cx.common)
    emitFakeCcs(sentTls13FakeCcs, cx.common)
    return Result.Ok(ExpectEncryptedExtensions(config = config, resumingSession = resumingSession, serverName = serverName, randoms = randoms, suite = suite, transcript = transcript1, keySchedule = keySchedule1, hello = hello))
}

public sealed class KeyExchangeChoice {
    public data class Whole(public var value: ActiveKeyExchange) : KeyExchangeChoice()
    public data class Component(public var value: ActiveKeyExchange) : KeyExchangeChoice()

    public open fun complete(peerPubKey: List<UByte>): Result<SharedSecret, Error> =
        when (this) {
            is Whole -> {
                val (akx) = this as Whole
                akx.complete(peerPubKey)
            }
            is Component -> {
                val (akx1) = this as Component
                akx1.completeHybridComponent(peerPubKey)
            }
        }

    public companion object {
        /**
         * Decide between `ourKeyShare` or `ourKeyShare.hybridComponent()`
         * based on the selection of the server expressed in `theirKeyShare`.
         */
        public fun new(config: ClientConfig, cx: ClientContext, ourKeyShare: ActiveKeyExchange, theirKeyShare: KeyShareEntry): Result<KeyExchangeChoice, Unit> {
            if (ourKeyShare.group() == theirKeyShare.group) {
                return Result.Ok<KeyExchangeChoice, Unit>(KeyExchangeChoice.Whole(ourKeyShare))
            }
            val (componentGroup, _) = when (val tryResult = ourKeyShare.hybridComponent().okOr(Unit)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<KeyExchangeChoice, Unit>(tryResult.errValue()) }
            if (componentGroup != theirKeyShare.group) {
                return Result.Err<KeyExchangeChoice, Unit>(Unit)
            }
            // correct the record for the benefit of accuracy of
            // `negotiatedKeyExchangeGroup()`
            val actualSkxg = when (val tryResult = config.findKxGroup(componentGroup, ProtocolVersion.Tlsv13).okOr(Unit)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<KeyExchangeChoice, Unit>(tryResult.errValue()) }
            cx.common.kxState = KxState.Start(actualSkxg)
            return Result.Ok<KeyExchangeChoice, Unit>(KeyExchangeChoice.Component(ourKeyShare))
        }
    }
}

public fun validateServerHello(common: CommonState, serverHello: ServerHelloPayload): Result<Unit, Error> {
    if (!serverHello.onlyContains(ALLOWED_PLAINTEXT_EXTS)) {
        return Result.Err<Unit, Error>(common.sendFatalAlert(AlertDescription.UnsupportedExtension, PeerMisbehaved.UnexpectedCleartextExtension))
    }
    return Result.Ok<Unit, Error>(Unit)
}

public fun initialKeyShare(config: ClientConfig, serverName: ServerName, kxState: KxState): Result<ActiveKeyExchange, Error> {
    var kxState1 = kxState
    val group =
        config.resumption.store.kxHint(serverName).andThen({ groupName -> config.findKxGroup(groupName, ProtocolVersion.Tlsv13) }).unwrapOrElse({
            (config.provider.kxGroups.iter().copied().next() ?: error("No kx groups configured"))
        })
    kxState1 = KxState.Start(group)
    return group.start()
}

/**
 * This implements the horrifying TLS1.3 Note where PSK binders have a
 * data dependency on the message they are contained within.
 */
public fun fillInPskBinder(resuming: Tls13ClientSessionValue, transcript: HandshakeHashBuffer, hmp: HandshakeMessagePayload): KeyScheduleEarly {
    // We need to know the hash function of the suite we're trying to resume into.
    val suite = resuming.suite()
    val suiteHash = suite.common.hashProvider
    // The binder is calculated over the clienthello, but doesn't include itself or its
    // length, or the length of its container.
    val binderPlaintext = hmp.encodingForBinderSigning()
    val handshakeHash = transcript.hashGiven(suiteHash, binderPlaintext)
    // Run a fake keySchedule to simulate what the server will do if it chooses
    // to resume.
    val keySchedule = KeyScheduleEarly.new(suite, resuming.secret())
    val realBinder = keySchedule.resumptionPskBinderKeyAndSignVerifyData(handshakeHash)
    when (val matchVal = hmp.value) {
        is HandshakePayload.ClientHello -> {
            val (ch) = matchVal
            when (val matchVal1 = ch.presharedKeyOffer) {
                is Some<*> -> {
                    val binders = matchVal1.binders
                    val identities = matchVal1.identities
                    // the caller of this function must have set up the desired identity, and a
                    // matching (dummy) binder; or else the binder we compute here will be incorrect.
                    // See `prepareResumption()`.
                    check(identities.len() == 1)
                    check(binders.len() == 1)
                    check(binders[0].asRef().len() == realBinder.asRef().len())
                    binders[0] = PresharedKeyBinder.from(realBinder.asRef().toVec())
                }
                else -> {}
            }
        }
        else -> {}
    }
    return keySchedule
}

public fun prepareResumption(config: ClientConfig, cx: ClientContext, resumingSession: Retrieved<Tls13ClientSessionValue>, exts: ClientExtensions, doingRetry: Boolean) {
    val resumingSuite = resumingSession.suite()
    cx.common.suite = resumingSuite.into()
    // The EarlyData extension MUST be supplied together with the
    // PreSharedKey extension.
    val maxEarlyDataSize = resumingSession.maxEarlyDataSize()
    if (config.enableEarlyData && maxEarlyDataSize > 0 && !doingRetry) {
        cx.data.earlyData.enable(maxEarlyDataSize.toInt())
        exts.earlyDataRequest = Unit
    }
    // Finally, and only for TLS1.3 with a ticket resumption, include a binder
    // for our ticket.  This must go last.
    //
    // Include an empty binder. It gets filled in below because it depends on
    // the message it's contained in (!!!).
    val obfuscatedTicketAge = resumingSession.obfuscatedTicketAge()
    val binderLen = resumingSuite.common.hashProvider.outputLen()
    val binder = MutableList((binderLen).toInt()) { 0u.toUByte() }
    val pskIdentity = PresharedKeyIdentity.new(resumingSession.ticket().toVec(), obfuscatedTicketAge)
    val pskOffer = PresharedKeyOffer.new(pskIdentity, binder)
    exts.presharedKeyOffer = pskOffer
}

public fun deriveEarlyTrafficSecret(keyLog: KeyLog, cx: ClientContext, hashAlg: Any, earlyKeySchedule: KeyScheduleEarly, sentTls13FakeCcs: RustMutableReference<Boolean>, transcriptBuffer: HandshakeHashBuffer, clientRandom: UByteArray) {
    // For middlebox compatibility
    emitFakeCcs(sentTls13FakeCcs, cx.common)
    val clientHelloHash = transcriptBuffer.hashGiven(hashAlg, listOf())
    earlyKeySchedule.clientEarlyTrafficSecret(clientHelloHash, keyLog, clientRandom, cx.common)
    // Now the client can send encrypted early data
    cx.common.earlyTraffic = true
}

public fun emitFakeCcs(sentTls13FakeCcs: RustMutableReference<Boolean>, common: CommonState) {
    if (common.isQuic()) {
        return
    }
    if (replace(sentTls13FakeCcs, true)) {
        return
    }
    val m = Message(version = ProtocolVersion.Tlsv12, payload = MessagePayload.ChangeCipherSpec(ChangeCipherSpecPayload()))
    common.sendMsg(m, false)
}

public fun validateEncryptedExtensions(common: CommonState, hello: ClientHelloDetails, exts: ServerExtensions): Result<Unit, Error> {
    if (hello.serverSentUnsolicitedExtensions(exts, listOf())) {
        return Result.Err<Unit, Error>(common.sendFatalAlert(AlertDescription.UnsupportedExtension, PeerMisbehaved.UnsolicitedEncryptedExtension))
    }
    if (exts.containsAny(ALLOWED_PLAINTEXT_EXTS) || exts.containsAny(DISALLOWED_TLS13_EXTS)) {
        return Result.Err<Unit, Error>(common.sendFatalAlert(AlertDescription.UnsupportedExtension, PeerMisbehaved.DisallowedEncryptedExtension))
    }
    return Result.Ok<Unit, Error>(Unit)
}

public open class ExpectEncryptedExtensions(
    public var config: ClientConfig,
    public var resumingSession: Tls13ClientSessionValue?,
    public var serverName: ServerName,
    public var randoms: ConnectionRandoms,
    public var suite: Tls13CipherSuite,
    public var transcript: HandshakeHash,
    public var keySchedule: KeyScheduleHandshake,
    public var hello: ClientHelloDetails,
) : State<ClientConnectionData> {
    public override fun handle(cx: ClientContext, m: Message): NextStateOrError {
        val exts =
            when (val tryResult = run {
                val matchVal = m.payload
                when {
                    matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.EncryptedExtensions -> {
                        val (hm) = (matchVal.parsed as HandshakeMessagePayload).value as HandshakePayload.EncryptedExtensions
                        Result.Ok(hm)
                    }
                    else -> {
                        val payload = matchVal
                        Result.Err(inappropriateHandshakeMessage(payload, listOf(ContentType.Handshake), listOf(HandshakeType.EncryptedExtensions)))
                    }
                }
            }) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        this.transcript.addMessage(m)
        when (val tryResult = validateEncryptedExtensions(cx.common, this.hello, exts)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        when (val tryResult = processAlpnProtocol(cx.common, this.hello.alpnProtocols, exts.selectedProtocol.asRef().map({ protocol -> protocol.asRef() }))) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        when (val tryResult = processClientCertTypeExtension(cx.common, this.config, exts.clientCertificateType.asRef())) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        when (val tryResult = processServerCertTypeExtension(cx.common, this.config, exts.serverCertificateType.asRef())) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        val echRetryConfigs =
            run {
                val matchVal1 = Pair(cx.data.echStatus, exts.encryptedClientHelloAck)
                when {
                    // If we didn't offer ECH, or ECH was accepted, but the server sent an ECH encrypted
                    // extension with retry configs, we must error.
                    (matchVal1.first == EchStatus.NotOffered || matchVal1.first == EchStatus.Accepted) && matchVal1.second != null -> {
                        return Result.Err(cx.common.sendFatalAlert(AlertDescription.UnsupportedExtension, PeerMisbehaved.UnsolicitedEchExtension))
                    }
                    // If we offered ECH, and it was rejected, store the retry configs (if any) from
                    // the server's ECH extension. We will return them in an error produced at the end
                    // of the handshake.
                    matchVal1.first == EchStatus.Rejected -> {
                        val ext = matchVal1.second
                        ext.asRef().map({ ext1 -> ext1.retryConfigs.toVec() })
                    }
                    else -> null
                }
            }
        // QUIC transport parameters
        if (cx.common.isQuic()) {
            when (val matchVal2 = exts.transportParameters.asRef().or(exts.transportParametersDraft.asRef())) {
                null -> {
                    return Result.Err(cx.common.missingExtension(PeerMisbehaved.MissingQuicTransportParameters))
                }
                else -> {
                    val params = matchVal2
                    cx.common.quic.params = params.clone().intoVec()
                }
            }
        }
        return run {
            val matchVal3 = this.resumingSession
            when {
                matchVal3 != null -> {
                    val resumingSession = matchVal3
                    val wasEarlyTraffic = cx.common.earlyTraffic
                    if (wasEarlyTraffic) {
                        when (val matchVal4 = exts.earlyDataAck) {
                            null -> {
                                cx.data.earlyData.rejected()
                                cx.common.earlyTraffic = false
                            }
                            else -> cx.data.earlyData.accepted()
                        }
                    }
                    if (wasEarlyTraffic && !cx.common.earlyTraffic) {
                        // If no early traffic, set the encryption key for handshakes
                        this.keySchedule.setHandshakeEncrypter(cx.common)
                    }
                    cx.common.peerCertificates = resumingSession.serverCertChain().clone()
                    cx.common.handshakeKind = HandshakeKind.Resumed
                    // We *don't* reverify the certificate chain here: resumption is a
                    // continuation of the previous session in terms of security policy.
                    val certVerified = ServerCertVerified.assertion()
                    val sigVerified = HandshakeSignatureValid.assertion()
                    Result.Ok(ExpectFinished(config = this.config, serverName = this.serverName, randoms = this.randoms, suite = this.suite, transcript = this.transcript, keySchedule = this.keySchedule, clientAuth = null, certVerified = certVerified, sigVerified = sigVerified, echRetryConfigs = echRetryConfigs))
                }
                else -> {
                    if (exts.earlyDataAck != null) {
                        return Result.Err(PeerMisbehaved.EarlyDataExtensionWithoutResumption.into())
                    }
                    cx.common.handshakeKind.getOrInsert(HandshakeKind.Full)
                    Result.Ok(if (this.hello.offeredCertCompression) {
                        ExpectCertificateOrCompressedCertificateOrCertReq(config = this.config, serverName = this.serverName, randoms = this.randoms, suite = this.suite, transcript = this.transcript, keySchedule = this.keySchedule, echRetryConfigs = echRetryConfigs)
                    } else {
                        ExpectCertificateOrCertReq(config = this.config, serverName = this.serverName, randoms = this.randoms, suite = this.suite, transcript = this.transcript, keySchedule = this.keySchedule, echRetryConfigs = echRetryConfigs)
                    })
                }
            }
        }
    }

    public override fun intoOwned(): NextState = this

    public companion object
}

public open class ExpectCertificateOrCompressedCertificateOrCertReq(
    public var config: ClientConfig,
    public var serverName: ServerName,
    public var randoms: ConnectionRandoms,
    public var suite: Tls13CipherSuite,
    public var transcript: HandshakeHash,
    public var keySchedule: KeyScheduleHandshake,
    public var echRetryConfigs: List<EchConfigPayload>?,
) : State<ClientConnectionData> {
    public override fun handle(cx: ClientContext, m: Message): NextStateOrError =
        run {
            val matchVal = m.payload
            when {
                matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.CertificateTls13 -> ExpectCertificate(config = this.config, serverName = this.serverName, randoms = this.randoms, suite = this.suite, transcript = this.transcript, keySchedule = this.keySchedule, clientAuth = null, messageAlreadyInTranscript = false, echRetryConfigs = this.echRetryConfigs).handle(cx, m)
                matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.CompressedCertificate -> ExpectCompressedCertificate(config = this.config, serverName = this.serverName, randoms = this.randoms, suite = this.suite, transcript = this.transcript, keySchedule = this.keySchedule, clientAuth = null, echRetryConfigs = this.echRetryConfigs).handle(cx, m)
                matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.CertificateRequestTls13 -> ExpectCertificateRequest(config = this.config, serverName = this.serverName, randoms = this.randoms, suite = this.suite, transcript = this.transcript, keySchedule = this.keySchedule, offeredCertCompression = true, echRetryConfigs = this.echRetryConfigs).handle(cx, m)
                else -> {
                    val payload = matchVal
                    Result.Err(inappropriateHandshakeMessage(payload, listOf(ContentType.Handshake), listOf(HandshakeType.Certificate, HandshakeType.CertificateRequest, HandshakeType.CompressedCertificate)))
                }
            }
        }

    public override fun intoOwned(): NextState = this

    public companion object
}

public open class ExpectCertificateOrCompressedCertificate(
    public var config: ClientConfig,
    public var serverName: ServerName,
    public var randoms: ConnectionRandoms,
    public var suite: Tls13CipherSuite,
    public var transcript: HandshakeHash,
    public var keySchedule: KeyScheduleHandshake,
    public var clientAuth: ClientAuthDetails?,
    public var echRetryConfigs: List<EchConfigPayload>?,
) : State<ClientConnectionData> {
    public override fun handle(cx: ClientContext, m: Message): NextStateOrError =
        run {
            val matchVal = m.payload
            when {
                matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.CertificateTls13 -> ExpectCertificate(config = this.config, serverName = this.serverName, randoms = this.randoms, suite = this.suite, transcript = this.transcript, keySchedule = this.keySchedule, clientAuth = this.clientAuth, messageAlreadyInTranscript = false, echRetryConfigs = this.echRetryConfigs).handle(cx, m)
                matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.CompressedCertificate -> ExpectCompressedCertificate(config = this.config, serverName = this.serverName, randoms = this.randoms, suite = this.suite, transcript = this.transcript, keySchedule = this.keySchedule, clientAuth = this.clientAuth, echRetryConfigs = this.echRetryConfigs).handle(cx, m)
                else -> {
                    val payload = matchVal
                    Result.Err(inappropriateHandshakeMessage(payload, listOf(ContentType.Handshake), listOf(HandshakeType.Certificate, HandshakeType.CompressedCertificate)))
                }
            }
        }

    public override fun intoOwned(): NextState = this

    public companion object
}

public open class ExpectCertificateOrCertReq(
    public var config: ClientConfig,
    public var serverName: ServerName,
    public var randoms: ConnectionRandoms,
    public var suite: Tls13CipherSuite,
    public var transcript: HandshakeHash,
    public var keySchedule: KeyScheduleHandshake,
    public var echRetryConfigs: List<EchConfigPayload>?,
) : State<ClientConnectionData> {
    public override fun handle(cx: ClientContext, m: Message): NextStateOrError =
        run {
            val matchVal = m.payload
            when {
                matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.CertificateTls13 -> ExpectCertificate(config = this.config, serverName = this.serverName, randoms = this.randoms, suite = this.suite, transcript = this.transcript, keySchedule = this.keySchedule, clientAuth = null, messageAlreadyInTranscript = false, echRetryConfigs = this.echRetryConfigs).handle(cx, m)
                matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.CertificateRequestTls13 -> ExpectCertificateRequest(config = this.config, serverName = this.serverName, randoms = this.randoms, suite = this.suite, transcript = this.transcript, keySchedule = this.keySchedule, offeredCertCompression = false, echRetryConfigs = this.echRetryConfigs).handle(cx, m)
                else -> {
                    val payload = matchVal
                    Result.Err(inappropriateHandshakeMessage(payload, listOf(ContentType.Handshake), listOf(HandshakeType.Certificate, HandshakeType.CertificateRequest)))
                }
            }
        }

    public override fun intoOwned(): NextState = this

    public companion object
}

// TLS1.3 version of CertificateRequest handling.  We then move to expecting the server
// Certificate. Unfortunately the CertificateRequest type changed in an annoying way
// in TLS1.3.
public open class ExpectCertificateRequest(
    public var config: ClientConfig,
    public var serverName: ServerName,
    public var randoms: ConnectionRandoms,
    public var suite: Tls13CipherSuite,
    public var transcript: HandshakeHash,
    public var keySchedule: KeyScheduleHandshake,
    public var offeredCertCompression: Boolean,
    public var echRetryConfigs: List<EchConfigPayload>?,
) : State<ClientConnectionData> {
    public override fun handle(cx: ClientContext, m: Message): NextStateOrError {
        val certreq =
            when (val tryResult = run {
                val matchVal = m.payload
                when {
                    matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.CertificateRequestTls13 -> {
                        val (hm) = (matchVal.parsed as HandshakeMessagePayload).value as HandshakePayload.CertificateRequestTls13
                        Result.Ok(hm)
                    }
                    else -> {
                        val payload = matchVal
                        Result.Err(inappropriateHandshakeMessage(payload, listOf(ContentType.Handshake), listOf(HandshakeType.CertificateRequest)))
                    }
                }
            }) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        this.transcript.addMessage(m)
        // Fortunately the problems here in TLS1.2 and prior are corrected in
        // TLS1.3.
        // Must be empty during handshake.
        if (!certreq.context.first.isEmpty()) {
            warn("Server sent non-empty certreq context")
            return Result.Err(cx.common.sendFatalAlert(AlertDescription.DecodeError, InvalidMessage.InvalidCertRequest))
        }
        val compatSigschemes = certreq.extensions.signatureAlgorithms.asDeref().unwrapOrDefault().iter().cloned().filter(SignatureScheme::supportedInTls13).toMutableList()
        if (compatSigschemes.isEmpty()) {
            return Result.Err(cx.common.sendFatalAlert(AlertDescription.HandshakeFailure, PeerIncompatible.NoCertificateRequestSignatureSchemesInCommon))
        }
        val compatCompressor =
            certreq.extensions.certificateCompressionAlgorithms.asDeref().andThen({ offered ->
                this.config.certCompressors.iter().indexOf({ compressor -> offered.contains(compressor.algorithm()) }).takeIf { it >= 0 }
            }).cloned()
        val clientAuth = ClientAuthDetails.resolve(this.config.clientAuthCertResolver.asRef(), certreq.extensions.authorityNames.asDeref(), compatSigschemes, certreq.context.first.clone(), compatCompressor)
        return Result.Ok(if (this.offeredCertCompression) {
            ExpectCertificateOrCompressedCertificate(config = this.config, serverName = this.serverName, randoms = this.randoms, suite = this.suite, transcript = this.transcript, keySchedule = this.keySchedule, clientAuth = clientAuth, echRetryConfigs = this.echRetryConfigs)
        } else {
            ExpectCertificate(config = this.config, serverName = this.serverName, randoms = this.randoms, suite = this.suite, transcript = this.transcript, keySchedule = this.keySchedule, clientAuth = clientAuth, messageAlreadyInTranscript = false, echRetryConfigs = this.echRetryConfigs)
        })
    }

    public override fun intoOwned(): NextState = this

    public companion object
}

public open class ExpectCompressedCertificate(
    public var config: ClientConfig,
    public var serverName: ServerName,
    public var randoms: ConnectionRandoms,
    public var suite: Tls13CipherSuite,
    public var transcript: HandshakeHash,
    public var keySchedule: KeyScheduleHandshake,
    public var clientAuth: ClientAuthDetails?,
    public var echRetryConfigs: List<EchConfigPayload>?,
) : State<ClientConnectionData> {
    public override fun handle(cx: ClientContext, m: Message): NextStateOrError {
        this.transcript.addMessage(m)
        val compressedCert =
            when (val tryResult = run {
                val matchVal = m.payload
                when {
                    matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.CompressedCertificate -> {
                        val (hm) = (matchVal.parsed as HandshakeMessagePayload).value as HandshakePayload.CompressedCertificate
                        Result.Ok(hm)
                    }
                    else -> {
                        val payload = matchVal
                        Result.Err(inappropriateHandshakeMessage(payload, listOf(ContentType.Handshake), listOf(HandshakeType.CompressedCertificate)))
                    }
                }
            }) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        val selectedDecompressor = this.config.certDecompressors.iter().indexOf({ item -> item.algorithm() == compressedCert.alg }).takeIf { it >= 0 }
        val decompressor = selectedDecompressor ?: return Result.Err(cx.common.sendFatalAlert(AlertDescription.BadCertificate, PeerMisbehaved.SelectedUnofferedCertCompression))
        if (compressedCert.uncompressedLen.toInt() > CERTIFICATE_MAX_SIZE_LIMIT) {
            return Result.Err(cx.common.sendFatalAlert(AlertDescription.BadCertificate, InvalidMessage.MessageTooLarge))
        }
        val decompressBuffer = MutableList(compressedCert.uncompressedLen.toInt()) { 0u.toUByte() }
        run {
            val matchVal1 = decompressor.decompress(compressedCert.compressed.first.bytes(), decompressBuffer)
            if (matchVal1 is Result.Err<*, *> && matchVal1.errValue() == DecompressionFailed) {
                return Result.Err(cx.common.sendFatalAlert(AlertDescription.BadCertificate, PeerMisbehaved.InvalidCertCompression))
            }
        }
        val certPayload =
            run {
                val matchVal2 = CertificatePayloadTls13.read(Reader.init(decompressBuffer))
                when (matchVal2) { is Result.Ok<*, *> -> {
                    val cm = matchVal2.okValue()
                    cm
                }; is Result.Err<*, *> -> {
                    val err = matchVal2.errValue()
                    return Result.Err(cx.common.sendFatalAlert(AlertDescription.BadCertificate, err))
                } }
            }
        val m1 = Message(version = ProtocolVersion.Tlsv13, payload = MessagePayload.handshake(HandshakeMessagePayload(HandshakePayload.CertificateTls13(certPayload.intoOwned()))))
        return ExpectCertificate(config = this.config, serverName = this.serverName, randoms = this.randoms, suite = this.suite, transcript = this.transcript, keySchedule = this.keySchedule, clientAuth = this.clientAuth, messageAlreadyInTranscript = true, echRetryConfigs = this.echRetryConfigs).handle(cx, m1)
    }

    public override fun intoOwned(): NextState = this

    public companion object
}

public open class ExpectCertificate(
    public var config: ClientConfig,
    public var serverName: ServerName,
    public var randoms: ConnectionRandoms,
    public var suite: Tls13CipherSuite,
    public var transcript: HandshakeHash,
    public var keySchedule: KeyScheduleHandshake,
    public var clientAuth: ClientAuthDetails?,
    public var messageAlreadyInTranscript: Boolean,
    public var echRetryConfigs: List<EchConfigPayload>?,
) : State<ClientConnectionData> {
    public override fun handle(cx: ClientContext, m: Message): NextStateOrError {
        if (!this.messageAlreadyInTranscript) {
            this.transcript.addMessage(m)
        }
        val certChain =
            when (val tryResult = run {
                val matchVal = m.payload
                when {
                    matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.CertificateTls13 -> {
                        val (hm) = (matchVal.parsed as HandshakeMessagePayload).value as HandshakePayload.CertificateTls13
                        Result.Ok(hm)
                    }
                    else -> {
                        val payload = matchVal
                        Result.Err(inappropriateHandshakeMessage(payload, listOf(ContentType.Handshake), listOf(HandshakeType.Certificate)))
                    }
                }
            }) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        // This is only non-empty for client auth.
        if (!certChain.context.first.isEmpty()) {
            return Result.Err(cx.common.sendFatalAlert(AlertDescription.DecodeError, InvalidMessage.InvalidCertRequest))
        }
        val endEntityOcsp = certChain.endEntityOcsp().toVec()
        val serverCert = ServerCertDetails.new(certChain.intoCertificateChain().intoOwned(), endEntityOcsp)
        return Result.Ok(ExpectCertificateVerify(config = this.config, serverName = this.serverName, randoms = this.randoms, suite = this.suite, transcript = this.transcript, keySchedule = this.keySchedule, serverCert = serverCert, clientAuth = this.clientAuth, echRetryConfigs = this.echRetryConfigs))
    }

    public override fun intoOwned(): NextState = this

    public companion object
}

// --- TLS1.3 CertificateVerify ---
public open class ExpectCertificateVerify(
    public var config: ClientConfig,
    public var serverName: ServerName,
    public var randoms: ConnectionRandoms,
    public var suite: Tls13CipherSuite,
    public var transcript: HandshakeHash,
    public var keySchedule: KeyScheduleHandshake,
    public var serverCert: ServerCertDetails,
    public var clientAuth: ClientAuthDetails?,
    public var echRetryConfigs: List<EchConfigPayload>?,
) : State<ClientConnectionData> {
    public override fun handle(cx: ClientContext, m: Message): NextStateOrError {
        val certVerify =
            when (val tryResult = run {
                val matchVal = m.payload
                when {
                    matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.CertificateVerify -> {
                        val (hm) = (matchVal.parsed as HandshakeMessagePayload).value as HandshakePayload.CertificateVerify
                        Result.Ok(hm)
                    }
                    else -> {
                        val payload = matchVal
                        Result.Err(inappropriateHandshakeMessage(payload, listOf(ContentType.Handshake), listOf(HandshakeType.CertificateVerify)))
                    }
                }
            }) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        // 1. Verify the certificate chain.
        val (endEntity, intermediates) = when (val tryResult = this.serverCert.certChain.splitFirst().okOr(Error.NoCertificatesPresented)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        val now = when (val tryResult = this.config.currentTime()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        val certVerified =
            when (val tryResult = this.config.verifier.verifyServerCert(endEntity, intermediates, this.serverName, this.serverCert.ocspResponse, now).mapErr({ err ->
                cx.common.sendCertVerifyErrorAlert(err)
            })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        // 2. Verify their signature on the handshake.
        val handshakeHash = this.transcript.currentHash()
        val sigVerified =
            when (val tryResult = this.config.verifier.verifyTls13Signature(constructServerVerifyMessage(handshakeHash).asRef(), endEntity, certVerify).mapErr({ err ->
                cx.common.sendCertVerifyErrorAlert(err)
            })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        cx.common.peerCertificates = this.serverCert.certChain.intoOwned()
        this.transcript.addMessage(m)
        return Result.Ok(ExpectFinished(config = this.config, serverName = this.serverName, randoms = this.randoms, suite = this.suite, transcript = this.transcript, keySchedule = this.keySchedule, clientAuth = this.clientAuth, certVerified = certVerified, sigVerified = sigVerified, echRetryConfigs = this.echRetryConfigs))
    }

    public override fun intoOwned(): NextState = ExpectCertificateVerify(config = this.config, serverName = this.serverName, randoms = this.randoms, suite = this.suite, transcript = this.transcript, keySchedule = this.keySchedule, serverCert = this.serverCert.intoOwned(), clientAuth = this.clientAuth, echRetryConfigs = this.echRetryConfigs)

    public companion object
}

public fun emitCompressedCertificateTls13(flight: HandshakeFlightTls13, certkey: CertifiedKey, authContext: List<UByte>?, compressor: CertCompressor, config: ClientConfig) {
    val certPayload = CertificatePayloadTls13.new(certkey.cert.iter(), null)
    certPayload.context = PayloadU8.new(authContext.unwrapOrDefault())
    val compressed = when (val tryResult = config.certCompressionCache.compressionFor(compressor, certPayload)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return emitCertificateTls13(flight, certkey, authContext) }
    flight.add(HandshakeMessagePayload(HandshakePayload.CompressedCertificate(compressed.compressedCertPayload())))
}

public fun emitCertificateTls13(flight: HandshakeFlightTls13, certkey: CertifiedKey?, authContext: List<UByte>?) {
    val certs = run { val optRecv0 = certkey?.let({ ck -> ck.cert.asRef() }); val optDefault0 = listOf(); optRecv0 ?: optDefault0 }
    val certPayload = CertificatePayloadTls13.new(certs.iter(), null)
    certPayload.context = PayloadU8.new(authContext.unwrapOrDefault())
    flight.add(HandshakeMessagePayload(HandshakePayload.CertificateTls13(certPayload)))
}

public fun emitCertverifyTls13(flight: HandshakeFlightTls13, signer: Signer): Result<Unit, Error> {
    val message = constructClientVerifyMessage(flight.transcript.currentHash())
    val scheme = signer.scheme()
    val sig = when (val tryResult = signer.sign(message.asRef())) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
    val dss = DigitallySignedStruct.new(scheme, sig)
    flight.add(HandshakeMessagePayload(HandshakePayload.CertificateVerify(dss)))
    return Result.Ok<Unit, Error>(Unit)
}

public fun emitFinishedTls13(flight: HandshakeFlightTls13, verifyData: Tag) {
    val verifyDataPayload = Payload.new(verifyData.asRef())
    flight.add(HandshakeMessagePayload(HandshakePayload.Finished(verifyDataPayload)))
}

public fun emitEndOfEarlyDataTls13(transcript: HandshakeHash, common: CommonState) {
    if (common.isQuic()) {
        return
    }
    val m = Message(version = ProtocolVersion.Tlsv13, payload = MessagePayload.handshake(HandshakeMessagePayload(HandshakePayload.EndOfEarlyData)))
    transcript.addMessage(m)
    common.sendMsg(m, true)
}

public open class ExpectFinished(
    public var config: ClientConfig,
    public var serverName: ServerName,
    public var randoms: ConnectionRandoms,
    public var suite: Tls13CipherSuite,
    public var transcript: HandshakeHash,
    public var keySchedule: KeyScheduleHandshake,
    public var clientAuth: ClientAuthDetails?,
    public var certVerified: ServerCertVerified,
    public var sigVerified: HandshakeSignatureValid,
    public var echRetryConfigs: List<EchConfigPayload>?,
) : State<ClientConnectionData> {
    public override fun handle(cx: ClientContext, m: Message): NextStateOrError {
        val st = this
        val finished =
            when (val tryResult = run {
                val matchVal = m.payload
                when {
                    matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.Finished -> {
                        val (hm) = (matchVal.parsed as HandshakeMessagePayload).value as HandshakePayload.Finished
                        Result.Ok(hm)
                    }
                    else -> {
                        val payload = matchVal
                        Result.Err(inappropriateHandshakeMessage(payload, listOf(ContentType.Handshake), listOf(HandshakeType.Finished)))
                    }
                }
            }) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        val handshakeHash = st.transcript.currentHash()
        val expectVerifyData = st.keySchedule.signServerFinish(handshakeHash)
        val fin =
            when (ConstantTimeEq.ctEq(expectVerifyData.asRef(), finished.bytes()).into()) {
                true -> FinishedMessageVerified.assertion()
                false -> {
                    return Result.Err(cx.common.sendFatalAlert(AlertDescription.DecryptError, Error.DecryptError))
                }
            }
        st.transcript.addMessage(m)
        val hashAfterHandshake = st.transcript.currentHash()
        // The EndOfEarlyData message to server is still encrypted with early data keys,
        // but appears in the transcript after the server Finished.
        if (cx.common.earlyTraffic) {
            emitEndOfEarlyDataTls13(st.transcript, cx.common)
            cx.common.earlyTraffic = false
            cx.data.earlyData.finished()
            st.keySchedule.setHandshakeEncrypter(cx.common)
        }
        val flight = HandshakeFlightTls13.new(st.transcript)
        // Send our authentication/finished messages.  These are still encrypted
        // with our handshake keys.
        when (val matchVal1 = st.clientAuth) {
            null -> {}
            else -> {
                val clientAuth = matchVal1
                when {
                    clientAuth is ClientAuthDetails.Empty -> {
                        val authContext = clientAuth.authContextTls13
                        emitCertificateTls13(flight, null, authContext)
                    }
                    clientAuth is ClientAuthDetails.Verify && cx.data.echStatus == EchStatus.Rejected -> {
                        val authContext1 = clientAuth.authContextTls13
                        // If ECH was offered, and rejected, we MUST respond with
                        // an empty certificate message.
                        emitCertificateTls13(flight, null, authContext1)
                    }
                    else -> {
                        val certkey = (clientAuth as ClientAuthDetails.Verify).certkey
                        val signer = (clientAuth as ClientAuthDetails.Verify).signer
                        val authContext2 = (clientAuth as ClientAuthDetails.Verify).authContextTls13
                        val compressor = (clientAuth as ClientAuthDetails.Verify).compressor
                        if (compressor != null) {
                            val compressor1 = compressor
                            emitCompressedCertificateTls13(flight, certkey, authContext2, compressor1, st.config)
                        } else {
                            emitCertificateTls13(flight, certkey, authContext2)
                        }
                        when (val tryResult = emitCertverifyTls13(flight, signer.asRef())) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
                    }
                }
            }
        }
        val (keySchedulePreFinished, verifyData) = st.keySchedule.intoPreFinishedClientTraffic(hashAfterHandshake, flight.transcript.currentHash(), st.config.keyLog, st.randoms.client)
        emitFinishedTls13(flight, verifyData)
        flight.finish(cx.common)
        // We're now sure this server supports TLS1.3.  But if we run out of TLS1.3 tickets
        // when connecting to it again, we definitely don't want to attempt a TLS1.2 resumption.
        st.config.resumption.store.removeTls12Session(st.serverName)
        // Now move to our application traffic keys.
        when (val tryResult = cx.common.checkAlignedHandshake()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        val (keySchedule, resumption) = keySchedulePreFinished.intoTraffic(cx.common, st.transcript.currentHash())
        cx.common.startTraffic(cx.sendablePlaintext)
        // Now that we've reached the end of the normal handshake we must enforce ECH acceptance by
        // sending an alert and returning an error (potentially with retry configs) if the server
        // did not accept our ECH offer.
        if (cx.data.echStatus == EchStatus.Rejected) {
            return Result.Err(fatalAlertRequired(st.echRetryConfigs, cx.common))
        }
        val st1 = ExpectTraffic(config = st.config.clone(), sessionStorage = st.config.resumption.store.clone(), serverName = st.serverName, suite = st.suite, keySchedule = keySchedule, resumption = resumption, certVerified = st.certVerified, sigVerified = st.sigVerified, finVerified = fin)
        return Result.Ok(when (cx.common.isQuic()) {
            true -> ExpectQuicTraffic(st1)
            false -> st1
        })
    }

    public override fun intoOwned(): NextState = this

    public companion object
}

// -- Traffic transit state (TLS1.3) --
// In this state we can be sent tickets, key updates,
// and application data.
public open class ExpectTraffic(
    public var config: ClientConfig,
    public var sessionStorage: ClientSessionStore,
    public var serverName: ServerName,
    public var suite: Tls13CipherSuite,
    public var keySchedule: KeyScheduleTraffic,
    public var resumption: KeyScheduleResumption,
    public var certVerified: ServerCertVerified,
    public var sigVerified: HandshakeSignatureValid,
    public var finVerified: FinishedMessageVerified,
) : State<ClientConnectionData>, KernelState {
    public open fun handleNewTicketImpl(cx: KernelContext, nst: NewSessionTicketPayloadTls13): Result<Unit, Error> {
        val secret = this.resumption.deriveTicketPsk(nst.nonce.field0)
        val now = when (val tryResult = this.config.currentTime()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
        val value = Tls13ClientSessionValue.new(this.suite, nst.ticket.clone(), secret.asRef(), cx.peerCertificates.cloned().unwrapOrDefault(), this.config.verifier, this.config.clientAuthCertResolver, now, nst.lifetime, nst.ageAdd, nst.extensions.maxEarlyDataSize.unwrapOrDefault())
        if (cx.isQuic()) {
            when (val matchVal = nst.extensions.maxEarlyDataSize) {
                null -> {}
                else -> {
                    val sz = matchVal
                    if (sz != 0 && sz != 0xffffffff) {
                        return Result.Err<Unit, Error>(PeerMisbehaved.InvalidMaxEarlyDataSize.into())
                    }
                }
            }
            when (val matchVal1 = cx.quic.params) {
                null -> {}
                else -> {
                    val quicParams = matchVal1
                    value.setQuicParams(quicParams)
                }
            }
        }
        this.sessionStorage.insertTls13Ticket(this.serverName.clone(), value)
        return Result.Ok<Unit, Error>(Unit)
    }

    public open fun handleNewTicketTls13(cx: ClientContext, nst: NewSessionTicketPayloadTls13): Result<Unit, Error> {
        val kcx = KernelContext(peerCertificates = cx.common.peerCertificates.asRef(), protocol = cx.common.protocol, quic = cx.common.quic)
        cx.common.tls13TicketsReceived = cx.common.tls13TicketsReceived.saturatingAdd(1)
        return this.handleNewTicketImpl(kcx, nst)
    }

    public open fun handleKeyUpdate(common: CommonState, keyUpdateRequest: KeyUpdateRequest): Result<Unit, Error> {
        if (common.protocol == Protocol.Quic) {
            return Result.Err<Unit, Error>(common.sendFatalAlert(AlertDescription.UnexpectedMessage, PeerMisbehaved.KeyUpdateReceivedInQuicConnection))
        }
        // Mustn't be interleaved with other handshake messages.
        when (val tryResult = common.checkAlignedHandshake()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
        if (when (val tryResult = common.shouldUpdateKey(keyUpdateRequest)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }) {
            this.keySchedule.updateEncrypterAndNotify(common)
        }
        // Update our read-side keys.
        this.keySchedule.updateDecrypter(common)
        return Result.Ok<Unit, Error>(Unit)
    }

    public override fun handle(cx: ClientContext, m: Message): NextStateOrError {
        run {
            val matchVal = m.payload
            when {
                matchVal is MessagePayload.ApplicationData -> {
                    val (payload) = matchVal
                    cx.common.takeReceivedPlaintext(payload)
                }
                matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.NewSessionTicketTls13 -> {
                    val (newTicket) = (matchVal.parsed as HandshakeMessagePayload).value as HandshakePayload.NewSessionTicketTls13
                    when (val tryResult = this.handleNewTicketTls13(cx, newTicket)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
                }
                matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.KeyUpdate -> {
                    val (keyUpdate) = (matchVal.parsed as HandshakeMessagePayload).value as HandshakePayload.KeyUpdate
                    when (val tryResult = this.handleKeyUpdate(cx.common, keyUpdate)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
                }
                else -> {
                    val payload1 = matchVal
                    return Result.Err(inappropriateHandshakeMessage(payload1, listOf(ContentType.ApplicationData, ContentType.Handshake), listOf(HandshakeType.NewSessionTicket, HandshakeType.KeyUpdate)))
                }
            }
        }
        return Result.Ok(this)
    }

    public override fun sendKeyUpdateRequest(common: CommonState): Result<Unit, Error> = this.keySchedule.requestKeyUpdateAndUpdateEncrypter(common)

    public override fun exportKeyingMaterial(output: MutableList<UByte>, label: List<UByte>, context: List<UByte>?): Result<Unit, Error> = this.keySchedule.exportKeyingMaterial(output, label, context)

    public override fun extractSecrets(): Result<PartiallyExtractedSecrets, Error> = this.keySchedule.extractSecrets(Side.Client)

    public override fun intoExternalState(): Result<KernelState, Error> = Result.Ok<KernelState, Error>(this)

    public override fun intoOwned(): NextState = this

    public override fun updateSecrets(dir: Direction): Result<ConnectionTrafficSecrets, Error> =
        this.keySchedule.refreshTrafficSecret(when (dir) {
            Direction.Transmit -> Side.Client
            Direction.Receive -> Side.Server
        })

    public override fun handleNewSessionTicket(cx: KernelContext, message: NewSessionTicketPayloadTls13): Result<Unit, Error> = this.handleNewTicketImpl(cx, message)

    public companion object
}

public open class ExpectQuicTraffic(
    public var value: ExpectTraffic,
) : State<ClientConnectionData>, KernelState {
    public var field0: ExpectTraffic
        get() = value
        set(v) {
            value = v
        }

    public override fun handle(cx: ClientContext, m: Message): NextStateOrError {
        val nst =
            when (val tryResult = run {
                val matchVal = m.payload
                when {
                    matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.NewSessionTicketTls13 -> {
                        val (hm) = (matchVal.parsed as HandshakeMessagePayload).value as HandshakePayload.NewSessionTicketTls13
                        Result.Ok(hm)
                    }
                    else -> {
                        val payload = matchVal
                        Result.Err(inappropriateHandshakeMessage(payload, listOf(ContentType.Handshake), listOf(HandshakeType.NewSessionTicket)))
                    }
                }
            }) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        when (val tryResult = this.value.handleNewTicketTls13(cx, nst)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        return Result.Ok(this)
    }

    public override fun exportKeyingMaterial(output: MutableList<UByte>, label: List<UByte>, context: List<UByte>?): Result<Unit, Error> = this.value.exportKeyingMaterial(output, label, context)

    public override fun intoExternalState(): Result<KernelState, Error> = Result.Ok<KernelState, Error>(this)

    public override fun intoOwned(): NextState = this

    public override fun updateSecrets(arg0: Direction): Result<ConnectionTrafficSecrets, Error> = Result.Err<ConnectionTrafficSecrets, Error>(Error.General("KeyUpdate is not supported for QUIC connections".into()))

    public override fun handleNewSessionTicket(cx: KernelContext, nst: NewSessionTicketPayloadTls13): Result<Unit, Error> = this.value.handleNewTicketImpl(cx, nst)

    public companion object
}
