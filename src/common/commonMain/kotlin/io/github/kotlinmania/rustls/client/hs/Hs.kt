// port-lint: source client/hs.rs
package io.github.kotlinmania.rustls.client.hs

import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.mem.PrimitiveLayouts
import io.github.kotlinmania.rustlang.core.mem.RustMutableReference
import io.github.kotlinmania.rustlang.core.mem.allocateNativeCell
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.check.inappropriateHandshakeMessage
import io.github.kotlinmania.rustls.client.clientconn.ClientConfig
import io.github.kotlinmania.rustls.client.clientconn.ClientConnectionData
import io.github.kotlinmania.rustls.client.clientconn.ResolvesClientCert
import io.github.kotlinmania.rustls.client.clientconn.Tls12Resumption
import io.github.kotlinmania.rustls.client.common.ClientHelloDetails
import io.github.kotlinmania.rustls.client.ech.EchMode
import io.github.kotlinmania.rustls.client.ech.EchState
import io.github.kotlinmania.rustls.client.ech.EchStatus
import io.github.kotlinmania.rustls.client.tls12.CompleteServerHelloHandling
import io.github.kotlinmania.rustls.client.tls13.deriveEarlyTrafficSecret
import io.github.kotlinmania.rustls.client.tls13.emitFakeCcs
import io.github.kotlinmania.rustls.client.tls13.fillInPskBinder
import io.github.kotlinmania.rustls.client.tls13.handleServerHello
import io.github.kotlinmania.rustls.commonstate.CommonState
import io.github.kotlinmania.rustls.commonstate.Context
import io.github.kotlinmania.rustls.commonstate.HandshakeKind
import io.github.kotlinmania.rustls.commonstate.KxState
import io.github.kotlinmania.rustls.commonstate.State
import io.github.kotlinmania.rustls.conn.ConnectionRandoms
import io.github.kotlinmania.rustls.crypto.ActiveKeyExchange
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.enums.CertificateType
import io.github.kotlinmania.rustls.enums.CipherSuite
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.HandshakeType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.enums.ProtocolVersion.Tlsv12
import io.github.kotlinmania.rustls.enums.ProtocolVersion.Tlsv13
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.error.PeerIncompatible
import io.github.kotlinmania.rustls.error.PeerMisbehaved
import io.github.kotlinmania.rustls.hashhs.HandshakeHashBuffer
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.enums.Compression
import io.github.kotlinmania.rustls.msgs.enums.ExtensionType
import io.github.kotlinmania.rustls.msgs.handshake.CertificateStatusRequest
import io.github.kotlinmania.rustls.msgs.handshake.ClientExtensions
import io.github.kotlinmania.rustls.msgs.handshake.ClientExtensionsInput
import io.github.kotlinmania.rustls.msgs.handshake.ClientHelloPayload
import io.github.kotlinmania.rustls.msgs.handshake.ClientSessionTicket
import io.github.kotlinmania.rustls.msgs.handshake.EncryptedClientHello
import io.github.kotlinmania.rustls.msgs.handshake.HandshakeMessagePayload
import io.github.kotlinmania.rustls.msgs.handshake.HandshakePayload
import io.github.kotlinmania.rustls.msgs.handshake.HelloRetryRequest
import io.github.kotlinmania.rustls.msgs.handshake.KeyExchangeAlgorithm
import io.github.kotlinmania.rustls.msgs.handshake.KeyShareEntry
import io.github.kotlinmania.rustls.msgs.handshake.ProtocolName
import io.github.kotlinmania.rustls.msgs.handshake.PskKeyExchangeModes
import io.github.kotlinmania.rustls.msgs.handshake.Random
import io.github.kotlinmania.rustls.msgs.handshake.ServerNamePayload
import io.github.kotlinmania.rustls.msgs.handshake.SessionId
import io.github.kotlinmania.rustls.msgs.handshake.SupportedEcPointFormats
import io.github.kotlinmania.rustls.msgs.handshake.SupportedProtocolVersions
import io.github.kotlinmania.rustls.msgs.handshake.TransportParameters
import io.github.kotlinmania.rustls.msgs.message.Message
import io.github.kotlinmania.rustls.msgs.message.MessagePayload
import io.github.kotlinmania.rustls.msgs.persist.ClientSessionCommon
import io.github.kotlinmania.rustls.msgs.persist.Retrieved
import io.github.kotlinmania.rustls.msgs.persist.Tls12ClientSessionValue
import io.github.kotlinmania.rustls.msgs.persist.Tls13ClientSessionValue
import io.github.kotlinmania.rustls.suites.SupportedCipherSuite
import io.github.kotlinmania.rustls.tls13.keyschedule.KeyScheduleEarly
import io.github.kotlinmania.rustls.verify.ServerCertVerifier

public typealias NextState = State<ClientConnectionData>

public typealias NextStateOrError = Result<NextState, Error>

public typealias ClientContext = Context<ClientConnectionData>

public open class ExpectServerHello(
    public var input: ClientHelloInput,
    public var transcriptBuffer: HandshakeHashBuffer,
    // The key schedule for sending early data.
    //
    // If the server accepts the PSK used for early data then
    // this is used to compute the rest of the key schedule.
    // Otherwise, it is thrown away.
    //
    // If this is `None` then we do not support early data.
    public var earlyDataKeySchedule: KeyScheduleEarly?,
    public var offeredKeyShare: ActiveKeyExchange?,
    public var suite: SupportedCipherSuite?,
    public var echState: EchState?,
) : State<ClientConnectionData> {
    public override fun handle(cx: ClientContext, m: Message): NextStateOrError {
        val serverHello =
            when (val tryResult = run {
                val matchVal = m.payload
                when {
                    matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.ServerHello -> {
                        val (hm) = (matchVal.parsed as HandshakeMessagePayload).value as HandshakePayload.ServerHello
                        Result.Ok(hm)
                    }
                    else -> {
                        val payload = matchVal
                        Result.Err(inappropriateHandshakeMessage(payload, listOf(ContentType.Handshake), listOf(HandshakeType.ServerHello)))
                    }
                }
            }) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        val config = this.input.config
        val tls13Supported = config.supportsVersion(Tlsv13)
        val serverVersion =
            if (serverHello.legacyVersion == Tlsv12) {
                serverHello.selectedVersion.unwrapOr(serverHello.legacyVersion)
            } else {
                serverHello.legacyVersion
            }
        val version =
            when {
                serverVersion == ExpectServerHello.Tlsv13 && tls13Supported -> Tlsv13
                serverVersion == ExpectServerHello.Tlsv12 && config.supportsVersion(Tlsv12) -> {
                    if (cx.data.earlyData.isEnabled() && cx.common.earlyTraffic) {
                        // The client must fail with a dedicated error code if the server
                        // responds with TLS 1.2 when offering 0-RTT.
                        return Result.Err(PeerMisbehaved.OfferedEarlyDataWithOldProtocolVersion.into())
                    }
                    if (serverHello.selectedVersion != null) {
                        return Result.Err(cx.common.sendFatalAlert(AlertDescription.IllegalParameter, PeerMisbehaved.SelectedTls12UsingTls13VersionExtension))
                    }
                    Tlsv12
                }
                else -> {
                    val reason =
                        when (serverVersion) {
                            ExpectServerHello.Tlsv12, ExpectServerHello.Tlsv13 -> PeerIncompatible.ServerTlsVersionIsDisabledByOurConfig
                            else -> PeerIncompatible.ServerDoesNotSupportTls12Or13
                        }
                    return Result.Err(cx.common.sendFatalAlert(AlertDescription.ProtocolVersion, reason))
                }
            }
        if (serverHello.compressionMethod != Compression.Null) {
            return Result.Err(cx.common.sendFatalAlert(AlertDescription.IllegalParameter, PeerMisbehaved.SelectedUnofferedCompression))
        }
        val allowedUnsolicited = listOf(ExtensionType.RenegotiationInfo)
        if (this.input.hello.serverSentUnsolicitedExtensions(serverHello, allowedUnsolicited)) {
            return Result.Err(cx.common.sendFatalAlert(AlertDescription.UnsupportedExtension, PeerMisbehaved.UnsolicitedServerHelloExtension))
        }
        cx.common.negotiatedVersion = version
        // Extract ALPN protocol
        if (!cx.common.isTls13()) {
            when (val tryResult = processAlpnProtocol(cx.common, this.input.hello.alpnProtocols, serverHello.selectedProtocol.asRef().map({ s -> s.asRef() }))) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        }
        // If ECPointFormats extension is supplied by the server, it must contain
        // Uncompressed.  But it's allowed to be omitted.
        when (val matchVal1 = serverHello.ecPointFormats) {
            null -> {}
            else -> {
                val pointFmts = matchVal1
                if (!pointFmts.uncompressed) {
                    return Result.Err(cx.common.sendFatalAlert(AlertDescription.HandshakeFailure, PeerMisbehaved.ServerHelloMustOfferUncompressedEcPoints))
                }
            }
        }
        val suite =
            when (val tryResult = config.findCipherSuite(serverHello.cipherSuite).okOrElse({
                cx.common.sendFatalAlert(AlertDescription.HandshakeFailure, PeerMisbehaved.SelectedUnofferedCipherSuite)
            })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        if (version != suite.version().version) {
            return Result.Err(cx.common.sendFatalAlert(AlertDescription.IllegalParameter, PeerMisbehaved.SelectedUnusableCipherSuiteForVersion))
        }
        run {
            val matchVal2 = this.suite
            when {
                matchVal2 != null && matchVal2 != suite -> {
                    val prevSuite = matchVal2
                    return Result.Err(cx.common.sendFatalAlert(AlertDescription.IllegalParameter, PeerMisbehaved.SelectedDifferentCipherSuiteAfterRetry))
                }
                else -> {
                    this.suite = suite
                    cx.common.suite = suite
                }
            }
        }
        // Start our handshake hash, and input the server-hello.
        var transcript = this.transcriptBuffer.startHash(suite.hashProvider())
        transcript.addMessage(m)
        val randoms = ConnectionRandoms.new(this.input.random, serverHello.random)
        // For TLS1.3, start message encryption using
        // handshakeTrafficSecret.
        return when (suite) {
            is SupportedCipherSuite.Tls13 -> {
                val (suite1) = suite
                handleServerHello(cx, serverHello, randoms, suite1, transcript, this.earlyDataKeySchedule, this.offeredKeyShare!!, m, this.echState, this.input)
            }
            is SupportedCipherSuite.Tls12 -> {
                val (suite2) = suite
                CompleteServerHelloHandling(randoms = randoms, transcript = transcript, input = this.input).handleServerHello(cx, suite2, serverHello, tls13Supported)
            }
        }
    }

    public override fun intoOwned(): NextState = this

    public companion object
}

public open class ExpectServerHelloOrHelloRetryRequest(
    public var next: ExpectServerHello,
    public var extraExts: ClientExtensionsInput,
) : State<ClientConnectionData> {
    public open fun intoExpectServerHello(): NextState = this.next

    public open fun handleHelloRetryRequest(cx: ClientContext, m: Message): NextStateOrError {
        val hrr =
            when (val tryResult = run {
                val matchVal = m.payload
                when {
                    matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.HelloRetryRequest -> {
                        val (hm) = (matchVal.parsed as HandshakeMessagePayload).value as HandshakePayload.HelloRetryRequest
                        Result.Ok(hm)
                    }
                    else -> {
                        val payload = matchVal
                        Result.Err(inappropriateHandshakeMessage(payload, listOf(ContentType.Handshake), listOf(HandshakeType.HelloRetryRequest)))
                    }
                }
            }) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        when (val tryResult = cx.common.checkAlignedHandshake()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        // We always send a key share when TLS 1.3 is enabled.
        val offeredKeyShare = this.next.offeredKeyShare!!
        // A retry request is illegal if it contains no cookie and asks for
        // retry of a group we already sent.
        val config = this.next.input.config
        if (Pair(hrr.cookie, hrr.keyShare) != null) {
            val reqGroup = Pair(hrr.cookie, hrr.keyShare).second
            val offeredHybrid =
                offeredKeyShare.hybridComponent().andThen({ (groupName, _) ->
                    config.findKxGroup(groupName, ProtocolVersion.Tlsv13)
                }).map({ skxg -> skxg.name() })
            if (reqGroup == offeredKeyShare.group() || reqGroup == offeredHybrid) {
                return Result.Err(cx.common.sendFatalAlert(AlertDescription.IllegalParameter, PeerMisbehaved.IllegalHelloRetryRequestWithOfferedGroup))
            }
        }
        // Or has an empty cookie.
        when (val matchVal1 = hrr.cookie) {
            null -> {}
            else -> {
                val cookie = matchVal1
                if (cookie.first.isEmpty()) {
                    return Result.Err(cx.common.sendFatalAlert(AlertDescription.IllegalParameter, PeerMisbehaved.IllegalHelloRetryRequestWithEmptyCookie))
                }
            }
        }
        // Or asks us to change nothing.
        if (hrr.cookie == null && hrr.keyShare == null) {
            return Result.Err(cx.common.sendFatalAlert(AlertDescription.IllegalParameter, PeerMisbehaved.IllegalHelloRetryRequestWithNoChanges))
        }
        // Or does not echo the sessionId from our ClientHello:
        //
        // > the HelloRetryRequest has the same format as a ServerHello message,
        // > and the legacyVersion, legacySessionIdEcho, cipherSuite, and
        // > legacyCompressionMethod fields have the same meaning
        // <https://www.rfc-editor.org/rfc/rfc8446#section-4.1.4>
        //
        // and
        //
        // > A client which receives a legacySessionIdEcho field that does not
        // > match what it sent in the ClientHello MUST abort the handshake with an
        // > "illegalParameter" alert.
        // <https://www.rfc-editor.org/rfc/rfc8446#section-4.1.3>
        if (hrr.sessionId != this.next.input.sessionId) {
            return Result.Err(cx.common.sendFatalAlert(AlertDescription.IllegalParameter, PeerMisbehaved.IllegalHelloRetryRequestWithWrongSessionId))
        }
        // Or asks us to talk a protocol we didn't offer, or doesn't support HRR at all.
        when (val matchVal2 = hrr.supportedVersions) {
            ProtocolVersion.Tlsv13 -> {
                cx.common.negotiatedVersion = ProtocolVersion.Tlsv13
            }
            else -> {
                return Result.Err(cx.common.sendFatalAlert(AlertDescription.IllegalParameter, PeerMisbehaved.IllegalHelloRetryRequestWithUnsupportedVersion))
            }
        }
        // Or asks us to use a ciphersuite we didn't offer.
        val cs = config.findCipherSuite(hrr.cipherSuite) ?: return Result.Err(cx.common.sendFatalAlert(AlertDescription.IllegalParameter, PeerMisbehaved.IllegalHelloRetryRequestWithUnofferedCipherSuite))
        // Or offers ECH related extensions when we didn't offer ECH.
        if (cx.data.echStatus == EchStatus.NotOffered && hrr.encryptedClientHello != null) {
            return Result.Err(cx.common.sendFatalAlert(AlertDescription.UnsupportedExtension, PeerMisbehaved.IllegalHelloRetryRequestWithInvalidEch))
        }
        // HRR selects the ciphersuite.
        cx.common.suite = cs
        cx.common.handshakeKind = HandshakeKind.FullWithHelloRetryRequest
        // If we offered ECH, we need to confirm that the server accepted it.
        run {
            val matchVal3 = Pair(this.next.echState, cs.tls13())
            when {
                matchVal3.first != null && matchVal3.second != null -> {
                    val echState = matchVal3.first
                    val tls13Cs = matchVal3.second
                    if (!when (val tryResult = echState.confirmHrrAcceptance(hrr, tls13Cs, cx.common)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }) {
                        // If the server did not confirm, then note the new ECH status but
                        // continue the handshake. We will abort with an ECH required error
                        // at the end.
                        cx.data.echStatus = EchStatus.Rejected
                    }
                }
                matchVal3.first != null && matchVal3.second == null -> {
                    error("ECH state should only be set when TLS 1.3 was negotiated")
                }
                else -> {}
            }
        }
        // This is the draft19 change where the transcript became a tree
        val transcript = this.next.transcriptBuffer.startHash(cs.hashProvider())
        val transcriptBuffer = transcript.intoHrrBuffer()
        transcriptBuffer.addMessage(m)
        // If we offered ECH and the server accepted, we also need to update the separate
        // ECH transcript with the hello retry request message.
        when (val matchVal4 = this.next.echState) {
            null -> {}
            else -> {
                val echState1 = matchVal4
                echState1.transcriptHrrUpdate(cs.hashProvider(), m)
            }
        }
        // Early data is not allowed after HelloRetryrequest
        if (cx.data.earlyData.isEnabled()) {
            cx.data.earlyData.rejected()
        }
        val keyShare =
            run {
                val matchVal5 = hrr.keyShare
                when {
                    matchVal5 != null && matchVal5 != offeredKeyShare.group() -> {
                        val group = matchVal5
                        val skxg = config.findKxGroup(group, ProtocolVersion.Tlsv13) ?: return Result.Err(cx.common.sendFatalAlert(AlertDescription.IllegalParameter, PeerMisbehaved.IllegalHelloRetryRequestWithUnofferedNamedGroup))
                        cx.common.kxState = KxState.Start(skxg)
                        when (val tryResult = skxg.start()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
                    }
                    else -> offeredKeyShare
                }
            }
        return emitClientHelloForRetry(transcriptBuffer, hrr, keyShare, this.extraExts, cs, this.next.input, cx, this.next.echState)
    }

    public override fun handle(cx: ClientContext, m: Message): NextStateOrError =
        run {
            val matchVal = m.payload
            when {
                matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.ServerHello -> this.intoExpectServerHello().handle(cx, m)
                matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.HelloRetryRequest -> this.handleHelloRetryRequest(cx, m)
                else -> {
                    val payload = matchVal
                    Result.Err(inappropriateHandshakeMessage(payload, listOf(ContentType.Handshake), listOf(HandshakeType.ServerHello, HandshakeType.HelloRetryRequest)))
                }
            }
        }

    public override fun intoOwned(): NextState = this

    public companion object
}

public open class ClientHelloInput internal constructor(
    public var config: ClientConfig,
    resumingCtorArg: Retrieved<ClientSessionValue>?,
    public var random: Random,
    public var sentTls13FakeCcs: Boolean,
    public var hello: ClientHelloDetails,
    public var sessionId: SessionId,
    public var serverName: ServerName,
    public var prevEchExt: EncryptedClientHello?,
) {
    public var resuming: Retrieved<ClientSessionValue>? = resumingCtorArg
        internal set

    public companion object {
        public operator fun invoke(
            config: ClientConfig,
            resuming: Retrieved<ClientSessionValue>?,
            random: Random,
            sentTls13FakeCcs: Boolean,
            hello: ClientHelloDetails,
            sessionId: SessionId,
            serverName: ServerName,
            prevEchExt: EncryptedClientHello?,
        ): ClientHelloInput = ClientHelloInput(
            config = config,
            resumingCtorArg = resuming,
            random = random,
            sentTls13FakeCcs = sentTls13FakeCcs,
            hello = hello,
            sessionId = sessionId,
            serverName = serverName,
            prevEchExt = prevEchExt,
        )
    }
}

// Omitted quickcheck/rand property test items pending quickcheck-kotlin / rand-kotlin port (Hermes Kanban card 19971811).

/**
 * Emits the initial ClientHello or a ClientHello in response to
 * a HelloRetryRequest.
 *
 * `retryreq` and `suite` are `None` if this is the initial
 * ClientHello.
 */
public fun emitClientHelloForRetry(transcriptBuffer: HandshakeHashBuffer, retryreq: HelloRetryRequest?, keyShare: ActiveKeyExchange?, extraExts: ClientExtensionsInput, suite: SupportedCipherSuite?, input: ClientHelloInput, cx: ClientContext, echState: EchState?): NextStateOrError {
    val config = input.config
    // Defense in depth: the ECH state should be None if ECH is disabled based on config
    // builder semantics.
    val forbidsTls12 = cx.common.isQuic() || echState != null
    val supportedVersions = SupportedProtocolVersions(tls12 = config.supportsVersion(ProtocolVersion.Tlsv12) && !forbidsTls12, tls13 = config.supportsVersion(ProtocolVersion.Tlsv13))
    // should be unreachable thanks to config builder
    check(supportedVersions.any({ true }))
    val exts = NextStateOrError.default().copy(namedGroups = config.provider.kxGroups.iter().filter({ skxg -> supportedVersions.any({ v -> skxg.usableForVersion(v) }) }).map({ skxg -> skxg.name() }).collect(), supportedVersions = supportedVersions, signatureSchemes = config.verifier.supportedVerifySchemes(), extendedMasterSecretRequest = Unit, certificateStatusRequest = CertificateStatusRequest.buildOcsp(), protocols = extraExts.protocols.clone())
    when (val matchVal = extraExts.transportParameters.clone()) {
        is TransportParameters.Quic -> {
            val (v) = matchVal as TransportParameters.Quic
            exts.transportParameters = v
        }
        is TransportParameters.QuicDraft -> {
            val (v1) = matchVal as TransportParameters.QuicDraft
            exts.transportParametersDraft = v1
        }
        null -> {}
    }
    if (supportedVersions.tls13) {
        when (val matchVal1 = config.verifier.rootHintSubjects()) {
            null -> {}
            else -> {
                val casExtension = matchVal1
                exts.certificateAuthorityNames = casExtension.toOwned()
            }
        }
    }
    // Send the ECPointFormat extension only if we are proposing ECDHE
    if (config.provider.kxGroups.iter().any({ skxg -> skxg.name().keyExchangeAlgorithm() == KeyExchangeAlgorithm.Ecdhe })) {
        exts.ecPointFormats = SupportedEcPointFormats.default()
    }
    exts.serverName = run {
        val matchVal2 = Pair(echState, config.enableSni)
        when {
            // If we have ECH state we have a "cover name" to send in the outer hello
            // as the SNI domain name. This happens unconditionally so we ignore the
            // `enableSni` value. That will be used later to decide what to do for
            // the protected inner hello's SNI.
            matchVal2.first != null -> {
                val echState1 = matchVal2.first
                ServerNamePayload.from(echState1.outerName)
            }
            // If we have no ECH state, and SNI is enabled, try to use the input serverName
            // for the SNI domain name.
            matchVal2.first == null && matchVal2.second == true -> when (val matchVal3 = input.serverName) {
                is ServerName.DnsName -> {
                    val (dnsName) = matchVal3
                    ServerNamePayload.from(dnsName)
                }
                else -> null
            }
            // If we have no ECH state, and SNI is not enabled, there's nothing to do.
            else -> null
        }
    }
    if (keyShare != null) {
        val keyShare1 = keyShare
        check(supportedVersions.tls13)
        val shares = mutableListOf(KeyShareEntry.new(keyShare1.group(), keyShare1.pubKey()))
        if (!retryreq?.let({ rr -> rr.keyShare != null }).unwrapOrDefault()) {
            // Only for the initial client hello, or a HRR that does not specify a kx group,
            // see if we can send a second KeyShare for "free".  We only do this if the same
            // algorithm is also supported separately by our provider for this version
            // (`findKxGroup` looks that up).
            when (val matchVal4 = keyShare1.hybridComponent().filter({ (group, _) ->
                config.findKxGroup(group, ProtocolVersion.Tlsv13) != null
            })) {
                null -> {}
                else -> {
                    val componentGroup = matchVal4.first
                    val componentShare = matchVal4.second
                    shares.add(KeyShareEntry.new(componentGroup, componentShare))
                }
            }
        }
        exts.keyShares = shares
    }
    when (val matchVal5 = retryreq?.let({ hrr -> hrr.cookie.asRef() })) {
        null -> {}
        else -> {
            val cookie = matchVal5
            exts.cookie = cookie.clone()
        }
    }
    if (supportedVersions.tls13) {
        // We could support PSK_KE here too. Such connections don't
        // have forward secrecy, and are similar to TLS1.2 resumption.
        exts.presharedKeyModes = PskKeyExchangeModes(psk = false, pskDhe = true)
    }
    input.hello.offeredCertCompression = if (supportedVersions.tls13 && !config.certDecompressors.isEmpty()) {
        exts.certificateCompressionAlgorithms = config.certDecompressors.iter().map({ dec -> dec.algorithm() }).collect()
        true
    } else {
        false
    }
    if (config.clientAuthCertResolver.onlyRawPublicKeys()) {
        exts.clientCertificateTypes = mutableListOf(CertificateType.RawPublicKey)
    }
    if (config.verifier.requiresRawPublicKeys()) {
        exts.serverCertificateTypes = mutableListOf(CertificateType.RawPublicKey)
    }
    // If this is a second client hello we're constructing in response to an HRR, and
    // we've rejected ECH or sent GREASE ECH, then we need to carry forward the
    // exact same ECH extension we used in the first hello.
    if (when (cx.data.echStatus) {
        EchStatus.Rejected, EchStatus.Grease -> true
        else -> false
    } and retryreq != null) {
        when (val matchVal6 = input.prevEchExt.also { input.prevEchExt = null }) {
            null -> {}
            else -> {
                val prevEchExt = matchVal6
                exts.encryptedClientHello = prevEchExt
            }
        }
    }
    // Do we have a SessionID or ticket cached for this host?
    val tls13Session = prepareResumption(input.resuming, exts, suite, cx, config)
    // Extensions MAY be randomized
    // but they also need to keep the same order as the previous ClientHello
    exts.orderSeed = input.hello.extensionOrderSeed
    var cipherSuites: Vec =
        config.provider.cipherSuites.iter().mapNotNull({ cs -> when (cs.usableForProtocol(cx.common.protocol)) {
            true -> cs.suite()
            false -> null
        } }).collect()
    if (supportedVersions.tls12) {
        // We don't do renegotiation at all, in fact.
        cipherSuites.push(CipherSuite.TlsEmptyRenegotiationInfoScsv)
    }
    var chpPayload = ClientHelloPayload(clientVersion = ProtocolVersion.Tlsv12, random = input.random, sessionId = input.sessionId, cipherSuites = cipherSuites, compressionMethods = mutableListOf(Compression.Null), extensions = exts)
    val echGreaseExt =
        config.echMode.asRef().andThen({ mode -> when (mode) {
            is EchMode.Grease -> {
                val (cfg) = mode
                cfg.greaseExt(config.provider.secureRandom, input.serverName.clone(), chpPayload)
            }
            else -> null
        } })
    run {
        val matchVal7 = Pair(cx.data.echStatus, echState)
        when {
            // If we haven't offered ECH, or have offered ECH but got a non-rejecting HRR, then
            // we need to replace the client hello payload with an ECH client hello payload.
            (matchVal7.first == EchStatus.NotOffered || matchVal7.first == EchStatus.Offered) && matchVal7.second != null -> {
                val echState2 = matchVal7.second
                // Replace the client hello payload with an ECH client hello payload.
                chpPayload = when (val tryResult = echState2.echHello(chpPayload, retryreq, tls13Session)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
                cx.data.echStatus = EchStatus.Offered
                // Store the ECH extension in case we need to carry it forward in a subsequent hello.
                input.prevEchExt = chpPayload.encryptedClientHello.clone()
            }
            // If we haven't offered ECH, and have no ECH state, then consider whether to use GREASE
            // ECH.
            matchVal7.first == EchStatus.NotOffered && matchVal7.second == null -> {
                if (echGreaseExt != null) {
                    val greaseExt = echGreaseExt
                    // Add the GREASE ECH extension.
                    val greaseExt1 = when (val tryResult = greaseExt) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
                    chpPayload.encryptedClientHello = greaseExt1.clone()
                    cx.data.echStatus = EchStatus.Grease
                    // Store the GREASE ECH extension in case we need to carry it forward in a
                    // subsequent hello.
                    input.prevEchExt = greaseExt1
                }
            }
            else -> {}
        }
    }
    // Note what extensions we sent.
    input.hello.sentExtensions = chpPayload.collectUsed()
    val chp = HandshakeMessagePayload(HandshakePayload.ClientHello(chpPayload))
    val tls13EarlyDataKeySchedule =
        run {
            val matchVal8 = Pair(echState, tls13Session)
            when {
                // If we're performing ECH and resuming, then the PSK binder will have been dealt with
                // separately, and we need to take the earlyDataKeySchedule computed for the inner hello.
                matchVal8.first != null && matchVal8.second != null -> {
                    val echState3 = matchVal8.first
                    val tls13Session1 = matchVal8.second
                    echState3.earlyDataKeySchedule.take()?.let({ schedule -> Pair(tls13Session1.suite(), schedule) })
                }
                // When we're not doing ECH and resuming, then the PSK binder need to be filled in as
                // normal.
                matchVal8.second != null -> {
                    val tls13Session2 = matchVal8.second
                    Pair(tls13Session2.suite(), fillInPskBinder(tls13Session2, transcriptBuffer, chp))
                }
                // No early key schedule in other cases.
                else -> null
            }
        }
    val ch =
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
        }, payload = MessagePayload.handshake(chp))
    if (retryreq != null) {
        // send dummy CCS to fool middleboxes prior
        // to second client hello
        emitFakeCcs(RustMutableReference(allocateNativeCell(input.sentTls13FakeCcs, PrimitiveLayouts.BOOL), PrimitiveLayouts.BOOL), cx.common)
    }
    transcriptBuffer.addMessage(ch)
    cx.common.sendMsg(ch, false)
    // Calculate the hash of ClientHello and use it to derive EarlyTrafficSecret
    val earlyDataKeySchedule =
        tls13EarlyDataKeySchedule.map(closure@{ (resumingSuite, schedule) ->
            if (!cx.data.earlyData.isEnabled()) {
                return@closure schedule
            }
            val (transcriptBuffer1, random) =
                when (echState) {
                    null -> Pair(transcriptBuffer, input.random.value)
                    // When using ECH the early data key schedule is derived based on the inner
                    // hello transcript and random.
                    else -> {
                        val echState4 = echState
                        Pair(echState4.innerHelloTranscript, echState4.innerHelloRandom.value)
                    }
                }
            deriveEarlyTrafficSecret(config.keyLog, cx, resumingSuite.common.hashProvider, schedule, RustMutableReference(allocateNativeCell(input.sentTls13FakeCcs, PrimitiveLayouts.BOOL), PrimitiveLayouts.BOOL), transcriptBuffer1, random)
            schedule
        })
    val next = ExpectServerHello(input = input, transcriptBuffer = transcriptBuffer, earlyDataKeySchedule = earlyDataKeySchedule, offeredKeyShare = keyShare, suite = suite, echState = echState)
    return Result.Ok(if (supportedVersions.tls13 && retryreq == null) {
        ExpectServerHelloOrHelloRetryRequest(next = next, extraExts = extraExts.intoOwned())
    } else {
        next
    })
}

/**
 * Prepares `exts` and `cx` with TLS 1.2 or TLS 1.3 session
 * resumption.
 *
 * - `suite` is `None` if this is the initial ClientHello, or
 *   `Some` if we're retrying in response to
 *   a HelloRetryRequest.
 *
 * This function will push onto `exts` to
 *
 * (a) request a new ticket if we don't have one,
 * (b) send our TLS 1.2 ticket after retrieving an 1.2 session,
 * (c) send a request for 1.3 early data if allowed and
 * (d) send a 1.3 preshared key if we have one.
 *
 * It returns the TLS 1.3 PSKs, if any, for further processing.
 */
public fun prepareResumption(resuming: Retrieved<ClientSessionValue>?, exts: ClientExtensions, suite: SupportedCipherSuite?, cx: ClientContext, config: ClientConfig): Retrieved<Tls13ClientSessionValue>? {
    // Check whether we're resuming with a non-empty ticket.
    val resuming2 =
        when {
            resuming != null && !resuming.ticket().isEmpty() -> {
                val resuming1 = resuming
                resuming1
            }
            else -> {
                if (config.supportsVersion(ProtocolVersion.Tlsv12) && config.resumption.tls12Resumption == Tls12Resumption.SessionIdOrTickets) {
                    // If we don't have a ticket, request one.
                    exts.sessionTicket = ClientSessionTicket.Request
                }
                return null
            }
        }
    val tls13 = resuming2.map({ csv -> csv.tls13() }) ?: run {
        // TLS 1.2; send the ticket if we have support this protocol version
        if (config.supportsVersion(ProtocolVersion.Tlsv12) && config.resumption.tls12Resumption == Tls12Resumption.SessionIdOrTickets) {
            exts.sessionTicket = ClientSessionTicket.Offer(Payload.new(resuming2.ticket()))
        }
        return null
        // TLS 1.2, so nothing to return here
    }
    if (!config.supportsVersion(ProtocolVersion.Tlsv13)) {
        return null
    }
    // If the server selected TLS 1.2, we can't resume.
    val suite2 =
        when (suite) {
            is SupportedCipherSuite.Tls13 -> {
                val (suite1) = suite as SupportedCipherSuite.Tls13
                suite1
            }
            is SupportedCipherSuite.Tls12 -> { return null }
            null -> null
        }
    // If the selected cipher suite can't select from the session's, we can't resume.
    if (suite2 != null) {
        val suite3 = suite2
        (suite3.canResumeFrom(tls13.suite()) ?: return null)
    }
    io.github.kotlinmania.rustls.client.tls13.prepareResumption(config, cx, tls13, exts, suite2 != null)
    return tls13
}

public fun processAlpnProtocol(common: CommonState, offeredProtocols: List<ProtocolName>, selected: ProtocolName?): Result<Unit, Error> {
    common.alpnProtocol = selected?.let({ it.toOwned() })
    when (val matchVal = common.alpnProtocol) {
        null -> {}
        else -> {
            val alpnProtocol = matchVal
            if (!offeredProtocols.contains(alpnProtocol)) {
                return Result.Err<Unit, Error>(common.sendFatalAlert(AlertDescription.IllegalParameter, PeerMisbehaved.SelectedUnofferedApplicationProtocol))
            }
        }
    }
    // RFC 9001 says: "While ALPN only specifies that servers use this alert, QUIC clients MUST
    // use error 0x0178 to terminate a connection when ALPN negotiation fails." We judge that
    // the user intended to use ALPN (rather than some out-of-band protocol negotiation
    // mechanism) if and only if any ALPN protocols were configured. This defends against badly-behaved
    // servers which accept a connection that requires an application-layer protocol they do not
    // understand.
    if (common.isQuic() && common.alpnProtocol == null && !offeredProtocols.isEmpty()) {
        return Result.Err<Unit, Error>(common.sendFatalAlert(AlertDescription.NoApplicationProtocol, Error.NoApplicationProtocol))
    }
    return Result.Ok<Unit, Error>(Unit)
}

public fun processServerCertTypeExtension(common: CommonState, config: ClientConfig, serverCertExtension: CertificateType?): Result<Pair<ExtensionType, CertificateType>?, Error> = processCertTypeExtension(common, config.verifier.requiresRawPublicKeys(), serverCertExtension, ExtensionType.ServerCertificateType)

public fun processClientCertTypeExtension(common: CommonState, config: ClientConfig, clientCertExtension: CertificateType?): Result<Pair<ExtensionType, CertificateType>?, Error> = processCertTypeExtension(common, config.clientAuthCertResolver.onlyRawPublicKeys(), clientCertExtension, ExtensionType.ClientCertificateType)

public fun processCertTypeExtension(common: CommonState, clientExpects: Boolean, serverNegotiated: CertificateType?, extensionType: ExtensionType): Result<Pair<ExtensionType, CertificateType>?, Error> =
    run {
        val matchVal = Pair(clientExpects, serverNegotiated)
        when {
            matchVal.first == true && matchVal.second != null && matchVal.second == CertificateType.RawPublicKey -> {
                Result.Ok<Pair<ExtensionType, CertificateType>?, Error>(Pair(extensionType, CertificateType.RawPublicKey))
            }
            matchVal.first == true -> Result.Err<Pair<ExtensionType, CertificateType>?, Error>(common.sendFatalAlert(AlertDescription.HandshakeFailure, Error.PeerIncompatible(PeerIncompatible.IncorrectCertificateTypeExtension)))
            matchVal.second != null && matchVal.second == CertificateType.RawPublicKey -> {
                error("Caught by `PeerMisbehaved::UnsolicitedEncryptedExtension`")
            }
            else -> Result.Ok<Pair<ExtensionType, CertificateType>?, Error>(null)
        }
    }

public sealed class ClientSessionValue {
    public data class Tls13(public var value: Tls13ClientSessionValue) : ClientSessionValue()
    public data class Tls12(public var value: Tls12ClientSessionValue) : ClientSessionValue()

    public open fun common(): ClientSessionCommon =
        when (this) {
            is Tls13 -> {
                val (inner) = this as Tls13
                inner.common
            }
            is Tls12 -> {
                val (inner1) = this as Tls12
                inner1.common
            }
        }

    public open fun tls13(): Tls13ClientSessionValue? =
        when (this) {
            is Tls13 -> {
                val (v) = this as Tls13
                v
            }
            is Tls12 -> null
        }

    public open fun compatibleConfig(serverCertVerifier: ServerCertVerifier, clientCreds: ResolvesClientCert): ClientSessionValue? =
        when (this) {
            is Tls13 -> {
                val (v) = this as Tls13
                v.compatibleConfig(serverCertVerifier, clientCreds).thenSome(this)
            }
            is Tls12 -> {
                val (v1) = this as Tls12
                v1.compatibleConfig(serverCertVerifier, clientCreds).thenSome(this)
            }
        }

    public open fun deref(): ClientSessionCommon = this.common()

    public companion object {
        public fun retrieve(serverName: ServerName, config: ClientConfig, cx: ClientContext): Retrieved<ClientSessionValue>? {
            val found =
                config.resumption.store.takeTls13Ticket(serverName).map({ ClientSessionValue.Tls13(it) }).orElse({
                    config.resumption.store.tls12Session(serverName).map({ ClientSessionValue.Tls12(it) })
                    null
                }).andThen({ resuming ->
                    resuming.compatibleConfig(config.verifier, config.clientAuthCertResolver)
                }).andThen(closure1@{ resuming ->
                    val now = when (val tryResult = config.currentTime().mapErr({ err ->}).ok()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure1 Result.Err(tryResult.errValue()) }
                    val retrieved = Retrieved.new(resuming, now)
                    when (retrieved.hasExpired()) {
                        false -> retrieved
                        true -> null
                    }
                }).orElse({
    
                    null
                })
            if (found != null) {
                val resuming = found
                if (cx.common.isQuic()) {
                    cx.common.quic.params = resuming.tls13().map({ v -> v.quicParams() })
                }
            }
            return found
        }
    }
}
