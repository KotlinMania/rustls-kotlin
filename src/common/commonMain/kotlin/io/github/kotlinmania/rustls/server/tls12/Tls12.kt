// port-lint: source server/tls12.rs
package io.github.kotlinmania.rustls.server.tls12

import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.splitFirst
import io.github.kotlinmania.rustls.check.inappropriateHandshakeMessage
import io.github.kotlinmania.rustls.check.inappropriateMessage
import io.github.kotlinmania.rustls.commonstate.CommonState
import io.github.kotlinmania.rustls.commonstate.HandshakeFlightTls12
import io.github.kotlinmania.rustls.commonstate.HandshakeKind
import io.github.kotlinmania.rustls.commonstate.KxState
import io.github.kotlinmania.rustls.commonstate.Side
import io.github.kotlinmania.rustls.commonstate.State
import io.github.kotlinmania.rustls.conn.ConnectionRandoms
import io.github.kotlinmania.rustls.conn.kernel.Direction
import io.github.kotlinmania.rustls.conn.kernel.KernelContext
import io.github.kotlinmania.rustls.conn.kernel.KernelState
import io.github.kotlinmania.rustls.crypto.ActiveKeyExchange
import io.github.kotlinmania.rustls.crypto.SupportedKxGroup
import io.github.kotlinmania.rustls.crypto.hmac.SigningKey
import io.github.kotlinmania.rustls.crypto.hmac.sign
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.HandshakeType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.enums.SignatureScheme
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.error.PeerIncompatible
import io.github.kotlinmania.rustls.error.PeerMisbehaved
import io.github.kotlinmania.rustls.hashhs.HandshakeHash
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.ccs.ChangeCipherSpecPayload
import io.github.kotlinmania.rustls.msgs.enums.ClientCertificateType
import io.github.kotlinmania.rustls.msgs.enums.Compression
import io.github.kotlinmania.rustls.msgs.handshake.CertificateChain
import io.github.kotlinmania.rustls.msgs.handshake.CertificateRequestPayload
import io.github.kotlinmania.rustls.msgs.handshake.CertificateStatus
import io.github.kotlinmania.rustls.msgs.handshake.ClientHelloPayload
import io.github.kotlinmania.rustls.msgs.handshake.ClientKeyExchangeParams
import io.github.kotlinmania.rustls.msgs.handshake.ClientSessionTicket
import io.github.kotlinmania.rustls.msgs.handshake.HandshakeMessagePayload
import io.github.kotlinmania.rustls.msgs.handshake.HandshakePayload
import io.github.kotlinmania.rustls.msgs.handshake.NewSessionTicketPayload
import io.github.kotlinmania.rustls.msgs.handshake.NewSessionTicketPayloadTls13
import io.github.kotlinmania.rustls.msgs.handshake.Random
import io.github.kotlinmania.rustls.msgs.handshake.ServerExtensionsInput
import io.github.kotlinmania.rustls.msgs.handshake.ServerHelloPayload
import io.github.kotlinmania.rustls.msgs.handshake.ServerKeyExchange
import io.github.kotlinmania.rustls.msgs.handshake.ServerKeyExchangeParams
import io.github.kotlinmania.rustls.msgs.handshake.ServerKeyExchangePayload
import io.github.kotlinmania.rustls.msgs.handshake.SessionId
import io.github.kotlinmania.rustls.msgs.message.Message
import io.github.kotlinmania.rustls.msgs.message.MessagePayload
import io.github.kotlinmania.rustls.msgs.persist.ServerSessionValue
import io.github.kotlinmania.rustls.server.common.ActiveCertifiedKey
import io.github.kotlinmania.rustls.server.hs.ExtensionProcessing
import io.github.kotlinmania.rustls.server.hs.NextState
import io.github.kotlinmania.rustls.server.hs.NextStateOrError
import io.github.kotlinmania.rustls.server.hs.ServerContext
import io.github.kotlinmania.rustls.server.hs.canResume
import io.github.kotlinmania.rustls.server.serverconn.ProducesTickets
import io.github.kotlinmania.rustls.server.serverconn.ServerConfig
import io.github.kotlinmania.rustls.server.serverconn.ServerConnectionData
import io.github.kotlinmania.rustls.suites.ConnectionTrafficSecrets
import io.github.kotlinmania.rustls.suites.PartiallyExtractedSecrets
import io.github.kotlinmania.rustls.tls12.ConnectionSecrets
import io.github.kotlinmania.rustls.tls12.DOWNGRADE_SENTINEL
import io.github.kotlinmania.rustls.tls12.Tls12CipherSuite
import io.github.kotlinmania.rustls.tls12.decodeKxParams
import io.github.kotlinmania.rustls.verify.DigitallySignedStruct
import io.github.kotlinmania.rustls.verify.FinishedMessageVerified

public open class CompleteClientHelloHandling(
    public var config: ServerConfig,
    public var transcript: HandshakeHash,
    public var sessionId: SessionId,
    public var suite: Tls12CipherSuite,
    public var usingEms: Boolean,
    public var randoms: ConnectionRandoms,
    public var sendTicket: Boolean,
    public var extraExts: ServerExtensionsInput,
) {
    public open fun handleClientHello(cx: ServerContext, serverKey: ActiveCertifiedKey, chm: Message, clientHello: ClientHelloPayload, selectedKxg: SupportedKxGroup, sigschemesExt: List<SignatureScheme>, tls13Enabled: Boolean): NextStateOrError {
        // -- TLS1.2 only from hereon in --
        this.transcript.addMessage(chm)
        if (clientHello.extendedMasterSecretRequest != null) {
            this.usingEms = true
        } else if (this.config.requireEms) {
            return Result.Err(cx.common.sendFatalAlert(AlertDescription.HandshakeFailure, PeerIncompatible.ExtendedMasterSecretExtensionRequired))
        }
        // "RFC 4492 specified that if this extension is missing,
        // it means that only the uncompressed point format is
        // supported"
        // - <https://datatracker.ietf.org/doc/html/rfc8422#section-5.1.2>
        val supportedEcPointFormats = clientHello.ecPointFormats.unwrapOrDefault()
        if (!supportedEcPointFormats.uncompressed) {
            return Result.Err(cx.common.sendFatalAlert(AlertDescription.IllegalParameter, PeerIncompatible.UncompressedEcPointsRequired))
        }
        // -- If TLS1.3 is enabled, signal the downgrade in the server random
        if (tls13Enabled) {
            run { val dstTmp0 = this.randoms.server; val srcTmp0 = DOWNGRADE_SENTINEL; for (idxTmp0 in srcTmp0.indices) dstTmp0[(24) + idxTmp0] = srcTmp0[idxTmp0] }
        }
        // -- Check for resumption --
        // We can do this either by (in order of preference):
        // 1. receiving a ticket that decrypts
        // 2. receiving a sessionid that is in our cache
        //
        // If we receive a ticket, the sessionid won't be in our
        // cache, so don't check.
        //
        // If either works, we end up with a ServerConnectionValue
        // which is passed to startResumption and concludes
        // our handling of the ClientHello.
        //
        var ticketReceived = false
        val resumeData =
            clientHello.sessionTicket.asRef().andThen({ ticketExt -> when (ticketExt) {
                is ClientSessionTicket.Offer -> {
                    val (ticket) = ticketExt
                    ticket
                }
                else -> null
            } }).andThen({ ticket ->
                ticketReceived = true
    
                val data = this.config.ticketer.decrypt(ticket.bytes())
                if (data == null) {}
                data
            }).orElse(closure1@{
                // Perhaps resume?  If we received a ticket, the sessionid
                // does not correspond to a real session.
                if (clientHello.sessionId.isEmpty() || ticketReceived) {
                    return@closure1 null
                }
                this.config.sessionStorage.get(clientHello.sessionId.asRef())
            }).andThen({ x -> ServerSessionValue.readBytes(x).ok() }).filter({ resumedata ->
                canResume(this.suite.into(), cx.data.sni, this.usingEms, resumedata)
            })
        if (resumeData != null) {
            val data = resumeData
            return this.startResumption(cx, clientHello, clientHello.sessionId, data)
        }
        // Now we have chosen a ciphersuite, we can make kx decisions.
        val sigschemes = this.suite.resolveSigSchemes(sigschemesExt)
        if (sigschemes.isEmpty()) {
            return Result.Err(cx.common.sendFatalAlert(AlertDescription.HandshakeFailure, PeerIncompatible.NoSignatureSchemesInCommon))
        }
        val ocspResponse = serverKey.getOcsp()
        // If we're not offered a ticket or a potential session ID, allocate a session ID.
        if (!this.config.sessionStorage.canCache()) {
            this.sessionId = SessionId.empty()
        } else if (this.sessionId.isEmpty() && !ticketReceived) {
            this.sessionId = when (val tryResult = SessionId.random(this.config.provider.secureRandom)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        }
        cx.common.kxState = KxState.Start(selectedKxg)
        cx.common.handshakeKind = HandshakeKind.Full
        val flight = HandshakeFlightTls12.new(this.transcript)
        this.sendTicket = when (val tryResult = emitServerHello(flight, this.config, cx, this.sessionId, this.suite, this.usingEms, ocspResponse, clientHello, null, this.randoms, this.extraExts)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        emitCertificate(flight, serverKey.getCert())
        if (ocspResponse != null) {
            val ocspResponse1 = ocspResponse
            emitCertStatus(flight, ocspResponse1)
        }
        val serverKx = when (val tryResult = emitServerKx(flight, sigschemes, selectedKxg, serverKey.getKey(), this.randoms)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        val doingClientAuth = when (val tryResult = emitCertificateReq(flight, this.config)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        emitServerHelloDone(flight)
        flight.finish(cx.common)
        return if (doingClientAuth) {
            Result.Ok(ExpectCertificate(config = this.config, transcript = this.transcript, randoms = this.randoms, sessionId = this.sessionId, suite = this.suite, usingEms = this.usingEms, serverKx = serverKx, sendTicket = this.sendTicket))
        } else {
            Result.Ok(ExpectClientKx(config = this.config, transcript = this.transcript, randoms = this.randoms, sessionId = this.sessionId, suite = this.suite, usingEms = this.usingEms, serverKx = serverKx, clientCert = null, sendTicket = this.sendTicket))
        }
    }

    public open fun startResumption(cx: ServerContext, clientHello: ClientHelloPayload, id: SessionId, resumedata: ServerSessionValue): NextStateOrError {
        if (resumedata.extendedMs && !this.usingEms) {
            return Result.Err(cx.common.sendFatalAlert(AlertDescription.IllegalParameter, PeerMisbehaved.ResumptionAttemptedWithVariedEms))
        }
        this.sessionId = id
        val flight = HandshakeFlightTls12.new(this.transcript)
        this.sendTicket = when (val tryResult = emitServerHello(flight, this.config, cx, this.sessionId, this.suite, this.usingEms, null, clientHello, resumedata, this.randoms, this.extraExts)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        flight.finish(cx.common)
        val secrets = ConnectionSecrets.newResume(this.randoms, this.suite, resumedata.masterSecret.first)
        this.config.keyLog.log("CLIENT_RANDOM", secrets.randoms.client, secrets.masterSecret)
        cx.common.startEncryptionTls12(secrets, Side.Server)
        cx.common.peerCertificates = resumedata.clientCertChain
        cx.common.handshakeKind = HandshakeKind.Resumed
        if (this.sendTicket) {
            val now = when (val tryResult = this.config.currentTime()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
            when (val tryResult = emitTicket(secrets, this.transcript, this.usingEms, cx, this.config.ticketer, now)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        }
        emitCcs(cx.common)
        cx.common.recordLayer.startEncrypting()
        emitFinished(secrets, this.transcript, cx.common)
        return Result.Ok(ExpectCcs(config = this.config, secrets = secrets, transcript = this.transcript, sessionId = this.sessionId, usingEms = this.usingEms, resuming = true, sendTicket = this.sendTicket))
    }

    public companion object
}

public fun emitServerHello(flight: HandshakeFlightTls12, config: ServerConfig, cx: ServerContext, sessionId: SessionId, suite: Tls12CipherSuite, usingEms: Boolean, ocspResponse: List<UByte>?, hello: ClientHelloPayload, resumedata: ServerSessionValue?, randoms: ConnectionRandoms, extraExts: ServerExtensionsInput): Result<Boolean, Error> {
    val ep = ExtensionProcessing.new(extraExts)
    when (val tryResult = ep.processCommon(config, cx, ocspResponse, hello, resumedata)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, Error>(tryResult.errValue()) }
    ep.processTls12(config, hello, usingEms)
    val sh = HandshakeMessagePayload(HandshakePayload.ServerHello(ServerHelloPayload(legacyVersion = ProtocolVersion.Tlsv12, random = Random.from(randoms.server), sessionId = sessionId, cipherSuite = suite.common.suite, compressionMethod = Compression.Null, extensions = ep.extensions)))
    flight.add(sh)
    return Result.Ok<Boolean, Error>(ep.sendTicket)
}

public fun emitCertificate(flight: HandshakeFlightTls12, certChain: List<CertificateDer>) {
    flight.add(HandshakeMessagePayload(HandshakePayload.Certificate(CertificateChain(certChain.toMutableList()))))
}

public fun emitCertStatus(flight: HandshakeFlightTls12, ocsp: List<UByte>) {
    flight.add(HandshakeMessagePayload(HandshakePayload.CertificateStatus(CertificateStatus.new(ocsp))))
}

public fun emitServerKx(flight: HandshakeFlightTls12, sigschemes: List<SignatureScheme>, selectedGroup: SupportedKxGroup, signingKey: SigningKey, randoms: ConnectionRandoms): Result<ActiveKeyExchange, Error> {
    val kx = when (val tryResult = selectedGroup.start()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ActiveKeyExchange, Error>(tryResult.errValue()) }
    val kxParams = ServerKeyExchangeParams.new(kx)
    val msg = mutableListOf()
    msg.extend(randoms.client)
    msg.extend(randoms.server)
    kxParams.encode(msg)
    val signer = when (val tryResult = signingKey.chooseScheme(sigschemes).okOrElse({ Error.General("incompatible signing key".toString()) })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ActiveKeyExchange, Error>(tryResult.errValue()) }
    val sigscheme = signer.scheme()
    val sig = when (val tryResult = signer.sign(msg)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ActiveKeyExchange, Error>(tryResult.errValue()) }
    val skx = ServerKeyExchangePayload.from(ServerKeyExchange(params = kxParams, dss = DigitallySignedStruct.new(sigscheme, sig)))
    flight.add(HandshakeMessagePayload(HandshakePayload.ServerKeyExchange(skx)))
    return Result.Ok<ActiveKeyExchange, Error>(kx)
}

public fun emitCertificateReq(flight: HandshakeFlightTls12, config: ServerConfig): Result<Boolean, Error> {
    val clientAuth = config.verifier
    if (!clientAuth.offerClientAuth()) {
        return Result.Ok<Boolean, Error>(false)
    }
    val verifySchemes = clientAuth.supportedVerifySchemes()
    val names = config.verifier.rootHintSubjects().toVec()
    val cr = CertificateRequestPayload(certtypes = mutableListOf(ClientCertificateType.RSASign, ClientCertificateType.ECDSASign), sigschemes = verifySchemes, canames = names)
    val creq = HandshakeMessagePayload(HandshakePayload.CertificateRequest(cr))
    flight.add(creq)
    return Result.Ok<Boolean, Error>(true)
}

public fun emitServerHelloDone(flight: HandshakeFlightTls12) {
    flight.add(HandshakeMessagePayload(HandshakePayload.ServerHelloDone))
}

// --- Process client's Certificate for client auth ---
public open class ExpectCertificate(
    public var config: ServerConfig,
    public var transcript: HandshakeHash,
    public var randoms: ConnectionRandoms,
    public var sessionId: SessionId,
    public var suite: Tls12CipherSuite,
    public var usingEms: Boolean,
    public var serverKx: ActiveKeyExchange,
    public var sendTicket: Boolean,
) : State<ServerConnectionData> {
    public override fun handle(cx: ServerContext, m: Message): NextStateOrError {
        this.transcript.addMessage(m)
        val certChain =
            when (val tryResult = run {
                val matchVal = m.payload
                when {
                    matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.Certificate -> {
                        val (hm) = (matchVal.parsed as HandshakeMessagePayload).value as HandshakePayload.Certificate
                        Result.Ok(hm)
                    }
                    else -> {
                        val payload = matchVal
                        Result.Err(inappropriateHandshakeMessage(payload, listOf(ContentType.Handshake), listOf(HandshakeType.Certificate)))
                    }
                }
            }) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        // If we can't determine if the auth is mandatory, abort
        val mandatory = this.config.verifier.clientAuthMandatory()
        val clientCert =
            run {
                val matchVal1 = certChain.splitFirst()
                when {
                    matchVal1 == null && mandatory -> {
                        return Result.Err(cx.common.sendFatalAlert(AlertDescription.CertificateRequired, Error.NoCertificatesPresented))
                    }
                    matchVal1 == null -> {
                        this.transcript.abandonClientAuth()
                        null
                    }
                    else -> {
                        val endEntity = matchVal1.first
                        val intermediates = matchVal1.second
                        val now = when (val tryResult = this.config.currentTime()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
                        when (val tryResult = this.config.verifier.verifyClientCert(endEntity, intermediates, now).mapErr({ err ->
                            cx.common.sendCertVerifyErrorAlert(err)
                        })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
                        certChain
                    }
                }
            }
        return Result.Ok(ExpectClientKx(config = this.config, transcript = this.transcript, randoms = this.randoms, sessionId = this.sessionId, suite = this.suite, usingEms = this.usingEms, serverKx = this.serverKx, clientCert = clientCert, sendTicket = this.sendTicket))
    }

    public override fun intoOwned(): NextState = this

    public companion object
}

// --- Process client's KeyExchange ---
public open class ExpectClientKx(
    public var config: ServerConfig,
    public var transcript: HandshakeHash,
    public var randoms: ConnectionRandoms,
    public var sessionId: SessionId,
    public var suite: Tls12CipherSuite,
    public var usingEms: Boolean,
    public var serverKx: ActiveKeyExchange,
    public var clientCert: CertificateChain?,
    public var sendTicket: Boolean,
) : State<ServerConnectionData> {
    public override fun handle(cx: ServerContext, m: Message): NextStateOrError {
        val clientKx =
            when (val tryResult = run {
                val matchVal = m.payload
                when {
                    matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.ClientKeyExchange -> {
                        val (hm) = (matchVal.parsed as HandshakeMessagePayload).value as HandshakePayload.ClientKeyExchange
                        Result.Ok(hm)
                    }
                    else -> {
                        val payload = matchVal
                        Result.Err(inappropriateHandshakeMessage(payload, listOf(ContentType.Handshake), listOf(HandshakeType.ClientKeyExchange)))
                    }
                }
            }) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        this.transcript.addMessage(m)
        val emsSeed = this.usingEms.then({ this.transcript.currentHash() })
        // Complete key agreement, and set up encryption with the
        // resulting premaster secret.
        val peerKxParams = when (val tryResult = decodeKxParams<ClientKeyExchangeParams>(this.suite.kx, cx.common, clientKx.bytes())) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        val secrets =
            when (val tryResult = ConnectionSecrets.fromKeyExchange(this.serverKx, peerKxParams.pubKey(), emsSeed, this.randoms, this.suite).mapErr({ err ->
                cx.common.sendFatalAlert(AlertDescription.IllegalParameter, err)
            })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        cx.common.kxState.complete()
        this.config.keyLog.log("CLIENT_RANDOM", secrets.randoms.client, secrets.masterSecret)
        cx.common.startEncryptionTls12(secrets, Side.Server)
        return run {
            val matchVal1 = this.clientCert
            when {
                matchVal1 != null -> {
                    val clientCert = matchVal1
                    Result.Ok(ExpectCertificateVerify(config = this.config, secrets = secrets, transcript = this.transcript, sessionId = this.sessionId, usingEms = this.usingEms, clientCert = clientCert, sendTicket = this.sendTicket))
                }
                else -> Result.Ok(ExpectCcs(config = this.config, secrets = secrets, transcript = this.transcript, sessionId = this.sessionId, usingEms = this.usingEms, resuming = false, sendTicket = this.sendTicket))
            }
        }
    }

    public override fun intoOwned(): NextState = ExpectClientKx(config = this.config, transcript = this.transcript, randoms = this.randoms, sessionId = this.sessionId, suite = this.suite, usingEms = this.usingEms, serverKx = this.serverKx, clientCert = this.clientCert?.let({ cert -> cert.intoOwned() }), sendTicket = this.sendTicket)

    public companion object
}

// --- Process client's certificate proof ---
public open class ExpectCertificateVerify(
    public var config: ServerConfig,
    public var secrets: ConnectionSecrets,
    public var transcript: HandshakeHash,
    public var sessionId: SessionId,
    public var usingEms: Boolean,
    public var clientCert: CertificateChain,
    public var sendTicket: Boolean,
) : State<ServerConnectionData> {
    public override fun handle(cx: ServerContext, m: Message): NextStateOrError {
        val rc = run {
            val sig =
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
            when (val matchVal1 = this.transcript.takeHandshakeBuf()) {
                null -> {
                    // This should be unreachable; the handshake buffer was initialized with
                    // client authentication if the verifier wants to offer it.
                    // `transcript.abandonClientAuth()` can extract it, but its only caller in
                    // this flow will also set `ExpectClientKx.clientCert` to `None`, making it
                    // impossible to reach this state.
                    return Result.Err(cx.common.sendFatalAlert(AlertDescription.AccessDenied, Error.General("client authentication not set up".into())))
                }
                else -> {
                    val msgs = matchVal1
                    val certs = this.clientCert
                    this.config.verifier.verifyTls12Signature(msgs, certs[0], sig)
                }
            }
        }
        if (rc is Result.Err<*, *>) {
            val e = rc.errValue()
            return Result.Err(cx.common.sendCertVerifyErrorAlert(e))
        }
        cx.common.peerCertificates = this.clientCert.intoOwned()
        this.transcript.addMessage(m)
        return Result.Ok(ExpectCcs(config = this.config, secrets = this.secrets, transcript = this.transcript, sessionId = this.sessionId, usingEms = this.usingEms, resuming = false, sendTicket = this.sendTicket))
    }

    public override fun intoOwned(): NextState = ExpectCertificateVerify(config = this.config, secrets = this.secrets, transcript = this.transcript, sessionId = this.sessionId, usingEms = this.usingEms, clientCert = this.clientCert.intoOwned(), sendTicket = this.sendTicket)

    public companion object
}

// --- Process client's ChangeCipherSpec ---
public open class ExpectCcs(
    public var config: ServerConfig,
    public var secrets: ConnectionSecrets,
    public var transcript: HandshakeHash,
    public var sessionId: SessionId,
    public var usingEms: Boolean,
    public var resuming: Boolean,
    public var sendTicket: Boolean,
) : State<ServerConnectionData> {
    public override fun handle(cx: ServerContext, m: Message): NextStateOrError {
        when (val matchVal = m.payload) {
            is MessagePayload.ChangeCipherSpec -> {}
            else -> {
                val payload = matchVal
                return Result.Err(inappropriateMessage(payload, listOf(ContentType.ChangeCipherSpec)))
            }
        }
        // CCS should not be received interleaved with fragmented handshake-level
        // message.
        when (val tryResult = cx.common.checkAlignedHandshake()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        cx.common.recordLayer.startDecrypting()
        return Result.Ok(ExpectFinished(config = this.config, secrets = this.secrets, transcript = this.transcript, sessionId = this.sessionId, usingEms = this.usingEms, resuming = this.resuming, sendTicket = this.sendTicket))
    }

    public override fun intoOwned(): NextState = this

    public companion object
}

// --- Process client's Finished ---
public fun getServerConnectionValueTls12(secrets: ConnectionSecrets, usingEms: Boolean, cx: ServerContext, timeNow: UnixTime): ServerSessionValue {
    val version = ProtocolVersion.Tlsv12
    val v = ServerSessionValue.new(cx.data.sni.asRef(), version, secrets.suite().common.suite, secrets.masterSecret(), cx.common.peerCertificates.clone(), cx.common.alpnProtocol.clone(), cx.data.resumptionData.clone(), timeNow, 0u)
    if (usingEms) {
        v.setExtendedMsUsed()
    }
    return v
}

public fun emitTicket(secrets: ConnectionSecrets, transcript: HandshakeHash, usingEms: Boolean, cx: ServerContext, ticketer: ProducesTickets, now: UnixTime): Result<Unit, Error> {
    val plain = getServerConnectionValueTls12(secrets, usingEms, cx, now).getEncoding()
    // If we can't produce a ticket for some reason, we can't
    // report an error. Send an empty one.
    val ticket = ticketer.encrypt(plain).unwrapOrDefault()
    val ticketLifetime = ticketer.lifetime()
    val m = Message(version = ProtocolVersion.Tlsv12, payload = MessagePayload.handshake(HandshakeMessagePayload(HandshakePayload.NewSessionTicket(NewSessionTicketPayload.new(ticketLifetime, ticket)))))
    transcript.addMessage(m)
    cx.common.sendMsg(m, false)
    return Result.Ok<Unit, Error>(Unit)
}

public fun emitCcs(common: CommonState) {
    val m = Message(version = ProtocolVersion.Tlsv12, payload = MessagePayload.ChangeCipherSpec(ChangeCipherSpecPayload()))
    common.sendMsg(m, false)
}

public fun emitFinished(secrets: ConnectionSecrets, transcript: HandshakeHash, common: CommonState) {
    val vh = transcript.currentHash()
    val verifyData = secrets.serverVerifyData(vh)
    val verifyDataPayload = Payload.new(verifyData)
    val f = Message(version = ProtocolVersion.Tlsv12, payload = MessagePayload.handshake(HandshakeMessagePayload(HandshakePayload.Finished(verifyDataPayload))))
    transcript.addMessage(f)
    common.sendMsg(f, true)
}

public open class ExpectFinished(
    public var config: ServerConfig,
    public var secrets: ConnectionSecrets,
    public var transcript: HandshakeHash,
    public var sessionId: SessionId,
    public var usingEms: Boolean,
    public var resuming: Boolean,
    public var sendTicket: Boolean,
) : State<ServerConnectionData> {
    public override fun handle(cx: ServerContext, m: Message): NextStateOrError {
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
        when (val tryResult = cx.common.checkAlignedHandshake()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        val vh = this.transcript.currentHash()
        val expectVerifyData = this.secrets.clientVerifyData(vh)
        val finVerified =
            when (ConstantTimeEq.ctEq(expectVerifyData, finished.bytes()).into()) {
                true -> FinishedMessageVerified.assertion()
                false -> {
                    return Result.Err(cx.common.sendFatalAlert(AlertDescription.DecryptError, Error.DecryptError))
                }
            }
        // Save connection, perhaps
        if (!this.resuming && !this.sessionId.isEmpty()) {
            val now = when (val tryResult = this.config.currentTime()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
            val value = getServerConnectionValueTls12(this.secrets, this.usingEms, cx, now)
            val worked = this.config.sessionStorage.put(this.sessionId.asRef().toVec(), value.getEncoding())
            if (worked) {} else {}
        }
        // Send our CCS and Finished.
        this.transcript.addMessage(m)
        if (!this.resuming) {
            if (this.sendTicket) {
                val now1 = when (val tryResult = this.config.currentTime()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
                when (val tryResult = emitTicket(this.secrets, this.transcript, this.usingEms, cx, this.config.ticketer, now1)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
            }
            emitCcs(cx.common)
            cx.common.recordLayer.startEncrypting()
            emitFinished(this.secrets, this.transcript, cx.common)
        }
        cx.common.startTraffic(cx.sendablePlaintext)
        return Result.Ok(ExpectTraffic(secrets = this.secrets, finVerified = finVerified))
    }

    public override fun intoOwned(): NextState = this

    public companion object
}

// --- Process traffic ---
public open class ExpectTraffic(
    public var secrets: ConnectionSecrets,
    public var finVerified: FinishedMessageVerified,
) : State<ServerConnectionData>, KernelState {
    public override fun handle(cx: ServerContext, m: Message): NextStateOrError {
        when (val matchVal = m.payload) {
            is MessagePayload.ApplicationData -> {
                val (payload) = matchVal
                cx.common.takeReceivedPlaintext(payload)
            }
            else -> {
                val payload1 = matchVal
                return Result.Err(inappropriateMessage(payload1, listOf(ContentType.ApplicationData)))
            }
        }
        return Result.Ok(this)
    }

    public override fun exportKeyingMaterial(output: MutableList<UByte>, label: List<UByte>, context: List<UByte>?): Result<Unit, Error> {
        this.secrets.exportKeyingMaterial(output, label, context)
        return Result.Ok<Unit, Error>(Unit)
    }

    public override fun extractSecrets(): Result<PartiallyExtractedSecrets, Error> = this.secrets.extractSecrets(Side.Server)

    public override fun intoExternalState(): Result<KernelState, Error> = Result.Ok<KernelState, Error>(this)

    public override fun intoOwned(): NextState = this

    public override fun updateSecrets(arg0: Direction): Result<ConnectionTrafficSecrets, Error> = Result.Err<ConnectionTrafficSecrets, Error>(Error.General("TLS 1.2 connections do not support traffic secret updates".into()))

    public override fun handleNewSessionTicket(cx: KernelContext, message: NewSessionTicketPayloadTls13): Result<Unit, Error> {
        error("server connections should never have handle_new_session_ticket called on them")
    }

    public companion object
}
