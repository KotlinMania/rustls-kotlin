// port-lint: source client/tls12.rs
package io.github.kotlinmania.rustls.client.tls12

import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.splitFirst
import io.github.kotlinmania.rustls.check.inappropriateHandshakeMessage
import io.github.kotlinmania.rustls.check.inappropriateMessage
import io.github.kotlinmania.rustls.client.clientconn.ClientConfig
import io.github.kotlinmania.rustls.client.clientconn.ClientConnectionData
import io.github.kotlinmania.rustls.client.common.ClientAuthDetails
import io.github.kotlinmania.rustls.client.common.ServerCertDetails
import io.github.kotlinmania.rustls.client.hs.ClientContext
import io.github.kotlinmania.rustls.client.hs.ClientHelloInput
import io.github.kotlinmania.rustls.client.hs.ClientSessionValue
import io.github.kotlinmania.rustls.client.hs.NextState
import io.github.kotlinmania.rustls.client.hs.NextStateOrError
import io.github.kotlinmania.rustls.commonstate.CommonState
import io.github.kotlinmania.rustls.commonstate.HandshakeKind
import io.github.kotlinmania.rustls.commonstate.KxState
import io.github.kotlinmania.rustls.commonstate.Side
import io.github.kotlinmania.rustls.commonstate.State
import io.github.kotlinmania.rustls.conn.ConnectionRandoms
import io.github.kotlinmania.rustls.conn.kernel.Direction
import io.github.kotlinmania.rustls.conn.kernel.KernelContext
import io.github.kotlinmania.rustls.conn.kernel.KernelState
import io.github.kotlinmania.rustls.crypto.signer.Signer
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.HandshakeType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.error.InvalidMessage
import io.github.kotlinmania.rustls.error.PeerIncompatible
import io.github.kotlinmania.rustls.error.PeerMisbehaved
import io.github.kotlinmania.rustls.hashhs.HandshakeHash
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.base.PayloadU16
import io.github.kotlinmania.rustls.msgs.base.PayloadU8
import io.github.kotlinmania.rustls.msgs.ccs.ChangeCipherSpecPayload
import io.github.kotlinmania.rustls.msgs.handshake.CertificateChain
import io.github.kotlinmania.rustls.msgs.handshake.ClientDhParams
import io.github.kotlinmania.rustls.msgs.handshake.ClientEcdhParams
import io.github.kotlinmania.rustls.msgs.handshake.ClientKeyExchangeParams
import io.github.kotlinmania.rustls.msgs.handshake.HandshakeMessagePayload
import io.github.kotlinmania.rustls.msgs.handshake.HandshakePayload
import io.github.kotlinmania.rustls.msgs.handshake.KeyExchangeAlgorithm
import io.github.kotlinmania.rustls.msgs.handshake.NewSessionTicketPayload
import io.github.kotlinmania.rustls.msgs.handshake.NewSessionTicketPayloadTls13
import io.github.kotlinmania.rustls.msgs.handshake.ServerHelloPayload
import io.github.kotlinmania.rustls.msgs.handshake.ServerKeyExchangeParams
import io.github.kotlinmania.rustls.msgs.handshake.SessionId
import io.github.kotlinmania.rustls.msgs.message.Message
import io.github.kotlinmania.rustls.msgs.message.MessagePayload
import io.github.kotlinmania.rustls.msgs.persist.Tls12ClientSessionValue
import io.github.kotlinmania.rustls.suites.ConnectionTrafficSecrets
import io.github.kotlinmania.rustls.suites.PartiallyExtractedSecrets
import io.github.kotlinmania.rustls.suites.SupportedCipherSuite
import io.github.kotlinmania.rustls.tls12.ConnectionSecrets
import io.github.kotlinmania.rustls.tls12.DOWNGRADE_SENTINEL
import io.github.kotlinmania.rustls.tls12.Tls12CipherSuite
import io.github.kotlinmania.rustls.tls12.decodeKxParams
import io.github.kotlinmania.rustls.verify.DigitallySignedStruct
import io.github.kotlinmania.rustls.verify.FinishedMessageVerified
import io.github.kotlinmania.rustls.verify.HandshakeSignatureValid
import io.github.kotlinmania.rustls.verify.ServerCertVerified
import io.github.kotlinmania.rustls.warn

public open class CompleteServerHelloHandling(
    public var randoms: ConnectionRandoms,
    public var transcript: HandshakeHash,
    public var input: ClientHelloInput,
) {
    public open fun handleServerHello(cx: ClientContext, suite: Tls12CipherSuite, serverHello: ServerHelloPayload, tls13Supported: Boolean): NextStateOrError {
        this.randoms.server.cloneFromSlice(serverHello.random.value)
        // Look for TLS1.3 downgrade signal in server random
        // both the server random and TLS12_DOWNGRADE_SENTINEL are
        // public values and don't require constant time comparison
        val hasDowngradeMarker = ((this.randoms.server).sliceArray(24 until this.randoms.server.size)).contentEquals(DOWNGRADE_SENTINEL)
        if (tls13Supported && hasDowngradeMarker) {
            return Result.Err(cx.common.sendFatalAlert(AlertDescription.IllegalParameter, PeerMisbehaved.AttemptedDowngradeToTls12WhenTls13IsSupported))
        }
        // If we didn't have an input session to resume, and we sent a session ID,
        // that implies we sent a TLS 1.3 legacySessionId for compatibility purposes.
        // In this instance since we're now continuing a TLS 1.2 handshake the server
        // should not have echoed it back: it's a randomly generated session ID it couldn't
        // have known.
        if (this.input.resuming == null && !this.input.sessionId.isEmpty() && this.input.sessionId == serverHello.sessionId) {
            return Result.Err(cx.common.sendFatalAlert(AlertDescription.IllegalParameter, PeerMisbehaved.ServerEchoedCompatibilitySessionId))
        }
        val config = this.input.config
        val serverName = this.input.serverName
        val resumingSession =
            this.input.resuming.andThen({ resuming -> when (val matchVal = resuming.value) {
                is ClientSessionValue.Tls12 -> {
                    val (inner) = matchVal
                    inner
                }
                is ClientSessionValue.Tls13 -> null
            } })
        // Doing EMS?
        val usingEms = serverHello.extendedMasterSecretAck != null
        if (config.requireEms && !usingEms) {
            return Result.Err(cx.common.sendFatalAlert(AlertDescription.HandshakeFailure, PeerIncompatible.ExtendedMasterSecretExtensionRequired))
        }
        // Might the server send a ticket?
        val mustIssueNewTicket =
            if (serverHello.sessionTicketAck != null) {
                true
            } else {
                false
            }
        // Might the server send a CertificateStatus between Certificate and
        // ServerKeyExchange?
        val maySendCertStatus = serverHello.certificateStatusRequestAck != null
        if (maySendCertStatus) {}
        // See if we're successfully resuming.
        if (resumingSession != null) {
            val resuming = resumingSession
            if (resuming.sessionId == serverHello.sessionId) {
                // Is the server telling lies about the ciphersuite?
                if (resuming.suite() != suite) {
                    return Result.Err(PeerMisbehaved.ResumptionOfferedWithVariedCipherSuite.into())
                }
                // And about EMS support?
                if (resuming.extendedMs() != usingEms) {
                    return Result.Err(PeerMisbehaved.ResumptionOfferedWithVariedEms.into())
                }
                val secrets = ConnectionSecrets.newResume(this.randoms, suite, resuming.secret())
                config.keyLog.log("CLIENT_RANDOM", secrets.randoms.client, secrets.masterSecret)
                cx.common.startEncryptionTls12(secrets, Side.Client)
                // Since we're resuming, we verified the certificate and
                // proof of possession in the prior session.
                cx.common.peerCertificates = resuming.serverCertChain().clone().intoOwned()
                cx.common.handshakeKind = HandshakeKind.Resumed
                val certVerified = ServerCertVerified.assertion()
                val sigVerified = HandshakeSignatureValid.assertion()
                return if (mustIssueNewTicket) {
                    Result.Ok(ExpectNewTicket(config = config, secrets = secrets, resumingSession = resuming, sessionId = serverHello.sessionId, serverName = serverName, usingEms = usingEms, transcript = this.transcript, resuming = true, certVerified = certVerified, sigVerified = sigVerified))
                } else {
                    Result.Ok(ExpectCcs(config = config, secrets = secrets, resumingSession = resuming, sessionId = serverHello.sessionId, serverName = serverName, usingEms = usingEms, transcript = this.transcript, ticket = null, resuming = true, certVerified = certVerified, sigVerified = sigVerified))
                }
            }
        }
        cx.common.handshakeKind = HandshakeKind.Full
        return Result.Ok(ExpectCertificate(config = config, resumingSession = null, sessionId = serverHello.sessionId, serverName = serverName, randoms = this.randoms, usingEms = usingEms, transcript = this.transcript, suite = suite, maySendCertStatus = maySendCertStatus, mustIssueNewTicket = mustIssueNewTicket))
    }

    public companion object
}

public open class ExpectCertificate(
    public var config: ClientConfig,
    public var resumingSession: Tls12ClientSessionValue?,
    public var sessionId: SessionId,
    public var serverName: ServerName,
    public var randoms: ConnectionRandoms,
    public var usingEms: Boolean,
    public var transcript: HandshakeHash,
    public var suite: Tls12CipherSuite,
    public var maySendCertStatus: Boolean,
    public var mustIssueNewTicket: Boolean,
) : State<ClientConnectionData> {
    public override fun handle(cx: ClientContext, m: Message): NextStateOrError {
        this.transcript.addMessage(m)
        val serverCertChain =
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
        return if (this.maySendCertStatus) {
            Result.Ok(ExpectCertificateStatusOrServerKx(config = this.config, resumingSession = this.resumingSession, sessionId = this.sessionId, serverName = this.serverName, randoms = this.randoms, usingEms = this.usingEms, transcript = this.transcript, suite = this.suite, serverCertChain = serverCertChain, mustIssueNewTicket = this.mustIssueNewTicket))
        } else {
            val serverCert = ServerCertDetails.new(serverCertChain, mutableListOf())
            Result.Ok(ExpectServerKx(config = this.config, resumingSession = this.resumingSession, sessionId = this.sessionId, serverName = this.serverName, randoms = this.randoms, usingEms = this.usingEms, transcript = this.transcript, suite = this.suite, serverCert = serverCert, mustIssueNewTicket = this.mustIssueNewTicket))
        }
    }

    public override fun intoOwned(): NextState = this

    public companion object
}

public open class ExpectCertificateStatusOrServerKx(
    public var config: ClientConfig,
    public var resumingSession: Tls12ClientSessionValue?,
    public var sessionId: SessionId,
    public var serverName: ServerName,
    public var randoms: ConnectionRandoms,
    public var usingEms: Boolean,
    public var transcript: HandshakeHash,
    public var suite: Tls12CipherSuite,
    public var serverCertChain: CertificateChain,
    public var mustIssueNewTicket: Boolean,
) : State<ClientConnectionData> {
    public override fun handle(cx: ClientContext, m: Message): NextStateOrError =
        run {
            val matchVal = m.payload
            when {
                matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.ServerKeyExchange -> ExpectServerKx(config = this.config, resumingSession = this.resumingSession, sessionId = this.sessionId, serverName = this.serverName, randoms = this.randoms, usingEms = this.usingEms, transcript = this.transcript, suite = this.suite, serverCert = ServerCertDetails.new(this.serverCertChain, mutableListOf()), mustIssueNewTicket = this.mustIssueNewTicket).handle(cx, m)
                matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.CertificateStatus -> ExpectCertificateStatus(config = this.config, resumingSession = this.resumingSession, sessionId = this.sessionId, serverName = this.serverName, randoms = this.randoms, usingEms = this.usingEms, transcript = this.transcript, suite = this.suite, serverCertChain = this.serverCertChain, mustIssueNewTicket = this.mustIssueNewTicket).handle(cx, m)
                else -> {
                    val payload = matchVal
                    Result.Err(inappropriateHandshakeMessage(payload, listOf(ContentType.Handshake), listOf(HandshakeType.ServerKeyExchange, HandshakeType.CertificateStatus)))
                }
            }
        }

    public override fun intoOwned(): NextState = ExpectCertificateStatusOrServerKx(config = this.config, resumingSession = this.resumingSession, sessionId = this.sessionId, serverName = this.serverName, randoms = this.randoms, usingEms = this.usingEms, transcript = this.transcript, suite = this.suite, serverCertChain = this.serverCertChain.intoOwned(), mustIssueNewTicket = this.mustIssueNewTicket)

    public companion object
}

public open class ExpectCertificateStatus(
    public var config: ClientConfig,
    public var resumingSession: Tls12ClientSessionValue?,
    public var sessionId: SessionId,
    public var serverName: ServerName,
    public var randoms: ConnectionRandoms,
    public var usingEms: Boolean,
    public var transcript: HandshakeHash,
    public var suite: Tls12CipherSuite,
    public var serverCertChain: CertificateChain,
    public var mustIssueNewTicket: Boolean,
) : State<ClientConnectionData> {
    public override fun handle(cx: ClientContext, m: Message): NextStateOrError {
        this.transcript.addMessage(m)
        val serverCertOcspResponse =
            when (val tryResult = run {
                val matchVal = m.payload
                when {
                    matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.CertificateStatus -> {
                        val (hm) = (matchVal.parsed as HandshakeMessagePayload).value as HandshakePayload.CertificateStatus
                        Result.Ok(hm)
                    }
                    else -> {
                        val payload = matchVal
                        Result.Err(inappropriateHandshakeMessage(payload, listOf(ContentType.Handshake), listOf(HandshakeType.CertificateStatus)))
                    }
                }
            }) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }.intoInner()
        val serverCert = ServerCertDetails.new(this.serverCertChain, serverCertOcspResponse)
        return Result.Ok(ExpectServerKx(config = this.config, resumingSession = this.resumingSession, sessionId = this.sessionId, serverName = this.serverName, randoms = this.randoms, usingEms = this.usingEms, transcript = this.transcript, suite = this.suite, serverCert = serverCert, mustIssueNewTicket = this.mustIssueNewTicket))
    }

    public override fun intoOwned(): NextState = ExpectCertificateStatus(config = this.config, resumingSession = this.resumingSession, sessionId = this.sessionId, serverName = this.serverName, randoms = this.randoms, usingEms = this.usingEms, transcript = this.transcript, suite = this.suite, serverCertChain = this.serverCertChain.intoOwned(), mustIssueNewTicket = this.mustIssueNewTicket)

    public companion object
}

public open class ExpectServerKx(
    public var config: ClientConfig,
    public var resumingSession: Tls12ClientSessionValue?,
    public var sessionId: SessionId,
    public var serverName: ServerName,
    public var randoms: ConnectionRandoms,
    public var usingEms: Boolean,
    public var transcript: HandshakeHash,
    public var suite: Tls12CipherSuite,
    public var serverCert: ServerCertDetails,
    public var mustIssueNewTicket: Boolean,
) : State<ClientConnectionData> {
    public override fun handle(cx: ClientContext, m: Message): NextStateOrError {
        val opaqueKx =
            when (val tryResult = run {
                val matchVal = m.payload
                when {
                    matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.ServerKeyExchange -> {
                        val (hm) = (matchVal.parsed as HandshakeMessagePayload).value as HandshakePayload.ServerKeyExchange
                        Result.Ok(hm)
                    }
                    else -> {
                        val payload = matchVal
                        Result.Err(inappropriateHandshakeMessage(payload, listOf(ContentType.Handshake), listOf(HandshakeType.ServerKeyExchange)))
                    }
                }
            }) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        this.transcript.addMessage(m)
        val kx =
            when (val tryResult = opaqueKx.unwrapGivenKxa(this.suite.kx).okOrElse({
                cx.common.sendFatalAlert(AlertDescription.DecodeError, InvalidMessage.MissingKeyExchange)
            })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        // Save the signature and signed parameters for later verification.
        val kxParams = mutableListOf()
        kx.params.encode(kxParams)
        val serverKx = ServerKxDetails.new(kxParams, kx.dss)
        when (val matchVal1 = kx.params) {
            is ServerKeyExchangeParams.Ecdh -> {
                val (ecdhe) = matchVal1
            }
            is ServerKeyExchangeParams.Dh -> {
                val (dhe) = matchVal1
            }
        }
        return Result.Ok(ExpectServerDoneOrCertReq(config = this.config, resumingSession = this.resumingSession, sessionId = this.sessionId, serverName = this.serverName, randoms = this.randoms, usingEms = this.usingEms, transcript = this.transcript, suite = this.suite, serverCert = this.serverCert, serverKx = serverKx, mustIssueNewTicket = this.mustIssueNewTicket))
    }

    public override fun intoOwned(): NextState = ExpectServerKx(config = this.config, resumingSession = this.resumingSession, sessionId = this.sessionId, serverName = this.serverName, randoms = this.randoms, usingEms = this.usingEms, transcript = this.transcript, suite = this.suite, serverCert = this.serverCert.intoOwned(), mustIssueNewTicket = this.mustIssueNewTicket)

    public companion object
}

public fun emitCertificate(transcript: HandshakeHash, certChain: CertificateChain, common: CommonState) {
    val cert = Message(version = ProtocolVersion.Tlsv12, payload = MessagePayload.handshake(HandshakeMessagePayload(HandshakePayload.Certificate(certChain))))
    transcript.addMessage(cert)
    common.sendMsg(cert, false)
}

public fun emitClientKx(transcript: HandshakeHash, kxa: KeyExchangeAlgorithm, common: CommonState, pubKey: List<UByte>) {
    val buf = mutableListOf()
    when (kxa) {
        KeyExchangeAlgorithm.Ecdhe -> ClientKeyExchangeParams.Ecdh(ClientEcdhParams(public = PayloadU8.new(pubKey.toMutableList())))
        KeyExchangeAlgorithm.Dhe -> ClientKeyExchangeParams.Dh(ClientDhParams(public = PayloadU16.new(pubKey.toMutableList())))
    }.encode(buf)
    val pubkey = Payload.new(buf)
    val ckx = Message(version = ProtocolVersion.Tlsv12, payload = MessagePayload.handshake(HandshakeMessagePayload(HandshakePayload.ClientKeyExchange(pubkey))))
    transcript.addMessage(ckx)
    common.sendMsg(ckx, false)
}

public fun emitCertverify(transcript: HandshakeHash, signer: Signer, common: CommonState): Result<Unit, Error> {
    val message = when (val tryResult = transcript.takeHandshakeBuf().okOrElse({ Error.General("Expected transcript".toOwned()) })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
    val scheme = signer.scheme()
    val sig = when (val tryResult = signer.sign(message)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
    val body = DigitallySignedStruct.new(scheme, sig)
    val m = Message(version = ProtocolVersion.Tlsv12, payload = MessagePayload.handshake(HandshakeMessagePayload(HandshakePayload.CertificateVerify(body))))
    transcript.addMessage(m)
    common.sendMsg(m, false)
    return Result.Ok<Unit, Error>(Unit)
}

public fun emitCcs(common: CommonState) {
    val ccs = Message(version = ProtocolVersion.Tlsv12, payload = MessagePayload.ChangeCipherSpec(ChangeCipherSpecPayload()))
    common.sendMsg(ccs, false)
}

public fun emitFinished(secrets: ConnectionSecrets, transcript: HandshakeHash, common: CommonState) {
    val vh = transcript.currentHash()
    val verifyData = secrets.clientVerifyData(vh)
    val verifyDataPayload = Payload.new(verifyData)
    val f = Message(version = ProtocolVersion.Tlsv12, payload = MessagePayload.handshake(HandshakeMessagePayload(HandshakePayload.Finished(verifyDataPayload))))
    transcript.addMessage(f)
    common.sendMsg(f, true)
}

public open class ServerKxDetails(
    public var kxParams: List<UByte>,
    public var kxSig: DigitallySignedStruct,
) {
    public companion object {
        public fun new(params: List<UByte>, sig: DigitallySignedStruct): ServerKxDetails = ServerKxDetails(kxParams = params, kxSig = sig)
    }
}

// --- Either a CertificateRequest, or a ServerHelloDone. ---
// Existence of the CertificateRequest tells us the server is asking for
// client auth.  Otherwise we go straight to ServerHelloDone.
public open class ExpectServerDoneOrCertReq(
    public var config: ClientConfig,
    public var resumingSession: Tls12ClientSessionValue?,
    public var sessionId: SessionId,
    public var serverName: ServerName,
    public var randoms: ConnectionRandoms,
    public var usingEms: Boolean,
    public var transcript: HandshakeHash,
    public var suite: Tls12CipherSuite,
    public var serverCert: ServerCertDetails,
    public var serverKx: ServerKxDetails,
    public var mustIssueNewTicket: Boolean,
) : State<ClientConnectionData> {
    public override fun handle(cx: ClientContext, m: Message): NextStateOrError =
        if (run {
            val matchVal = m.payload
            when {
                matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.CertificateRequest -> true
                else -> false
            }
        }) {
            ExpectCertificateRequest(config = this.config, resumingSession = this.resumingSession, sessionId = this.sessionId, serverName = this.serverName, randoms = this.randoms, usingEms = this.usingEms, transcript = this.transcript, suite = this.suite, serverCert = this.serverCert, serverKx = this.serverKx, mustIssueNewTicket = this.mustIssueNewTicket).handle(cx, m)
        } else {
            this.transcript.abandonClientAuth()
            ExpectServerDone(config = this.config, resumingSession = this.resumingSession, sessionId = this.sessionId, serverName = this.serverName, randoms = this.randoms, usingEms = this.usingEms, transcript = this.transcript, suite = this.suite, serverCert = this.serverCert, serverKx = this.serverKx, clientAuth = null, mustIssueNewTicket = this.mustIssueNewTicket).handle(cx, m)
        }

    public override fun intoOwned(): NextState = ExpectServerDoneOrCertReq(config = this.config, resumingSession = this.resumingSession, sessionId = this.sessionId, serverName = this.serverName, randoms = this.randoms, usingEms = this.usingEms, transcript = this.transcript, suite = this.suite, serverCert = this.serverCert.intoOwned(), serverKx = this.serverKx, mustIssueNewTicket = this.mustIssueNewTicket)

    public companion object
}

public open class ExpectCertificateRequest(
    public var config: ClientConfig,
    public var resumingSession: Tls12ClientSessionValue?,
    public var sessionId: SessionId,
    public var serverName: ServerName,
    public var randoms: ConnectionRandoms,
    public var usingEms: Boolean,
    public var transcript: HandshakeHash,
    public var suite: Tls12CipherSuite,
    public var serverCert: ServerCertDetails,
    public var serverKx: ServerKxDetails,
    public var mustIssueNewTicket: Boolean,
) : State<ClientConnectionData> {
    public override fun handle(cx: ClientContext, m: Message): NextStateOrError {
        // The RFC jovially describes the design here as somewhat complicated'
        // and somewhat underspecified'.  So thanks for that.
        //
        // We ignore certreq.certtypes as a result, since the information it contains
        // is entirely duplicated in certreq.sigschemes.
        val NO_CONTEXT: List<UByte>? = null
        val certreq =
            when (val tryResult = run {
                val matchVal = m.payload
                when {
                    matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.CertificateRequest -> {
                        val (hm) = (matchVal.parsed as HandshakeMessagePayload).value as HandshakePayload.CertificateRequest
                        Result.Ok(hm)
                    }
                    else -> {
                        val payload = matchVal
                        Result.Err(inappropriateHandshakeMessage(payload, listOf(ContentType.Handshake), listOf(HandshakeType.CertificateRequest)))
                    }
                }
            }) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        this.transcript.addMessage(m)
        // TLS 1.2 doesn't use a context.
        val noCompression = null
        // or compression
        val clientAuth = ClientAuthDetails.resolve(this.config.clientAuthCertResolver.asRef(), certreq.canames, certreq.sigschemes, NO_CONTEXT, noCompression)
        return Result.Ok(ExpectServerDone(config = this.config, resumingSession = this.resumingSession, sessionId = this.sessionId, serverName = this.serverName, randoms = this.randoms, usingEms = this.usingEms, transcript = this.transcript, suite = this.suite, serverCert = this.serverCert, serverKx = this.serverKx, clientAuth = clientAuth, mustIssueNewTicket = this.mustIssueNewTicket))
    }

    public override fun intoOwned(): NextState = ExpectCertificateRequest(config = this.config, resumingSession = this.resumingSession, sessionId = this.sessionId, serverName = this.serverName, randoms = this.randoms, usingEms = this.usingEms, transcript = this.transcript, suite = this.suite, serverCert = this.serverCert.intoOwned(), serverKx = this.serverKx, mustIssueNewTicket = this.mustIssueNewTicket)

    public companion object
}

public open class ExpectServerDone(
    public var config: ClientConfig,
    public var resumingSession: Tls12ClientSessionValue?,
    public var sessionId: SessionId,
    public var serverName: ServerName,
    public var randoms: ConnectionRandoms,
    public var usingEms: Boolean,
    public var transcript: HandshakeHash,
    public var suite: Tls12CipherSuite,
    public var serverCert: ServerCertDetails,
    public var serverKx: ServerKxDetails,
    public var clientAuth: ClientAuthDetails?,
    public var mustIssueNewTicket: Boolean,
) : State<ClientConnectionData> {
    public override fun handle(cx: ClientContext, m: Message): NextStateOrError {
        run {
            val matchVal = m.payload
            when {
                matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value == HandshakePayload.ServerHelloDone -> {}
                else -> {
                    val payload = matchVal
                    return Result.Err(inappropriateHandshakeMessage(payload, listOf(ContentType.Handshake), listOf(HandshakeType.ServerHelloDone)))
                }
            }
        }
        val st = this
        st.transcript.addMessage(m)
        when (val tryResult = cx.common.checkAlignedHandshake()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        val suite = st.suite
        // 1. Verify the cert chain.
        // 2. Verify that the top certificate signed their kx.
        // 3. If doing client auth, send our Certificate.
        // 4. Complete the key exchange:
        // a) generate our kx pair
        // b) emit a ClientKeyExchange containing it
        // c) if doing client auth, emit a CertificateVerify
        // d) derive the shared keys
        // e) emit a CCS
        // f) use the derived keys to start encryption
        // 5. emit a Finished, our first encrypted message under the new keys.
        // 1.
        val (endEntity, intermediates) = when (val tryResult = st.serverCert.certChain.splitFirst().okOr(Error.NoCertificatesPresented)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        val now = when (val tryResult = st.config.currentTime()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        val certVerified =
            when (val tryResult = st.config.verifier.verifyServerCert(endEntity, intermediates, st.serverName, st.serverCert.ocspResponse, now).mapErr({ err ->
                cx.common.sendCertVerifyErrorAlert(err)
            })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        // 2.
        // Build up the contents of the signed message.
        // It's ClientHello.random || ServerHello.random || ServerKeyExchange.params
        val sigVerified = run {
            val message = mutableListOf()
            message.addAll(st.randoms.client)
            message.addAll(st.randoms.server)
            message.addAll(st.serverKx.kxParams)
            // Check the signature is compatible with the ciphersuite.
            val sig = st.serverKx.kxSig
            if (!SupportedCipherSuite.from(suite).usableForSignatureAlgorithm(sig.scheme.algorithm())) {
                warn("peer signed kx with wrong algorithm (got {:?} expect {:?})", sig.scheme.algorithm(), suite.sign)
                return Result.Err(PeerMisbehaved.SignedKxWithWrongAlgorithm.into())
            }
            when (val tryResult = st.config.verifier.verifyTls12Signature(message, endEntity, sig).mapErr({ err ->
                cx.common.sendCertVerifyErrorAlert(err)
            })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        }
        cx.common.peerCertificates = st.serverCert.certChain.intoOwned()
        // 3.
        when (val matchVal1 = st.clientAuth) {
            null -> {}
            else -> {
                val clientAuth = matchVal1
                val certs =
                    when (clientAuth) {
                        is ClientAuthDetails.Empty -> CertificateChain.default()
                        is ClientAuthDetails.Verify -> {
                            val certkey = clientAuth.certkey
                            CertificateChain(certkey.cert.clone())
                        }
                    }
                emitCertificate(st.transcript, certs, cx.common)
            }
        }
        // 4a.
        val kxParams = when (val tryResult = decodeKxParams<ServerKeyExchangeParams>(st.suite.kx, cx.common, st.serverKx.kxParams)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        val maybeSkxg =
            when (kxParams) {
                is ServerKeyExchangeParams.Ecdh -> {
                    val (ecdh) = kxParams
                    st.config.findKxGroup(ecdh.curveParams.namedGroup, ProtocolVersion.Tlsv12)
                }
                is ServerKeyExchangeParams.Dh -> {
                    val (dh) = kxParams
                    val ffdheGroup = dh.asFfdheGroup()
                    st.config.provider.kxGroups.iter().indexOf({ kxg -> kxg.ffdheGroup() == ffdheGroup }).takeIf { it >= 0 }
                }
            }
        val skxg = maybeSkxg ?: return Result.Err(cx.common.sendFatalAlert(AlertDescription.IllegalParameter, PeerMisbehaved.SelectedUnofferedKxGroup))
        cx.common.kxState = KxState.Start(skxg)
        val kx = when (val tryResult = skxg.start()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        // 4b.
        var transcript = st.transcript
        emitClientKx(transcript, st.suite.kx, cx.common, kx.pubKey())
        // Note: EMS handshake hash only runs up to ClientKeyExchange.
        val emsSeed = st.usingEms.then({ transcript.currentHash() })
        // 4c.
        when (val matchVal2 = st.clientAuth) {
            is Some<*> -> {
                val signer = (matchVal2 as ClientAuthDetails.Verify).signer
                when (val tryResult = emitCertverify(transcript, signer.asRef(), cx.common)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
            }
            else -> {}
        }
        // 4d. Derive secrets.
        // An alert at this point will be sent in plaintext.  That must happen
        // prior to the CCS, or else the peer will try to decrypt it.
        val secrets =
            when (val tryResult = ConnectionSecrets.fromKeyExchange(kx, kxParams.pubKey(), emsSeed, st.randoms, suite).mapErr({ err ->
                cx.common.sendFatalAlert(AlertDescription.IllegalParameter, err)
            })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        cx.common.kxState.complete()
        // 4e. CCS. We are definitely going to switch on encryption.
        emitCcs(cx.common)
        // 4f. Now commit secrets.
        st.config.keyLog.log("CLIENT_RANDOM", secrets.randoms.client, secrets.masterSecret)
        cx.common.startEncryptionTls12(secrets, Side.Client)
        cx.common.recordLayer.startEncrypting()
        // 5.
        emitFinished(secrets, transcript, cx.common)
        return if (st.mustIssueNewTicket) {
            Result.Ok(ExpectNewTicket(config = st.config, secrets = secrets, resumingSession = st.resumingSession, sessionId = st.sessionId, serverName = st.serverName, usingEms = st.usingEms, transcript = transcript, resuming = false, certVerified = certVerified, sigVerified = sigVerified))
        } else {
            Result.Ok(ExpectCcs(config = st.config, secrets = secrets, resumingSession = st.resumingSession, sessionId = st.sessionId, serverName = st.serverName, usingEms = st.usingEms, transcript = transcript, ticket = null, resuming = false, certVerified = certVerified, sigVerified = sigVerified))
        }
    }

    public override fun intoOwned(): NextState = ExpectServerDone(config = this.config, resumingSession = this.resumingSession, sessionId = this.sessionId, serverName = this.serverName, randoms = this.randoms, usingEms = this.usingEms, transcript = this.transcript, suite = this.suite, serverCert = this.serverCert.intoOwned(), serverKx = this.serverKx, clientAuth = this.clientAuth, mustIssueNewTicket = this.mustIssueNewTicket)

    public companion object
}

public open class ExpectNewTicket(
    public var config: ClientConfig,
    public var secrets: ConnectionSecrets,
    public var resumingSession: Tls12ClientSessionValue?,
    public var sessionId: SessionId,
    public var serverName: ServerName,
    public var usingEms: Boolean,
    public var transcript: HandshakeHash,
    public var resuming: Boolean,
    public var certVerified: ServerCertVerified,
    public var sigVerified: HandshakeSignatureValid,
) : State<ClientConnectionData> {
    public override fun handle(cx: ClientContext, m: Message): NextStateOrError {
        this.transcript.addMessage(m)
        val nst =
            when (val tryResult = run {
                val matchVal = m.payload
                when {
                    matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.NewSessionTicket -> {
                        val (hm) = (matchVal.parsed as HandshakeMessagePayload).value as HandshakePayload.NewSessionTicket
                        Result.Ok(hm)
                    }
                    else -> {
                        val payload = matchVal
                        Result.Err(inappropriateHandshakeMessage(payload, listOf(ContentType.Handshake), listOf(HandshakeType.NewSessionTicket)))
                    }
                }
            }) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        return Result.Ok(ExpectCcs(config = this.config, secrets = this.secrets, resumingSession = this.resumingSession, sessionId = this.sessionId, serverName = this.serverName, usingEms = this.usingEms, transcript = this.transcript, ticket = nst, resuming = this.resuming, certVerified = this.certVerified, sigVerified = this.sigVerified))
    }

    public override fun intoOwned(): NextState = this

    public companion object
}

// -- Waiting for their CCS --
public open class ExpectCcs(
    public var config: ClientConfig,
    public var secrets: ConnectionSecrets,
    public var resumingSession: Tls12ClientSessionValue?,
    public var sessionId: SessionId,
    public var serverName: ServerName,
    public var usingEms: Boolean,
    public var transcript: HandshakeHash,
    public var ticket: NewSessionTicketPayload?,
    public var resuming: Boolean,
    public var certVerified: ServerCertVerified,
    public var sigVerified: HandshakeSignatureValid,
) : State<ClientConnectionData> {
    public override fun handle(cx: ClientContext, m: Message): NextStateOrError {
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
        // Note: msgs layer validates trivial contents of CCS.
        cx.common.recordLayer.startDecrypting()
        return Result.Ok(ExpectFinished(config = this.config, secrets = this.secrets, resumingSession = this.resumingSession, sessionId = this.sessionId, serverName = this.serverName, usingEms = this.usingEms, transcript = this.transcript, ticket = this.ticket, resuming = this.resuming, certVerified = this.certVerified, sigVerified = this.sigVerified))
    }

    public override fun intoOwned(): NextState = this

    public companion object
}

public open class ExpectFinished(
    public var config: ClientConfig,
    public var resumingSession: Tls12ClientSessionValue?,
    public var sessionId: SessionId,
    public var serverName: ServerName,
    public var usingEms: Boolean,
    public var transcript: HandshakeHash,
    public var ticket: NewSessionTicketPayload?,
    public var secrets: ConnectionSecrets,
    public var resuming: Boolean,
    public var certVerified: ServerCertVerified,
    public var sigVerified: HandshakeSignatureValid,
) : State<ClientConnectionData> {
    // -- Waiting for their finished --
    public open fun saveSession(cx: ClientContext) {
        // Save a ticket.  If we got a new ticket, save that.  Otherwise, save the
        // original ticket again.
        var (ticket, lifetime) =
            when (val matchVal = this.ticket.also { this.ticket = null }) {
                null -> Pair(PayloadU16.empty(), 0)
                else -> {
                    val nst = matchVal
                    Pair(nst.ticket, nst.lifetimeHint)
                }
            }
        if (ticket.first.isEmpty()) {
            when (val matchVal1 = this.resumingSession) {
                null -> {}
                else -> {
                    val resumingSession = matchVal1
                    ticket = resumingSession.ticket()
                }
            }
        }
        if (this.sessionId.isEmpty() && ticket.first.isEmpty()) {
            return
        }
        val now = when (val tryResult = this.config.currentTime()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> run {
            return
        } }
        val sessionValue = Tls12ClientSessionValue.new(this.secrets.suite(), this.sessionId, ticket, this.secrets.masterSecret(), cx.common.peerCertificates.clone().unwrapOrDefault(), this.config.verifier, this.config.clientAuthCertResolver, now, lifetime, this.usingEms)
        this.config.resumption.store.setTls12Session(this.serverName.clone(), sessionValue)
    }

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
        when (val tryResult = cx.common.checkAlignedHandshake()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        // Work out what verifyData we expect.
        val vh = st.transcript.currentHash()
        val expectVerifyData = st.secrets.serverVerifyData(vh)
        // Constant-time verification of this is relatively unimportant: they only
        // get one chance.  But it can't hurt.
        val finVerified =
            when (ConstantTimeEq.ctEq(expectVerifyData, finished.bytes()).into()) {
                true -> FinishedMessageVerified.assertion()
                false -> {
                    return Result.Err(cx.common.sendFatalAlert(AlertDescription.DecryptError, Error.DecryptError))
                }
            }
        // Hash this message too.
        st.transcript.addMessage(m)
        st.saveSession(cx)
        if (st.resuming) {
            emitCcs(cx.common)
            cx.common.recordLayer.startEncrypting()
            emitFinished(st.secrets, st.transcript, cx.common)
        }
        cx.common.startTraffic(cx.sendablePlaintext)
        return Result.Ok(ExpectTraffic(secrets = st.secrets, certVerified = st.certVerified, sigVerified = st.sigVerified, finVerified = finVerified))
    }

    // we could not decrypt the encrypted handshake message with session resumption
    // this might mean that the ticket was invalid for some reason, so we remove it
    // from the store to restart a session from scratch
    public override fun handleDecryptError() {
        if (this.resuming) {
            this.config.resumption.store.removeTls12Session(this.serverName)
        }
    }

    public override fun intoOwned(): NextState = this

    public companion object
}

// -- Traffic transit state --
public open class ExpectTraffic(
    public var secrets: ConnectionSecrets,
    public var certVerified: ServerCertVerified,
    public var sigVerified: HandshakeSignatureValid,
    public var finVerified: FinishedMessageVerified,
) : State<ClientConnectionData>, KernelState {
    public override fun handle(cx: ClientContext, m: Message): NextStateOrError {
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

    public override fun extractSecrets(): Result<PartiallyExtractedSecrets, Error> = this.secrets.extractSecrets(Side.Client)

    public override fun intoExternalState(): Result<KernelState, Error> = Result.Ok<KernelState, Error>(this)

    public override fun intoOwned(): NextState = this

    public override fun updateSecrets(arg0: Direction): Result<ConnectionTrafficSecrets, Error> = Result.Err<ConnectionTrafficSecrets, Error>(Error.General("TLS 1.2 connections do not support traffic secret updates".into()))

    public override fun handleNewSessionTicket(cx: KernelContext, message: NewSessionTicketPayloadTls13): Result<Unit, Error> = Result.Err<Unit, Error>(Error.General("TLS 1.2 session tickets may not be sent once the handshake has completed".into()))

    public companion object
}
