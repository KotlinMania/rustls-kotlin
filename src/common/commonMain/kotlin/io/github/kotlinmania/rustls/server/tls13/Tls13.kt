// port-lint: source server/tls13.rs
package io.github.kotlinmania.rustls.server.tls13

import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.slice.splitFirst
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustls.check.inappropriateHandshakeMessage
import io.github.kotlinmania.rustls.check.inappropriateMessage
import io.github.kotlinmania.rustls.commonstate.CommonState
import io.github.kotlinmania.rustls.commonstate.HandshakeFlightTls13
import io.github.kotlinmania.rustls.commonstate.HandshakeKind
import io.github.kotlinmania.rustls.commonstate.Protocol
import io.github.kotlinmania.rustls.commonstate.Side
import io.github.kotlinmania.rustls.commonstate.State
import io.github.kotlinmania.rustls.compress.CertCompressor
import io.github.kotlinmania.rustls.compress.DecompressionFailed
import io.github.kotlinmania.rustls.conn.ConnectionRandoms
import io.github.kotlinmania.rustls.conn.kernel.Direction
import io.github.kotlinmania.rustls.conn.kernel.KernelContext
import io.github.kotlinmania.rustls.conn.kernel.KernelState
import io.github.kotlinmania.rustls.crypto.SupportedKxGroup
import io.github.kotlinmania.rustls.crypto.hmac.SigningKey
import io.github.kotlinmania.rustls.crypto.hmac.sign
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
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.base.PayloadU8
import io.github.kotlinmania.rustls.msgs.ccs.ChangeCipherSpecPayload
import io.github.kotlinmania.rustls.msgs.codec.Reader
import io.github.kotlinmania.rustls.msgs.enums.Compression
import io.github.kotlinmania.rustls.msgs.enums.KeyUpdateRequest
import io.github.kotlinmania.rustls.msgs.enums.NamedGroup
import io.github.kotlinmania.rustls.msgs.handshake.CERTIFICATE_MAX_SIZE_LIMIT
import io.github.kotlinmania.rustls.msgs.handshake.CertificateChain
import io.github.kotlinmania.rustls.msgs.handshake.CertificatePayloadTls13
import io.github.kotlinmania.rustls.msgs.handshake.CertificateRequestExtensions
import io.github.kotlinmania.rustls.msgs.handshake.CertificateRequestPayloadTls13
import io.github.kotlinmania.rustls.msgs.handshake.ClientHelloPayload
import io.github.kotlinmania.rustls.msgs.handshake.HandshakeMessagePayload
import io.github.kotlinmania.rustls.msgs.handshake.HandshakePayload
import io.github.kotlinmania.rustls.msgs.handshake.HelloRetryRequest
import io.github.kotlinmania.rustls.msgs.handshake.HelloRetryRequestExtensions
import io.github.kotlinmania.rustls.msgs.handshake.KeyShareEntry
import io.github.kotlinmania.rustls.msgs.handshake.NewSessionTicketPayloadTls13
import io.github.kotlinmania.rustls.msgs.handshake.Random
import io.github.kotlinmania.rustls.msgs.handshake.ServerExtensionsInput
import io.github.kotlinmania.rustls.msgs.handshake.ServerHelloPayload
import io.github.kotlinmania.rustls.msgs.handshake.SessionId
import io.github.kotlinmania.rustls.msgs.message.Message
import io.github.kotlinmania.rustls.msgs.message.MessagePayload
import io.github.kotlinmania.rustls.msgs.persist.ServerSessionValue
import io.github.kotlinmania.rustls.server.common.ActiveCertifiedKey
import io.github.kotlinmania.rustls.server.hs.ExpectClientHello
import io.github.kotlinmania.rustls.server.hs.ExtensionProcessing
import io.github.kotlinmania.rustls.server.hs.HandshakeHashOrBuffer
import io.github.kotlinmania.rustls.server.hs.NextState
import io.github.kotlinmania.rustls.server.hs.NextStateOrError
import io.github.kotlinmania.rustls.server.hs.ServerContext
import io.github.kotlinmania.rustls.server.hs.canResume
import io.github.kotlinmania.rustls.server.serverconn.ServerConfig
import io.github.kotlinmania.rustls.server.serverconn.ServerConnectionData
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
import io.github.kotlinmania.rustls.tls13.keyschedule.KeyScheduleTrafficWithClientFinishedPending
import io.github.kotlinmania.rustls.verify.DigitallySignedStruct
import io.github.kotlinmania.rustls.verify.FinishedMessageVerified

public sealed class EarlyDataDecision {
    public data object Disabled : EarlyDataDecision()
    public data object RequestedButRejected : EarlyDataDecision()
    public data object Accepted : EarlyDataDecision()

    public fun rustEquals(other: EarlyDataDecision): Boolean = this == other

    private fun kmDiscriminant(): Int =
        when (this) {
        Disabled -> 0
        RequestedButRejected -> 1
        Accepted -> 2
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

public open class CompleteClientHelloHandling(
    public var config: ServerConfig,
    public var transcript: HandshakeHash,
    public var suite: Tls13CipherSuite,
    public var randoms: ConnectionRandoms,
    public var doneRetry: Boolean,
    public var sendTickets: Int,
    public var extraExts: ServerExtensionsInput,
) {
    public open fun checkBinder(suite: Tls13CipherSuite, clientHello: Message, psk: List<UByte>, binder: List<UByte>): Boolean {
        val binderPlaintext =
            when (val matchVal = clientHello.payload) {
                is MessagePayload.Handshake -> {
                    val parsed = matchVal.parsed
                    val encoded = matchVal.encoded
                    encoded.bytes()[0 until encoded.bytes().len() - parsed.totalBinderLength()]
                }
                else -> error("unreachable")
            }
        val handshakeHash = this.transcript.hashGiven(binderPlaintext)
        val keySchedule = KeyScheduleEarly.new(suite, psk)
        val realBinder = keySchedule.resumptionPskBinderKeyAndSignVerifyData(handshakeHash)
        return ConstantTimeEq.ctEq(realBinder.asRef(), binder).into()
    }

    public open fun attemptTls13TicketDecryption(ticket: List<UByte>): ServerSessionValue? =
        if (this.config.ticketer.enabled()) {
            this.config.ticketer.decrypt(ticket).andThen({ plain -> ServerSessionValue.readBytes(plain).ok() })
        } else {
            this.config.sessionStorage.take(ticket)?.let({ plain -> ServerSessionValue.readBytes(plain).ok() })
        }

    public open fun handleClientHello(cx: ServerContext, serverKey: ActiveCertifiedKey, chm: Message, clientHello: ClientHelloPayload, selectedKxg: SupportedKxGroup, sigschemesExt: List<SignatureScheme>): NextStateOrError {
        if (clientHello.compressionMethods.len() != 1) {
            return Result.Err(cx.common.sendFatalAlert(AlertDescription.IllegalParameter, PeerMisbehaved.OfferedIncorrectCompressions))
        }
        sigschemesExt.retain(SignatureScheme::supportedInTls13)
        val sharesExt =
            when (val tryResult = clientHello.keyShares.asRef().okOrElse({
                cx.common.sendFatalAlert(AlertDescription.HandshakeFailure, PeerIncompatible.KeyShareExtensionRequired)
            })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        if (clientHello.hasKeyshareExtensionWithDuplicates()) {
            return Result.Err(cx.common.sendFatalAlert(AlertDescription.IllegalParameter, PeerMisbehaved.OfferedDuplicateKeyShares))
        }
        if (clientHello.hasCertificateCompressionExtensionWithDuplicates()) {
            return Result.Err(cx.common.sendFatalAlert(AlertDescription.IllegalParameter, PeerMisbehaved.OfferedDuplicateCertificateCompressions))
        }
        val certCompressor = clientHello.certificateCompressionAlgorithms.asRef().andThen({ offered -> this.config.certCompressors.iter().indexOf({ compressor -> offered.contains(compressor.algorithm()) }).takeIf { it >= 0 } })
        val earlyDataRequested = clientHello.earlyDataRequest != null
        // EarlyData extension is illegal in second ClientHello
        if (this.doneRetry && earlyDataRequested) {
            return Result.Err(cx.common.sendFatalAlert(AlertDescription.IllegalParameter, PeerMisbehaved.EarlyDataAttemptedInSecondClientHello))
        }
        // See if there is a KeyShare for the selected kx group.
        val chosenShareAndKxg =
            sharesExt.iter().findMap({ share ->
                (share.group == selectedKxg.name()).thenSome(Pair(share, selectedKxg))
            })
        val chosenShareAndKxg1 = chosenShareAndKxg ?: run {
            // We don't have a suitable key share.  Send a HelloRetryRequest
            // for the mutuallyPreferredGroup.
            this.transcript.addMessage(chm)
            if (this.doneRetry) {
                return Result.Err(cx.common.sendFatalAlert(AlertDescription.IllegalParameter, PeerMisbehaved.RefusedToFollowHelloRetryRequest))
            }
            emitHelloRetryRequest(this.transcript, this.suite, clientHello.sessionId, cx.common, selectedKxg.name())
            emitFakeCcs(cx.common)
            val skipEarlyData = maxEarlyDataSize(this.config.maxEarlyDataSize)
            val next = ExpectClientHello(config = this.config, transcript = HandshakeHashOrBuffer.Hash(this.transcript), sessionId = SessionId.empty(), usingEms = false, doneRetry = true, sendTickets = this.sendTickets, extraExts = this.extraExts)
            return if (earlyDataRequested) {
                Result.Ok(ExpectAndSkipRejectedEarlyData(skipDataLeft = skipEarlyData, next = next))
            } else {
                Result.Ok(next)
            }
        }
        var chosenPskIndex = null
        var resumedata = null
        when (val matchVal = clientHello.presharedKeyOffer) {
            null -> {}
            else -> {
                val pskOffer = matchVal
                // "A client MUST provide a "pskKeyExchangeModes" extension if it
                // offers a "preSharedKey" extension. If clients offer
                // "preSharedKey" without a "pskKeyExchangeModes" extension,
                // servers MUST abort the handshake." - RFC8446 4.2.9
                if (clientHello.presharedKeyModes == null) {
                    return Result.Err(cx.common.sendFatalAlert(AlertDescription.MissingExtension, PeerMisbehaved.MissingPskModesExtension))
                }
                if (pskOffer.binders.isEmpty()) {
                    return Result.Err(cx.common.sendFatalAlert(AlertDescription.DecodeError, PeerMisbehaved.MissingBinderInPskExtension))
                }
                if (pskOffer.binders.len() != pskOffer.identities.len()) {
                    return Result.Err(cx.common.sendFatalAlert(AlertDescription.IllegalParameter, PeerMisbehaved.PskExtensionWithMismatchedIdsAndBinders))
                }
                val now = when (val tryResult = this.config.currentTime()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
                for ((i, pskId) in pskOffer.identities.iter().mapIndexed { index, item -> Pair(index, item) }) {
                    val maybeResumeData =
                        this.attemptTls13TicketDecryption(pskId.identity.first)?.let({ resumedata1 ->
                            resumedata1.setFreshness(pskId.obfuscatedTicketAge, now)
                        }).filter({ resumedata1 ->
                            canResume(this.suite.into(), cx.data.sni, false, resumedata1)
                        })
                    val resume = maybeResumeData ?: continue
                    if (!this.checkBinder(this.suite, chm, resume.masterSecret.first, pskOffer.binders[i].asRef())) {
                        return Result.Err(cx.common.sendFatalAlert(AlertDescription.DecryptError, PeerMisbehaved.IncorrectBinder))
                    }
                    chosenPskIndex = i
                    resumedata = resume
                    break
                }
            }
        }
        if (!clientHello.presharedKeyModes.asRef().map({ offer -> offer.pskDhe }).unwrapOrDefault()) {
            this.sendTickets = 0
            chosenPskIndex = null
            resumedata = null
        } else {
            this.sendTickets = this.config.sendTls13Tickets
        }
        if (resumedata != null) {
            val resume1 = resumedata
            cx.data.receivedResumptionData = resume1.applicationData.first.clone()
            cx.common.peerCertificates = resume1.clientCertChain
        }
        val fullHandshake = resumedata == null
        this.transcript.addMessage(chm)
        val keySchedule = when (val tryResult = emitServerHello(this.transcript, this.randoms, this.suite, cx, clientHello.sessionId, chosenShareAndKxg1, chosenPskIndex, resumedata?.let({ x -> x.masterSecret.first }), this.config)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        if (!this.doneRetry) {
            emitFakeCcs(cx.common)
        }
        if (fullHandshake) {
            cx.common.handshakeKind.getOrInsert(HandshakeKind.Full)
        } else {
            cx.common.handshakeKind = HandshakeKind.Resumed
        }
        val ocspResponse = serverKey.getOcsp()
        val flight = HandshakeFlightTls13.new(this.transcript)
        val doingEarlyData = when (val tryResult = emitEncryptedExtensions(flight, this.suite, cx, ocspResponse, clientHello, resumedata, this.extraExts, this.config)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        val doingClientAuth =
            if (fullHandshake) {
                val clientAuth = when (val tryResult = emitCertificateReqTls13(flight, this.config)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
                if (certCompressor != null) {
                    val compressor = certCompressor
                    emitCompressedCertificateTls13(flight, this.config, serverKey.getCert(), ocspResponse, compressor)
                } else {
                    emitCertificateTls13(flight, serverKey.getCert(), ocspResponse)
                }
                when (val tryResult = emitCertificateVerifyTls13(flight, cx.common, serverKey.getKey(), sigschemesExt)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
                clientAuth
            } else {
                false
            }
        // If we're not doing early data, then the next messages we receive
        // are encrypted with the handshake keys.
        when (doingEarlyData) {
            EarlyDataDecision.Disabled -> {
                keySchedule.setHandshakeDecrypter(null, cx.common)
                cx.data.earlyData.reject()
            }
            EarlyDataDecision.RequestedButRejected -> {
                keySchedule.setHandshakeDecrypter(maxEarlyDataSize(this.config.maxEarlyDataSize), cx.common)
                cx.data.earlyData.reject()
            }
            EarlyDataDecision.Accepted -> {
                cx.data.earlyData.accept(this.config.maxEarlyDataSize.toInt())
            }
        }
        when (val tryResult = cx.common.checkAlignedHandshake()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        val keyScheduleTraffic = emitFinishedTls13(flight, this.randoms, cx, keySchedule, this.config)
        if (!doingClientAuth && this.config.sendHalfRttData) {
            // Application data can be sent immediately after Finished, in one
            // flight.  However, if client auth is enabled, we don't want to send
            // application data to an unauthenticated peer.
            cx.common.startOutgoingTraffic(cx.sendablePlaintext)
        }
        return if (doingClientAuth) {
            if (this.config.certDecompressors.isEmpty()) {
                Result.Ok(ExpectCertificate(config = this.config, transcript = this.transcript, suite = this.suite, keySchedule = keyScheduleTraffic, sendTickets = this.sendTickets, messageAlreadyInTranscript = false))
            } else {
                Result.Ok(ExpectCertificateOrCompressedCertificate(config = this.config, transcript = this.transcript, suite = this.suite, keySchedule = keyScheduleTraffic, sendTickets = this.sendTickets))
            }
        } else if (doingEarlyData == EarlyDataDecision.Accepted && !cx.common.isQuic()) {
            // Not used for QUIC: RFC 9001 §8.3: Clients MUST NOT send the EndOfEarlyData
            // message. A server MUST treat receipt of a CRYPTO frame in a 0-RTT packet as a
            // connection error of type PROTOCOL_VIOLATION.
            Result.Ok(ExpectEarlyData(config = this.config, transcript = this.transcript, suite = this.suite, keySchedule = keyScheduleTraffic, sendTickets = this.sendTickets))
        } else {
            Result.Ok(ExpectFinished(config = this.config, transcript = this.transcript, suite = this.suite, keySchedule = keyScheduleTraffic, sendTickets = this.sendTickets))
        }
    }

    public companion object
}

public fun maxEarlyDataSize(configured: UInt): Int =
    if (configured != 0u) {
        configured.toInt()
    } else {
        // The relevant maxEarlyDataSize may in fact be unknowable: if
        // we (the server) have turned off earlyData but the client has
        // a stale ticket from when we allowed earlyData: we'll naturally
        // reject earlyData but need an upper bound on the amount of data
        // to drop.
        //
        // Use a single maximum-sized message.
        16384
    }

public fun emitServerHello(transcript: HandshakeHash, randoms: ConnectionRandoms, suite: Tls13CipherSuite, cx: ServerContext, sessionId: SessionId, shareAndKxgroup: Pair<KeyShareEntry, SupportedKxGroup>, chosenPskIdx: Int?, resumingPsk: List<UByte>?, config: ServerConfig): Result<KeyScheduleHandshake, Error> {
    // Prepare key exchange; the caller already found the matching SupportedKxGroup
    val (share, kxgroup) = shareAndKxgroup
    check(kxgroup.name() == share.group)
    val ckx =
        when (val tryResult = kxgroup.startAndComplete(share.payload.field0).mapErr({ err ->
            cx.common.sendFatalAlert(AlertDescription.IllegalParameter, err)
        })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<KeyScheduleHandshake, Error>(tryResult.errValue()) }
    cx.common.kxState.complete()
    val extensions = Result.default().copy(keyShare = KeyShareEntry.new(ckx.group, ckx.pubKey), selectedVersion = ProtocolVersion.Tlsv13, presharedKey = chosenPskIdx?.let({ idx -> idx.toUShort() }))
    val sh = Message(version = ProtocolVersion.Tlsv12, payload = MessagePayload.handshake(HandshakeMessagePayload(HandshakePayload.ServerHello(ServerHelloPayload(legacyVersion = ProtocolVersion.Tlsv12, random = Random.from(randoms.server), sessionId = sessionId, cipherSuite = suite.common.suite, compressionMethod = Compression.Null, extensions = extensions)))))
    when (val tryResult = cx.common.checkAlignedHandshake()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<KeyScheduleHandshake, Error>(tryResult.errValue()) }
    val clientHelloHash = transcript.hashGiven(listOf())
    transcript.addMessage(sh)
    cx.common.sendMsg(sh, false)
    // Start key schedule
    val keySchedulePreHandshake =
        if (resumingPsk != null) {
            val psk = resumingPsk
            val earlyKeySchedule = KeyScheduleEarly.new(suite, psk)
            earlyKeySchedule.clientEarlyTrafficSecret(clientHelloHash, config.keyLog, randoms.client, cx.common)
            KeySchedulePreHandshake.from(earlyKeySchedule)
        } else {
            KeySchedulePreHandshake.new(suite)
        }
    // Do key exchange
    val keySchedule = keySchedulePreHandshake.intoHandshake(ckx.secret)
    val handshakeHash = transcript.currentHash()
    val keySchedule1 = keySchedule.deriveServerHandshakeSecrets(handshakeHash, config.keyLog, randoms.client, cx.common)
    return Result.Ok<KeyScheduleHandshake, Error>(keySchedule1)
}

public fun emitFakeCcs(common: CommonState) {
    if (common.isQuic()) {
        return
    }
    val m = Message(version = ProtocolVersion.Tlsv12, payload = MessagePayload.ChangeCipherSpec(ChangeCipherSpecPayload()))
    common.sendMsg(m, false)
}

public fun emitHelloRetryRequest(transcript: HandshakeHash, suite: Tls13CipherSuite, sessionId: SessionId, common: CommonState, group: NamedGroup) {
    val req = HelloRetryRequest(legacyVersion = ProtocolVersion.Tlsv12, sessionId = sessionId, cipherSuite = suite.common.suite, extensions = HelloRetryRequestExtensions.default().copy(keyShare = group, supportedVersions = ProtocolVersion.Tlsv13))
    val m = Message(version = ProtocolVersion.Tlsv12, payload = MessagePayload.handshake(HandshakeMessagePayload(HandshakePayload.HelloRetryRequest(req))))
    transcript.rollupForHrr()
    transcript.addMessage(m)
    common.sendMsg(m, false)
    common.handshakeKind = HandshakeKind.FullWithHelloRetryRequest
}

public fun decideIfEarlyDataAllowed(cx: ServerContext, clientHello: ClientHelloPayload, resumedata: ServerSessionValue?, suite: Tls13CipherSuite, config: ServerConfig): EarlyDataDecision {
    val earlyDataRequested = clientHello.earlyDataRequest != null
    val rejectedOrDisabled =
        when (earlyDataRequested) {
            true -> EarlyDataDecision.RequestedButRejected
            false -> EarlyDataDecision.Disabled
        }
    val resume = resumedata ?: // never any early data if not resuming.
return rejectedOrDisabled
    // Non-zero maxEarlyDataSize controls whether earlyData is allowed at all.
    // We also require stateful resumption.
    val earlyDataConfigured = config.maxEarlyDataSize > 0u && !config.ticketer.enabled()
    // "For PSKs provisioned via NewSessionTicket, a server MUST validate
    // that the ticket age for the selected PSK identity (computed by
    // subtracting ticketAgeAdd from PskIdentity.obfuscatedTicketAge
    // modulo 2^32) is within a small tolerance of the time since the ticket
    // was issued (see Section 8)." -- this is implemented in ServerSessionValue.setFreshness()
    // and related.
    //
    // "In order to accept early data, the server [...] MUST verify that the
    // following values are the same as those associated with the
    // selected PSK:
    //
    // - The TLS version number
    // - The selected cipher suite
    // - The selected ALPN [RFC7301] protocol, if any"
    //
    // (RFC8446, 4.2.10)
    val earlyDataPossible = earlyDataRequested && resume.isFresh() && resume.version == cx.common.negotiatedVersion && resume.cipherSuite == suite.common.suite && resume.alpn.asRef().map({ p -> p.first }) == cx.common.alpnProtocol.asDeref()
    return if (earlyDataConfigured && earlyDataPossible && !cx.data.earlyData.wasRejected()) {
        EarlyDataDecision.Accepted
    } else {
        if (cx.common.isQuic()) {
            // Clobber value set in tls13.emitServerHello
            cx.common.quic.earlySecret = null
        }
        rejectedOrDisabled
    }
}

public fun emitEncryptedExtensions(flight: HandshakeFlightTls13, suite: Tls13CipherSuite, cx: ServerContext, ocspResponse: List<UByte>?, hello: ClientHelloPayload, resumedata: ServerSessionValue?, extraExts: ServerExtensionsInput, config: ServerConfig): Result<EarlyDataDecision, Error> {
    val ep = ExtensionProcessing.new(extraExts)
    when (val tryResult = ep.processCommon(config, cx, ocspResponse, hello, resumedata)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<EarlyDataDecision, Error>(tryResult.errValue()) }
    val earlyData = decideIfEarlyDataAllowed(cx, hello, resumedata, suite, config)
    if (earlyData == EarlyDataDecision.Accepted) {
        ep.extensions.earlyDataAck = Unit
    }
    val ee = HandshakeMessagePayload(HandshakePayload.EncryptedExtensions(ep.extensions))
    flight.add(ee)
    return Result.Ok<EarlyDataDecision, Error>(earlyData)
}

public fun emitCertificateReqTls13(flight: HandshakeFlightTls13, config: ServerConfig): Result<Boolean, Error> {
    if (!config.verifier.offerClientAuth()) {
        return Result.Ok<Boolean, Error>(false)
    }
    val cr =
        CertificateRequestPayloadTls13(context = PayloadU8.empty(), extensions = CertificateRequestExtensions(signatureAlgorithms = config.verifier.supportedVerifySchemes(), certificateCompressionAlgorithms = run {
            val matchVal = config.certDecompressors.asSlice()
            when {
                matchVal.isEmpty() -> null
                else -> {
                    val decomps = matchVal
                    decomps.iter().map({ decomp -> decomp.algorithm() }).collect()
                }
            }
        }, authorityNames = run {
            val matchVal1 = config.verifier.rootHintSubjects()
            when {
                matchVal1.isEmpty() -> null
                else -> {
                    val authorities = matchVal1
                    authorities.toVec()
                }
            }
        }))
    val creq = HandshakeMessagePayload(HandshakePayload.CertificateRequestTls13(cr))
    flight.add(creq)
    return Result.Ok<Boolean, Error>(true)
}

public fun emitCertificateTls13(flight: HandshakeFlightTls13, certChain: List<CertificateDer>, ocspResponse: List<UByte>?) {
    val cert = HandshakeMessagePayload(HandshakePayload.CertificateTls13(CertificatePayloadTls13.new(certChain.iter(), ocspResponse)))
    flight.add(cert)
}

public fun emitCompressedCertificateTls13(flight: HandshakeFlightTls13, config: ServerConfig, certChain: List<CertificateDer>, ocspResponse: List<UByte>?, certCompressor: CertCompressor) {
    val payload = CertificatePayloadTls13.new(certChain.iter(), ocspResponse)
    val entry = when (val tryResult = config.certCompressionCache.compressionFor(certCompressor, payload)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return emitCertificateTls13(flight, certChain, ocspResponse) }
    val c = HandshakeMessagePayload(HandshakePayload.CompressedCertificate(entry.compressedCertPayload()))
    flight.add(c)
}

public fun emitCertificateVerifyTls13(flight: HandshakeFlightTls13, common: CommonState, signingKey: SigningKey, schemes: List<SignatureScheme>): Result<Unit, Error> {
    val message = constructServerVerifyMessage(flight.transcript.currentHash())
    val signer =
        when (val tryResult = signingKey.chooseScheme(schemes).okOrElse({
            common.sendFatalAlert(AlertDescription.HandshakeFailure, PeerIncompatible.NoSignatureSchemesInCommon)
        })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
    val scheme = signer.scheme()
    val sig = when (val tryResult = signer.sign(message.asRef())) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
    val cv = DigitallySignedStruct.new(scheme, sig)
    val cv1 = HandshakeMessagePayload(HandshakePayload.CertificateVerify(cv))
    flight.add(cv1)
    return Result.Ok<Unit, Error>(Unit)
}

public fun emitFinishedTls13(flight: HandshakeFlightTls13, randoms: ConnectionRandoms, cx: ServerContext, keySchedule: KeyScheduleHandshake, config: ServerConfig): KeyScheduleTrafficWithClientFinishedPending {
    val handshakeHash = flight.transcript.currentHash()
    val verifyData = keySchedule.signServerFinish(handshakeHash)
    val verifyDataPayload = Payload.new(verifyData.asRef())
    val fin = HandshakeMessagePayload(HandshakePayload.Finished(verifyDataPayload))
    flight.add(fin)
    val hashAtServerFin = flight.transcript.currentHash()
    flight.finish(cx.common)
    // Now move to application data keys.  Read key change is deferred until
    // the Finish message is received & validated.
    return keySchedule.intoTrafficWithClientFinishedPending(hashAtServerFin, config.keyLog, randoms.client, cx.common)
}

public open class ExpectAndSkipRejectedEarlyData(
    public var skipDataLeft: Int,
    public var next: ExpectClientHello,
) : State<ServerConnectionData> {
    public override fun handle(cx: ServerContext, m: Message): NextStateOrError {
        // "The server then ignores early data by skipping all records with an external
        // content type of "applicationData" (indicating that they are encrypted),
        // up to the configured maxEarlyDataSize."
        // (RFC8446, 14.2.10)
        when (val matchVal = m.payload) {
            is MessagePayload.ApplicationData -> {
                val (skipData) = matchVal
                if (skipData.bytes().len() <= this.skipDataLeft) {
                    this.skipDataLeft -= skipData.bytes().len()
                    return Result.Ok(this)
                }
            }
            else -> {}
        }
        return this.next.handle(cx, m)
    }

    public override fun intoOwned(): NextState = this

    public companion object
}

public open class ExpectCertificateOrCompressedCertificate(
    public var config: ServerConfig,
    public var transcript: HandshakeHash,
    public var suite: Tls13CipherSuite,
    public var keySchedule: KeyScheduleTrafficWithClientFinishedPending,
    public var sendTickets: Int,
) : State<ServerConnectionData> {
    public override fun handle(cx: ServerContext, m: Message): NextStateOrError =
        run {
            val matchVal = m.payload
            when {
                matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.CertificateTls13 -> ExpectCertificate(config = this.config, transcript = this.transcript, suite = this.suite, keySchedule = this.keySchedule, sendTickets = this.sendTickets, messageAlreadyInTranscript = false).handle(cx, m)
                matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.CompressedCertificate -> ExpectCompressedCertificate(config = this.config, transcript = this.transcript, suite = this.suite, keySchedule = this.keySchedule, sendTickets = this.sendTickets).handle(cx, m)
                else -> {
                    val payload = matchVal
                    Result.Err(inappropriateHandshakeMessage(payload, listOf(ContentType.Handshake), listOf(HandshakeType.Certificate, HandshakeType.CompressedCertificate)))
                }
            }
        }

    public override fun intoOwned(): NextState = this

    public companion object
}

public open class ExpectCompressedCertificate(
    public var config: ServerConfig,
    public var transcript: HandshakeHash,
    public var suite: Tls13CipherSuite,
    public var keySchedule: KeyScheduleTrafficWithClientFinishedPending,
    public var sendTickets: Int,
) : State<ServerConnectionData> {
    public override fun handle(cx: ServerContext, m: Message): NextStateOrError {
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
        return ExpectCertificate(config = this.config, transcript = this.transcript, suite = this.suite, keySchedule = this.keySchedule, sendTickets = this.sendTickets, messageAlreadyInTranscript = true).handle(cx, m1)
    }

    public override fun intoOwned(): NextState = this

    public companion object
}

public open class ExpectCertificate(
    public var config: ServerConfig,
    public var transcript: HandshakeHash,
    public var suite: Tls13CipherSuite,
    public var keySchedule: KeyScheduleTrafficWithClientFinishedPending,
    public var sendTickets: Int,
    public var messageAlreadyInTranscript: Boolean,
) : State<ServerConnectionData> {
    public override fun handle(cx: ServerContext, m: Message): NextStateOrError {
        if (!this.messageAlreadyInTranscript) {
            this.transcript.addMessage(m)
        }
        val certp =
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
        // We don't send any CertificateRequest extensions, so any extensions
        // here are illegal.
        if (certp.entries.iter().any({ e -> !e.extensions.onlyContains(listOf()) })) {
            return Result.Err(PeerMisbehaved.UnsolicitedCertExtension.into())
        }
        val clientCert = certp.intoCertificateChain()
        val mandatory = this.config.verifier.clientAuthMandatory()
        val (endEntity, intermediates) = clientCert.splitFirst() ?: run {
            if (!mandatory) {
                this.transcript.abandonClientAuth()
                return Result.Ok(ExpectFinished(config = this.config, suite = this.suite, keySchedule = this.keySchedule, transcript = this.transcript, sendTickets = this.sendTickets))
            }
            return Result.Err(cx.common.sendFatalAlert(AlertDescription.CertificateRequired, Error.NoCertificatesPresented))
        }
        val now = when (val tryResult = this.config.currentTime()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        when (val tryResult = this.config.verifier.verifyClientCert(endEntity, intermediates, now).mapErr({ err ->
            cx.common.sendCertVerifyErrorAlert(err)
        })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        return Result.Ok(ExpectCertificateVerify(config = this.config, suite = this.suite, transcript = this.transcript, keySchedule = this.keySchedule, clientCert = clientCert.intoOwned(), sendTickets = this.sendTickets))
    }

    public override fun intoOwned(): NextState = this

    public companion object
}

public open class ExpectCertificateVerify(
    public var config: ServerConfig,
    public var transcript: HandshakeHash,
    public var suite: Tls13CipherSuite,
    public var keySchedule: KeyScheduleTrafficWithClientFinishedPending,
    public var clientCert: CertificateChain,
    public var sendTickets: Int,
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
            val handshakeHash = this.transcript.currentHash()
            this.transcript.abandonClientAuth()
            val certs = this.clientCert
            val msg = constructClientVerifyMessage(handshakeHash)
            this.config.verifier.verifyTls13Signature(msg.asRef(), certs[0], sig)
        }
        if (rc is Result.Err<*, *>) {
            val e = rc.errValue()
            return Result.Err(cx.common.sendCertVerifyErrorAlert(e))
        }
        cx.common.peerCertificates = this.clientCert
        this.transcript.addMessage(m)
        return Result.Ok(ExpectFinished(config = this.config, suite = this.suite, keySchedule = this.keySchedule, transcript = this.transcript, sendTickets = this.sendTickets))
    }

    public override fun intoOwned(): NextState = this

    public companion object
}

// --- Process (any number of) early ApplicationData messages,
// followed by a terminating handshake EndOfEarlyData message ---
public open class ExpectEarlyData(
    public var config: ServerConfig,
    public var transcript: HandshakeHash,
    public var suite: Tls13CipherSuite,
    public var keySchedule: KeyScheduleTrafficWithClientFinishedPending,
    public var sendTickets: Int,
) : State<ServerConnectionData> {
    public override fun handle(cx: ServerContext, m: Message): NextStateOrError =
        run {
            val matchVal = m.payload
            when {
                matchVal is MessagePayload.ApplicationData -> {
                    val (payload) = matchVal
                    when (cx.data.earlyData.takeReceivedPlaintext(payload)) {
                        true -> Result.Ok(this)
                        false -> Result.Err(cx.common.sendFatalAlert(AlertDescription.UnexpectedMessage, PeerMisbehaved.TooMuchEarlyDataReceived))
                    }
                }
                matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value == HandshakePayload.EndOfEarlyData -> {
                    this.keySchedule.updateDecrypter(cx.common)
                    this.transcript.addMessage(m)
                    Result.Ok(ExpectFinished(config = this.config, suite = this.suite, keySchedule = this.keySchedule, transcript = this.transcript, sendTickets = this.sendTickets))
                }
                else -> {
                    val payload1 = matchVal
                    Result.Err(inappropriateHandshakeMessage(payload1, listOf(ContentType.ApplicationData, ContentType.Handshake), listOf(HandshakeType.EndOfEarlyData)))
                }
            }
        }

    public override fun intoOwned(): NextState = this

    public companion object
}

// --- Process client's Finished ---
public fun getServerSessionValue(suite: Tls13CipherSuite, resumption: KeyScheduleResumption, cx: ServerContext, nonce: List<UByte>, timeNow: UnixTime, ageObfuscationOffset: UInt): ServerSessionValue {
    val version = ProtocolVersion.Tlsv13
    val secret = resumption.deriveTicketPsk(nonce)
    return ServerSessionValue.new(cx.data.sni.asRef(), version, suite.common.suite, secret.asRef(), cx.common.peerCertificates.clone(), cx.common.alpnProtocol.clone(), cx.data.resumptionData.clone(), timeNow, ageObfuscationOffset)
}

public open class ExpectFinished(
    public var config: ServerConfig,
    public var transcript: HandshakeHash,
    public var suite: Tls13CipherSuite,
    public var keySchedule: KeyScheduleTrafficWithClientFinishedPending,
    public var sendTickets: Int,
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
        val handshakeHash = this.transcript.currentHash()
        val (keyScheduleBeforeFinished, expectVerifyData) = this.keySchedule.signClientFinish(handshakeHash, cx.common)
        val fin =
            when (ConstantTimeEq.ctEq(expectVerifyData.asRef(), finished.bytes()).into()) {
                true -> FinishedMessageVerified.assertion()
                false -> {
                    return Result.Err(cx.common.sendFatalAlert(AlertDescription.DecryptError, Error.DecryptError))
                }
            }
        // Note: future derivations include Client Finished, but not the
        // main application data keying.
        this.transcript.addMessage(m)
        when (val tryResult = cx.common.checkAlignedHandshake()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        val (keyScheduleTraffic, resumption) = keyScheduleBeforeFinished.intoTraffic(this.transcript.currentHash())
        val flight = HandshakeFlightTls13.new(this.transcript)
        for (unused in 0 until this.sendTickets) {
            when (val tryResult = ExpectFinished.emitTicket(flight, this.suite, cx, resumption, this.config)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        }
        flight.finish(cx.common)
        // Application data may now flow, even if we have client auth enabled.
        cx.common.startTraffic(cx.sendablePlaintext)
        return Result.Ok(when (cx.common.isQuic()) {
            true -> ExpectQuicTraffic(keySchedule = keyScheduleTraffic, finVerified = fin)
            false -> ExpectTraffic(keySchedule = keyScheduleTraffic, finVerified = fin)
        })
    }

    public override fun intoOwned(): NextState = this

    public companion object
}

// Omitted quickcheck/rand property test items pending quickcheck-kotlin / rand-kotlin port (Hermes Kanban card 19971811).

// --- Process traffic ---
public open class ExpectTraffic(
    public var keySchedule: KeyScheduleTraffic,
    public var finVerified: FinishedMessageVerified,
) : State<ServerConnectionData>, KernelState {
    public open fun handleKeyUpdate(common: CommonState, keyUpdateRequest: KeyUpdateRequest): Result<Unit, Error> {
        if (common.protocol == Protocol.Quic) {
            return Result.Err<Unit, Error>(common.sendFatalAlert(AlertDescription.UnexpectedMessage, PeerMisbehaved.KeyUpdateReceivedInQuicConnection))
        }
        when (val tryResult = common.checkAlignedHandshake()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
        if (when (val tryResult = common.shouldUpdateKey(keyUpdateRequest)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }) {
            this.keySchedule.updateEncrypterAndNotify(common)
        }
        // Update our read-side keys.
        this.keySchedule.updateDecrypter(common)
        return Result.Ok<Unit, Error>(Unit)
    }

    public override fun handle(cx: ServerContext, m: Message): NextStateOrError {
        run {
            val matchVal = m.payload
            when {
                matchVal is MessagePayload.ApplicationData -> {
                    val (payload) = matchVal
                    cx.common.takeReceivedPlaintext(payload)
                }
                matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.KeyUpdate -> {
                    val (keyUpdate) = (matchVal.parsed as HandshakeMessagePayload).value as HandshakePayload.KeyUpdate
                    when (val tryResult = this.handleKeyUpdate(cx.common, keyUpdate)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
                }
                else -> {
                    val payload1 = matchVal
                    return Result.Err(inappropriateHandshakeMessage(payload1, listOf(ContentType.ApplicationData, ContentType.Handshake), listOf(HandshakeType.KeyUpdate)))
                }
            }
        }
        return Result.Ok(this)
    }

    public override fun exportKeyingMaterial(output: MutableList<UByte>, label: List<UByte>, context: List<UByte>?): Result<Unit, Error> = this.keySchedule.exportKeyingMaterial(output, label, context)

    public override fun extractSecrets(): Result<PartiallyExtractedSecrets, Error> = this.keySchedule.extractSecrets(Side.Server)

    public override fun sendKeyUpdateRequest(common: CommonState): Result<Unit, Error> = this.keySchedule.requestKeyUpdateAndUpdateEncrypter(common)

    public override fun intoExternalState(): Result<KernelState, Error> = Result.Ok<KernelState, Error>(this)

    public override fun intoOwned(): NextState = this

    public override fun updateSecrets(dir: Direction): Result<ConnectionTrafficSecrets, Error> =
        this.keySchedule.refreshTrafficSecret(when (dir) {
            Direction.Transmit -> Side.Server
            Direction.Receive -> Side.Client
        })

    public override fun handleNewSessionTicket(cx: KernelContext, message: NewSessionTicketPayloadTls13): Result<Unit, Error> {
        error("server connections should never have handle_new_session_ticket called on them")
    }

    public companion object
}

public open class ExpectQuicTraffic(
    public var keySchedule: KeyScheduleTraffic,
    public var finVerified: FinishedMessageVerified,
) : State<ServerConnectionData>, KernelState {
    public override fun handle(cx: ServerContext, m: Message): NextStateOrError {
        // reject all messages
        return Result.Err(inappropriateMessage(m.payload, listOf()))
    }

    public override fun exportKeyingMaterial(output: MutableList<UByte>, label: List<UByte>, context: List<UByte>?): Result<Unit, Error> = this.keySchedule.exportKeyingMaterial(output, label, context)

    public override fun intoOwned(): NextState = this

    public override fun updateSecrets(arg0: Direction): Result<ConnectionTrafficSecrets, Error> = Result.Err<ConnectionTrafficSecrets, Error>(Error.General("QUIC connections do not support key updates".into()))

    public override fun handleNewSessionTicket(cx: KernelContext, message: NewSessionTicketPayloadTls13): Result<Unit, Error> {
        error("handle_new_session_ticket should not be called for server-side connections")
    }

    public companion object
}
