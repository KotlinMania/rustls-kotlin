// port-lint: source server/hs.rs
package io.github.kotlinmania.rustls.server.hs

import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.convert.num.from
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.check.inappropriateHandshakeMessage
import io.github.kotlinmania.rustls.commonstate.Context
import io.github.kotlinmania.rustls.commonstate.KxState
import io.github.kotlinmania.rustls.commonstate.Protocol
import io.github.kotlinmania.rustls.commonstate.State
import io.github.kotlinmania.rustls.conn.ConnectionRandoms
import io.github.kotlinmania.rustls.crypto.SupportedKxGroup
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.enums.CertificateType
import io.github.kotlinmania.rustls.enums.CipherSuite
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.HandshakeType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.enums.SignatureAlgorithm
import io.github.kotlinmania.rustls.enums.SignatureScheme
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.error.PeerIncompatible
import io.github.kotlinmania.rustls.error.PeerMisbehaved
import io.github.kotlinmania.rustls.hashhs.HandshakeHash
import io.github.kotlinmania.rustls.hashhs.HandshakeHashBuffer
import io.github.kotlinmania.rustls.msgs.base.PayloadU8
import io.github.kotlinmania.rustls.msgs.enums.Compression
import io.github.kotlinmania.rustls.msgs.enums.ExtensionType
import io.github.kotlinmania.rustls.msgs.enums.NamedGroup
import io.github.kotlinmania.rustls.msgs.handshake.ClientHelloPayload
import io.github.kotlinmania.rustls.msgs.handshake.HandshakeMessagePayload
import io.github.kotlinmania.rustls.msgs.handshake.HandshakePayload
import io.github.kotlinmania.rustls.msgs.handshake.KeyExchangeAlgorithm
import io.github.kotlinmania.rustls.msgs.handshake.ProtocolName
import io.github.kotlinmania.rustls.msgs.handshake.Random
import io.github.kotlinmania.rustls.msgs.handshake.ServerExtensions
import io.github.kotlinmania.rustls.msgs.handshake.ServerExtensionsInput
import io.github.kotlinmania.rustls.msgs.handshake.ServerNamePayload
import io.github.kotlinmania.rustls.msgs.handshake.SessionId
import io.github.kotlinmania.rustls.msgs.handshake.SingleProtocolName
import io.github.kotlinmania.rustls.msgs.handshake.TransportParameters
import io.github.kotlinmania.rustls.msgs.message.Message
import io.github.kotlinmania.rustls.msgs.message.MessagePayload
import io.github.kotlinmania.rustls.msgs.persist.ServerSessionValue
import io.github.kotlinmania.rustls.server.common.ActiveCertifiedKey
import io.github.kotlinmania.rustls.server.serverconn.ClientHello
import io.github.kotlinmania.rustls.server.serverconn.ServerConfig
import io.github.kotlinmania.rustls.server.serverconn.ServerConnectionData
import io.github.kotlinmania.rustls.server.tls13.CompleteClientHelloHandling
import io.github.kotlinmania.rustls.suites.SupportedCipherSuite
import io.github.kotlinmania.rustls.suites.compatibleSigschemeForSuites

public typealias NextState = State<ServerConnectionData>

public typealias NextStateOrError = Result<NextState, Error>

public typealias ServerContext = Context<ServerConnectionData>

public fun canResume(suite: SupportedCipherSuite, sni: DnsName?, usingEms: Boolean, resumedata: ServerSessionValue): Boolean {
    // The RFCs underspecify what happens if we try to resume to
    // an unoffered/varying suite.  We merely don't resume in weird cases.
    //
    // RFC 6066 says "A server that implements this extension MUST NOT accept
    // the request to resume the session if the serverName extension contains
    // a different name. Instead, it proceeds with a full handshake to
    // establish a new session."
    //
    // RFC 8446: "The server MUST ensure that it selects
    // a compatible PSK (if any) and cipher suite."
    return resumedata.cipherSuite == suite.suite() && (resumedata.extendedMs == usingEms || (resumedata.extendedMs && !usingEms)) && resumedata.sni == sni
}

public open class ExtensionProcessing(
    // extensions to reply with
    public var extensions: ServerExtensions,
    public var sendTicket: Boolean,
) {
    public open fun processCommon(config: ServerConfig, cx: ServerContext, ocspResponse: List<UByte>?, hello: ClientHelloPayload, resumedata: ServerSessionValue?): Result<Unit, Error> {
        // ALPN
        val ourProtocols = config.alpnProtocols
        when (val matchVal = hello.protocols) {
            null -> {}
            else -> {
                val theirProtocols = matchVal
                cx.common.alpnProtocol = (ourProtocols.iter().indexOf({ ours ->
                    theirProtocols.iter().any({ theirs -> theirs.asRef() == ours.asSlice() })
                }).takeIf { it >= 0 })?.let({ bytes -> ProtocolName.from(bytes.clone()) })
                when (val matchVal1 = cx.common.alpnProtocol) {
                    null -> {
                        if (!ourProtocols.isEmpty()) {
                            return Result.Err<Unit, Error>(cx.common.sendFatalAlert(AlertDescription.NoApplicationProtocol, Error.NoApplicationProtocol))
                        }
                    }
                    else -> {
                        val selectedProtocol = matchVal1
                        this.extensions.selectedProtocol = SingleProtocolName.new(selectedProtocol.clone())
                    }
                }
            }
        }
        if (cx.common.isQuic()) {
            // QUIC has strict ALPN, unlike TLS's more backwards-compatible behavior. RFC 9001
            // says: "The server MUST treat the inability to select a compatible application
            // protocol as a connection error of type 0x0178". We judge that ALPN was desired
            // (rather than some out-of-band protocol negotiation mechanism) if and only if any ALPN
            // protocols were configured locally or offered by the client. This helps prevent
            // successful establishment of connections between peers that can't understand
            // each other.
            if (cx.common.alpnProtocol == null && (!ourProtocols.isEmpty() || hello.protocols != null)) {
                return Result.Err<Unit, Error>(cx.common.sendFatalAlert(AlertDescription.NoApplicationProtocol, Error.NoApplicationProtocol))
            }
            val transportParams = hello.transportParameters.asRef().or(hello.transportParametersDraft.asRef())
            when (transportParams) {
                null -> {
                    return Result.Err<Unit, Error>(cx.common.missingExtension(PeerMisbehaved.MissingQuicTransportParameters))
                }
                else -> {
                    val params = transportParams
                    cx.common.quic.params = params.toOwned().intoVec()
                }
            }
        }
        val forResume = resumedata != null
        // SNI
        if (Pair(forResume, hello.serverName) != null) {
            this.extensions.serverNameAck = Unit
        }
        // Send statusRequest response if we have one.  This is not allowed
        // if we're resuming, and is only triggered if we have an OCSP response
        // to send.
        if (!forResume && hello.certificateStatusRequest != null) {
            if (ocspResponse != null && !cx.common.isTls13()) {
                // Only TLS1.2 sends confirmation in ServerHello
                this.extensions.certificateStatusRequestAck = Unit
            }
        } else {
            // Throw away any OCSP response so we don't try to send it later.
            ocspResponse.also { ocspResponse = null }
        }
        when (val tryResult = this.validateServerCertTypeExtension(hello, config, cx)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
        when (val tryResult = this.validateClientCertTypeExtension(hello, config, cx)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
        return Result.Ok<Unit, Error>(Unit)
    }

    public open fun processTls12(config: ServerConfig, hello: ClientHelloPayload, usingEms: Boolean) {
        val secureRenegOffered = hello.renegotiationInfo != null || hello.cipherSuites.contains(CipherSuite.TlsEmptyRenegotiationInfoScsv)
        if (secureRenegOffered) {
            this.extensions.renegotiationInfo = PayloadU8.new(mutableListOf())
        }
        // Tickets:
        // If we get any SessionTicket extension and have tickets enabled,
        // we send an ack.
        if (hello.sessionTicket != null && config.ticketer.enabled()) {
            this.sendTicket = true
            this.extensions.sessionTicketAck = Unit
        }
        // Confirm use of EMS if offered.
        if (usingEms) {
            this.extensions.extendedMasterSecretAck = Unit
        }
    }

    public open fun validateServerCertTypeExtension(hello: ClientHelloPayload, config: ServerConfig, cx: ServerContext): Result<Unit, Error> {
        val clientSupports = hello.serverCertificateTypes.asDeref().unwrapOrDefault()
        return this.processCertTypeExtension(clientSupports, config.certResolver.onlyRawPublicKeys(), ExtensionType.ServerCertificateType, cx)
    }

    public open fun validateClientCertTypeExtension(hello: ClientHelloPayload, config: ServerConfig, cx: ServerContext): Result<Unit, Error> {
        val clientSupports = hello.clientCertificateTypes.asDeref().unwrapOrDefault()
        return this.processCertTypeExtension(clientSupports, config.verifier.requiresRawPublicKeys(), ExtensionType.ClientCertificateType, cx)
    }

    public open fun processCertTypeExtension(clientSupports: List<CertificateType>, requiresRawKeys: Boolean, extensionType: ExtensionType, cx: ServerContext): Result<Unit, Error> {
        check(extensionType == ExtensionType.ClientCertificateType || extensionType == ExtensionType.ServerCertificateType)
        val rawKeyNegotationResult =
            run {
                val matchVal = Triple(requiresRawKeys, clientSupports.contains(CertificateType.RawPublicKey), clientSupports.contains(CertificateType.X509))
                when {
                    matchVal.first == true && matchVal.second == true -> Result.Ok<Unit, Error>(Pair(extensionType, CertificateType.RawPublicKey))
                    matchVal.first == false && matchVal.third == true -> Result.Ok<Unit, Error>(Pair(extensionType, CertificateType.X509))
                    matchVal.first == false && matchVal.second == true && matchVal.third == false -> Result.Err<Unit, Error>(Error.PeerIncompatible(PeerIncompatible.IncorrectCertificateTypeExtension))
                    matchVal.first == true && matchVal.second == false -> Result.Err<Unit, Error>(Error.PeerIncompatible(PeerIncompatible.IncorrectCertificateTypeExtension))
                    else -> { return Result.Ok<Unit, Error>(Unit) }
                }
            }
        when {
            rawKeyNegotationResult is Result.Ok<*, *> && rawKeyNegotationResult.okValue().first == ExtensionType.ClientCertificateType -> {
                val okValueVal = rawKeyNegotationResult.okValue()
                val certType = okValueVal.second
                this.extensions.clientCertificateType = certType
            }
            rawKeyNegotationResult is Result.Ok<*, *> && rawKeyNegotationResult.okValue().first == ExtensionType.ServerCertificateType -> {
                val okValueVal1 = rawKeyNegotationResult.okValue()
                val certType1 = okValueVal1.second
                this.extensions.serverCertificateType = certType1
            }
            rawKeyNegotationResult is Result.Err<*, *> -> {
                val err = rawKeyNegotationResult.errValue()
                return Result.Err<Unit, Error>(cx.common.sendFatalAlert(AlertDescription.HandshakeFailure, err))
            }
            else -> {
                val okValueVal2 = rawKeyNegotationResult.okValue()
                error("unreachable")
            }
        }
        return Result.Ok<Unit, Error>(Unit)
    }

    public companion object {
        public fun new(extraExts: ServerExtensionsInput): ExtensionProcessing {
            val transportParameters = extraExts.transportParameters
            var extensions = ServerExtensions.default()
            when (transportParameters) {
                is TransportParameters.Quic -> {
                    val (v) = transportParameters as TransportParameters.Quic
                    extensions.transportParameters = v
                }
                is TransportParameters.QuicDraft -> {
                    val (v1) = transportParameters as TransportParameters.QuicDraft
                    extensions.transportParametersDraft = v1
                }
                null -> {}
            }
            return ExtensionProcessing(extensions = extensions, sendTicket = false)
        }
    }
}

public open class ExpectClientHello(
    public var config: ServerConfig,
    public var extraExts: ServerExtensionsInput,
    public var transcript: HandshakeHashOrBuffer,
    public var sessionId: SessionId,
    public var usingEms: Boolean,
    public var doneRetry: Boolean,
    public var sendTickets: Int,
) : State<ServerConnectionData> {
    /**
     * Continues handling of a `ClientHello` message once config and certificate are available.
     */
    public open fun withCertifiedKey(sigSchemes: List<SignatureScheme>, clientHello: ClientHelloPayload, m: Message, cx: ServerContext): NextStateOrError {
        val tls13Enabled = this.config.supportsVersion(ProtocolVersion.Tlsv13)
        val tls12Enabled = this.config.supportsVersion(ProtocolVersion.Tlsv12)
        // Are we doing TLS1.3?
        val version =
            when (val matchVal = clientHello.supportedVersions) {
                null -> {
                    if (UShort.from(clientHello.clientVersion) < UShort.from(ProtocolVersion.Tlsv12)) {
                        return Result.Err(cx.common.sendFatalAlert(AlertDescription.ProtocolVersion, PeerIncompatible.Tls12NotOffered))
                    } else if (!tls12Enabled && tls13Enabled) {
                        return Result.Err(cx.common.sendFatalAlert(AlertDescription.ProtocolVersion, PeerIncompatible.SupportedVersionsExtensionRequired))
                    } else if (cx.common.isQuic()) {
                        return Result.Err(cx.common.sendFatalAlert(AlertDescription.ProtocolVersion, PeerIncompatible.Tls13RequiredForQuic))
                    } else {
                        ProtocolVersion.Tlsv12
                    }
                }
                else -> {
                    val versions = matchVal
                    if (versions.tls13 && tls13Enabled) {
                        ProtocolVersion.Tlsv13
                    } else if (!versions.tls12 || !tls12Enabled) {
                        return Result.Err(cx.common.sendFatalAlert(AlertDescription.ProtocolVersion, PeerIncompatible.Tls12NotOfferedOrEnabled))
                    } else if (cx.common.isQuic()) {
                        return Result.Err(cx.common.sendFatalAlert(AlertDescription.ProtocolVersion, PeerIncompatible.Tls13RequiredForQuic))
                    } else {
                        ProtocolVersion.Tlsv12
                    }
                }
            }
        cx.common.negotiatedVersion = version
        // We communicate to the upper layer what kind of key they should choose
        // via the sigschemes value.  Clients tend to treat this extension
        // orthogonally to offered ciphersuites (even though, in TLS1.2 it is not).
        // So: reduce the offered sigschemes to those compatible with the
        // intersection of ciphersuites.
        val clientSuites =
            this.config.provider.cipherSuites.iter().copied().filter({ scs ->
                clientHello.cipherSuites.contains(scs.suite())
            }).collect<Vec>()
        sigSchemes.retain({ scheme -> compatibleSigschemeForSuites(scheme, clientSuites) })
        // We adhere to the TLS 1.2 RFC by not exposing this to the cert resolver if TLS version is 1.2
        val certificateAuthorities =
            when (version) {
                ProtocolVersion.Tlsv12 -> null
                else -> clientHello.certificateAuthorityNames.asDeref()
            }
        // Choose a certificate.
        val certkey1 = run {
            val clientHello1 = ClientHello(serverName = cx.data.sni, signatureSchemes = sigSchemes, alpn = clientHello.protocols.asRef(), clientCertTypes = clientHello.clientCertificateTypes.asDeref(), serverCertTypes = clientHello.serverCertificateTypes.asDeref(), cipherSuites = clientHello.cipherSuites, certificateAuthorities = certificateAuthorities, namedGroups = clientHello.namedGroups.asDeref())
            val certkey = this.config.certResolver.resolve(clientHello1)
            when (val tryResult = certkey.okOrElse({
                cx.common.sendFatalAlert(AlertDescription.AccessDenied, Error.General("no server certificate chain resolved".toOwned()))
            })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        }
        val certkey2 = ActiveCertifiedKey.fromCertifiedKey(certkey1)
        val (suite, skxg) =
            when (val tryResult = this.chooseSuiteAndKxGroup(version, certkey2.getKey().algorithm(), cx.common.protocol, clientHello.namedGroups.asDeref().unwrapOrDefault(), clientHello.cipherSuites).mapErr({ incompat ->
                cx.common.sendFatalAlert(AlertDescription.HandshakeFailure, incompat)
            })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        cx.common.suite = suite
        cx.common.kxState = KxState.Start(skxg)
        // Start handshake hash.
        val startingHash = suite.hashProvider()
        val transcript =
            run {
                val matchVal1 = this.transcript
                when {
                    matchVal1 is HandshakeHashOrBuffer.Buffer -> {
                        val (inner) = matchVal1
                        inner.startHash(startingHash)
                    }
                    matchVal1 is HandshakeHashOrBuffer.Hash && matchVal1.value.algorithm() == startingHash.algorithm() -> {
                        val (inner1) = matchVal1
                        inner1
                    }
                    else -> {
                        return Result.Err(cx.common.sendFatalAlert(AlertDescription.IllegalParameter, PeerMisbehaved.HandshakeHashVariedAfterRetry))
                    }
                }
            }
        // Save their Random.
        val randoms = ConnectionRandoms.new(clientHello.random, when (val tryResult = Random.new(this.config.provider.secureRandom)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) })
        return when (suite) {
            is SupportedCipherSuite.Tls13 -> {
                val (suite1) = suite
                CompleteClientHelloHandling(config = this.config, transcript = transcript, suite = suite1, randoms = randoms, doneRetry = this.doneRetry, sendTickets = this.sendTickets, extraExts = this.extraExts).handleClientHello(cx, certkey2, m, clientHello, skxg, sigSchemes)
            }
            is SupportedCipherSuite.Tls12 -> {
                val (suite2) = suite
                io.github.kotlinmania.rustls.server.tls12.CompleteClientHelloHandling(config = this.config, transcript = transcript, sessionId = this.sessionId, suite = suite2, usingEms = this.usingEms, randoms = randoms, sendTicket = this.sendTickets > 0, extraExts = this.extraExts).handleClientHello(cx, certkey2, m, clientHello, skxg, sigSchemes, tls13Enabled)
            }
        }
    }

    public open fun chooseSuiteAndKxGroup(selectedVersion: ProtocolVersion, sigKeyAlgorithm: SignatureAlgorithm, protocol: Protocol, clientGroups: List<NamedGroup>, clientSuites: List<CipherSuite>): Result<Pair<SupportedCipherSuite, SupportedKxGroup>, PeerIncompatible> {
        // Determine which `KeyExchangeAlgorithm`s are theoretically possible, based
        // on the offered and supported groups.
        var ecdhePossible = false
        var ffdhePossible = false
        var ffdheOffered = false
        val supportedGroups = ArrayList(clientGroups.size)
        for (offeredGroup in clientGroups) {
            val supported =
                this.config.provider.kxGroups.iter().indexOf({ skxg ->
                    skxg.usableForVersion(selectedVersion) && skxg.name() == offeredGroup
                }).takeIf { it >= 0 }
            when (offeredGroup.keyExchangeAlgorithm()) {
                KeyExchangeAlgorithm.Dhe -> {
                    ffdhePossible = ffdhePossible or supported != null
                    ffdheOffered = true
                }
                KeyExchangeAlgorithm.Ecdhe -> {
                    ecdhePossible = ecdhePossible or supported != null
                }
            }
            supportedGroups.add(supported)
        }
        val firstSupportedDheKxg1 =
            if (selectedVersion == ProtocolVersion.Tlsv12) {
                // https://datatracker.ietf.org/doc/html/rfc7919#section-4 (paragraph 2)
                val firstSupportedDheKxg = this.config.provider.kxGroups.iter().indexOf({ skxg -> skxg.name().keyExchangeAlgorithm() == KeyExchangeAlgorithm.Dhe }).takeIf { it >= 0 }
                ffdhePossible = ffdhePossible or (!ffdheOffered && firstSupportedDheKxg != null)
                firstSupportedDheKxg
            } else {
                // In TLS1.3, the server may only directly negotiate a group.
                null
            }
        if (!ecdhePossible && !ffdhePossible) {
            return Result.Err<Pair<SupportedCipherSuite, SupportedKxGroup>, PeerIncompatible>(PeerIncompatible.NoKxGroupsInCommon)
        }
        var suitableSuitesIter =
            this.config.provider.cipherSuites.iter().filter({ suite ->
                // Reduce our supported ciphersuites by the certified key's algorithm.
                suite.usableForSignatureAlgorithm(sigKeyAlgorithm) && suite.version().version == selectedVersion && suite.usableForProtocol(protocol) && (ecdhePossible && suite.usableForKxAlgorithm(KeyExchangeAlgorithm.Ecdhe) || ffdhePossible && suite.usableForKxAlgorithm(KeyExchangeAlgorithm.Dhe))
            })
        // RFC 7919 (https://datatracker.ietf.org/doc/html/rfc7919#section-4) requires us to send
        // the InsufficientSecurity alert in case we don't recognize client's FFDHE groups (i.e.,
        // `suitableSuites` becomes empty). But that does not make a lot of sense (e.g., client
        // proposes FFDHE4096 and we only support FFDHE2048), so we ignore that requirement here,
        // and continue to send HandshakeFailure.
        val suite =
            when (val tryResult = if (this.config.ignoreClientOrder) {
                suitableSuitesIter.indexOf({ suite -> clientSuites.contains(suite.suite()) }).takeIf { it >= 0 }
            } else {
                val suitableSuites = suitableSuitesIter.collect<Vec>()
                clientSuites.iter().findMap({ clientSuite ->
                    suitableSuites.iter().indexOf({ x -> clientSuite == x.suite() }).takeIf { it >= 0 }
                }).copied()
            }.okOr(PeerIncompatible.NoCipherSuitesInCommon)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<SupportedCipherSuite, SupportedKxGroup>, PeerIncompatible>(tryResult.errValue()) }
        // Finally, choose a key exchange group that is compatible with the selected cipher
        // suite.
        val maybeSkxg =
            ArrayDeque(supportedGroups).findMap({ maybeSkxg -> when (maybeSkxg) {
                null -> null
                else -> {
                    val skxg = maybeSkxg
                    suite.usableForKxAlgorithm(skxg.name().keyExchangeAlgorithm()).thenSome(skxg)
                }
            } })
        if (selectedVersion == ProtocolVersion.Tlsv13) {
            // This unwrap is structurally guaranteed by the early return for `!ffdhePossible && !ecdhePossible`
            return Result.Ok<Pair<SupportedCipherSuite, SupportedKxGroup>, PeerIncompatible>(Pair(suite, maybeSkxg.unwrap()))
        }
        // For TLS1.2, the server can unilaterally choose a DHE group if it has one and
        // there was no better option.
        return when {
            maybeSkxg != null -> {
                val skxg = maybeSkxg
                Result.Ok<Pair<SupportedCipherSuite, SupportedKxGroup>, PeerIncompatible>(Pair(suite, skxg))
            }
            maybeSkxg == null && suite.usableForKxAlgorithm(KeyExchangeAlgorithm.Dhe) -> {
                // If kx for the selected cipher suite is DHE and no DHE groups are specified in the extension,
                // the server is free to choose DHE params, we choose the first DHE kx group of the provider.
                if (firstSupportedDheKxg1 != null) {
                    val serverSelectedFfdheSkxg = firstSupportedDheKxg1
                    Result.Ok<Pair<SupportedCipherSuite, SupportedKxGroup>, PeerIncompatible>(Pair(suite, serverSelectedFfdheSkxg))
                } else {
                    Result.Err<Pair<SupportedCipherSuite, SupportedKxGroup>, PeerIncompatible>(PeerIncompatible.NoKxGroupsInCommon)
                }
            }
            else -> Result.Err<Pair<SupportedCipherSuite, SupportedKxGroup>, PeerIncompatible>(PeerIncompatible.NoKxGroupsInCommon)
        }
    }

    public override fun handle(cx: ServerContext, m: Message): NextStateOrError {
        val (clientHello, sigSchemes) = when (val tryResult = processClientHello(m, this.doneRetry, cx)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }
        return this.withCertifiedKey(sigSchemes, clientHello, m, cx)
    }

    public override fun intoOwned(): NextState = this

    public companion object {
        public fun new(config: ServerConfig, extraExts: ServerExtensionsInput): ExpectClientHello {
            val transcriptBuffer = HandshakeHashBuffer.new()
            if (config.verifier.offerClientAuth()) {
                transcriptBuffer.setClientAuthEnabled()
            }
            return ExpectClientHello(config = config, extraExts = extraExts, transcript = HandshakeHashOrBuffer.Buffer(transcriptBuffer), sessionId = SessionId.empty(), usingEms = false, doneRetry = false, sendTickets = 0)
        }
    }
}

/**
 * Configuration-independent validation of a `ClientHello` message.
 *
 * This represents the first part of the `ClientHello` handling, where we do all validation that
 * doesn't depend on a `ServerConfig` being available and extract everything needed to build a
 * [ClientHello] value for a [ResolvesServerCert].
 *
 * Note that this will modify `data.sni` even if config or certificate resolution fail.
 */
public fun processClientHello(m: Message, doneRetry: Boolean, cx: ServerContext): Result<Pair<ClientHelloPayload, List<SignatureScheme>>, Error> {
    val clientHello =
        when (val tryResult = run {
            val matchVal = m.payload
            when {
                matchVal is MessagePayload.Handshake && matchVal.parsed is HandshakeMessagePayload && (matchVal.parsed as HandshakeMessagePayload).value is HandshakePayload.ClientHello -> {
                    val (hm) = (matchVal.parsed as HandshakeMessagePayload).value as HandshakePayload.ClientHello
                    Result.Ok<Pair<ClientHelloPayload, List<SignatureScheme>>, Error>(hm)
                }
                else -> {
                    val payload = matchVal
                    Result.Err<Pair<ClientHelloPayload, List<SignatureScheme>>, Error>(inappropriateHandshakeMessage(payload, listOf(ContentType.Handshake), listOf(HandshakeType.ClientHello)))
                }
            }
        }) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<ClientHelloPayload, List<SignatureScheme>>, Error>(tryResult.errValue()) }
    if (!clientHello.compressionMethods.contains(Compression.Null)) {
        return Result.Err<Pair<ClientHelloPayload, List<SignatureScheme>>, Error>(cx.common.sendFatalAlert(AlertDescription.IllegalParameter, PeerIncompatible.NullCompressionRequired))
    }
    // No handshake messages should follow this one in this flight.
    when (val tryResult = cx.common.checkAlignedHandshake()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<ClientHelloPayload, List<SignatureScheme>>, Error>(tryResult.errValue()) }
    // Extract and validate the SNI DNS name, if any, before giving it to
    // the cert resolver. In particular, if it is invalid then we should
    // send an Illegal Parameter alert instead of the Internal Error alert
    // (or whatever) that we'd send if this were checked later or in a
    // different way.
    //
    // [RFC6066][] specifies that literal IP addresses are illegal in
    // `ServerName`s with a `nameType` of `hostName`.
    //
    // Some clients incorrectly send such extensions: we choose to
    // successfully parse these (into `ServerNamePayload.IpAddress`)
    // but then act like the client sent no `serverName` extension.
    //
    // [RFC6066]: https://datatracker.ietf.org/doc/html/rfc6066#section-3
    val sni =
        when (val matchVal1 = clientHello.serverName) {
            is ServerNamePayload.SingleDnsName -> {
                val (dnsName) = matchVal1 as ServerNamePayload.SingleDnsName
                dnsName.toLowercaseOwned()
            }
            ServerNamePayload.IpAddress -> null
            ServerNamePayload.Invalid -> {
                return Result.Err<Pair<ClientHelloPayload, List<SignatureScheme>>, Error>(cx.common.sendFatalAlert(AlertDescription.IllegalParameter, PeerMisbehaved.ServerNameMustContainOneHostName))
            }
            null -> null
        }
    // save only the first SNI
    if (Pair(sni, doneRetry) != null) {
        val sni1 = Pair(sni, doneRetry).first
        // Save the SNI into the session.
        // The SNI hostname is immutable once set.
        check(cx.data.sni == null)
        cx.data.sni = sni1.clone()
    } else if (cx.data.sni != sni) {
        return Result.Err<Pair<ClientHelloPayload, List<SignatureScheme>>, Error>(PeerMisbehaved.ServerNameDifferedOnRetry.into())
    }
    val sigSchemes =
        when (val tryResult = clientHello.signatureSchemes.asRef().okOrElse({
            cx.common.sendFatalAlert(AlertDescription.HandshakeFailure, PeerIncompatible.SignatureAlgorithmsExtensionRequired)
        })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<ClientHelloPayload, List<SignatureScheme>>, Error>(tryResult.errValue()) }
    return Result.Ok<Pair<ClientHelloPayload, List<SignatureScheme>>, Error>(Pair(clientHello, sigSchemes.toOwned()))
}

public sealed class HandshakeHashOrBuffer {
    public data class Buffer(public var value: HandshakeHashBuffer) : HandshakeHashOrBuffer()
    public data class Hash(public var value: HandshakeHash) : HandshakeHashOrBuffer()
}
