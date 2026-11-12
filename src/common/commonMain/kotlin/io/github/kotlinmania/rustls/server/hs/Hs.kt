// port-lint: source server/hs.rs
package io.github.kotlinmania.rustls.server.hs

import io.github.kotlinmania.log.Arguments
import io.github.kotlinmania.log.trace
import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.PeerIncompatible
import io.github.kotlinmania.rustls.PeerMisbehaved
import io.github.kotlinmania.rustls.check.requireHandshakeMsg
import io.github.kotlinmania.rustls.commonstate.Context
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.enums.CipherSuite
import io.github.kotlinmania.rustls.enums.HandshakeType
import io.github.kotlinmania.rustls.enums.SignatureScheme
import io.github.kotlinmania.rustls.hashhs.HandshakeHash
import io.github.kotlinmania.rustls.hashhs.HandshakeHashBuffer
import io.github.kotlinmania.rustls.msgs.enums.Compression
import io.github.kotlinmania.rustls.msgs.handshake.ClientHelloPayload
import io.github.kotlinmania.rustls.msgs.handshake.HandshakePayload
import io.github.kotlinmania.rustls.msgs.handshake.ServerNamePayload
import io.github.kotlinmania.rustls.msgs.message.Message
import io.github.kotlinmania.rustls.msgs.persist.ServerSessionValue
import io.github.kotlinmania.rustls.server.serverconn.ServerConnectionData
import io.github.kotlinmania.rustls.suites.SupportedCipherSuite
import io.github.kotlinmania.rustlspkitypes.DnsName

/**
 * Configuration-independent validation of a `ClientHello` message.
 *
 * This represents the first part of the `ClientHello` handling, where we do all validation that
 * doesn't depend on a `ServerConfig` being available and extract everything needed to build a
 * [ClientHello] value for a [ResolvesServerCert].
 *
 * Note that this will modify `data.sni` even if config or certificate resolution fail.
 */
internal fun processClientHello(m: Message, doneRetry: Boolean, cx: Context<ServerConnectionData>): Result<Pair<ClientHelloPayload, List<SignatureScheme>>> {
    val clientHello = requireHandshakeMsg(m, HandshakeType.ClientHello) { (it as? HandshakePayload.ClientHello)?.value }.getOrElse { return Result.failure(it) }
    trace("rustls::server::hs", Arguments("we got a clienthello $clientHello", emptyList()))
    if (!clientHello.compressionMethods.contains(Compression.Null)) {
        return Result.failure(cx.common.sendFatalAlert(AlertDescription.IllegalParameter, Error.PeerIncompatible(PeerIncompatible.NullCompressionRequired)))
    }
    // No handshake messages should follow this one in this flight.
    cx.common.checkAlignedHandshake().getOrElse { return Result.failure(it) }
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
        when (val matchVal1 = clientHello.extensions.serverName) {
            is ServerNamePayload.SingleDnsName -> {
                val dnsName = matchVal1.value
                dnsName.toLowercaseOwned()
            }
            ServerNamePayload.IpAddress -> null
            ServerNamePayload.Invalid -> {
                return Result.failure(cx.common.sendFatalAlert(AlertDescription.IllegalParameter, Error.PeerMisbehaved(PeerMisbehaved.ServerNameMustContainOneHostName)))
            }
            null -> null
        }
    // save only the first SNI
    if (sni != null && !doneRetry) {
        // Save the SNI into the session. The SNI hostname is immutable once set.
        check(cx.data.sni == null)
        cx.data.sni = sni.toOwned()
    } else if (cx.data.sni != sni) {
        return Result.failure(Error.PeerMisbehaved(PeerMisbehaved.ServerNameDifferedOnRetry))
    }
    val sigSchemes = clientHello.extensions.signatureSchemes ?: return Result.failure(cx.common.sendFatalAlert(AlertDescription.HandshakeFailure, Error.PeerIncompatible(PeerIncompatible.SignatureAlgorithmsExtensionRequired)))
    return Result.success(clientHello to sigSchemes.toList())
}

internal sealed class HandshakeHashOrBuffer {
    class Buffer(
        val value: HandshakeHashBuffer,
    ) : HandshakeHashOrBuffer()
    class Hash(
        val value: HandshakeHash,
    ) : HandshakeHashOrBuffer()
}

internal fun canResume(suite: SupportedCipherSuite, sni: DnsName?, usingEms: Boolean, resumedata: ServerSessionValue): Boolean = canResumeForSuite(suite.suite(), sni, usingEms, resumedata)

internal fun canResumeForSuite(suite: CipherSuite, sni: DnsName?, usingEms: Boolean, resumedata: ServerSessionValue): Boolean {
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
    return resumedata.cipherSuite == suite && (resumedata.extendedMs == usingEms || (resumedata.extendedMs && !usingEms)) && resumedata.sni == sni
}
