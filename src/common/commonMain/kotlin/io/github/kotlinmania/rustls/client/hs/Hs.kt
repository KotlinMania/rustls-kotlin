// port-lint: source client/hs.rs
package io.github.kotlinmania.rustls.client.hs

import io.github.kotlinmania.log.Arguments
import io.github.kotlinmania.log.debug
import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.PeerIncompatible
import io.github.kotlinmania.rustls.PeerMisbehaved
import io.github.kotlinmania.rustls.bsdebug.BsDebug
import io.github.kotlinmania.rustls.commonstate.CommonState
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.enums.CertificateType
import io.github.kotlinmania.rustls.msgs.enums.ExtensionType
import io.github.kotlinmania.rustls.msgs.handshake.ProtocolName

internal fun processAlpnProtocol(common: CommonState, offeredProtocols: List<ProtocolName>, selected: ProtocolName?): Result<Unit> {
    common.alpnProtocol = selected?.clone()
    when (val matchVal = common.alpnProtocol) {
        null -> {}
        else -> {
            val alpnProtocol = matchVal
            if (!offeredProtocols.contains(alpnProtocol)) {
                return Result.failure(common.sendFatalAlert(AlertDescription.IllegalParameter, Error.PeerMisbehaved(PeerMisbehaved.SelectedUnofferedApplicationProtocol)))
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
        return Result.failure(common.sendFatalAlert(AlertDescription.NoApplicationProtocol, Error.NoApplicationProtocol))
    }
    debug("rustls::client::hs", Arguments("ALPN protocol is ${common.alpnProtocol?.let { "Some(${BsDebug(it.asRef())})" } ?: "None"}", emptyList()))
    return Result.success(Unit)
}

internal fun processCertTypeExtension(common: CommonState, clientExpects: Boolean, serverNegotiated: CertificateType?, extensionType: ExtensionType): Result<Pair<ExtensionType, CertificateType>?> {
    return run {
        val matchVal = Pair(clientExpects, serverNegotiated)
        when {
            matchVal.first == true && matchVal.second != null && matchVal.second == CertificateType.RawPublicKey -> {
                Result.success(Pair(extensionType, CertificateType.RawPublicKey))
            }
            matchVal.first == true -> Result.failure(common.sendFatalAlert(AlertDescription.HandshakeFailure, Error.PeerIncompatible(PeerIncompatible.IncorrectCertificateTypeExtension)))
            matchVal.second != null && matchVal.second == CertificateType.RawPublicKey -> {
                return error("Caught by `PeerMisbehaved::UnsolicitedEncryptedExtension`")
            }
            else -> Result.success(null)
        }
    }
}
