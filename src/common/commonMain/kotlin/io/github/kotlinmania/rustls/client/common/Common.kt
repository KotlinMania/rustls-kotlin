// port-lint: source client/common.rs
package io.github.kotlinmania.rustls.client.common

import io.github.kotlinmania.log.Arguments
import io.github.kotlinmania.log.trace
import io.github.kotlinmania.rustls.msgs.enums.ExtensionType
import io.github.kotlinmania.rustls.msgs.handshake.CertificateChain
import io.github.kotlinmania.rustls.msgs.handshake.ProtocolName
import io.github.kotlinmania.rustls.msgs.handshake.ServerExtensions

internal class ServerCertDetails private constructor(
    certChain: CertificateChain,
    ocspResponse: List<UByte>,
) {
    private class Details(
        var certChain: CertificateChain,
        var ocspResponse: List<UByte>,
    )
    private var state: Details? = Details(certChain, ocspResponse.toList())
    private fun active(): Details = checkNotNull(state) { "server certificate details have been consumed" }
    internal var certChain: CertificateChain
        get() = active().certChain
        set(value) {
            active().certChain = value
        }
    internal var ocspResponse: List<UByte>
        get() = active().ocspResponse
        set(value) {
            active().ocspResponse = value.toList()
        }

    internal fun intoOwned(): ServerCertDetails {
        val current = active()
        state = null
        return ServerCertDetails(current.certChain.intoOwned(), current.ocspResponse)
    }

    public companion object {
        internal fun new(certChain: CertificateChain, ocspResponse: List<UByte>): ServerCertDetails = ServerCertDetails(certChain = certChain, ocspResponse = ocspResponse)
    }
    override fun toString(): String = "ServerCertDetails { cert_chain: $certChain, ocsp_response: $ocspResponse }"
}

internal class ClientHelloDetails private constructor(
    internal var alpnProtocols: List<ProtocolName>,
    internal var sentExtensions: List<ExtensionType>,
    internal var extensionOrderSeed: UShort,
    internal var offeredCertCompression: Boolean,
) {
    internal fun serverSentUnsolicitedExtensions(receivedExts: ServerExtensions, allowedUnsolicited: List<ExtensionType>): Boolean {
        val extensions = receivedExts.collectUsed() + receivedExts.unknownExtensions.map { ExtensionType.from(it) }
        for (extType in extensions) {
            if (!sentExtensions.contains(extType) && !allowedUnsolicited.contains(extType)) {
                trace("rustls::client::common", Arguments("Unsolicited extension $extType", emptyList()))
                return true
            }
        }
        return false
    }

    public companion object {
        internal fun new(alpnProtocols: List<ProtocolName>, extensionOrderSeed: UShort): ClientHelloDetails = ClientHelloDetails(alpnProtocols.map { it.clone() }, emptyList(), extensionOrderSeed, false)
    }
}
