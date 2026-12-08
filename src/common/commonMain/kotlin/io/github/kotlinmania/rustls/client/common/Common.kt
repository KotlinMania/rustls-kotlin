// port-lint: source client/common.rs
package io.github.kotlinmania.rustls.client.common

import io.github.kotlinmania.rustls.client.clientconn.ResolvesClientCert
import io.github.kotlinmania.rustls.compress.CertCompressor
import io.github.kotlinmania.rustls.crypto.hmac.CertifiedKey
import io.github.kotlinmania.rustls.crypto.hmac.Signer
import io.github.kotlinmania.rustls.enums.SignatureScheme
import io.github.kotlinmania.rustls.msgs.enums.ExtensionType
import io.github.kotlinmania.rustls.msgs.handshake.CertificateChain
import io.github.kotlinmania.rustls.msgs.handshake.DistinguishedName
import io.github.kotlinmania.rustls.msgs.handshake.ProtocolName
import io.github.kotlinmania.rustls.msgs.handshake.ServerExtensions

public open class ServerCertDetails(
    public var certChain: CertificateChain,
    public var ocspResponse: List<UByte>,
) {
    public open fun intoOwned(): ServerCertDetails {
        val certChain = this.certChain
        val ocspResponse = this.ocspResponse
        return ServerCertDetails(certChain = certChain.intoOwned(), ocspResponse = ocspResponse)
    }

    public companion object {
        public fun new(certChain: CertificateChain, ocspResponse: List<UByte>): ServerCertDetails = ServerCertDetails(certChain = certChain, ocspResponse = ocspResponse)
    }
}

public open class ClientHelloDetails(
    public var alpnProtocols: List<ProtocolName>,
    public var sentExtensions: List<ExtensionType>,
    public var extensionOrderSeed: UShort,
    public var offeredCertCompression: Boolean,
) {
    public open fun serverSentUnsolicitedExtensions(receivedExts: ServerExtensions, allowedUnsolicited: List<ExtensionType>): Boolean {
        val extensions = receivedExts.collectUsed()
        extensions.extend(receivedExts.unknownExtensions.iter().map({ ext -> ExtensionType.from(ext) }))
        for (extType in extensions) {
            if (!this.sentExtensions.contains(extType) && !allowedUnsolicited.contains(extType)) {
                return true
            }
        }
        return false
    }

    public companion object {
        public fun new(alpnProtocols: List<ProtocolName>, extensionOrderSeed: UShort): ClientHelloDetails = ClientHelloDetails(alpnProtocols = alpnProtocols, sentExtensions = mutableListOf(), extensionOrderSeed = extensionOrderSeed, offeredCertCompression = false)
    }
}

public sealed class ClientAuthDetails {
    /**
     * Send an empty `Certificate` and no `CertificateVerify`.
     */
    public data class Empty(public var authContextTls13: List<UByte>?) : ClientAuthDetails()
    /**
     * Send a non-empty `Certificate` and a `CertificateVerify`.
     */
    public data class Verify(public var certkey: CertifiedKey, public var signer: Signer, public var authContextTls13: List<UByte>?, public var compressor: CertCompressor?) : ClientAuthDetails()

    public companion object {
        public fun resolve(resolver: ResolvesClientCert, canames: List<DistinguishedName>?, sigschemes: List<SignatureScheme>, authContextTls13: List<UByte>?, compressor: CertCompressor?): ClientAuthDetails {
            val acceptableIssuers = canames.unwrapOrDefault().iter().map({ p -> p.asRef() }).toMutableList()
            when (val matchVal = resolver.resolve(acceptableIssuers, sigschemes)) {
                null -> {}
                else -> {
                    val certkey = matchVal
                    when (val matchVal1 = certkey.key.chooseScheme(sigschemes)) {
                        null -> {}
                        else -> {
                            val signer = matchVal1
                            return ClientAuthDetails.Verify(certkey = certkey, signer = signer, authContextTls13 = authContextTls13, compressor = compressor)
                        }
                    }
                }
            }
            return ClientAuthDetails.Empty(authContextTls13 = authContextTls13)
        }
    }
}
