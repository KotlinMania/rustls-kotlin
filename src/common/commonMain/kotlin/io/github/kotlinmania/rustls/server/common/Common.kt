// port-lint: source server/common.rs
package io.github.kotlinmania.rustls.server.common

import io.github.kotlinmania.rustls.crypto.hmac.CertifiedKey
import io.github.kotlinmania.rustls.crypto.hmac.SigningKey

/**
 * ActiveCertifiedKey wraps [sign.CertifiedKey] and tracks OSCP state in a single handshake.
 */
public open class ActiveCertifiedKey(
    public var key: CertifiedKey,
    public var ocsp: List<UByte>?,
) {
    /**
     * Get the certificate chain
     */
    public open fun getCert(): List<CertificateDer> = this.key.cert

    /**
     * Get the signing key
     */
    public open fun getKey(): SigningKey = this.key.key

    public open fun getOcsp(): List<UByte>? = this.ocsp

    public companion object {
        public fun fromCertifiedKey(key: CertifiedKey): ActiveCertifiedKey = ActiveCertifiedKey(key = key, ocsp = key.ocsp.asDeref())
    }
}
