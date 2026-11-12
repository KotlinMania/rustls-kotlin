package io.github.kotlinmania.rustls.tls13

import io.github.kotlinmania.rustls.crypto.cipher.MessageDecrypter
import io.github.kotlinmania.rustls.crypto.cipher.MessageEncrypter
import io.github.kotlinmania.rustls.crypto.cipher.Tls13AeadAlgorithm
import io.github.kotlinmania.rustls.crypto.hmac.Hmac
import io.github.kotlinmania.rustls.crypto.tls13.Hkdf
import io.github.kotlinmania.rustls.crypto.tls13.HkdfUsingHmac
import io.github.kotlinmania.rustls.quic.Algorithm
import io.github.kotlinmania.rustls.quic.Suite
import io.github.kotlinmania.rustls.suites.CipherSuiteCommon

/**
 * A TLS 1.3 cipher suite supported by rustls.
 */
public class Tls13CipherSuite(
    /**
     * Common cipher suite fields.
     */
    public var common: CipherSuiteCommon,
    /**
     * How to complete HKDF with the suite's hash function.
     *
     * If you have a HKDF implementation, you should directly implement the `Hkdf`
     * trait (and associated).
     *
     * If not, you can implement the [Hmac] trait (and associated), and then use
     * [HkdfUsingHmac].
     */
    public var hkdfProvider: Hkdf,
    /**
     * How to produce a [MessageDecrypter] or [MessageEncrypter]
     * from raw key material.
     */
    public var aeadAlg: Tls13AeadAlgorithm,
    /**
     * How to create QUIC header and record protection algorithms
     * for this suite.
     *
     * Provide null to opt out of QUIC support for this suite.  It will
     * not be offered in QUIC handshakes.
     */
    public var quic: Algorithm?,
) {
    /**
     * Can a session using suite self resume from suite prev?
     */
    public fun canResumeFrom(prev: Tls13CipherSuite): Tls13CipherSuite? = if (prev.common.hashProvider.algorithm() == common.hashProvider.algorithm()) prev else null

    /**
     * Return `true` if this is backed by a FIPS-approved implementation.
     *
     * This means all the constituent parts that do cryptography return `true` for `fips()`.
     */
    public fun fips(): Boolean {
        val common = this.common
        val hkdfProvider = this.hkdfProvider
        val aeadAlg = this.aeadAlg
        val quic = this.quic
        return common.fips() && hkdfProvider.fips() && aeadAlg.fips() && (quic?.let({ q -> q.fips() }) ?: true)
    }

    /**
     * Returns a `quic.Suite` for the ciphersuite, if supported.
     */
    public fun quicSuite(): Suite? = this.quic?.let({ quic -> Suite(quic = quic, suite = this) })

    public override fun equals(other: Any?): Boolean = other is Tls13CipherSuite && common.suite == other.common.suite
    public override fun hashCode(): Int = common.suite.hashCode()

    public override fun toString(): String = "Tls13CipherSuite { suite: ${common.suite} }"
}
