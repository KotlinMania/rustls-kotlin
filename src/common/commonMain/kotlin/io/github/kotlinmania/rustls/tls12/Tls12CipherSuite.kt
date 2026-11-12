package io.github.kotlinmania.rustls.tls12

import io.github.kotlinmania.rustls.crypto.cipher.MessageDecrypter
import io.github.kotlinmania.rustls.crypto.cipher.MessageEncrypter
import io.github.kotlinmania.rustls.crypto.cipher.Tls12AeadAlgorithm
import io.github.kotlinmania.rustls.crypto.hmac.Hmac
import io.github.kotlinmania.rustls.crypto.tls12.Prf
import io.github.kotlinmania.rustls.crypto.tls12.PrfUsingHmac
import io.github.kotlinmania.rustls.enums.SignatureScheme
import io.github.kotlinmania.rustls.msgs.handshake.KeyExchangeAlgorithm
import io.github.kotlinmania.rustls.suites.CipherSuiteCommon

/**
 * A TLS 1.2 cipher suite supported by rustls.
 */
public class Tls12CipherSuite(
    /**
     * Common cipher suite fields.
     */
    public var common: CipherSuiteCommon,
    /**
     * How to compute the TLS1.2 PRF for the suite's hash function.
     *
     * If you have a TLS1.2 PRF implementation, you should directly implement the [Prf] trait.
     *
     * If not, you can implement the [Hmac] trait (and associated), and then use
     * [PrfUsingHmac].
     */
    public var prfProvider: Prf,
    /**
     * How to exchange/agree keys.
     *
     * In TLS1.2, the key exchange method (eg, Elliptic Curve Diffie-Hellman with Ephemeral keys -- ECDHE)
     * is baked into the cipher suite, but the details to achieve it are negotiated separately.
     *
     * This controls how protocol messages (like the `ClientKeyExchange` message) are interpreted
     * once this cipher suite has been negotiated.
     */
    public var kx: KeyExchangeAlgorithm,
    /**
     * How to sign messages for authentication.
     *
     * This is a set of [SignatureScheme]s that are usable once this cipher suite has been
     * negotiated.
     *
     * The precise scheme used is then chosen from this set by the selected authentication key.
     */
    public var sign: List<SignatureScheme>,
    /**
     * How to produce a [MessageDecrypter] or [MessageEncrypter]
     * from raw key material.
     */
    public var aeadAlg: Tls12AeadAlgorithm,
) {
    /**
     * Resolve the set of supported [SignatureScheme]s from the
     * offered signature schemes.  If we return an empty
     * set, the handshake terminates.
     */
    public fun resolveSigSchemes(offered: List<SignatureScheme>): List<SignatureScheme> = sign.filter { it in offered }

    /**
     * Return `true` if this is backed by a FIPS-approved implementation.
     *
     * This means all the constituent parts that do cryptography return `true` for `fips()`.
     */
    public fun fips(): Boolean = this.common.fips() && this.prfProvider.fips() && this.aeadAlg.fips()

    public override fun equals(other: Any?): Boolean = other is Tls12CipherSuite && common.suite == other.common.suite
    public override fun hashCode(): Int = common.suite.hashCode()

    public override fun toString(): String = "Tls12CipherSuite { suite: ${common.suite} }"
}
