// port-lint: source suites.rs
package io.github.kotlinmania.rustls.suites

import io.github.kotlinmania.rustls.commonstate.Protocol
import io.github.kotlinmania.rustls.crypto.cipher.AeadKey
import io.github.kotlinmania.rustls.crypto.cipher.Iv
import io.github.kotlinmania.rustls.enums.CipherSuite
import io.github.kotlinmania.rustls.enums.SignatureAlgorithm
import io.github.kotlinmania.rustls.enums.SignatureScheme
import io.github.kotlinmania.rustls.msgs.handshake.ALL_KEY_EXCHANGE_ALGORITHMS
import io.github.kotlinmania.rustls.msgs.handshake.KeyExchangeAlgorithm
import io.github.kotlinmania.rustls.tls12.Tls12CipherSuite
import io.github.kotlinmania.rustls.tls13.Tls13CipherSuite
import io.github.kotlinmania.rustls.versions.SupportedProtocolVersion
import io.github.kotlinmania.rustls.versions.TLS12
import io.github.kotlinmania.rustls.versions.TLS13

/**
 * Common state for cipher suites (both for TLS 1.2 and TLS 1.3)
 */
public open class CipherSuiteCommon(
    /**
     * The TLS enumeration naming this cipher suite.
     */
    public var suite: CipherSuite,
    /**
     * Which hash function the suite uses.
     */
    public var hashProvider: Any,
    /**
     * Number of TCP-TLS messages that can be safely encrypted with a single key of this type
     *
     * Once a `MessageEncrypter` produced for this suite has encrypted more than
     * `confidentialityLimit` messages, an attacker gains an advantage in distinguishing it
     * from an ideal pseudorandom permutation (PRP).
     *
     * This is to be set on the assumption that messages are maximally sized --
     * each is 2<sup>14</sup> bytes. It **does not** consider confidentiality limits for
     * QUIC connections - see the [quic.PacketKey.confidentialityLimit] field for
     * this context.
     *
     * For AES-GCM implementations, this should be set to 2<sup>24</sup> to limit attack
     * probability to one in 2<sup>60</sup>.  See [AEBounds] (Table 1) and [draft-irtf-aead-limits-08]:
     *
     * ```kotlin
     * >>> p = 2 * * - 60
     * >>> L = (2 ** 14 // 16) + 1
     * >>> qlim = (math.sqrt(p) * (2 ** (129 // 2)) - 1) / (L + 1)
     * >>> print(int(qlim).bitLength())
     * 24
     * ```
     * [AEBounds]: https://eprint.iacr.org/2024/051.pdf
     * [draft-irtf-aead-limits-08]: https://www.ietf.org/archive/id/draft-irtf-cfrg-aead-limits-08.html#section-5.1.1
     *
     * For chacha20-poly1305 implementations, this should be set to `ULong.MAX`:
     * see <https://www.ietf.org/archive/id/draft-irtf-cfrg-aead-limits-08.html#section-5.2.1>
     */
    public var confidentialityLimit: ULong,
) {
    /**
     * Return `true` if this is backed by a FIPS-approved implementation.
     *
     * This means all the constituent parts that do cryptography return `true` for `fips()`.
     */
    public open fun fips(): Boolean = this.hashProvider.fips()

    public companion object
}

/**
 * A cipher suite supported by rustls.
 *
 * This type carries both configuration and implementation. Compare with
 * [CipherSuite], which carries solely a cipher suite identifier.
 */
public sealed class SupportedCipherSuite {
    /**
     * A TLS 1.2 cipher suite
     */
    public data class Tls12(public var value: Tls12CipherSuite) : SupportedCipherSuite()
    /**
     * A TLS 1.3 cipher suite
     */
    public data class Tls13(public var value: Tls13CipherSuite) : SupportedCipherSuite()

    public fun rustEquals(other: SupportedCipherSuite): Boolean = this == other

    /**
     * The cipher suite's identifier
     */
    public open fun suite(): CipherSuite = this.common().suite

    /**
     * The hash function the ciphersuite uses.
     */
    public open fun hashProvider(): Any = this.common().hashProvider

    public open fun common(): CipherSuiteCommon =
        when (this) {
            is Tls12 -> {
                val (inner) = this as Tls12
                inner.common
            }
            is Tls13 -> {
                val (inner1) = this as Tls13
                inner1.common
            }
        }

    /**
     * Return the inner `Tls13CipherSuite` for this suite, if it is a TLS1.3 suite.
     */
    public open fun tls13(): Tls13CipherSuite? =
        when (this) {
            is Tls12 -> null
            is Tls13 -> {
                val (inner) = this as Tls13
                inner
            }
        }

    /**
     * Return supported protocol version for the cipher suite.
     */
    public open fun version(): SupportedProtocolVersion =
        when (this) {
            is Tls12 -> TLS12
            is Tls13 -> TLS13
        }

    /**
     * Return true if this suite is usable for a key only offering `sigAlg`
     * signatures.  This resolves to true for all TLS1.3 suites.
     */
    public open fun usableForSignatureAlgorithm(sigAlg: SignatureAlgorithm): Boolean =
        when (this) {
            is Tls13 -> true
            // no constraint expressed by ciphersuite (e.g., TLS1.3)
            is Tls12 -> {
                val (inner) = this as Tls12
                inner.sign.iter().any({ scheme -> scheme.algorithm() == sigAlg })
            }
        }

    /**
     * Return true if this suite is usable for the given [Protocol].
     *
     * All cipher suites are usable for TCP-TLS.  Only TLS1.3 suites
     * with `Tls13CipherSuite.quic` provided are usable for QUIC.
     */
    public open fun usableForProtocol(proto: Protocol): Boolean =
        when (proto) {
            Protocol.Tcp -> true
            Protocol.Quic -> this.tls13()?.let({ cs -> cs.quic }) != null
        }

    /**
     * Return `true` if this is backed by a FIPS-approved implementation.
     */
    public open fun fips(): Boolean =
        when (this) {
            is Tls12 -> {
                val (cs) = this as Tls12
                cs.fips()
            }
            is Tls13 -> {
                val (cs1) = this as Tls13
                cs1.fips()
            }
        }

    /**
     * Return the list of `KeyExchangeAlgorithm`s supported by this cipher suite.
     *
     * TLS 1.3 cipher suites support both ECDHE and DHE key exchange, but TLS 1.2 suites
     * support one or the other.
     */
    public open fun keyExchangeAlgorithms(): List<KeyExchangeAlgorithm> =
        when (this) {
            is Tls12 -> {
                val (tls12) = this as Tls12
                tls12.kx
            }
            is Tls13 -> ALL_KEY_EXCHANGE_ALGORITHMS
        }

    /**
     * Say if the given `KeyExchangeAlgorithm` is supported by this cipher suite.
     *
     * TLS 1.3 cipher suites support all key exchange types, but TLS 1.2 suites
     * support only one.
     */
    public open fun usableForKxAlgorithm(kxa: KeyExchangeAlgorithm): Boolean =
        when (this) {
            is Tls12 -> {
                val (tls12) = this as Tls12
                tls12.kx == kxa
            }
            is Tls13 -> true
        }

    public open fun fmt(f: StringBuilder) {
        this.suite().fmt(f)
    }
}

/**
 * Return true if `sigscheme` is usable by any of the given suites.
 */
public fun compatibleSigschemeForSuites(sigscheme: SignatureScheme, commonSuites: List<SupportedCipherSuite>): Boolean {
    val sigalg = sigscheme.algorithm()
    return commonSuites.any({ suite -> suite.usableForSignatureAlgorithm(sigalg) })
}

/**
 * Secrets for transmitting/receiving data over a TLS session.
 *
 * After performing a handshake with rustls, these secrets can be extracted
 * to configure kTLS for a socket, and have the kernel take over encryption
 * and/or decryption.
 */
public open class ExtractedSecrets(
    /**
     * sequence number and secrets for the "tx" (transmit) direction
     */
    public var tx: Pair<ULong, ConnectionTrafficSecrets>,
    /**
     * sequence number and secrets for the "rx" (receive) direction
     */
    public var rx: Pair<ULong, ConnectionTrafficSecrets>,
) {
    public companion object
}

/**
 * [ExtractedSecrets] minus the sequence numbers
 */
public open class PartiallyExtractedSecrets(
    /**
     * secrets for the "tx" (transmit) direction
     */
    public var tx: ConnectionTrafficSecrets,
    /**
     * secrets for the "rx" (receive) direction
     */
    public var rx: ConnectionTrafficSecrets,
) {
    public companion object
}

/**
 * Secrets used to encrypt/decrypt data in a TLS session.
 *
 * These can be used to configure kTLS for a socket in one direction.
 * The only other piece of information needed is the sequence number,
 * which is in [ExtractedSecrets].
 */
public sealed class ConnectionTrafficSecrets {
    /**
     * Secrets for the AES_128_GCM AEAD algorithm
     */
    public data class Aes128Gcm(public var key: AeadKey, public var iv: Iv) : ConnectionTrafficSecrets()
    /**
     * Secrets for the AES_256_GCM AEAD algorithm
     */
    public data class Aes256Gcm(public var key: AeadKey, public var iv: Iv) : ConnectionTrafficSecrets()
    /**
     * Secrets for the CHACHA20_POLY1305 AEAD algorithm
     */
    public data class Chacha20Poly1305(public var key: AeadKey, public var iv: Iv) : ConnectionTrafficSecrets()
}
