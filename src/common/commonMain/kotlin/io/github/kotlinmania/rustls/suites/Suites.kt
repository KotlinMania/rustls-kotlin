// port-lint: source suites.rs
package io.github.kotlinmania.rustls.suites

import io.github.kotlinmania.rustls.commonstate.Protocol
import io.github.kotlinmania.rustls.crypto.cipher.AeadKey
import io.github.kotlinmania.rustls.crypto.cipher.Iv
import io.github.kotlinmania.rustls.crypto.hash.Hash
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
public data class CipherSuiteCommon(
    /**
     * The TLS enumeration naming this cipher suite.
     */
    public var suite: CipherSuite,
    /**
     * Which hash function the suite uses.
     */
    public var hashProvider: Hash,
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
     * import kotlin.math.pow
     * import kotlin.math.sqrt
     * val probability = 2.0.pow(-60.0)
     * val blocks = (1 shl 14) / 16 + 1
     * val limit = ((sqrt(probability) * 2.0.pow(64.0) - 1) / (blocks + 1)).toLong()
     * println(64 - limit.countLeadingZeroBits()) //24
     * ```
     * [AEBounds]: https://eprint.iacr.org/2024/051.pdf
     * [draft-irtf-aead-limits-08]: https://www.ietf.org/archive/id/draft-irtf-cfrg-aead-limits-08.html#section-5.1.1
     *
     * For chacha20-poly1305 implementations, this should be set to `ULong.MAX_VALUE`:
     * see <https://www.ietf.org/archive/id/draft-irtf-cfrg-aead-limits-08.html#section-5.2.1>
     */
    public var confidentialityLimit: ULong,
) {
    /**
     * Return `true` if this is backed by a FIPS-approved implementation.
     *
     * This means all the constituent parts that do cryptography return `true` for `fips()`.
     */
    public fun fips(): Boolean = this.hashProvider.fips()
}

/**
 * A cipher suite supported by rustls.
 *
 * This type carries both configuration and implementation. Compare with
 * [CipherSuite], which carries solely a cipher suite identifier.
 */
public sealed class SupportedCipherSuite {
    public fun clone(): SupportedCipherSuite =
        when (this) {
            is Tls12 -> Tls12(value)
            is Tls13 -> Tls13(value)
        }
    public companion object {
        public fun from(suite: Tls12CipherSuite): SupportedCipherSuite = Tls12(suite)
        public fun from(suite: Tls13CipherSuite): SupportedCipherSuite = Tls13(suite)
    }

    /**
     * A TLS 1.2 cipher suite
     */
    public data class Tls12(
        public var value: Tls12CipherSuite,
    ) : SupportedCipherSuite()

    /**
     * A TLS 1.3 cipher suite
     */
    public data class Tls13(
        public var value: Tls13CipherSuite,
    ) : SupportedCipherSuite()

    /**
     * The cipher suite's identifier
     */
    public fun suite(): CipherSuite = this.common().suite

    /**
     * The hash function the ciphersuite uses.
     */
    internal fun hashProvider(): Hash = this.common().hashProvider

    internal fun common(): CipherSuiteCommon =
        when (this) {
            is Tls12 -> {
                val (inner) = this
                inner.common
            }
            is Tls13 -> {
                val (inner1) = this
                inner1.common
            }
        }

    /**
     * Return the inner `Tls13CipherSuite` for this suite, if it is a TLS1.3 suite.
     */
    public fun tls13(): Tls13CipherSuite? =
        when (this) {
            is Tls12 -> null
            is Tls13 -> {
                val (inner) = this
                inner
            }
        }

    /**
     * Return supported protocol version for the cipher suite.
     */
    public fun version(): SupportedProtocolVersion =
        when (this) {
            is Tls12 -> TLS12
            is Tls13 -> TLS13
        }

    /**
     * Return true if this suite is usable for a key only offering `sigAlg`
     * signatures.  This resolves to true for all TLS1.3 suites.
     */
    public fun usableForSignatureAlgorithm(sigAlg: SignatureAlgorithm): Boolean =
        when (this) {
            is Tls13 -> true
            // no constraint expressed by ciphersuite (e.g., TLS1.3)
            is Tls12 -> {
                val (inner) = this
                inner.sign.any { scheme -> scheme.algorithm() == sigAlg }
            }
        }

    /**
     * Return true if this suite is usable for the given [Protocol].
     *
     * All cipher suites are usable for TCP-TLS.  Only TLS1.3 suites
     * with `Tls13CipherSuite.quic` provided are usable for QUIC.
     */
    internal fun usableForProtocol(proto: Protocol): Boolean =
        when (proto) {
            Protocol.Tcp -> true
            Protocol.Quic -> this.tls13()?.quic != null
        }

    /**
     * Return `true` if this is backed by a FIPS-approved implementation.
     */
    public fun fips(): Boolean =
        when (this) {
            is Tls12 -> {
                val (cs) = this
                cs.fips()
            }
            is Tls13 -> {
                val (cs1) = this
                cs1.fips()
            }
        }

    /**
     * Return the list of `KeyExchangeAlgorithm`s supported by this cipher suite.
     *
     * TLS 1.3 cipher suites support both ECDHE and DHE key exchange, but TLS 1.2 suites
     * support one or the other.
     */
    internal fun keyExchangeAlgorithms(): List<KeyExchangeAlgorithm> =
        when (this) {
            is Tls12 -> {
                val (tls12) = this
                listOf(tls12.kx)
            }
            is Tls13 -> ALL_KEY_EXCHANGE_ALGORITHMS
        }

    /**
     * Say if the given `KeyExchangeAlgorithm` is supported by this cipher suite.
     *
     * TLS 1.3 cipher suites support all key exchange types, but TLS 1.2 suites
     * support only one.
     */
    internal fun usableForKxAlgorithm(kxa: KeyExchangeAlgorithm): Boolean =
        when (this) {
            is Tls12 -> {
                val (tls12) = this
                tls12.kx == kxa
            }
            is Tls13 -> true
        }

    public final override fun toString(): String = suite().toString()
}

/**
 * Return true if `sigscheme` is usable by any of the given suites.
 */
internal fun compatibleSigschemeForSuites(sigscheme: SignatureScheme, commonSuites: List<SupportedCipherSuite>): Boolean {
    val sigalg = sigscheme.algorithm()
    return commonSuites.any { suite -> suite.usableForSignatureAlgorithm(sigalg) }
}

/**
 * Secrets for transmitting/receiving data over a TLS session.
 *
 * After performing a handshake with rustls, these secrets can be extracted
 * to configure kTLS for a socket, and have the kernel take over encryption
 * and/or decryption.
 */
public class ExtractedSecrets(
    tx: TrafficSecretsWithSequence,
    rx: TrafficSecretsWithSequence,
) : AutoCloseable {
    private val ownedTx = OwnedValue(tx)
    private val ownedRx = OwnedValue(rx)

    /** Sequence number and secrets for the transmit direction. */
    public var tx: TrafficSecretsWithSequence get() = ownedTx.value
        set(value) {
            ownedTx.value = value
        }

    /** Sequence number and secrets for the receive direction. */
    public var rx: TrafficSecretsWithSequence get() = ownedRx.value
        set(value) {
            ownedRx.value = value
        }
    public override fun close() {
        try {
            ownedTx.close()
        } finally {
            ownedRx.close()
        }
    }
}

/**
 * [ExtractedSecrets] minus the sequence numbers
 */
internal class PartiallyExtractedSecrets(
    tx: ConnectionTrafficSecrets,
    rx: ConnectionTrafficSecrets,
) : AutoCloseable {
    private val ownedTx = OwnedValue(tx)
    private val ownedRx = OwnedValue(rx)

    /** Secrets for the transmit direction. */
    internal var tx: ConnectionTrafficSecrets get() = ownedTx.value
        set(value) {
            ownedTx.value = value
        }

    /** Secrets for the receive direction. */
    internal var rx: ConnectionTrafficSecrets get() = ownedRx.value
        set(value) {
            ownedRx.value = value
        }
    internal fun takeTx(): ConnectionTrafficSecrets = ownedTx.take()
    internal fun takeRx(): ConnectionTrafficSecrets = ownedRx.take()
    public override fun close() {
        try {
            ownedTx.close()
        } finally {
            ownedRx.close()
        }
    }
}

/**
 * Secrets used to encrypt/decrypt data in a TLS session.
 *
 * These can be used to configure kTLS for a socket in one direction.
 * The only other piece of information needed is the sequence number,
 * which is in [ExtractedSecrets].
 */
public sealed class ConnectionTrafficSecrets(
    key: AeadKey,
    public var iv: Iv,
) : AutoCloseable {
    private val ownedKey = OwnedValue(key)

    /** Borrow the owned AEAD key. Replacing it releases the previous key. */
    public var key: AeadKey get() = ownedKey.value
        set(value) {
            ownedKey.value = value
        }
    public fun takeKey(): AeadKey = ownedKey.take()
    public override fun close() {
        ownedKey.close()
    }

    /**
     * Secrets for the AES_128_GCM AEAD algorithm
     */
    public class Aes128Gcm(
        key: AeadKey,
        iv: Iv,
    ) : ConnectionTrafficSecrets(key, iv)

    /**
     * Secrets for the AES_256_GCM AEAD algorithm
     */
    public class Aes256Gcm(
        key: AeadKey,
        iv: Iv,
    ) : ConnectionTrafficSecrets(key, iv)

    /**
     * Secrets for the CHACHA20_POLY1305 AEAD algorithm
     */
    public class Chacha20Poly1305(
        key: AeadKey,
        iv: Iv,
    ) : ConnectionTrafficSecrets(key, iv)
}

/** Sequence number and owned secrets for one traffic direction. */
public class TrafficSecretsWithSequence(
    public var sequence: ULong,
    secrets: ConnectionTrafficSecrets,
) : AutoCloseable {
    private val ownedSecrets = OwnedValue(secrets)
    public var secrets: ConnectionTrafficSecrets get() = ownedSecrets.value
        set(value) {
            ownedSecrets.value = value
        }
    public operator fun component1(): ULong = sequence
    public operator fun component2(): ConnectionTrafficSecrets = secrets
    public fun takeSecrets(): ConnectionTrafficSecrets = ownedSecrets.take()
    public override fun close() {
        ownedSecrets.close()
    }
}

private class OwnedValue<T : AutoCloseable>(
    value: T,
) : AutoCloseable {
    private var owned: T? = value
    private var closed = false
    var value: T
        get() {
            check(!closed) { "owned secret has been closed" }
            return checkNotNull(owned) { "owned secret has been moved" }
        }
        set(value) {
            check(!closed) { "owned secret has been closed" }
            val previous = owned
            owned = value
            if (previous !== value) previous?.close()
        }
    fun take(): T {
        val value = this.value
        owned = null
        return value
    }
    override fun close() {
        if (!closed) {
            closed = true
            val value = owned
            owned = null
            value?.close()
        }
    }
}
