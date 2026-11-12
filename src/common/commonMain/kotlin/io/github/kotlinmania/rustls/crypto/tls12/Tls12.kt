// port-lint: source crypto/tls12.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.crypto.tls12

import io.github.kotlinmania.rustls.crypto.ActiveKeyExchange
import io.github.kotlinmania.rustls.crypto.hmac.Hmac
import io.github.kotlinmania.rustls.crypto.hmac.Key
import io.github.kotlinmania.rustls.versions.TLS12

/**
 * Implements [Prf] using a [Hmac].
 */
public class PrfUsingHmac(
    public var value: Hmac,
) : Prf {
    public override fun forKeyExchange(output: ByteArray, kx: ActiveKeyExchange, peerPubKey: List<UByte>, label: List<UByte>, seed: List<UByte>): Result<Unit> {
        require(output.size == 48) { "TLS 1.2 master secret output must contain 48 bytes" }
        val secret = kx.completeForTlsVersion(peerPubKey, TLS12).getOrElse { return Result.failure(it) }
        secret.use { prf(output, value.withKey(it.secretBytes()), label, seed) }
        return Result.success(Unit)
    }

    public override fun forSecret(output: ByteArray, secret: List<UByte>, label: List<UByte>, seed: List<UByte>) {
        prf(output, this.value.withKey(secret), label, seed)
    }
}

/**
 * An instantiation of the TLS1.2 PRF with a specific, implicit hash function.
 *
 * See the definition in [RFC5246 section 5](https://www.rfc-editor.org/rfc/rfc5246#section-5).
 *
 * See [PrfUsingHmac] as a route to implementing this trait with just
 * an implementation of [Hmac].
 */
public interface Prf {
    /**
     * Computes `PRF(secret, label, seed)` using the secret from a completed key exchange.
     *
     * Completes the given key exchange, and then uses the resulting shared secret
     * to compute the PRF, writing the result into `output`.
     *
     * The caller guarantees that `label`, `seed` are non-empty. The caller makes no
     * guarantees about the contents of `peerPubKey`. It must be validated by
     * [ActiveKeyExchange.complete].
     */
    public fun forKeyExchange(output: ByteArray, kx: ActiveKeyExchange, peerPubKey: List<UByte>, label: List<UByte>, seed: List<UByte>): Result<Unit>

    /**
     * Computes `PRF(secret, label, seed)`, writing the result into `output`.
     *
     * The caller guarantees that `secret`, `label`, and `seed` are non-empty.
     */
    public fun forSecret(output: ByteArray, secret: List<UByte>, label: List<UByte>, seed: List<UByte>)

    /**
     * Return `true` if this is backed by a FIPS-approved implementation.
     */
    public fun fips(): Boolean = false
}

internal fun prf(out: ByteArray, hmacKey: Key, label: List<UByte>, seed: List<UByte>) {
    // A(1)
    var currentA = hmacKey.sign(listOf(label, seed))
    try {
        val chunkSize = hmacKey.tagLen()
        require(chunkSize > 0) { "HMAC tag length must be positive" }
        var offset = 0
        while (offset < out.size) {
            // PHash[i] = HmacHash(secret, A(i) + seed)
            hmacKey.sign(listOf(currentA.asRef(), label, seed)).use { pTerm ->
                val count = minOf(chunkSize, out.size - offset)
                val term = pTerm.asRef().subList(0, count)
                for (i in 0 until count) out[offset + i] = term[i].toByte()
                offset += count
                // A(i+1) = HmacHash(secret, A(i))
                val nextA = hmacKey.sign(listOf(currentA.asRef()))
                currentA.close()
                currentA = nextA
            }
        }
    } finally {
        currentA.close()
    }
}
