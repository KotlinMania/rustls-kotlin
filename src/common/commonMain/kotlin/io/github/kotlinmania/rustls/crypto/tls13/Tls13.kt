// port-lint: source crypto/tls13.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.crypto.tls13

import io.github.kotlinmania.rustls.crypto.ActiveKeyExchange
import io.github.kotlinmania.rustls.crypto.hmac.Hmac
import io.github.kotlinmania.rustls.crypto.hmac.Key
import io.github.kotlinmania.rustls.crypto.hmac.Tag
import io.github.kotlinmania.rustls.versions.TLS13
import io.github.kotlinmania.zeroize.zeroize

/**
 * Implementation of `HkdfExpander` via `hmac.Key`.
 */
public class HkdfExpanderUsingHmac internal constructor(
    private val value: Key,
) : HkdfExpander {
    private fun expandUnchecked(info: List<List<UByte>>, output: ByteArray) {
        var term = Tag.new(emptyList())
        try {
            var offset = 0
            var counter = 1
            while (offset < output.size) {
                val next = value.signConcat(term.asRef(), info, listOf(counter.toUByte()))
                term.close()
                term = next
                val chunkLength = minOf(value.tagLen(), output.size - offset)
                val bytes = term.asRef()
                for (index in 0 until chunkLength) output[offset + index] = bytes[index].toByte()
                offset += chunkLength
                counter++
            }
        } finally {
            term.close()
        }
    }

    public override fun expandSlice(info: List<List<UByte>>, output: ByteArray): Result<Unit> {
        if (output.size > 255 * this.value.tagLen()) {
            return Result.failure(OutputLengthError())
        }
        this.expandUnchecked(info, output)
        return Result.success(Unit)
    }

    public override fun expandBlock(info: List<List<UByte>>): OkmBlock {
        val output = ByteArray(value.tagLen())
        try {
            expandUnchecked(info, output)
            return OkmBlock.new(output)
        } finally {
            output.zeroize()
        }
    }

    public override fun hashLen(): Int = this.value.tagLen()
}

/**
 * Implementation of `Hkdf` (and thence `HkdfExpander`) via `hmac.Hmac`.
 */
public class HkdfUsingHmac(
    public val value: Hmac,
) : Hkdf,
    HkdfPrkExtract {
    public override fun extractFromZeroIkm(salt: List<UByte>?): HkdfExpander {
        val zeroes = List(value.hashOutputLen()) { 0u.toUByte() }
        return extractFromSecret(salt, zeroes)
    }

    public override fun extractFromSecret(salt: List<UByte>?, secret: List<UByte>): HkdfExpander {
        val prk = extractPrkFromSecret(salt, secret)
        try {
            return HkdfExpanderUsingHmac(value.withKey(prk.map { it.toUByte() }))
        } finally {
            prk.zeroize()
        }
    }

    public override fun expanderForOkm(okm: OkmBlock): HkdfExpander = HkdfExpanderUsingHmac(this.value.withKey(okm.asRef()))

    public override fun hmacSign(key: OkmBlock, message: List<UByte>): Tag = this.value.withKey(key.asRef()).sign(listOf(message))

    public override fun extractPrkFromSecret(salt: List<UByte>?, secret: List<UByte>): ByteArray {
        val actualSalt = salt ?: List(value.hashOutputLen()) { 0u.toUByte() }
        return value.withKey(actualSalt).sign(listOf(secret)).use { tag ->
            tag.asRef().map { it.toByte() }.toByteArray()
        }
    }
}

/**
 * Implementation of `HKDF-Expand` with an implicitly stored and immutable `PRK`.
 */
public interface HkdfExpander {
    /**
     * `HKDF-Expand(PRK, info, L)` into a slice.
     *
     * Where:
     *
     * - `PRK` is the implicit key material represented by this instance.
     * - `L` is `output.size`.
     * - `info` is a slice of byte slices, which should be processed sequentially
     *   (or concatenated if that is not possible).
     *
     * Returns `Err(OutputLengthError)` if `L` is larger than `255 * HashLen`.
     * Otherwise, writes to `output`.
     */
    public fun expandSlice(info: List<List<UByte>>, output: ByteArray): Result<Unit>

    /**
     * `HKDF-Expand(PRK, info, L = HashLen)` returned as a value.
     *
     * - `PRK` is the implicit key material represented by this instance.
     * - `L: = HashLen`.
     * - `info` is a slice of byte slices, which should be processed sequentially
     *   (or concatenated if that is not possible).
     *
     * This is infallible, because by definition `OkmBlock` is always exactly
     * `HashLen` bytes long.
     */
    public fun expandBlock(info: List<List<UByte>>): OkmBlock

    /**
     * Return what `HashLen` is for this instance.
     *
     * This must be no larger than [OkmBlock.MAX_LEN].
     */
    public fun hashLen(): Int
}

/**
 * A HKDF implementation oriented to the needs of TLS1.3.
 *
 * See [RFC5869](https://datatracker.ietf.org/doc/html/rfc5869) for the terminology
 * used in this definition.
 *
 * You can use [HkdfUsingHmac] which implements this trait on top of an implementation
 * of [hmac.Hmac].
 */
public interface Hkdf {
    /**
     * `HKDF - Extract(salt, 0_HashLen)`
     *
     * a zero-byte string of hash-output length is a string of `HashLen` zero bytes.
     *
     * A `salt` of `null` should be treated as a sequence of `HashLen` zero bytes.
     */
    public fun extractFromZeroIkm(salt: List<UByte>?): HkdfExpander

    /**
     * `HKDF - Extract(salt, secret)`
     *
     * A `salt` of `null` should be treated as a sequence of `HashLen` zero bytes.
     */
    public fun extractFromSecret(salt: List<UByte>?, secret: List<UByte>): HkdfExpander

    /**
     * `HKDF - Extract(salt, sharedSecret)` where `sharedSecret` is the result of a key exchange.
     *
     * Custom implementations should complete the key exchange by calling
     * `kx.complete(peerPubKey)` and then using this as the input keying material to
     * `HKDF - Extract`.
     *
     * A `salt` of `null` should be treated as a sequence of `HashLen` zero bytes.
     */
    public fun extractFromKxSharedSecret(salt: List<UByte>?, kx: ActiveKeyExchange, peerPubKey: List<UByte>): Result<HkdfExpander> {
        val secret = kx.completeForTlsVersion(peerPubKey, TLS13).getOrElse { return Result.failure(it) }
        return secret.use { Result.success(extractFromSecret(salt, it.secretBytes())) }
    }

    /**
     * Build a `HkdfExpander` using `okm` as the secret PRK.
     */
    public fun expanderForOkm(okm: OkmBlock): HkdfExpander

    /**
     * Signs `message` using `key` viewed as a HMAC key.
     *
     * This should use the same hash function as the HKDF functions in this
     * trait.
     *
     * See [RFC2104](https://datatracker.ietf.org/doc/html/rfc2104) for the
     * definition of HMAC.
     */
    public fun hmacSign(key: OkmBlock, message: List<UByte>): Tag

    /**
     * Return `true` if this is backed by a FIPS-approved implementation.
     */
    public fun fips(): Boolean = false
}

/**
 * An extended HKDF implementation that supports directly extracting a pseudo-random key (PRK).
 *
 * The base [Hkdf] trait is tailored to the needs of TLS 1.3, where all extracted PRKs
 * are expanded as-is, and so can be safely encapsulated without exposing the caller
 * to the key material.
 *
 * In other contexts (for example, hybrid public key encryption (HPKE)) it may be necessary
 * to use the extracted PRK directly for purposes other than an immediate expansion.
 * This trait can be implemented to offer this functionality when it is required.
 */
internal interface HkdfPrkExtract : Hkdf {
    /**
     * `HKDF - Extract(salt, secret)`
     *
     * A `salt` of `null` should be treated as a sequence of `HashLen` zero bytes.
     *
     * In most cases you should prefer [Hkdf.extractFromSecret] and using the
     * returned [HkdfExpander] instead of handling the PRK directly.
     */
    public fun extractPrkFromSecret(salt: List<UByte>?, secret: List<UByte>): ByteArray
}

/**
 * `HKDF-Expand(PRK, info, L)` to construct any type from a byte array.
 *
 * - `PRK` is the implicit key material represented by this instance.
 * - `L: = N`; N is the size of the byte array.
 * - `info` is a slice of byte slices, which should be processed sequentially
 *   (or concatenated if that is not possible).
 *
 * This is infallible, because the set of types (and therefore their length) is known
 * at compile time.
 */
public fun <T> expand(expander: HkdfExpander, info: List<List<UByte>>, length: Int, fromBytes: (ByteArray) -> T): T {
    require(length >= 0)
    val output = ByteArray(length)
    expander.expandSlice(info, output).getOrElse { throw IllegalStateException("expand type parameter T is too large", it) }
    return fromBytes(output)
}

public fun expand(expander: HkdfExpander, info: List<List<UByte>>, length: Int): ByteArray =
    expand(expander, info, length) { it }

/**
 * Output key material from HKDF, as a value type.
 */
public class OkmBlock private constructor(
    private val buf: UByteArray,
    private val used: Int,
) : AutoCloseable {
    private var closed = false
    public fun clone(): OkmBlock {
        check(!closed) { "OKM block has been closed" }
        return OkmBlock(buf.copyOf(), used)
    }

    public override fun close() {
        this.buf.zeroize()
        closed = true
    }

    public fun asRef(): List<UByte> {
        check(!closed) { "OKM block has been closed" }
        return this.buf.asList().subList(0, this.used)
    }

    public companion object {
        /**
         * Build a single OKM block by copying a byte slice.
         *
         * The slice can be up to [OkmBlock.MAX_LEN] bytes in length.
         */
        public fun new(bytes: List<UByte>): OkmBlock {
            require(bytes.size <= MAX_LEN) { "OKM block exceeds maximum supported length" }
            val block = OkmBlock(UByteArray(MAX_LEN), bytes.size)
            bytes.toUByteArray().copyInto(block.buf)
            return block
        }

        /**
         * Maximum supported HMAC tag size: supports up to SHA512.
         */
        public fun new(bytes: ByteArray): OkmBlock = new(bytes.map { it.toUByte() })

        public const val MAX_LEN: Int = 64
    }
}

/**
 * An error type used for `HkdfExpander.expandSlice` when
 * the slice exceeds the maximum HKDF output length.
 */
public class OutputLengthError : Exception("HKDF output length exceeds 255 hash blocks") {
    public fun fmt(f: StringBuilder) {
        f.append("OutputLengthError")
    }
}
