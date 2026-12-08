// port-lint: source crypto/tls13.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.crypto.tls13

import io.github.kotlinmania.rustlang.core.mem.get
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.chunksMut
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustls.crypto.ActiveKeyExchange
import io.github.kotlinmania.rustls.crypto.hmac.Hmac
import io.github.kotlinmania.rustls.crypto.hmac.Key
import io.github.kotlinmania.rustls.crypto.hmac.Tag
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.versions.TLS13

/**
 * Implementation of `HkdfExpander` via `hmac.Key`.
 */
public open class HkdfExpanderUsingHmac(
    public var value: Key,
) : HkdfExpander {
    public var field0: Key
        get() = value
        set(v) {
            value = v
        }

    public open fun expandUnchecked(info: List<List<UByte>>, output: MutableList<UByte>) {
        var term = Tag.new("".encodeToByteArray())
        for ((n, chunk) in output.chunksMut(this.value.tagLen()).mapIndexed { index, item -> Pair(index, item) }) {
            term = this.value.signConcat(term.asRef(), info, ubyteArrayOf((n + 1).toUByte()))
            chunk.copyFromSlice(term.asRef()[0 until chunk.len()])
        }
    }

    public override fun expandSlice(info: List<List<UByte>>, output: MutableList<UByte>): Result<Unit, OutputLengthError> {
        if (output.size > 255 * this.value.tagLen()) {
            return Result.Err<Unit, OutputLengthError>(OutputLengthError())
        }
        this.expandUnchecked(info, output)
        return Result.Ok<Unit, OutputLengthError>(Unit)
    }

    public override fun expandBlock(info: List<List<UByte>>): OkmBlock {
        val tag = UByteArray((Tag.MAX_LEN).toInt()) { 0u.toUByte() }
        val reducedTag = ((tag).sliceArray(0 until this.value.tagLen()))
        this.expandUnchecked(info, reducedTag)
        return OkmBlock.new(reducedTag)
    }

    public override fun hashLen(): Int = this.value.tagLen()

    public companion object
}

/**
 * Implementation of `Hkdf` (and thence `HkdfExpander`) via `hmac.Hmac`.
 */
public open class HkdfUsingHmac(
    public var value: Hmac,
) : Hkdf, HkdfPrkExtract {
    public var field0: Hmac
        get() = value
        set(v) {
            value = v
        }

    public override fun extractFromZeroIkm(salt: List<UByte>?): HkdfExpander {
        val zeroes = UByteArray((Tag.MAX_LEN).toInt()) { 0u.toUByte() }
        return HkdfExpanderUsingHmac(this.value.withKey(this.extractPrkFromSecret(salt, ((zeroes).sliceArray(0 until this.value.hashOutputLen())))))
    }

    public override fun extractFromSecret(salt: List<UByte>?, secret: List<UByte>): HkdfExpander = HkdfExpanderUsingHmac(this.value.withKey(this.extractPrkFromSecret(salt, secret)))

    public override fun expanderForOkm(okm: OkmBlock): HkdfExpander = HkdfExpanderUsingHmac(this.value.withKey(okm.asRef()))

    public override fun hmacSign(key: OkmBlock, message: List<UByte>): Tag = this.value.withKey(key.asRef()).sign(listOf(message))

    public override fun extractPrkFromSecret(salt: List<UByte>?, secret: List<UByte>): List<UByte> {
        val zeroes = UByteArray((Tag.MAX_LEN).toInt()) { 0u.toUByte() }
        val salt2 =
            when (salt) {
                null -> ((zeroes).sliceArray(0 until this.value.hashOutputLen()))
                else -> {
                    val salt1 = salt
                    salt1
                }
            }
        return this.value.withKey(salt2).sign(listOf(secret)).asRef().toVec()
    }

    public companion object
}

/**
 * Implementation of `HKDF - Expand` with an implicitly stored and immutable `PRK`.
 */
public interface HkdfExpander {
    /**
     * `HKDF - Expand(PRK, info, L)` into a slice.
     *
     * Where:
     *
     * - `PRK` is the implicit key material represented by this instance.
     * - `L` is `output.len()`.
     * - `info` is a slice of byte slices, which should be processed sequentially
     *   (or concatenated if that is not possible).
     *
     * Returns `Err(OutputLengthError)` if `L` is larger than `255 * HashLen`.
     * Otherwise, writes to `output`.
     */
    public fun expandSlice(info: List<List<UByte>>, output: MutableList<UByte>): Result<Unit, OutputLengthError>

    /**
     * `HKDF - Expand(PRK, info, L = HashLen)` returned as a value.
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
     * This must be no larger than [OkmBlock.MaxLen].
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
     * `0_HashLen` is a string of `HashLen` zero bytes.
     *
     * A `salt` of `None` should be treated as a sequence of `HashLen` zero bytes.
     */
    public fun extractFromZeroIkm(salt: List<UByte>?): HkdfExpander

    /**
     * `HKDF - Extract(salt, secret)`
     *
     * A `salt` of `None` should be treated as a sequence of `HashLen` zero bytes.
     */
    public fun extractFromSecret(salt: List<UByte>?, secret: List<UByte>): HkdfExpander

    /**
     * `HKDF - Extract(salt, sharedSecret)` where `sharedSecret` is the result of a key exchange.
     *
     * Custom implementations should complete the key exchange by calling
     * `kx.complete(peerPubKey)` and then using this as the input keying material to
     * `HKDF - Extract`.
     *
     * A `salt` of `None` should be treated as a sequence of `HashLen` zero bytes.
     */
    public fun extractFromKxSharedSecret(salt: List<UByte>?, kx: ActiveKeyExchange, peerPubKey: List<UByte>): Result<HkdfExpander, Error> {
        return Result.Ok<HkdfExpander, Error>(this.extractFromSecret(salt, when (val tryResult = kx.completeForTlsVersion(peerPubKey, TLS13)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HkdfExpander, Error>(tryResult.errValue()) }.secretBytes()))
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
public interface HkdfPrkExtract : Hkdf {
    /**
     * `HKDF - Extract(salt, secret)`
     *
     * A `salt` of `None` should be treated as a sequence of `HashLen` zero bytes.
     *
     * In most cases you should prefer [Hkdf.extractFromSecret] and using the
     * returned [HkdfExpander] instead of handling the PRK directly.
     */
    public fun extractPrkFromSecret(salt: List<UByte>?, secret: List<UByte>): List<UByte>
}

/**
 * `HKDF - Expand(PRK, info, L)` to construct any type from a byte array.
 *
 * - `PRK` is the implicit key material represented by this instance.
 * - `L: = N`; N is the size of the byte array.
 * - `info` is a slice of byte slices, which should be processed sequentially
 *   (or concatenated if that is not possible).
 *
 * This is infallible, because the set of types (and therefore their length) is known
 * at compile time.
 */
public fun <T> expand(expander: HkdfExpander, info: List<List<UByte>>, n: Int, fromTFn: (UByteArray) -> T): T {
    val output = UByteArray(n) { 0u.toUByte() }
    expander.expandSlice(info, output).expect("expand type parameter T is too large")
    return fromTFn(output)
}

/**
 * Output key material from HKDF, as a value type.
 */
public open class OkmBlock(
    public var buf: UByteArray,
    public var used: Int,
) : AsRef<List<UByte>>, AutoCloseable {
    public open fun clone(): OkmBlock = OkmBlock(buf, used)

    override fun close() {
        this.drop()
    }

    public open fun drop() {
        this.buf.zeroize()
    }

    public open fun asRef(): List<UByte> = ((this.buf).sliceArray(0 until this.used))

    public companion object {
        /**
         * Build a single OKM block by copying a byte slice.
         *
         * The slice can be up to [OkmBlock.MaxLen] bytes in length.
         */
        public fun new(bytes: List<UByte>): OkmBlock {
            val tag = OkmBlock(buf = UByteArray((OkmBlock.MAX_LEN).toInt()) { 0u.toUByte() }, used = bytes.size)
            run { val dstTmp0 = tag.buf; val srcTmp0 = bytes; for (idxTmp0 in srcTmp0.indices) dstTmp0[idxTmp0] = srcTmp0[idxTmp0] }
            return tag
        }

        /**
         * Maximum supported HMAC tag size: supports up to SHA512.
         */
        public val MAX_LEN: Int = 64
    }
}

/**
 * An error type used for `HkdfExpander.expandSlice` when
 * the slice exceeds the maximum HKDF output length.
 */
public open class OutputLengthError {
    public companion object
}
