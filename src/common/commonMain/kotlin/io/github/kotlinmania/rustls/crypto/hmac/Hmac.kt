// port-lint: source crypto/hmac.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.crypto.hmac

import io.github.kotlinmania.zeroize.zeroize

/**
 * A concrete HMAC implementation, for a single cryptographic hash function.
 *
 * You should have one object that implements this trait for HMAC-SHA256, another
 * for HMAC-SHA384, etc.
 */
public interface Hmac {
    /**
     * Prepare to use `key` as a HMAC key.
     */
    public fun withKey(key: List<UByte>): Key

    /**
     * Give the length of the underlying hash function.  In RFC2104 terminology this is `L`.
     */
    public fun hashOutputLen(): Int

    /**
     * Return `true` if this is backed by a FIPS-approved implementation.
     */
    public fun fips(): Boolean = false
}

/**
 * A HMAC tag, stored as a value.
 */
public class Tag private constructor(
    private val buf: UByteArray,
    private val used: Int,
) : AutoCloseable {
    private var closed = false
    public fun clone(): Tag {
        check(!closed) { "tag has been closed" }
        return Tag(buf.copyOf(), used)
    }

    public override fun close() {
        this.buf.zeroize()
        closed = true
    }

    public fun asRef(): List<UByte> {
        check(!closed) { "tag has been closed" }
        return this.buf.asList().subList(0, this.used)
    }

    public companion object {
        /**
         * Build a tag by copying a byte slice.
         *
         * The slice can be up to [Tag.MAX_LEN] bytes in length.
         */
        public fun new(bytes: List<UByte>): Tag {
            require(bytes.size <= MAX_LEN) { "HMAC tag exceeds maximum supported length" }
            val tag = Tag(UByteArray(MAX_LEN), bytes.size)
            bytes.toUByteArray().copyInto(tag.buf)
            return tag
        }

        /**
         * Maximum supported HMAC tag size: supports up to SHA512.
         */
        public fun new(bytes: ByteArray): Tag = new(bytes.map { it.toUByte() })

        public const val MAX_LEN: Int = 64
    }
}

/**
 * A HMAC key that is ready for use.
 *
 * The algorithm used is implicit in the `Hmac` object that produced the key.
 */
public interface Key {
    /**
     * Calculates a tag over `data` -- a slice of byte slices.
     */
    public fun sign(data: List<List<UByte>>): Tag = this.signConcat(listOf(), data, listOf())

    /**
     * Calculates a tag over the concatenation of `first`, the items in `middle`, and `last`.
     */
    public fun signConcat(first: List<UByte>, middle: List<List<UByte>>, last: List<UByte>): Tag

    /**
     * Returns the length of the tag returned by a computation using
     * this key.
     */
    public fun tagLen(): Int
}
