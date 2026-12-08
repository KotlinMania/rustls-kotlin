// port-lint: source crypto/hmac.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.crypto.hmac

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
public open class Tag(
    public var buf: UByteArray,
    public var used: Int,
) : AsRef<List<UByte>>, AutoCloseable {
    public open fun clone(): Tag = Tag(buf, used)

    override fun close() {
        this.drop()
    }

    public open fun drop() {
        this.buf.zeroize()
    }

    public open fun asRef(): List<UByte> = ((this.buf).sliceArray(0 until this.used))

    public companion object {
        /**
         * Build a tag by copying a byte slice.
         *
         * The slice can be up to [Tag.MaxLen] bytes in length.
         */
        public fun new(bytes: List<UByte>): Tag {
            val tag = Tag(buf = UByteArray((Tag.MAX_LEN).toInt()) { 0u.toUByte() }, used = bytes.size)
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
