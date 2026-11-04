@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.crypto

import io.github.kotlinmania.zeroize.zeroize

/**
 * The result from [ActiveKeyExchange.complete] or [ActiveKeyExchange.completeHybridComponent].
 */
public class SharedSecret private constructor(
    private val buf: ByteArray,
    private var offset: Int,
) : AutoCloseable {
    private var closed = false

    /**
     * Returns the shared secret as a slice of bytes.
     */
    public fun secretBytes(): List<UByte> {
        check(!closed) { "shared secret has been closed" }
        return this.buf
            .asUByteArray()
            .asList()
            .subList(this.offset, this.buf.size)
    }

    /**
     * Removes leading zeros from `secretBytes()` by adjusting the `offset`.
     *
     * This function does not re-allocate.
     */
    internal fun stripLeadingZeros() {
        check(!closed) { "shared secret has been closed" }
        while (offset < buf.size && buf[offset] == 0.toByte()) offset++
    }

    public override fun close() {
        this.buf.zeroize()
        closed = true
    }

    public companion object {
        public fun from(source: ByteArray): SharedSecret = SharedSecret(source.copyOf(), 0)

        public fun from(source: List<UByte>): SharedSecret = SharedSecret(buf = source.map { it.toByte() }.toByteArray(), offset = 0)

        /**
         * Takes ownership of the buffer, matching the Rust owned-vector constructor.
         * The caller must not access or reuse the transferred buffer.
         */
        public fun fromVecUByte(buf: ByteArray): SharedSecret = SharedSecret(buf = buf, offset = 0)
    }
}
