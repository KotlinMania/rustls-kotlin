// port-lint: source msgs/deframer/buffers.rs
package io.github.kotlinmania.rustls.msgs.deframer.buffers

import io.github.kotlinmania.rustls.msgs.codec.BufferReader
import io.github.kotlinmania.rustls.msgs.codec.ByteRange
import io.github.kotlinmania.rustls.msgs.codec.ByteSlice
import io.github.kotlinmania.rustls.msgs.codec.InvalidBufferedData
import io.github.kotlinmania.rustls.msgs.codec.MutableByteSlice
import io.github.kotlinmania.rustls.msgs.message.maxWireSize

/**
 * Conversion from a slice within a larger buffer into
 * a `Range` offset within.
 */
internal class Locator private constructor(
    private val bounds: ByteSlice,
) {
    internal fun locate(slice: ByteSlice): ByteRange {
        check(fullyContains(slice))
        val start = slice.offset - bounds.offset
        return ByteRange(start, start + slice.size)
    }
    internal fun fullyContains(slice: ByteSlice): Boolean =
        slice.storage === bounds.storage && slice.offset >= bounds.offset && slice.offset + slice.size <= bounds.offset + bounds.size
    internal companion object {
        internal fun new(slice: ByteSlice): Locator = Locator(slice)
    }
}

/**
 * Conversion from a range offset to the original slice.
 */
internal class Delocator private constructor(
    private val slice: ByteSlice,
) {
    internal fun sliceFromRange(range: ByteRange): ByteSlice = slice.slice(range)
    internal fun locator(): Locator = Locator.new(slice)
    internal companion object {
        internal fun new(slice: ByteSlice): Delocator = Delocator(slice)
    }
}

/**
 * Reordering the underlying buffer based on ranges.
 */
internal class Coalescer private constructor(
    private val slice: MutableByteSlice,
) {
    internal fun copyWithin(from: ByteRange, to: ByteRange) {
        check(from.size == to.size)
        check(from.end <= slice.size && to.end <= slice.size)
        slice.copyWithin(from, to.start)
    }
    internal fun delocator(): Delocator = Delocator.new(slice)
    internal companion object {
        internal fun new(slice: MutableByteSlice): Coalescer = Coalescer(slice)
    }
}

/**
 * Accounting structure tracking progress in parsing a single buffer.
 */
internal class BufferProgress private constructor(
/**
     * Prefix of the buffer that has been processed so far.
     *
     * `processed` may exceed `discard`, that means we have parsed
     * some buffer, but are still using it.  This happens due to
     * in-place decryption of incoming records, and in-place
     * reassembly of handshake messages.
     *
     * 0 <= processed <= len
     */
    private var processed: Int,
/**
     * Prefix of the buffer that can be removed.
     *
     * If `discard` exceeds `processed`, that means we are ignoring
     * data without processing it.
     *
     * 0 <= discard <= len
     */
    private var discard: Int,
) {
    internal fun addDiscard(discard: Int) {
        require(discard >= 0)
        this.discard += discard
    }
    internal fun addProcessed(processed: Int) {
        require(processed >= 0)
        this.processed += processed
    }
    internal fun takeDiscard(): Int {
        // The caller is about to discard bytes from the front of the buffer.
        // Adjust the processed prefix down by the same amount.
        processed = (processed - discard).coerceAtLeast(0)
        val taken = discard
        discard = 0
        return taken
    }
    internal fun processed(): Int = processed
    internal fun clone(): BufferProgress = BufferProgress(processed, discard)
    internal companion object {
        internal fun new(processed: Int): BufferProgress {
            require(processed >= 0)
            return BufferProgress(processed, 0)
        }
    }
}

internal class DeframerVecBuffer {
/**
     * Buffer of data read from the socket, in the process of being parsed into messages.
     *
     * For buffer size management, checkout out the [DeframerVecBuffer.prepareRead] method.
     */
    private var buf: ByteArray = ByteArray(0)

/**
     * What size prefix of `buf` is used.
     */
    private var used: Int = 0

/**
     * Discard `taken` bytes from the start of our buffer.
     */
    internal fun discard(taken: Int) {
        require(taken >= 0)
        if (taken < used) {
            // Move the pending suffix over the discarded prefix.
            buf.copyInto(buf, 0, taken, used)
            used -= taken
        } else if (taken >= used) {
            used = 0
        }
    }
    internal fun filledMut(): MutableByteSlice = MutableByteSlice.from(buf).slice(0, used)
    internal fun filled(): ByteSlice = ByteSlice.from(buf).slice(0, used)

/**
     * Read some bytes from `rd`, and add them to the buffer.
     */
    internal fun read(rd: BufferReader, inHandshake: Boolean): Result<Int> {
        prepareRead(inHandshake).getOrElse { return Result.failure(it) }
        // Try to do the largest reads possible. An out-of-range message length
        // can result in a zero-length read, which looks like EOF to the next layer.
        val destination = MutableByteSlice.from(buf).slice(used, buf.size)
        val newBytes = rd.read(destination).getOrElse { return Result.failure(it) }
        require(newBytes in 0..destination.size) { "reader returned an invalid byte count" }
        used += newBytes
        return Result.success(newBytes)
    }

/**
     * Resize the internal `buf` if necessary for reading more bytes.
     */
    private fun prepareRead(isJoiningHs: Boolean): Result<Unit> {
        // TLS allows handshake messages up to 16MB. Restrict buffering to 64KB
        // to limit denial of service; other messages use the wire-size limit.
        val maxHandshakeSize = 0xffff
        val readSize = 4096
        // The first read can buffer a partial handshake. Subsequent reads may grow
        // to the handshake limit until the flight has been consumed and discarded.
        val allowMax = if (isJoiningHs) maxHandshakeSize else maxWireSize
        if (used >= allowMax) return Result.failure(InvalidBufferedData("message buffer full"))
        // Grow for a 4KB read where possible; shrink after a large handshake or
        // when the peer has suspended sending and the buffer is empty.
        val needCapacity = minOf(allowMax, used + readSize)
        if (needCapacity > buf.size) {
            buf = buf.copyOf(needCapacity)
        } else if (used == 0 || buf.size > allowMax) {
            buf = buf.copyOf(needCapacity)
        }
        return Result.success(Unit)
    }

/**
     * Append `bytes` to the end of this buffer.
     *
     * Return a range saying where it went.
     */
    internal fun extend(bytes: List<UByte>): ByteRange {
        val len = bytes.size
        val start = used
        require(len <= Int.MAX_VALUE - start)
        val end = start + len
        if (buf.size < end) buf = buf.copyOf(end)
        for (i in bytes.indices) buf[start + i] = bytes[i].toByte()
        used += len
        return ByteRange(start, end)
    }
}

/**
 * A borrowed version of [DeframerVecBuffer] that tracks discard operations
 */
internal class DeframerSliceBuffer private constructor(
    private val buf: MutableByteSlice,
) {
    private var discard: Int = 0

/**
     * Tracks a pending discard operation of `numBytes`
     */
    internal fun queueDiscard(numBytes: Int) {
        require(numBytes >= 0)
        discard += numBytes
    }
    internal fun pendingDiscard(): Int = discard
    internal fun filledMut(): MutableByteSlice = buf.slice(discard, buf.size)
    internal companion object {
        internal fun new(buf: MutableByteSlice): DeframerSliceBuffer = DeframerSliceBuffer(buf)
    }
}
