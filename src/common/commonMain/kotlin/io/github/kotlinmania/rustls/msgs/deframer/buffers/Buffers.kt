// port-lint: source msgs/deframer/buffers.rs
package io.github.kotlinmania.rustls.msgs.deframer.buffers

import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.cmp.min
import io.github.kotlinmania.rustlang.core.error.Error
import io.github.kotlinmania.rustlang.core.mem.PrimitiveLayouts
import io.github.kotlinmania.rustlang.core.mem.TypeLayout
import io.github.kotlinmania.rustlang.core.mem.take
import io.github.kotlinmania.rustlang.core.num.saturatingSub
import io.github.kotlinmania.rustlang.core.ops.range.Range
import io.github.kotlinmania.rustlang.core.ptr.ConstPtr
import io.github.kotlinmania.rustlang.core.ptr.constptr.len
import io.github.kotlinmania.rustlang.core.ptr.constptr.read
import io.github.kotlinmania.rustlang.core.ptr.writeBytes
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustls.msgs.deframer.handshake.MAX_HANDSHAKE_SIZE
import io.github.kotlinmania.rustls.msgs.message.MAX_WIRE_SIZE

/**
 * Conversion from a slice within a larger buffer into
 * a `Range` offset within.
 */
public open class Locator internal constructor(
    boundsCtorArg: Range<ConstPtr>,
) {
    public var bounds: Range<ConstPtr> = boundsCtorArg
        internal set

    public open fun locate(slice: List<UByte>): IntRange {
        val bounds = slice.asPtrRange()
        check(this.fullyContains(slice))
        val start = bounds.start.toInt() - this.bounds.start.toInt()
        val len = bounds.end.toInt() - bounds.start.toInt()
        return Range(start = start, end = start + len)
    }

    public open fun fullyContains(slice: List<UByte>): Boolean {
        val bounds = slice.asPtrRange()
        return bounds.start >= this.bounds.start && bounds.end <= this.bounds.end
    }

    public companion object {
        public operator fun invoke(
            bounds: Range<ConstPtr>,
        ): Locator = Locator(
            boundsCtorArg = bounds,
        )

        public fun new(slice: List<UByte>): Locator = Locator(bounds = slice.asPtrRange())
    }
}

/**
 * Conversion from a `Range` offset to the original slice.
 */
public open class Delocator(
    public var slice: List<UByte>,
) {
    public open fun sliceFromRange(range: IntRange): List<UByte> {
        // safety: this unwrap is safe so long as `range` came from `locate()`
        // for the same buffer
        return this.slice.getOrNull(range.clone())!!
    }

    public open fun locator(): Locator = Locator.new(this.slice)

    public companion object {
        public fun new(slice: List<UByte>): Delocator = Delocator(slice = slice)
    }
}

/**
 * Reordering the underlying buffer based on ranges.
 */
public open class Coalescer(
    public var slice: MutableList<UByte>,
) {
    public open fun copyWithin(from: IntRange, to: IntRange) {
        check(from.len() == to.len())
        check(this.slice.getOrNull(from.clone()) != null)
        check(this.slice.getOrNull(to.clone()) != null)
        this.slice.copyWithin(from, to.start)
    }

    public open fun delocator(): Delocator = Delocator.new(this.slice)

    public companion object {
        public fun new(slice: MutableList<UByte>): Coalescer = Coalescer(slice = slice)
    }
}

/**
 * Accounting structure tracking progress in parsing a single buffer.
 */
public open class BufferProgress(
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
    public var processed: Int,
    /**
     * Prefix of the buffer that can be removed.
     *
     * If `discard` exceeds `processed`, that means we are ignoring
     * data without processing it.
     *
     * 0 <= discard <= len
     */
    public var discard: Int,
) {
    public open fun clone(): BufferProgress = BufferProgress(processed, discard)

    public open fun addDiscard(discard: Int) {
        this.discard += discard
    }

    public open fun addProcessed(processed: Int) {
        this.processed += processed
    }

    public open fun takeDiscard(): Int {
        // the caller is about to discard `discard` bytes
        // from the front of the buffer.  adjust `processed`
        // down by the same amount.
        this.processed = this.processed.saturatingSub(this.discard)
        return take(this.discard)
    }

    public open fun processed(): Int = this.processed

    public companion object {
        public fun typeLayout(): TypeLayout<BufferProgress> =
            object : TypeLayout<BufferProgress> {
                override val alignBytes: Long = 4L
                override val sizeBytes: Long = 8L
                override fun readNative(addr: Long): BufferProgress =
                    BufferProgress(
                        (PrimitiveLayouts.USIZE32).readNative(addr),
                        (PrimitiveLayouts.USIZE32).readNative(addr + 4L),
                    )
                override fun writeNative(addr: Long, value: BufferProgress) {
                    (PrimitiveLayouts.USIZE32).writeNative(addr, value.processed)
                    (PrimitiveLayouts.USIZE32).writeNative(addr + 4L, value.discard)
                }
                override fun readBytes(buf: ByteArray, offset: Int): BufferProgress =
                    BufferProgress(
                        (PrimitiveLayouts.USIZE32).readBytes(buf, offset),
                        (PrimitiveLayouts.USIZE32).readBytes(buf, offset + 4),
                    )
                override fun writeBytes(buf: ByteArray, offset: Int, value: BufferProgress) {
                    (PrimitiveLayouts.USIZE32).writeBytes(buf, offset, value.processed)
                    (PrimitiveLayouts.USIZE32).writeBytes(buf, offset + 4, value.discard)
                }
            }

        public fun new(processed: Int): BufferProgress = BufferProgress(processed = processed, discard = 0)
    }
}

public open class DeframerVecBuffer(
    /**
     * Buffer of data read from the socket, in the process of being parsed into messages.
     *
     * For buffer size management, checkout out the [DeframerVecBuffer.prepareRead] method.
     */
    public var buf: List<UByte>,
    /**
     * What size prefix of `buf` is used.
     */
    public var used: Int,
) {
    /**
     * Discard `taken` bytes from the start of our buffer.
     */
    public open fun discard(taken: Int) {
        if (taken < this.used) {
            // Before:
            // +----------+----------+----------+
            // | taken    | pending  |xxxxxxxxxx|
            // +----------+----------+----------+
            // 0          ^ taken    ^ self.used
            //
            // After:
            // +----------+----------+----------+
            // | pending  |xxxxxxxxxxxxxxxxxxxxx|
            // +----------+----------+----------+
            // 0          ^ self.used
            //
            this.buf.copyWithin(taken until this.used, 0)
            this.used -= taken
        } else if (taken >= this.used) {
            this.used = 0
        }
    }

    public open fun filledMut(): MutableList<UByte> = ((this.buf).subList(0, this.used))

    public open fun filled(): List<UByte> = ((this.buf).subList(0, this.used))

    /**
     * Read some bytes from `rd`, and add them to the buffer.
     */
    public open fun read(rd: Read<*>, inHandshake: Boolean): Result<Int, Error> {
        when (val matchVal = this.prepareRead(inHandshake)) {
            is Result.Err<*, *> -> {
                val err = matchVal.errValue()
                return Result.Err<Int, Error>(Error.new(ErrorKind.InvalidData, err))
            }
            else -> {}
        }
        // Try to do the largest reads possible. Note that if
        // we get a message with a length field out of range here,
        // we do a zero length read.  That looks like an EOF to
        // the next layer up, which is fine.
        val newBytes = when (val tryResult = rd.read(((this.buf).subList(this.used, (this.buf).size)))) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Int, Error>(tryResult.errValue()) }
        this.used += newBytes
        return Result.Ok<Int, Error>(newBytes)
    }

    /**
     * Resize the internal `buf` if necessary for reading more bytes.
     */
    public open fun prepareRead(isJoiningHs: Boolean): Result<Unit, String> {
                /**
         * TLS allows for handshake messages of up to 16MB.  We
         * restrict that to 64KB to limit potential for denial-of-
         * service.
         */
        val MAX_HANDSHAKE_SIZE: UInt = 0xffffu
        val READ_SIZE: Int = 4096
        // We allow a maximum of 64k of buffered data for handshake messages only. Enforce this
        // by varying the maximum allowed buffer size here based on whether a prefix of a
        // handshake payload is currently being buffered. Given that the first read of such a
        // payload will only ever be 4k bytes, the next time we come around here we allow a
        // larger buffer size. Once the large message and any following handshake messages in
        // the same flight have been consumed, `pop()` will call `discard()` to reset `used`.
        // At this point, the buffer resizing logic below should reduce the buffer size.
        val allowMax =
            when (isJoiningHs) {
                true -> MAX_HANDSHAKE_SIZE
                false -> MAX_WIRE_SIZE
            }
        if (this.used >= allowMax) {
            return Result.Err<Unit, String>("message buffer full")
        }
        // If we can and need to increase the buffer size to allow a 4k read, do so. After
        // dealing with a large handshake message (exceeding `OutboundOpaqueMessage.MAX_WIRE_SIZE`),
        // make sure to reduce the buffer size again (large messages should be rare).
        // Also, reduce the buffer size if there are neither full nor partial messages in it,
        // which usually means that the other side suspended sending data.
        val needCapacity = Ord.min(allowMax, this.used + READ_SIZE)
        if (needCapacity > this.buf.size) {
            this.buf.resize(needCapacity, 0)
        } else if (this.used == 0 || this.buf.size > allowMax) {
            this.buf.resize(needCapacity, 0)
            this.buf.shrinkTo(needCapacity)
        }
        return Result.Ok<Unit, String>(Unit)
    }

    /**
     * Append `bytes` to the end of this buffer.
     *
     * Return a `Range` saying where it went.
     */
    public open fun extend(bytes: List<UByte>): IntRange {
        val len = bytes.size
        val start = this.used
        val end = start + len
        if (this.buf.size < end) {
            this.buf.resize(end, 0)
        }
        run { val dstTmp0 = this.buf; val srcTmp0 = bytes; for (idxTmp0 in srcTmp0.indices) dstTmp0[(start) + idxTmp0] = srcTmp0[idxTmp0] }
        this.used += len
        return Range(start = start, end = end)
    }

    public companion object
}

/**
 * A borrowed version of [DeframerVecBuffer] that tracks discard operations
 */
public open class DeframerSliceBuffer(
    // a fully initialized buffer that will be deframed
    public var buf: MutableList<UByte>,
    // number of bytes to discard from the front of `buf` at a later time
    public var discard: Int,
) {
    /**
     * Tracks a pending discard operation of `numBytes`
     */
    public open fun queueDiscard(numBytes: Int) {
        this.discard += numBytes
    }

    public open fun pendingDiscard(): Int = this.discard

    public open fun filledMut(): MutableList<UByte> = this.buf.subList(this.discard, this.buf.size)

    public companion object {
        public fun new(buf: MutableList<UByte>): DeframerSliceBuffer = DeframerSliceBuffer(buf = buf, discard = 0)
    }
}
