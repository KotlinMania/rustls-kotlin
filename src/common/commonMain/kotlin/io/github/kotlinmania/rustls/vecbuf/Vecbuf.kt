// port-lint: source vecbuf.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.vecbuf

import io.github.kotlinmania.rustlang.alloc.alloc.Global
import io.github.kotlinmania.rustlang.core.error.Error
import io.github.kotlinmania.rustlang.core.mem.take
import io.github.kotlinmania.rustlang.core.num.saturatingSub
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.slice.splitAt
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustlang.core.str.splitAt
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundChunks
import io.github.kotlinmania.rustls.test.Bencher

/**
 * This is a byte buffer that is built from a deque of byte vectors.
 *
 * This avoids extra copies when appending a new byte vector,
 * at the expense of more complexity when reading out.
 */
public open class ChunkVecBuffer internal constructor(
    /**
     * How many bytes have been consumed in the first chunk.
     *
     * Invariant: zero if `chunks.isEmpty()`
     * Invariant: 0 <= `prefixUsed` < `chunks[0].len()`
     */
    public var prefixUsed: Int,
    chunksCtorArg: VecDeque<List<UByte>, Global>,
    /**
     * The total upper limit (in bytes) of this object.
     */
    public var limit: Int?,
) {
    public var chunks: VecDeque<List<UByte>, Global> = chunksCtorArg
        internal set

    /**
     * Sets the upper limit on how many bytes this
     * object can store.
     *
     * Setting a lower limit than the currently stored
     * data is not an error.
     *
     * A [None] limit is interpreted as no limit.
     */
    public open fun setLimit(newLimit: Int?) {
        this.limit = newLimit
    }

    /**
     * If we're empty
     */
    public open fun isEmpty(): Boolean = this.chunks.isEmpty()

    /**
     * How many bytes we're storing
     */
    public open fun len(): Int = this.chunks.iter().fold(0, { acc, chunk -> acc + chunk.len() }) - this.prefixUsed

    /**
     * For a proposed append of `len` bytes, how many
     * bytes should we actually append to adhere to the
     * currently set `limit`?
     */
    public open fun applyLimit(len: Int): Int =
        when (val matchVal = this.limit) {
            null -> {
                len
            }
            else -> {
                val limit = matchVal
                val space = limit.saturatingSub(this.len())
                minOf(len, space)
            }
        }

    /**
     * Take and append the given `bytes`.
     */
    public open fun append(bytes: List<UByte>): Int {
        val len = bytes.size
        if (!bytes.isEmpty()) {
            if (this.chunks.isEmpty()) {
                check(this.prefixUsed == 0)
            }
            this.chunks.addLast(bytes)
        }
        return len
    }

    /**
     * Take one of the chunks from this object.
     *
     * This function returns `None` if the object `isEmpty`.
     */
    public open fun pop(): List<UByte>? {
        val first = this.chunks.removeFirstOrNull()
        if (first != null) {
            val first1 = first
            // slice off `prefixUsed` if needed (uncommon)
            val prefix = take(this.prefixUsed)
            first1.drain(0 until prefix)
        }
        return first
    }

    /**
     * Read data out of this object, writing it into `cursor`.
     */
    public open fun readBuf(cursor: BorrowedCursor): Result<Unit, Error> {
        while (!this.isEmpty() && cursor.capacity() > 0) {
            val chunk = this.chunks[0][this.prefixUsed until this.chunks[0].size]
            val used = minOf(chunk.len(), cursor.capacity())
            cursor.append(chunk[0 until used])
            this.consume(used)
        }
        return Result.Ok<Unit, Error>(Unit)
    }

    /**
     * Inspect the first chunk from this object.
     */
    public open fun peek(): List<UByte>? = this.chunks.front().map({ ch -> ch.asSlice() })

    public open fun isFull(): Boolean = this.limit?.let({ limit -> this.len() > limit }).unwrapOrDefault()

    /**
     * Append a copy of `bytes`, perhaps a prefix if
     * we're near the limit.
     */
    public open fun appendLimitedCopy(payload: OutboundChunks): Int {
        val take = this.applyLimit(payload.len())
        this.append(payload.splitAt(take).first.toVec())
        return take
    }

    /**
     * Read data out of this object, writing it into `buf`
     * and returning how many bytes were written there.
     */
    public open fun read(buf: MutableList<UByte>): Result<Int, Error> {
        var offs = 0
        while (offs < buf.size && !this.isEmpty()) {
            val used = when (val tryResult = (this.chunks[0][this.prefixUsed until this.chunks[0].size]).read(buf.subList(offs, buf.size))) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Int, Error>(tryResult.errValue()) }
            this.consume(used)
            offs += used
        }
        return Result.Ok<Int, Error>(offs)
    }

    public open fun consumeFirstChunk(used: Int) {
        // this backs (infallible) `BufRead.consume`, where `used` is
        // user-supplied.
        check(used <= this.chunk()?.let({ ch -> ch.len() }).unwrapOrDefault()) { "illegal `BufRead::consume` usage" }
        this.consume(used)
    }

    public open fun consume(used: Int) {
        // first, mark the rightmost extent of the used buffer
        this.prefixUsed += used
        // then reduce `prefixUsed` by discarding wholly-covered
        // buffers
        while (true) {
            val matchVal = this.chunks.front()
            if (matchVal == null) break
            val buf = matchVal
            if (this.prefixUsed < buf.len()) {
                return
            } else {
                this.prefixUsed -= buf.len()
                this.chunks.removeFirstOrNull()
            }
        }
        check(this.prefixUsed == 0)
    }

    /**
     * Read data out of this object, passing it `wr`
     */
    public open fun writeTo(wr: Write<*>): Result<Int, Error> {
        if (this.isEmpty()) {
            return Result.Ok<Int, Error>(0)
        }
        var prefix = this.prefixUsed
        val bufs = run { val repeatElem0 = IoSlice.new(listOf()); MutableList(64) { repeatElem0 } }
        for ((iov, chunk) in (ArrayDeque(bufs).zip(this.chunks.iter()))) {
            iov = IoSlice.new(chunk[prefix until chunk.size])
            prefix = 0
        }
        val len = minOf(bufs.size, this.chunks.len())
        val bufs1 = bufs[0 until len]
        val used = when (val tryResult = wr.writeVectored(bufs1)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Int, Error>(tryResult.errValue()) }
        val availableBytes = bufs1.iter().map({ ch -> ch.len() }).sum()
        if (used > availableBytes) {
            // This is really unrecoverable, since the amount of data written
            // is now unknown.  Consume all the potentially-written data in
            // case the caller ignores the error.
            // See <https://github.com/rustls/rustls/issues/2316> for background.
            this.consume(availableBytes)
            return Result.Err<Int, Error>(Error.new(ErrorKind.Other, "illegal write_vectored return value ($used > $availableBytes)"))
        }
        this.consume(used)
        return Result.Ok<Int, Error>(used)
    }

    /**
     * Returns the first contiguous chunk of data, or None if empty.
     */
    public open fun chunk(): List<UByte>? = this.chunks.front().map({ chunk -> chunk[this.prefixUsed until chunk.size] })

    public companion object {
        public operator fun invoke(
            prefixUsed: Int,
            chunks: VecDeque<List<UByte>, Global>,
            limit: Int?,
        ): ChunkVecBuffer = ChunkVecBuffer(
            prefixUsed = prefixUsed,
            chunksCtorArg = chunks,
            limit = limit,
        )

        public fun new(limit: Int?): ChunkVecBuffer = ChunkVecBuffer(prefixUsed = 0, chunks = VecDeque.new(), limit = limit)
    }
}

public fun readOneByteFromLargeMessage(b: Bencher) {
    b.iter({
        var cvb = ChunkVecBuffer.new(null)
        cvb.append(MutableList(16384) { 0u.toUByte() })
        check(1 == cvb.read(ubyteArrayOf(0u.toUByte())).unwrap())
    })
}

public fun readAllIndividualFromLargeMessage(b: Bencher) {
    b.iter({
        var cvb = ChunkVecBuffer.new(null)
        cvb.append(MutableList(16384) { 0u.toUByte() })
        while (true) {
            run {
                val matchVal = cvb.read(ubyteArrayOf(0u.toUByte()))
                if (matchVal is Result.Ok<*, *> && matchVal.okValue() == 0) {
                    break
                }
            }
        }
    })
}

public fun readHalfBytesFromLargeMessage(b: Bencher) {
    b.iter({
        var cvb = ChunkVecBuffer.new(null)
        cvb.append(MutableList(16384) { 0u.toUByte() })
        check(8192 == cvb.read(UByteArray(8192) { 0u.toUByte() }).unwrap())
        check(8192 == cvb.read(UByteArray(8192) { 0u.toUByte() }).unwrap())
    })
}

public fun readEntireLargeMessage(b: Bencher) {
    b.iter({
        var cvb = ChunkVecBuffer.new(null)
        cvb.append(MutableList(16384) { 0u.toUByte() })
        check(16384 == cvb.read(UByteArray(16384) { 0u.toUByte() }).unwrap())
    })
}
