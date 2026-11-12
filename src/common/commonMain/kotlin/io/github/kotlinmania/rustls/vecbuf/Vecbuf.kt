// port-lint: source vecbuf.rs
package io.github.kotlinmania.rustls.vecbuf

import io.github.kotlinmania.rustls.msgs.codec.ByteSlice
import io.github.kotlinmania.rustls.msgs.codec.MutableByteSlice
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundChunks

/**
 * This is a byte buffer that is built from a deque of byte vectors.
 *
 * This avoids extra copies when appending a new byte vector,
 * at the expense of more complexity when reading out.
 */
internal class ChunkVecBuffer private constructor(
    private var limit: Int?,
) {
    /** Consumed bytes in the first chunk; zero if empty, otherwise less than that chunk's length. */
    private var prefixUsed = 0
    private val chunks = ArrayDeque<ByteArray>()

    /** Set the upper limit. Lowering it below current length is allowed; null means no limit. */
    internal fun setLimit(newLimit: Int?) {
        require(newLimit == null || newLimit >= 0)
        limit = newLimit
    }

    /** If we're empty. */
    internal fun isEmpty(): Boolean = chunks.isEmpty()

    /** How many bytes we're storing. */
    internal fun len(): Int = chunks.sumOf { it.size } - prefixUsed

    /** Proposed append length after applying the current limit. */
    internal fun applyLimit(len: Int): Int {
        require(len >= 0)
        return limit?.let { minOf(len, maxOf(0, it - this.len())) } ?: len
    }

    /** Take and append an owned vector; the caller must not reuse its storage. Empty vectors are ignored. */
    internal fun append(bytes: ByteArray): Int {
        if (bytes.isNotEmpty()) {
            if (chunks.isEmpty()) check(prefixUsed == 0)
            chunks.addLast(bytes)
        }
        return bytes.size
    }

    /** Take a chunk, removing its consumed prefix when necessary. */
    internal fun pop(): ByteArray? {
        val first = chunks.removeFirstOrNull() ?: return null
        val prefix = prefixUsed
        prefixUsed = 0
        return if (prefix == 0) first else first.copyOfRange(prefix, first.size)
    }

    /** Read into the cursor's remaining capacity, preserving its already-filled prefix. */
    internal fun readBuf(cursor: ReadBuffer): Result<Unit> {
        while (!isEmpty() && cursor.capacity > 0) {
            val chunk = chunks.first()
            val used = minOf(chunk.size - prefixUsed, cursor.capacity)
            cursor.append(ByteSlice.from(chunk).slice(prefixUsed, prefixUsed + used))
            consume(used)
        }
        return Result.success(Unit)
    }

    /** Inspect the original first chunk, including any consumed prefix. */
    internal fun peek(): ByteSlice? = chunks.firstOrNull()?.let { ByteSlice.from(it) }
    internal fun isFull(): Boolean = limit?.let { len() > it } ?: false

    /** Append a copy, perhaps only a prefix when near the limit. */
    internal fun appendLimitedCopy(payload: OutboundChunks): Int {
        val take = applyLimit(payload.len())
        append(
            payload
                .splitAt(take)
                .before
                .toVec()
                .map { it.toByte() }
                .toByteArray(),
        )
        return take
    }

    /** Read into a writable slice and return the count actually written. */
    internal fun read(buf: MutableByteSlice): Result<Int> {
        var offset = 0
        while (offset < buf.size && !isEmpty()) {
            val first = chunks.first()
            val used = minOf(first.size - prefixUsed, buf.size - offset)
            first.copyInto(buf.storage, buf.offset + offset, prefixUsed, prefixUsed + used)
            consume(used)
            offset += used
        }
        return Result.success(offset)
    }
    internal fun consumeFirstChunk(used: Int) {
        require(used >= 0)
        check(used <= (chunk()?.size ?: 0)) { "illegal BufRead::consume usage" }
        consume(used)
    }
    private fun consume(used: Int) {
        prefixUsed += used
        while (chunks.isNotEmpty()) {
            val first = chunks.first()
            if (prefixUsed < first.size) return
            prefixUsed -= first.size
            chunks.removeFirst()
        }
        check(prefixUsed == 0) { "attempted to consume more than available" }
    }

    /** Read data out through a vectored writer. A writer error consumes no bytes. */
    internal fun writeTo(writeVectored: (List<ByteSlice>) -> Result<Int>): Result<Int> {
        if (isEmpty()) return Result.success(0)
        val buffers = chunks.take(64).mapIndexed { index, bytes -> ByteSlice.from(bytes).slice(if (index == 0) prefixUsed else 0, bytes.size) }
        val available = buffers.sumOf { it.size }
        val used = writeVectored(buffers).getOrElse { return Result.failure(it) }
        require(used >= 0)
        if (used > available) {
            // The amount written is unknown. Consume all potentially-written data if callers ignore the error.
            // This follows rustls issue 2316, rather than risking a repeated write.
            consume(available)
            return Result.failure(InvalidVectoredWrite("illegal write_vectored return value ($used > $available)"))
        }
        consume(used)
        return Result.success(used)
    }

    /** The first contiguous unconsumed chunk, or null when empty. */
    internal fun chunk(): ByteSlice? = chunks.firstOrNull()?.let { ByteSlice.from(it).slice(prefixUsed, it.size) }
    internal companion object {
        internal fun new(limit: Int?): ChunkVecBuffer {
            require(limit == null || limit >= 0)
            return ChunkVecBuffer(limit)
        }
    }
}

/** KMP filled-prefix representation of the source BorrowedBuf/BorrowedCursor operations. */
internal class ReadBuffer(
    private val destination: MutableByteSlice,
) {
    private var filledLength = 0
    internal val capacity: Int get() = destination.size - filledLength
    internal fun filled(): ByteSlice = destination.slice(0, filledLength)
    internal fun clear() {
        filledLength = 0
    }
    internal fun append(bytes: ByteSlice) {
        require(bytes.size <= capacity)
        bytes.storage.copyInto(destination.storage, destination.offset + filledLength, bytes.offset, bytes.offset + bytes.size)
        filledLength += bytes.size
    }
}

internal class InvalidVectoredWrite(
    message: String,
) : Exception(message)
