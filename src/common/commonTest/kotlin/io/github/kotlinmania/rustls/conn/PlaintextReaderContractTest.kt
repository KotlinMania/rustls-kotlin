package io.github.kotlinmania.rustls.conn

import io.github.kotlinmania.rustls.msgs.codec.ByteSlice
import io.github.kotlinmania.rustls.msgs.codec.MutableByteSlice
import io.github.kotlinmania.rustls.vecbuf.ChunkVecBuffer
import io.github.kotlinmania.rustls.vecbuf.ReadBuffer
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertSame
import kotlin.test.assertTrue

// Real plaintext-buffer/EOF contracts for conn.rs Reader; no successful TLS or crypto is simulated.
class PlaintextReaderContractTest {
    @Test fun emptyOpenReaderReportsWouldBlockWithoutConsumingBuffer() {
        val buffer = ChunkVecBuffer.new(null)
        val reader = Reader(buffer, false, false)
        assertSame(PlaintextReadError.WouldBlock, reader.read(MutableByteSlice.from(ByteArray(1))).exceptionOrNull())
        assertSame(PlaintextReadError.WouldBlock, reader.fillBuf().exceptionOrNull())
        assertTrue(buffer.isEmpty())
        buffer.append(byteArrayOf(7, 8))
        assertContentEquals(byteArrayOf(7, 8), reader.fillBuf().getOrThrow().toByteArray())
    }

    @Test fun zeroLengthDestinationsSucceedInAllClosureStates() {
        for (closed in listOf(false, true)) {
            for (eof in listOf(false, true)) {
                val reader = Reader(ChunkVecBuffer.new(null), closed, eof)
                assertEquals(0, reader.read(MutableByteSlice.from(ByteArray(0))).getOrThrow())
                val cursor = ReadBuffer(MutableByteSlice.from(ByteArray(0)))
                reader.readBuf(cursor).getOrThrow()
                assertEquals(0, cursor.filled().size)
            }
        }
    }

    @Test fun bufferedBytesAreDrainedBeforeClosureOrEofIsReported() {
        for (closed in listOf(false, true)) {
            for (eof in listOf(false, true)) {
                val buffer = ChunkVecBuffer.new(null)
                buffer.append(byteArrayOf(1, 2))
                buffer.append(byteArrayOf(3, 4, 5))
                val reader = Reader(buffer, closed, eof)
                val output = ByteArray(7) { 85 }
                assertEquals(3, reader.read(MutableByteSlice.from(output).slice(2, 5)).getOrThrow())
                assertContentEquals(byteArrayOf(85, 85, 1, 2, 3, 85, 85), output)
                assertEquals(2, reader.read(MutableByteSlice.from(output).slice(3, 6)).getOrThrow())
                assertContentEquals(byteArrayOf(85, 85, 1, 4, 5, 85, 85), output)
                val result = reader.read(MutableByteSlice.from(output))
                when {
                    closed -> assertEquals(0, result.getOrThrow())
                    eof -> assertSame(PlaintextReadError.UnexpectedEof, result.exceptionOrNull())
                    else -> assertSame(PlaintextReadError.WouldBlock, result.exceptionOrNull())
                }
            }
        }
    }

    @Test fun fillAndConsumeBorrowOnlyTheFirstContiguousChunk() {
        val first = byteArrayOf(1, 2)
        val second = byteArrayOf(3, 4, 5)
        val buffer = ChunkVecBuffer.new(null)
        buffer.append(first)
        buffer.append(second)
        val reader = Reader(buffer, false, false)
        val view = reader.fillBuf().getOrThrow()
        assertSame(first, view.storage)
        assertEquals(2, view.size)
        reader.consume(1)
        val remainder = reader.fillBuf().getOrThrow()
        assertSame(first, remainder.storage)
        assertEquals(1, remainder.offset)
        assertEquals(listOf<UByte>(2u), remainder)
        reader.consume(0)
        assertEquals(4, buffer.len())
        reader.consume(1)
        assertSame(second, reader.fillBuf().getOrThrow().storage)
        assertEquals(listOf<UByte>(3u, 4u, 5u), reader.fillBuf().getOrThrow())
    }

    @Test fun intoFirstChunkConsumesTheReaderOnSuccessAndFailure() {
        val bytes = byteArrayOf(9, 8, 7)
        val buffer = ChunkVecBuffer.new(null)
        buffer.append(bytes)
        val reader = Reader(buffer, false, false)
        val chunk = reader.intoFirstChunk().getOrThrow()
        assertSame(bytes, chunk.storage)
        assertEquals(listOf<UByte>(9u, 8u, 7u), chunk)
        assertEquals(3, buffer.len())
        assertFailsWith<IllegalStateException> { reader.read(MutableByteSlice.from(ByteArray(1))) }
        assertFailsWith<IllegalStateException> { reader.fillBuf() }
        assertFailsWith<IllegalStateException> { reader.consume(1) }
        assertFailsWith<IllegalStateException> { reader.intoFirstChunk() }
        val empty = Reader(ChunkVecBuffer.new(null), false, false)
        assertSame(PlaintextReadError.WouldBlock, empty.intoFirstChunk().exceptionOrNull())
        assertFailsWith<IllegalStateException> { empty.fillBuf() }
    }

    @Test fun cursorReadingPreservesFilledPrefixAndRemainingCapacity() {
        val buffer = ChunkVecBuffer.new(null)
        buffer.append(byteArrayOf(1, 2, 3, 4))
        val reader = Reader(buffer, false, false)
        val destination = ByteArray(8) { 85 }
        val cursor = ReadBuffer(MutableByteSlice.from(destination).slice(1, 6))
        cursor.append(ByteSlice.from(byteArrayOf(9, 8)))
        reader.readBuf(cursor).getOrThrow()
        assertContentEquals(byteArrayOf(85, 9, 8, 1, 2, 3, 85, 85), destination)
        assertEquals(0, cursor.capacity)
        assertEquals(listOf<UByte>(9u, 8u, 1u, 2u, 3u), cursor.filled())
        assertEquals(listOf<UByte>(4u), reader.fillBuf().getOrThrow())
        reader.readBuf(cursor).getOrThrow()
        assertEquals(1, buffer.len())
        val next = ReadBuffer(MutableByteSlice.from(ByteArray(3)))
        reader.readBuf(next).getOrThrow()
        assertEquals(listOf<UByte>(4u), next.filled())
        assertSame(PlaintextReadError.WouldBlock, reader.readBuf(next).exceptionOrNull())
    }

    @Test fun cleanCloseTakesPrecedenceOverTransportEof() {
        val closed = Reader(ChunkVecBuffer.new(null), true, true)
        assertEquals(0, closed.read(MutableByteSlice.from(ByteArray(1))).getOrThrow())
        assertTrue(closed.fillBuf().getOrThrow().isEmpty())
        val cursor = ReadBuffer(MutableByteSlice.from(ByteArray(1)))
        closed.readBuf(cursor).getOrThrow()
        assertEquals(0, cursor.filled().size)
        val unclean = Reader(ChunkVecBuffer.new(null), false, true)
        val error = assertIs<PlaintextReadError.UnexpectedEof>(unclean.fillBuf().exceptionOrNull())
        assertEquals("peer closed connection without sending TLS close_notify: https://docs.rs/rustls/latest/rustls/manual/_03_howto/index.html#unexpected-eof", error.message)
        assertSame(error, unclean.readBuf(ReadBuffer(MutableByteSlice.from(ByteArray(1)))).exceptionOrNull())
    }

    @Test fun invalidConsumeCannotDiscardPlaintext() {
        val buffer = ChunkVecBuffer.new(null)
        buffer.append(byteArrayOf(1, 2))
        buffer.append(byteArrayOf(3))
        val reader = Reader(buffer, false, false)
        assertFailsWith<IllegalArgumentException> { reader.consume(-1) }
        assertFailsWith<IllegalStateException> { reader.consume(3) }
        val output = ByteArray(3)
        assertEquals(3, reader.read(MutableByteSlice.from(output)).getOrThrow())
        assertContentEquals(byteArrayOf(1, 2, 3), output)
    }
}
