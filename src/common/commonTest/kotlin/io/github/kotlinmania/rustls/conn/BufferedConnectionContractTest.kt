package io.github.kotlinmania.rustls.conn

import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.commonstate.CommonState
import io.github.kotlinmania.rustls.commonstate.Side
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.enums.HandshakeType
import io.github.kotlinmania.rustls.msgs.codec.ByteSlice
import io.github.kotlinmania.rustls.msgs.codec.MutableByteSlice
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

// Actual buffer and transport behavior, with real terminal core states.
// No handshake state, cipher, verifier or successful TLS session is simulated.
class BufferedConnectionContractTest {
    private fun bytes(vararg v: Int): ByteArray = v.map { it.toByte() }.toByteArray()
    private fun record(type: Int, body: ByteArray): ByteArray = bytes(type, 3, 3, body.size ushr 8, body.size and 255) + body
    private fun connection(common: CommonState = CommonState.new(Side.Client), error: Error = Error.HandshakeNotComplete): ConnectionCommon<Unit> = ConnectionCommon.from(ConnectionCore(Result.failure(error), Unit, common))
    private class MemoryTransport(
        private val input: ByteArray = byteArrayOf(),
    ) : TlsIo {
        var offset = 0
        var reads = 0
        var writes = 0
        var flushes = 0
        var maxWrite = Int.MAX_VALUE
        var blockAfterWrites: Int? = null
        val output = mutableListOf<UByte>()
        val readErrors = ArrayDeque<Throwable>()
        val writeErrors = ArrayDeque<Throwable>()
        var flushError: Throwable? = null
        override fun read(destination: MutableByteSlice): Result<Int> {
            reads++
            if (readErrors.isNotEmpty()) return Result.failure(readErrors.removeFirst())
            val n = minOf(destination.size, input.size - offset)
            repeat(n) { destination[it] = input[offset + it].toUByte() }
            offset += n
            return Result.success(n)
        }
        override fun writeVectored(buffers: List<ByteSlice>): Result<Int> {
            writes++
            if (blockAfterWrites?.let { writes > it } == true) return Result.failure(TlsIoError(TlsIoErrorKind.WouldBlock, "write blocked"))
            if (writeErrors.isNotEmpty()) return Result.failure(writeErrors.removeFirst())
            val n = minOf(maxWrite, buffers.sumOf { it.size })
            var remaining = n
            for (buffer in buffers) {
                val used = minOf(remaining, buffer.size)
                repeat(used) { output.add(buffer[it]) }
                remaining -= used
            }
            return Result.success(n)
        }
        override fun flush(): Result<Unit> {
            flushes++
            return flushError?.let { Result.failure(it) } ?: Result.success(Unit)
        }
    }

    @Test fun actualWriterBuffersSingleAndVectoredPlaintextWithLimits() {
        connection().use { conn ->
            conn.setBufferLimit(5)
            val writer = conn.writer()
            assertEquals(2, writer.write(listOf(1u, 2u)).getOrThrow())
            assertEquals(3, writer.writeVectored(listOf(ByteSlice.from(bytes(3, 4)), ByteSlice.from(bytes(5, 6)))).getOrThrow())
            assertEquals(0, writer.write(listOf(7u)).getOrThrow())
            assertEquals(5, conn.sendablePlaintext.len())
            assertFalse(conn.commonState().wantsWrite())
            assertContentEquals(bytes(1, 2), checkNotNull(conn.sendablePlaintext.pop()))
            assertContentEquals(bytes(3, 4, 5), checkNotNull(conn.sendablePlaintext.pop()))
            assertTrue(writer.flush().isSuccess)
            conn.setBufferLimit(null)
            assertEquals(4, writer.write(listOf(8u, 9u, 10u, 11u)).getOrThrow())
        }
    }

    @Test fun emptyVectoredWriteDoesNotTakePendingRefreshButSingleEmptyWriteDoes() {
        connection().use { conn ->
            conn.commonState().refreshTrafficKeysPending = true
            assertEquals(0, conn.writer().writeVectored(emptyList()).getOrThrow())
            assertTrue(conn.commonState().refreshTrafficKeysPending)
            assertEquals(0, conn.writer().write(emptyList()).getOrThrow())
            assertFalse(conn.commonState().refreshTrafficKeysPending)
        }
    }

    @Test fun tlsOutputHonorsPartialWritesAndPreservesBytesOnErrors() {
        connection().use { conn ->
            conn.commonState().sendFatalAlert(AlertDescription.DecodeError, Error.General("decode"))
            val transport = MemoryTransport()
            transport.maxWrite = 2
            assertEquals(2, conn.writeTls(transport).getOrThrow())
            val blocked = TlsIoError(TlsIoErrorKind.WouldBlock, "blocked")
            transport.writeErrors.add(blocked)
            assertSame(blocked, conn.writeTls(transport).exceptionOrNull())
            assertEquals(5, conn.commonState().currentIoState().tlsBytesToWrite())
            while (conn.commonState().wantsWrite()) conn.writeTls(transport).getOrThrow()
            assertContentEquals(bytes(21, 3, 3, 0, 2, 2, 50), transport.output.map { it.toByte() }.toByteArray())
            assertEquals(0, conn.writeTls(transport).getOrThrow())
        }
    }

    @Test fun readBackpressureAndCleanClosureDoNotCallTransport() {
        val common = CommonState.new(Side.Client)
        connection(common).use { conn ->
            val transport = MemoryTransport(bytes(1))
            common.receivedPlaintext.setLimit(0)
            common.receivedPlaintext.append(bytes(42))
            common.hasReceivedCloseNotify = true
            val error = assertIs<TlsIoError>(conn.readTls(transport).exceptionOrNull())
            assertEquals(TlsIoErrorKind.Other, error.kind)
            assertEquals("received plaintext buffer full", error.message)
            assertEquals(0, transport.reads)
            assertEquals(1, conn.reader().read(MutableByteSlice.from(ByteArray(1))).getOrThrow())
            assertEquals(0, conn.readTls(transport).getOrThrow())
            assertEquals(0, transport.reads)
            assertFalse(common.hasSeenEof)
        }
    }

    @Test fun onlySuccessfulZeroReadSetsTransportEofAndClosedWritersAreRejected() {
        val common = CommonState.new(Side.Client)
        val conn = connection(common)
        val writer = conn.writer()
        val transport = MemoryTransport()
        val interrupted = TlsIoError(TlsIoErrorKind.Interrupted, "interrupted")
        transport.readErrors.add(interrupted)
        assertSame(interrupted, conn.readTls(transport).exceptionOrNull())
        assertFalse(common.hasSeenEof)
        assertEquals(0, conn.readTls(transport).getOrThrow())
        assertTrue(common.hasSeenEof)
        assertSame(PlaintextReadError.UnexpectedEof, conn.reader().read(MutableByteSlice.from(ByteArray(1))).exceptionOrNull())
        common.receivedPlaintext.append(bytes(42))
        val reader = conn.reader()
        conn.close()
        conn.close()
        assertFailsWith<IllegalStateException> { reader.read(MutableByteSlice.from(ByteArray(1))) }
        assertFailsWith<IllegalStateException> { reader.fillBuf() }
        assertFailsWith<IllegalStateException> { reader.consume(1) }
        assertFailsWith<IllegalStateException> { reader.intoFirstChunk() }
        assertFailsWith<IllegalStateException> { writer.write(emptyList()) }
        assertFailsWith<IllegalStateException> { conn.commonState() }
        connection().use { consumed ->
            val retained = consumed.reader()
            assertEquals(Error.General("Secret extraction is disabled"), consumed.dangerousExtractSecrets().exceptionOrNull())
            assertFailsWith<IllegalStateException> { retained.fillBuf() }
        }
    }

    @Test fun firstHandshakeMessageDecodesAndDiscardsOnlyCompletedInput() {
        val wire = record(22, bytes(20, 0, 0, 3, 1, 2, 3))
        connection().use { conn ->
            assertEquals(wire.size - 1, conn.readTls(MemoryTransport(wire.copyOf(wire.size - 1))).getOrThrow())
            assertNull(conn.firstHandshakeMessage().getOrThrow())
            assertEquals(1, conn.readTls(MemoryTransport(wire.takeLast(1).toByteArray())).getOrThrow())
            val message = checkNotNull(conn.firstHandshakeMessage().getOrThrow())
            assertTrue(message.isHandshakeType(HandshakeType.Finished))
            assertNull(conn.firstHandshakeMessage().getOrThrow())
            assertFalse(conn.commonState().wantsWrite())
        }
    }

    @Test fun malformedFirstHandshakeQueuesRealDecodeAlertAndKeepsStoredError() {
        val fatal = Error.General("terminal")
        connection(error = fatal).use { conn ->
            conn.readTls(MemoryTransport(record(22, bytes(1, 0, 0, 0)))).getOrThrow()
            assertIs<Error.InvalidMessage>(conn.firstHandshakeMessage().exceptionOrNull())
            val transport = MemoryTransport()
            conn.writeTls(transport).getOrThrow()
            assertContentEquals(bytes(21, 3, 3, 0, 2, 2, 50), transport.output.map { it.toByte() }.toByteArray())
            assertEquals(fatal, conn.processNewPackets().exceptionOrNull())
        }
    }

    @Test fun completeIoPreservesPrimaryProtocolErrorAcrossInterruptedReadAndFailedFlush() {
        val fatal = Error.General("stored fatal")
        connection(error = fatal).use { conn ->
            val transport = MemoryTransport(bytes(1, 2, 3))
            transport.readErrors.add(TlsIoError(TlsIoErrorKind.Interrupted, "retry"))
            transport.flushError = TlsIoError(TlsIoErrorKind.Other, "flush failed")
            val failure = assertIs<TlsIoError>(conn.completeIo(transport).exceptionOrNull())
            assertEquals(TlsIoErrorKind.InvalidData, failure.kind)
            assertEquals(fatal, failure.cause)
            assertEquals(2, transport.reads)
            assertEquals(3, transport.offset)
            assertEquals(1, transport.flushes)
        }
        val common = CommonState.new(Side.Client)
        common.hasReceivedCloseNotify = true
        connection(common).use { conn ->
            val transport = MemoryTransport()
            assertEquals(0 to 0, conn.completeIo(transport).getOrThrow())
            assertEquals(0, transport.reads)
            assertEquals(0, transport.writes)
        }
    }

    @Test fun bufferAndWriterContractViolationsRetainRustIoErrorKinds() {
        connection().use { conn ->
            val transport = MemoryTransport(ByteArray(100000))
            var failure: Throwable? = null
            while (failure == null) failure = conn.readTls(transport).exceptionOrNull()
            assertEquals(TlsIoErrorKind.InvalidData, assertIs<TlsIoError>(failure).kind)
            assertFalse(conn.commonState().hasSeenEof)
        }
        connection().use { conn ->
            conn.commonState().sendFatalAlert(AlertDescription.DecodeError, Error.General("bad writer"))
            val illegal =
                object : TlsWriter {
                    override fun writeVectored(buffers: List<ByteSlice>): Result<Int> = Result.success(buffers.sumOf { it.size } + 1)
                    override fun flush(): Result<Unit> = Result.success(Unit)
                }
            assertEquals(TlsIoErrorKind.Other, assertIs<TlsIoError>(conn.writeTls(illegal).exceptionOrNull()).kind)
            assertFalse(conn.commonState().wantsWrite())
        }
    }

    @Test fun completeIoPreservesWriteProgressAndFlushFailureOrdering() {
        fun pending(): ConnectionCommon<Unit> = connection().also { it.commonState().sendFatalAlert(AlertDescription.DecodeError, Error.General("queued alert")) }
        pending().use { conn ->
            val transport = MemoryTransport()
            transport.blockAfterWrites = 0
            assertEquals(TlsIoErrorKind.WouldBlock, assertIs<TlsIoError>(conn.completeIo(transport).exceptionOrNull()).kind)
            assertEquals(0, transport.reads)
            assertEquals(0, transport.flushes)
        }
        pending().use { conn ->
            val transport = MemoryTransport()
            transport.maxWrite = 2
            transport.blockAfterWrites = 1
            assertEquals(0 to 2, conn.completeIo(transport).getOrThrow())
            assertEquals(5, conn.commonState().currentIoState().tlsBytesToWrite())
            assertContentEquals(bytes(21, 3), transport.output.map { it.toByte() }.toByteArray())
            assertEquals(0, transport.reads)
            assertEquals(1, transport.flushes)
        }
        pending().use { conn ->
            val transport = MemoryTransport()
            transport.maxWrite = 0
            assertEquals(0 to 0, conn.completeIo(transport).getOrThrow())
            assertEquals(1, transport.flushes)
            assertEquals(0, transport.reads)
            assertEquals(7, conn.commonState().currentIoState().tlsBytesToWrite())
        }
        pending().use { conn ->
            val transport = MemoryTransport()
            val failure = TlsIoError(TlsIoErrorKind.Other, "flush failed before protocol processing")
            transport.flushError = failure
            assertSame(failure, conn.completeIo(transport).exceptionOrNull())
            assertEquals(7, transport.output.size)
            assertEquals(0, transport.reads)
        }
    }
}
