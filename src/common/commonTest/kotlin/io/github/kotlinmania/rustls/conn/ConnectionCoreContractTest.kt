package io.github.kotlinmania.rustls.conn

import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.InvalidMessage
import io.github.kotlinmania.rustls.PeerMisbehaved
import io.github.kotlinmania.rustls.commonstate.CommonState
import io.github.kotlinmania.rustls.commonstate.Protocol
import io.github.kotlinmania.rustls.commonstate.Side
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.codec.MutableByteSlice
import io.github.kotlinmania.rustls.msgs.deframer.buffers.BufferProgress
import io.github.kotlinmania.rustls.msgs.deframer.buffers.DeframerVecBuffer
import io.github.kotlinmania.rustls.quic.QueuedHandshake
import io.github.kotlinmania.rustls.vecbuf.ChunkVecBuffer
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

// Real core storage/framing contracts, using the actual terminal-error representation.
// No protocol State, KernelState, cipher, successful handshake or verifier is simulated.
class ConnectionCoreContractTest {
    private fun bytes(vararg values: Int): ByteArray = values.map { it.toByte() }.toByteArray()
    private fun record(type: Int, body: ByteArray): ByteArray = bytes(type, 3, 3, body.size ushr 8, body.size and 255) + body
    private fun core(common: CommonState = CommonState.new(Side.Client), failure: Error = Error.HandshakeNotComplete): ConnectionCore<Unit> = ConnectionCore(Result.failure(failure), Unit, common)
    private fun input(wire: ByteArray): DeframerVecBuffer = DeframerVecBuffer().also { it.extend(wire.map { b -> b.toUByte() }) }

    @Test fun storedFatalErrorIsStickyAndDoesNotConsumeInput() {
        val error = Error.General("terminal error")
        core(failure = error).use { core ->
            val wire = record(21, bytes(1, 0))
            val buffer = input(wire)
            repeat(2) {
                assertEquals(error, core.processNewPackets(buffer, ChunkVecBuffer.new(null)).exceptionOrNull())
                assertContentEquals(wire, buffer.filled().toByteArray())
            }
            assertFalse(core.commonState.wantsWrite())
        }
    }

    @Test fun fragmentedHandshakeUsesTheActualReassemblyPipeline() {
        core().use { core ->
            val handshake = bytes(20, 0, 0, 3, 1, 2, 3)
            val wire = record(22, handshake.copyOfRange(0, 2)) + record(22, handshake.copyOfRange(2, handshake.size))
            val buffer = input(wire)
            val progress = core.hsDeframer.progress()
            val message = checkNotNull(core.deframe(null, buffer.filledMut(), progress).getOrThrow())
            assertEquals(ContentType.Handshake, message.typ)
            assertContentEquals(handshake, message.payload.toByteArray())
            assertTrue(core.commonState.alignedHandshake)
            assertFalse(core.hsDeframer.hasMessageReady())
            assertEquals(wire.size, progress.takeDiscard())
            buffer.discard(wire.size)
            assertTrue(buffer.filled().isEmpty())
        }
    }

    @Test fun incompleteRecordWaitsWithoutDiscardingAndThenCompletes() {
        core().use { core ->
            val wire = record(21, bytes(1, 0))
            val buffer = input(wire.copyOf(wire.size - 1))
            val progress = core.hsDeframer.progress()
            assertNull(core.deframe(null, buffer.filledMut(), progress).getOrThrow())
            assertEquals(0, progress.processed())
            assertEquals(0, progress.takeDiscard())
            assertContentEquals(wire.copyOf(wire.size - 1), buffer.filled().toByteArray())
            buffer.extend(listOf(wire.last().toUByte()))
            val result = checkNotNull(core.deframe(null, buffer.filledMut(), progress).getOrThrow())
            assertEquals(ContentType.Alert, result.typ)
            assertContentEquals(bytes(1, 0), result.payload.toByteArray())
            assertEquals(wire.size, progress.takeDiscard())
        }
    }

    @Test fun initialTls13AlertBorrowsTheCorrectOffsetWindow() {
        val common = CommonState.new(Side.Client)
        common.negotiatedVersion = ProtocolVersion.Tlsv13
        core(common).use { core ->
            val wire = record(21, bytes(1, 0))
            val storage = bytes(85, 85, 85) + wire + bytes(85, 85)
            val window = MutableByteSlice.from(storage).slice(3, 3 + wire.size)
            val progress = BufferProgress.new(0)
            val result = checkNotNull(core.deframe(null, window, progress).getOrThrow())
            assertSame(storage, result.payload.storage)
            assertEquals(8, result.payload.offset)
            assertContentEquals(bytes(1, 0), result.payload.toByteArray())
            assertEquals(wire.size, progress.takeDiscard())
            assertContentEquals(bytes(85, 85, 85), storage.copyOf(3))
            assertContentEquals(bytes(85, 85), storage.copyOfRange(storage.size - 2, storage.size))
        }
    }

    @Test fun malformedRecordQueuesTheActualFatalDecodeAlert() {
        core().use { core ->
            val wire = bytes(0, 3, 3, 0, 1, 9)
            val progress = BufferProgress.new(0)
            val error = assertIs<Error.InvalidMessage>(core.deframe(null, MutableByteSlice.from(wire), progress).exceptionOrNull())
            assertEquals(InvalidMessage.InvalidContentType, error.error)
            assertEquals(0, progress.processed())
            assertEquals(0, progress.takeDiscard())
            assertContentEquals(bytes(21, 3, 3, 0, 2, 2, 50), core.commonState.sendableTls.pop())
        }
    }

    @Test fun malformedQuicInputRecordsAlertWithoutTlsRecordOutput() {
        val common = CommonState.new(Side.Client)
        common.protocol = Protocol.Quic
        core(common).use { core ->
            assertIs<Error.InvalidMessage>(core.deframe(null, MutableByteSlice.from(bytes(0, 3, 3, 0, 1, 9)), BufferProgress.new(0)).exceptionOrNull())
            assertEquals(AlertDescription.DecodeError, common.quic.alert)
            assertFalse(common.wantsWrite())
        }
    }

    @Test fun otherRecordsCannotInterruptFragmentedHandshake() {
        core().use { core ->
            val first = record(22, bytes(20, 0))
            val wire = first + record(21, bytes(1, 0))
            val buffer = input(wire)
            val progress = core.hsDeframer.progress()
            val error = assertIs<Error.PeerMisbehaved>(core.deframe(null, buffer.filledMut(), progress).exceptionOrNull())
            assertEquals(PeerMisbehaved.MessageInterleavedWithHandshakeMessage, error.error)
            assertEquals(first.size, progress.processed())
            assertFalse(core.commonState.alignedHandshake)
        }
    }

    @Test fun emptyFragmentBudgetIs32AndNonemptyRecordResetsIt() {
        core().use { core ->
            val empty = record(23, byteArrayOf())
            val nonempty = record(23, bytes(42))
            val wire = ByteArray(empty.size * 32) + nonempty + ByteArray(empty.size * 33)
            repeat(32) { empty.copyInto(wire, it * empty.size) }
            repeat(33) { empty.copyInto(wire, empty.size * 32 + nonempty.size + it * empty.size) }
            val buffer = input(wire)
            val progress = core.hsDeframer.progress()
            repeat(65) { index ->
                val msg = checkNotNull(core.deframe(null, buffer.filledMut(), progress).getOrThrow())
                assertEquals(if (index == 32) listOf<UByte>(42u) else emptyList(), msg.payload)
                buffer.discard(progress.takeDiscard())
            }
            val error = assertIs<Error.PeerMisbehaved>(core.deframe(null, buffer.filledMut(), progress).exceptionOrNull())
            assertEquals(PeerMisbehaved.TooManyEmptyFragments, error.error)
            assertEquals(empty.size, buffer.filled().size)
            assertEquals(0, progress.processed())
        }
    }

    @Test fun oversizedHandshakeLengthIsConvertedToTlsError() {
        core().use { core ->
            val buffer = input(record(22, bytes(1, 1, 0, 0)))
            val error = assertIs<Error.InvalidMessage>(core.deframe(null, buffer.filledMut(), core.hsDeframer.progress()).exceptionOrNull())
            assertEquals(InvalidMessage.HandshakePayloadTooLarge, error.error)
        }
    }

    @Test fun storedErrorPreservesExporterOutputAndRefreshFlagSemantics() {
        val error = Error.General("terminal")
        core(failure = error).use { core ->
            val output = ByteArray(8) { 85 }
            assertEquals(error, core.exportKeyingMaterial(output, emptyList(), null).exceptionOrNull())
            assertContentEquals(ByteArray(8) { 85 }, output)
            assertEquals("export_keying_material with zero-length output", assertIs<Error.General>(core.exportKeyingMaterial(ByteArray(0), emptyList(), null).exceptionOrNull()).error)
            assertEquals(error, core.refreshTrafficKeys().exceptionOrNull())
            core.commonState.refreshTrafficKeysPending = true
            core.maybeRefreshTrafficKeys()
            assertFalse(core.commonState.refreshTrafficKeysPending)
            assertEquals(error, core.processNewPackets(DeframerVecBuffer(), ChunkVecBuffer.new(null)).exceptionOrNull())
        }
    }

    @Test fun extractionPreconditionsConsumeTheCoreEvenOnFailure() {
        val disabled = core()
        val common = disabled.commonState
        assertEquals("Secret extraction is disabled", assertIs<Error.General>(disabled.dangerousIntoKernelConnection().exceptionOrNull()).error)
        assertFailsWith<IllegalStateException> { disabled.refreshTrafficKeys() }
        assertFailsWith<IllegalStateException> { common.wantsRead() }
        val handshaking = core()
        handshaking.commonState.enableSecretExtraction = true
        assertSame(Error.HandshakeNotComplete, handshaking.dangerousExtractSecrets().exceptionOrNull())
        assertFailsWith<IllegalStateException> { handshaking.commonState }
    }

    @Test fun detachedQuicSurvivesCommonCloseAndClosedCoreRejectsCalls() {
        val common = CommonState.new(Side.Client)
        common.quic.hsQueue.addLast(QueuedHandshake(false, listOf(1u, 2u)))
        val moved = common.takeQuic()
        common.close()
        val output = mutableListOf<UByte>()
        assertNull(moved.writeHs(output))
        assertEquals(listOf<UByte>(1u, 2u), output)
        moved.close()
        val core = core()
        core.close()
        core.close()
        assertFailsWith<IllegalStateException> { core.deframe(null, MutableByteSlice.from(ByteArray(0)), BufferProgress.new(0)) }
        assertFailsWith<IllegalStateException> { core.exportKeyingMaterial(ByteArray(1), emptyList(), null) }
    }
}
