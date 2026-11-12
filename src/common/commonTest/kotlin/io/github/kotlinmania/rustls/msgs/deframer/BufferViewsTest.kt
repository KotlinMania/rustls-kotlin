package io.github.kotlinmania.rustls.msgs.deframer

import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.PeerMisbehaved
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.codec.BufferReader
import io.github.kotlinmania.rustls.msgs.codec.ByteRange
import io.github.kotlinmania.rustls.msgs.codec.ByteSlice
import io.github.kotlinmania.rustls.msgs.codec.MutableByteSlice
import io.github.kotlinmania.rustls.msgs.deframer.buffers.BufferProgress
import io.github.kotlinmania.rustls.msgs.deframer.buffers.Coalescer
import io.github.kotlinmania.rustls.msgs.deframer.buffers.DeframerSliceBuffer
import io.github.kotlinmania.rustls.msgs.deframer.buffers.DeframerVecBuffer
import io.github.kotlinmania.rustls.msgs.deframer.buffers.Locator
import io.github.kotlinmania.rustls.msgs.message.inbound.InboundOpaqueMessage
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

class BufferViewsTest {
    @Test
    fun locationsRetainStorageIdentityAndOverlapCopiesAreSafe() {
        val bytes = byteArrayOf(0, 1, 2, 3, 4, 5, 6, 7)
        val whole = MutableByteSlice.from(bytes)
        val within = whole.slice(1, 7)
        val locator = Locator.new(within)
        assertEquals(ByteRange(1, 4), locator.locate(whole.slice(2, 5)))
        assertFalse(locator.fullyContains(ByteSlice.from(byteArrayOf(2, 3, 4))))
        assertFalse(locator.fullyContains(whole.slice(0, 3)))
        val coalescer = Coalescer.new(within)
        coalescer.copyWithin(ByteRange(0, 4), ByteRange(2, 6))
        assertEquals(listOf<UByte>(1u, 2u, 1u, 2u, 3u, 4u), within)
        coalescer.delocator().sliceFromRange(ByteRange(2, 6)).also {
            within[2] = 99u
            assertEquals(99u.toUByte(), it[0])
        }
    }

    @Test
    fun discardAccountingRetainsUnprocessedAndBorrowedData() {
        val progress = BufferProgress.new(9)
        progress.addDiscard(4)
        assertEquals(4, progress.takeDiscard())
        assertEquals(5, progress.processed())
        progress.addProcessed(2)
        progress.addDiscard(10)
        val copy = progress.clone()
        assertEquals(10, progress.takeDiscard())
        assertEquals(0, progress.processed())
        assertEquals(0, progress.takeDiscard())
        assertEquals(10, copy.takeDiscard())
        val view = MutableByteSlice.from(byteArrayOf(1, 2, 3, 4))
        val buffer = DeframerSliceBuffer.new(view)
        buffer.queueDiscard(2)
        assertEquals(2, buffer.pendingDiscard())
        buffer.filledMut()[0] = 8u
        assertEquals(8u.toUByte(), view[2])
    }

    @Test
    fun readsEnforceWireAndHandshakeLimitsAndPreserveFailures() {
        val buffer = DeframerVecBuffer()
        val reader =
            BufferReader { dest ->
                for (i in dest.indices) dest[i] = 42u
                Result.success(dest.size)
            }
        var read = 0
        while (true) {
            val result = buffer.read(reader, false)
            if (result.isFailure) break
            read += result.getOrThrow()
        }
        assertEquals(16384 + 2048 + 5, read)
        assertEquals(read, buffer.filled().size)
        buffer.discard(read - 3)
        assertEquals(listOf<UByte>(42u, 42u, 42u), buffer.filled())
        buffer.discard(99)
        assertTrue(buffer.filled().isEmpty())
        val sentinel = IllegalStateException("read failed")
        assertSame(sentinel, buffer.read(BufferReader { Result.failure(sentinel) }, true).exceptionOrNull())
        assertTrue(buffer.filled().isEmpty())
        var handshakeBytes = 0
        while (true) {
            val result = buffer.read(reader, true)
            if (result.isFailure) break
            handshakeBytes += result.getOrThrow()
        }
        assertEquals(65535, handshakeBytes)
        buffer.discard(handshakeBytes)
        assertEquals(4096, buffer.read(reader, false).getOrThrow())
        buffer.filledMut()[0] = 7u
        assertEquals(7u.toUByte(), buffer.filled()[0])
        val range = buffer.extend(listOf(8u, 9u))
        assertEquals(ByteRange(4096, 4098), range)
    }

    @Test
    fun tls13UnpaddingPreservesViewsAndRejectsIllegalRecords() {
        val bytes = byteArrayOf(10, 11, 23, 0, 0)
        val opaque = InboundOpaqueMessage.new(ContentType.ApplicationData, ProtocolVersion.Tlsv12, MutableByteSlice.from(bytes))
        val plain = opaque.intoTls13UnpaddedMessage().getOrThrow()
        assertEquals(ContentType.ApplicationData, plain.typ)
        assertEquals(ProtocolVersion.Tlsv13, plain.version)
        assertEquals(listOf<UByte>(10u, 11u), plain.payload)
        bytes[0] = 99
        assertEquals(99u.toUByte(), plain.payload[0])
        val zeros = InboundOpaqueMessage.new(ContentType.ApplicationData, ProtocolVersion.Tlsv12, MutableByteSlice.from(ByteArray(4)))
        assertEquals(Error.PeerMisbehaved(PeerMisbehaved.IllegalTlsInnerPlaintext), zeros.intoTls13UnpaddedMessage().exceptionOrNull())
        val tooLarge = InboundOpaqueMessage.new(ContentType.ApplicationData, ProtocolVersion.Tlsv12, MutableByteSlice.from(ByteArray(16386)))
        assertSame(Error.PeerSentOversizedRecord, tooLarge.intoTls13UnpaddedMessage().exceptionOrNull())
    }
}
