package io.github.kotlinmania.rustls.vecbuf

import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.codec.ByteSlice
import io.github.kotlinmania.rustls.msgs.codec.MutableByteSlice
import io.github.kotlinmania.rustls.msgs.codec.Reader
import io.github.kotlinmania.rustls.msgs.fragmenter.MessageFragmenter
import io.github.kotlinmania.rustls.msgs.message.MessageError
import io.github.kotlinmania.rustls.msgs.message.PlainMessage
import io.github.kotlinmania.rustls.msgs.message.outbound.*
import kotlin.test.Test
import kotlin.test.assertFailsWith

class RecordIoContractTest {
    private fun bytes(vararg values: Int): List<UByte> = values.map { it.toUByte() }

    @Test fun recordHeaderErrorsAndVersionGuard() {
        val header = bytes(23, 3, 3, 0, 1)
        for (length in 0..4) check(OutboundOpaqueMessage.read(Reader.init(header.take(length))).exceptionOrNull() is MessageError.TooShortForHeader)
        check(OutboundOpaqueMessage.read(Reader.init(header)).exceptionOrNull() is MessageError.TooShortForLength)
        check(OutboundOpaqueMessage.read(Reader.init(bytes(99, 3, 3, 0, 0))).exceptionOrNull() is MessageError.InvalidContentType)
        check(OutboundOpaqueMessage.read(Reader.init(bytes(23, 2, 1, 0, 0))).exceptionOrNull() is MessageError.UnknownProtocolVersion)
        check(OutboundOpaqueMessage.read(Reader.init(bytes(23, 3, 5, 0, 0))).isSuccess)
        check(OutboundOpaqueMessage.read(Reader.init(bytes(23, 254, 253, 0, 0))).isSuccess)
        check(OutboundOpaqueMessage.read(Reader.init(bytes(22, 3, 3, 0, 0))).exceptionOrNull() is MessageError.InvalidEmptyPayload)
        check(OutboundOpaqueMessage.read(Reader.init(bytes(23, 3, 3, 72, 0))).exceptionOrNull() is MessageError.MessageTooLarge)
        check(OutboundOpaqueMessage.read(Reader.init(bytes(23, 3, 3, 71, 255) + List(18431) { 0u.toUByte() })).isSuccess)
    }

    @Test fun prefixedBodyViewsAndConsumption() {
        val payload = PrefixedPayload.from(bytes(1, 2, 3))
        val copy = payload.clone()
        payload.asMut()[1] = 9u
        check(payload.asRef() == bytes(1, 9, 3))
        check(copy.asRef() == bytes(1, 2, 3))
        payload.truncate(99)
        check(payload.asRef().size == 3)
        payload.truncate(2)
        val encoded = OutboundOpaqueMessage(ContentType.ApplicationData, ProtocolVersion.Tlsv12, payload).encode()
        check(encoded == bytes(23, 3, 3, 0, 2, 1, 9))
        assertFailsWith<IllegalStateException> { payload.asRef() }
    }

    @Test fun ownedPayloadCopiesAndBorrows() {
        val original = mutableListOf<UByte>(1u, 2u)
        val payload = Payload.Owned(original)
        original[0] = 9u
        check(payload.value == bytes(1, 2))
        check(payload.copy() == payload && payload.component1() == bytes(1, 2))
        val plain = PlainMessage(ContentType.ApplicationData, ProtocolVersion.Tlsv12, payload)
        val view = plain.borrowInbound().payload
        check(view === plain.borrowInbound().payload)
        check(plain.borrowOutbound().payload.toVec() == bytes(1, 2))
        plain.payload = Payload.Owned(bytes(3))
        check(plain.borrowInbound().payload == bytes(3))
        check(view == bytes(1, 2))
    }

    @Test fun fragmentationLimitsAndRemainingCount() {
        val fragmenter = MessageFragmenter.default()
        fragmenter.setMaxFragmentSize(32).getOrThrow()
        check(fragmenter.setMaxFragmentSize(31).isFailure)
        val iterator = fragmenter.fragmentPayload(ContentType.ApplicationData, ProtocolVersion.Tlsv12, OutboundChunks.from(List(55) { it.toUByte() }))
        check(iterator.len() == 3)
        check(iterator.next().payload.len() == 27)
        check(iterator.len() == 2)
        check(iterator.next().payload.len() == 27)
        check(iterator.next().payload.len() == 1)
        check(!iterator.hasNext())
        fragmenter.setMaxFragmentSize(null).getOrThrow()
        check(fragmenter.fragmentPayload(ContentType.ApplicationData, ProtocolVersion.Tlsv12, OutboundChunks.newEmpty()).len() == 0)
        val split = OutboundChunks.new(listOf(bytes(1), bytes(2))).splitAt(Int.MAX_VALUE)
        check(split.before.toVec() == bytes(1, 2) && split.after.isEmpty())
    }

    @Test fun vectoredWriterFailureAndOverreport() {
        val buffer = ChunkVecBuffer.new(null)
        repeat(65) { buffer.append(byteArrayOf(it.toByte())) }
        val failure = Exception("writer failure")
        check(buffer.writeTo { Result.failure(failure) }.exceptionOrNull() === failure)
        check(buffer.len() == 65)
        check(
            buffer
                .writeTo { slices ->
                    check(slices.size == 64)
                    Result.success(65)
                }.exceptionOrNull() is InvalidVectoredWrite,
        )
        check(buffer.len() == 1 && buffer.chunk() == bytes(64))
        val sink = mutableListOf<UByte>()
        check(
            buffer
                .writeTo { slices ->
                    slices.forEach { sink.addAll(it) }
                    Result.success(slices.sumOf { it.size })
                }.getOrThrow() == 1,
        )
        check(sink == bytes(64))
        check(buffer.writeTo { error("empty buffer must not invoke writer") }.getOrThrow() == 0)
    }

    @Test fun consumedPrefixesLimitsAndFilledCursor() {
        val buffer = ChunkVecBuffer.new(3)
        buffer.append(byteArrayOf(1, 2, 3))
        check(!buffer.isFull())
        buffer.append(byteArrayOf(4))
        check(buffer.isFull())
        buffer.consumeFirstChunk(1)
        check(buffer.peek() == bytes(1, 2, 3) && buffer.chunk() == bytes(2, 3))
        buffer.setLimit(1)
        check(buffer.applyLimit(2) == 0)
        check(
            buffer
                .writeTo { slices ->
                    check(slices.map { it.toList() } == listOf(bytes(2, 3), bytes(4)))
                    Result.success(1)
                }.getOrThrow() == 1,
        )
        check(buffer.pop()!!.contentEquals(byteArrayOf(3)))
        val cursor = ReadBuffer(MutableByteSlice.from(ByteArray(3)))
        cursor.append(ByteSlice.from(byteArrayOf(8, 9)))
        buffer.readBuf(cursor).getOrThrow()
        check(cursor.filled() == bytes(8, 9, 4) && buffer.isEmpty())
    }
}
