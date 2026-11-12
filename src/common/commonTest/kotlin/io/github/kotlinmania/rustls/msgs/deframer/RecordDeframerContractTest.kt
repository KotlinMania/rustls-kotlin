package io.github.kotlinmania.rustls.msgs.deframer

import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.InvalidMessage
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.msgs.codec.MutableByteSlice
import io.github.kotlinmania.rustls.msgs.deframer.buffers.Locator
import io.github.kotlinmania.rustls.msgs.deframer.handshake.HandshakeDeframer
import kotlin.test.Test
import kotlin.test.assertFailsWith

class RecordDeframerContractTest {
    private fun bytes(vararg values: Int): ByteArray = values.map { it.toByte() }.toByteArray()
    private fun record(body: ByteArray, typ: Int = 23): ByteArray = bytes(typ, 3, 3, body.size ushr 8, body.size and 255) + body

    @Test fun everyIncompleteTailPreservesConsumedPrefix() {
        val first = record(bytes(1, 2))
        val second = record(bytes(3, 4, 5))
        for (size in 0 until second.size) {
            val storage = first + second.copyOf(size)
            val before = storage.copyOf()
            val iter = DeframerIter.new(MutableByteSlice.from(storage))
            check(iter.next()!!.getOrThrow().payload == listOf<UByte>(1u, 2u))
            check(iter.bytesConsumed() == first.size)
            repeat(2) {
                check(iter.next() == null)
                check(iter.bytesConsumed() == first.size)
            }
            check(storage.contentEquals(before))
        }
    }

    @Test fun payloadsBorrowDisjointOffsetWindows() {
        val first = record(bytes(10))
        val second = record(bytes(11, 12))
        val storage = bytes(9, 8, 7) + first + second + bytes(6, 5)
        val window = MutableByteSlice.from(storage).slice(3, 3 + first.size + second.size)
        val header = window.take(5)
        val iter = DeframerIter.new(window)
        val a = iter.next()!!.getOrThrow()
        val b = iter.next()!!.getOrThrow()
        a.payload[0] = 0xaau
        b.payload[1] = 0xbbu
        check(storage[8].toUByte() == 0xaau.toUByte())
        check(storage[15].toUByte() == 0xbbu.toUByte())
        check(b.payload[0] == 11u.toUByte())
        check(window.take(5) == header)
        check(storage.take(3) == bytes(9, 8, 7).toList())
        check(storage.takeLast(2) == bytes(6, 5).toList())
        check(iter.bytesConsumed() == first.size + second.size)
    }

    @Test fun fatalHeaderErrorsNeverConsumeTheirRecord() {
        val cases =
            listOf(
                bytes(99, 3, 3, 0, 0) to InvalidMessage.InvalidContentType,
                bytes(23, 2, 1, 0, 0) to InvalidMessage.UnknownProtocolVersion,
                bytes(22, 3, 3, 0, 0) to InvalidMessage.InvalidEmptyPayload,
                bytes(23, 3, 3, 72, 0) to InvalidMessage.MessageTooLarge,
            )
        val first = record(bytes(0))
        for ((bad, expected) in cases) {
            val iter = DeframerIter.new(MutableByteSlice.from(first + bad))
            iter.next()!!.getOrThrow()
            repeat(2) {
                val error = iter.next()!!.exceptionOrNull()
                check(error is Error.InvalidMessage && error.error == expected)
                check(iter.bytesConsumed() == first.size)
            }
        }
    }

    @Test fun kotlinAvailabilityDoesNotAdvanceConsumption() {
        val data = record(bytes()) + record(bytes(1, 2))
        val iter = DeframerIter.new(MutableByteSlice.from(data))
        val adapter = iter.iterator()
        repeat(3) {
            check(adapter.hasNext())
            check(iter.bytesConsumed() == 0)
        }
        check(
            adapter
                .next()
                .getOrThrow()
                .payload
                .isEmpty(),
        )
        check(iter.bytesConsumed() == 5)
        repeat(3) {
            check(adapter.hasNext())
            check(iter.bytesConsumed() == 5)
        }
        check(adapter.next().getOrThrow().payload == listOf<UByte>(1u, 2u))
        check(iter.bytesConsumed() == data.size)
        check(!adapter.hasNext())
        assertFailsWith<NoSuchElementException> { adapter.next() }
    }

    @Test fun fuzzEntryCopiesInputAndStopsOnMalformedRecords() {
        for (typ in 0..255) {
            val input = bytes(typ, 3, 3, 0, 1, 0).map { it.toUByte() }.toMutableList()
            val before = input.toList()
            fuzzDeframer(input)
            check(input == before)
        }
        val records = record(bytes(1, 2)) + record(bytes(3)) + bytes(255)
        for (length in 0..records.size) {
            val prefix = records.take(length).map { it.toUByte() }
            fuzzDeframer(prefix)
        }
    }

    @Test fun wireRecordsFeedActualHandshakeCoalescing() {
        val handshake = bytes(0x21, 0, 0, 3, 0xa1, 0xb2, 0xc3)
        val storage = record(handshake.copyOfRange(0, 2), 22) + record(handshake.copyOfRange(2, handshake.size), 22)
        val input = MutableByteSlice.from(storage)
        val locator = Locator.new(input)
        val records = DeframerIter.new(input)
        val hs = HandshakeDeframer()
        for (result in records) {
            val plain = result.getOrThrow().intoPlainMessage()
            hs.inputMessage(plain, locator, records.bytesConsumed())
        }
        check(records.bytesConsumed() == storage.size)
        check(hs.requiresCoalesce() == 0)
        hs.coalesce(input).getOrThrow()
        hs.iter(input).use { iter ->
            val (message, discard) = iter.next()!!
            check(message.typ == ContentType.Handshake)
            check(message.payload.toByteArray().contentEquals(handshake))
            check(discard == storage.size)
            check(iter.next() == null)
        }
    }
}
