// port-lint: tests src/msgs/deframer/handshake.rs
package io.github.kotlinmania.rustls.msgs.deframer

import io.github.kotlinmania.rustls.InvalidMessage
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.codec.ByteSlice
import io.github.kotlinmania.rustls.msgs.codec.MutableByteSlice
import io.github.kotlinmania.rustls.msgs.deframer.buffers.Locator
import io.github.kotlinmania.rustls.msgs.deframer.handshake.HandshakeDeframer
import io.github.kotlinmania.rustls.msgs.message.inbound.InboundPlainMessage
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class HandshakeTest {
    private fun addBytes(hs: HandshakeDeframer, slice: ByteSlice, within: ByteSlice) {
        val msg = InboundPlainMessage(ContentType.Handshake, ProtocolVersion.Tlsv13, slice)
        val locator = Locator.new(within)
        hs.inputMessage(msg, locator, locator.locate(slice).end)
    }

    @Test
    fun coalesce() {
        val input = MutableByteSlice.from(byteArrayOf(0, 0, 0, 0x21, 0, 0, 0, 0, 1, -1, 0, 1))
        val hs = HandshakeDeframer()
        addBytes(hs, input.slice(3, 4), input)
        assertNull(hs.requiresCoalesce())
        addBytes(hs, input.slice(4, 6), input)
        assertEquals(0, hs.requiresCoalesce())
        addBytes(hs, input.slice(8, 10), input)
        assertEquals(0, hs.requiresCoalesce())
        hs.coalesce(input).getOrThrow()
        val (msg, discard) = hs.iter(input).use { it.next()!! }
        assertEquals(ContentType.Handshake, msg.typ)
        assertEquals(ProtocolVersion.Tlsv13, msg.version)
        assertEquals(listOf<UByte>(0x21u, 0u, 0u, 1u, 0xffu), msg.payload)
        assertEquals(listOf<UByte>(0u, 1u), input.slice(discard, input.size))
    }

    @Test
    fun append() {
        val input = MutableByteSlice.from(byteArrayOf(0, 0, 0, 0x21, 0, 0, 5, 0, 0, 1, 2, 3, 4, 5, 0))
        val hs = HandshakeDeframer()
        addBytes(hs, input.slice(3, 7), input)
        addBytes(hs, input.slice(9, 14), input)
        assertEquals(2, hs.spans.size)
        hs.coalesce(input).getOrThrow()
        assertEquals(1, hs.spans.size)
        val (msg, discard) = hs.iter(input).use { it.next()!! }
        assertEquals(ContentType.Handshake, msg.typ)
        assertEquals(ProtocolVersion.Tlsv13, msg.version)
        assertEquals(listOf<UByte>(0x21u, 0u, 0u, 5u, 1u, 2u, 3u, 4u, 5u), msg.payload)
        assertEquals(listOf<UByte>(0u), input.slice(discard, input.size))
    }

    @Test
    fun coalesceRejectsExcessSizeMessage() {
        val input = MutableByteSlice.from(byteArrayOf(0x21, 1, 0, -1, 0, -85, -1))
        val hs = HandshakeDeframer()
        // Split the header over multiple messages; the limit must be checked after coalescing.
        addBytes(hs, input.slice(0, 3), input)
        addBytes(hs, input.slice(4, 6), input)
        assertEquals(InvalidMessage.HandshakePayloadTooLarge, hs.coalesce(input).exceptionOrNull())
    }

    @Test
    fun iterOnlyReturnsFullMessages() {
        val input = ByteSlice.from(byteArrayOf(0, 0, 0, 0x21, 0, 0, 1, -85, 0x21, 0, 0, 1))
        val hs = HandshakeDeframer()
        addBytes(hs, input.slice(3, 8), input)
        addBytes(hs, input.slice(8, 12), input)
        hs.iter(input).use { iter ->
            val (msg, discard) = iter.next()!!
            assertNull(iter.next())
            assertEquals(ContentType.Handshake, msg.typ)
            assertEquals(ProtocolVersion.Tlsv13, msg.version)
            assertEquals(listOf<UByte>(0x21u, 0u, 0u, 1u, 0xabu), msg.payload)
            assertEquals(0, discard)
        }
    }
}
