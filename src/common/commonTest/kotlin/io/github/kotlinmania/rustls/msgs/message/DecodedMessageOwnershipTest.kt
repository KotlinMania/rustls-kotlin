package io.github.kotlinmania.rustls.msgs.message

import io.github.kotlinmania.rustls.crypto.ring.hash.SHA256
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.HandshakeType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.hashhs.HandshakeHashBuffer
import io.github.kotlinmania.rustls.msgs.codec.ByteSlice
import io.github.kotlinmania.rustls.msgs.enums.KeyUpdateRequest
import io.github.kotlinmania.rustls.msgs.handshake.HandshakePayload
import io.github.kotlinmania.rustls.msgs.message.inbound.InboundPlainMessage
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class DecodedMessageOwnershipTest {
    @Test
    fun owningConversionDetachesParsedAndEncodedPlaintext() {
        val bytes = byteArrayOf(24, 0, 0, 1, 1)
        val inbound = InboundPlainMessage(ContentType.Handshake, ProtocolVersion.Tlsv13, ByteSlice.from(bytes))
        val borrowed = Message.tryFrom(inbound).getOrThrow()
        assertTrue(borrowed.isHandshakeType(HandshakeType.KeyUpdate))
        val owned = borrowed.intoOwned()
        assertFailsWith<IllegalStateException> { borrowed.payload }
        bytes[4] = 0
        val payload = owned.payload as MessagePayload.Handshake
        assertEquals(KeyUpdateRequest.UpdateRequested, (payload.parsed.value as HandshakePayload.KeyUpdate).value)
        assertEquals(listOf<UByte>(24u, 0u, 0u, 1u, 1u), payload.encoded.bytes())
        assertEquals(listOf<UByte>(22u, 3u, 4u, 0u, 5u, 24u, 0u, 0u, 1u, 1u), owned.intoWireBytes())
    }

    @Test
    fun originalEncodingDrivesSerializationAndTranscript() {
        // The root parser has no additional whole-reader exhaustion check; retain that behavior.
        val bytes = listOf<UByte>(24u, 0u, 0u, 1u, 1u, 127u)
        val payload = MessagePayload.new(ContentType.Handshake, ProtocolVersion.Tlsv13, bytes).getOrThrow() as MessagePayload.Handshake
        payload.parsed.value = HandshakePayload.KeyUpdate(KeyUpdateRequest.UpdateNotRequested)
        val encoded = mutableListOf<UByte>()
        payload.encode(encoded)
        assertEquals(bytes, encoded)
        assertNotEquals(bytes, payload.parsed.getEncoding())
        val transcript = HandshakeHashBuffer.new()
        transcript.addMessage(Message(ProtocolVersion.Tlsv13, payload))
        val expected = "fddd1636694b7799d06bd0e683f7d80185cc85ef007e579e12ce18dae856f850".chunked(2).map { it.toInt(16).toUByte() }
        assertEquals(expected, transcript.startHash(SHA256).currentHash().asRef())
    }
}
