package io.github.kotlinmania.rustls.msgs

import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.msgs.alert.AlertMessagePayload
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.base.PayloadU16
import io.github.kotlinmania.rustls.msgs.base.PayloadU24
import io.github.kotlinmania.rustls.msgs.base.PayloadU8
import io.github.kotlinmania.rustls.msgs.enums.AlertLevel
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class BaseAndAlertTest {
    @Test
    fun testPayloadCodec() {
        val bytes = listOf<UByte>(1u, 2u, 3u, 4u)
        val payload = Payload.new(bytes)
        assertEquals(bytes, payload.bytes())
        assertEquals(bytes, payload.intoVec())

        val encoded = payload.getEncoding()
        assertEquals(bytes, encoded)

        val decoded = Payload.codec.readBytes(encoded).getOrThrow()
        assertEquals(payload.bytes(), decoded.bytes())
        assertTrue(decoded is Payload.Borrowed)
        assertNotEquals(payload, decoded)
    }

    @Test
    fun testPayloadU24Codec() {
        val bytes = listOf<UByte>(10u, 20u, 30u)
        val p24 = PayloadU24(Payload.new(bytes))
        val encoded = p24.getEncoding()
        assertEquals(6, encoded.size) // 3 bytes length + 3 bytes payload
        assertEquals(0u.toUByte(), encoded[0])
        assertEquals(0u.toUByte(), encoded[1])
        assertEquals(3u.toUByte(), encoded[2])
        assertEquals(10u.toUByte(), encoded[3])
        assertEquals(20u.toUByte(), encoded[4])
        assertEquals(30u.toUByte(), encoded[5])

        val decoded = PayloadU24.readBytes(encoded).getOrThrow()
        assertEquals(p24.value.bytes(), decoded.value.bytes())
        assertTrue(decoded.value is Payload.Borrowed)
    }

    @Test
    fun testPayloadU16Codec() {
        val bytes = listOf<UByte>(5u, 6u, 7u)
        val p16 = PayloadU16.new(bytes)
        val encoded = p16.getEncoding()
        assertEquals(5, encoded.size) // 2 bytes length + 3 bytes payload
        assertEquals(0u.toUByte(), encoded[0])
        assertEquals(3u.toUByte(), encoded[1])

        val decoded = PayloadU16.readBytes(encoded).getOrThrow()
        assertEquals(p16, decoded)
    }

    @Test
    fun testPayloadU8Codec() {
        val bytes = listOf<UByte>(9u, 8u)
        val p8 = PayloadU8.new(bytes)
        val encoded = p8.getEncoding()
        assertEquals(3, encoded.size) // 1 byte length + 2 bytes payload
        assertEquals(2u.toUByte(), encoded[0])

        val decoded = PayloadU8.readBytes(encoded).getOrThrow()
        assertEquals(p8, decoded)
    }

    @Test
    fun testAlertMessagePayloadCodec() {
        val alert = AlertMessagePayload(AlertLevel.Fatal, AlertDescription.HandshakeFailure)
        val encoded = alert.getEncoding()
        assertEquals(2, encoded.size)
        assertEquals(2u.toUByte(), encoded[0])
        assertEquals(40u.toUByte(), encoded[1])

        val decoded = AlertMessagePayload.readBytes(encoded).getOrThrow()
        assertEquals(alert.level, decoded.level)
        assertEquals(alert.description, decoded.description)
    }
}
