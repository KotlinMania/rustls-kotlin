package io.github.kotlinmania.rustls.msgs

import io.github.kotlinmania.rustls.InvalidMessage
import io.github.kotlinmania.rustls.msgs.codec.LengthPrefixedBuffer
import io.github.kotlinmania.rustls.msgs.codec.ListLength
import io.github.kotlinmania.rustls.msgs.codec.Reader
import io.github.kotlinmania.rustls.msgs.codec.U24
import io.github.kotlinmania.rustls.msgs.codec.codecUByte
import io.github.kotlinmania.rustls.msgs.codec.codecUInt
import io.github.kotlinmania.rustls.msgs.codec.codecULong
import io.github.kotlinmania.rustls.msgs.codec.codecUShort
import io.github.kotlinmania.rustls.msgs.codec.encode
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class CodecTest {
    @Test
    fun interruptedLengthPrefixedBufferLeavesMaximumLength() {
        val buf = mutableListOf<UByte>()
        val nested = LengthPrefixedBuffer.new(ListLength.U16, buf)
        nested.buf.add(0xaa.toUByte())
        assertEquals(3, nested.buf.size)
        assertEquals(0xff.toUByte(), nested.buf[0])
        assertEquals(0xff.toUByte(), nested.buf[1])
        assertEquals(0xaa.toUByte(), nested.buf[2])

        nested.close()
        assertEquals(3, buf.size)
        assertEquals(0x00.toUByte(), buf[0])
        assertEquals(0x01.toUByte(), buf[1])
        assertEquals(0xaa.toUByte(), buf[2])
    }

    @Test
    fun readerBasics() {
        val bytes = byteArrayOf(1, 2, 3, 4, 5)
        val reader = Reader.init(bytes)

        assertEquals(0, reader.used())
        assertEquals(5, reader.left())
        assertTrue(reader.anyLeft())

        val sub = reader.sub(2).getOrThrow()
        assertEquals(2, reader.used())
        assertEquals(3, reader.left())
        assertEquals(2, sub.left())
        assertContentEquals(byteArrayOf(1, 2), sub.rest().asBytes())

        val next = reader.take(2)
        assertContentEquals(byteArrayOf(3, 4), next?.asBytes())

        val rest = reader.rest()
        assertContentEquals(byteArrayOf(5), rest.asBytes())
        assertFalse(reader.anyLeft())
        reader.expectEmpty("test").getOrThrow()

        assertNull(reader.take(1))
    }

    @Test
    fun readerExpectEmptyFailsOnTrailing() {
        val reader = Reader.init(byteArrayOf(1))
        assertFailsWith<InvalidMessage.TrailingData> {
            reader.expectEmpty("test").getOrThrow()
        }
    }

    @Test
    fun primitivesRoundTrip() {
        val buf = mutableListOf<UByte>()
        42u.toUByte().encode(buf)
        1234u.toUShort().encode(buf)
        U24(56789u).encode(buf)
        987654321u.encode(buf)
        1234567890123456789uL.encode(buf)

        val reader = Reader.init(buf.asBytes())
        assertEquals(42u.toUByte(), codecUByte(reader).getOrThrow())
        assertEquals(1234u.toUShort(), codecUShort(reader).getOrThrow())
        assertEquals(56789u, U24.read(reader).getOrThrow().value)
        assertEquals(987654321u, codecUInt(reader).getOrThrow())
        assertEquals(1234567890123456789uL, codecULong(reader).getOrThrow())
        reader.expectEmpty("primitives").getOrThrow()
    }
}

private fun List<UByte>.asBytes(): ByteArray = map { it.toByte() }.toByteArray()
