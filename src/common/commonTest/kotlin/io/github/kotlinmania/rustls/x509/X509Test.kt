// port-lint: tests src/x509.rs
package io.github.kotlinmania.rustls.x509

import kotlin.test.Test
import kotlin.test.assertContentEquals

class X509Test {
    @Test
    public fun testEmpty() {
        assertContentEquals(byteArrayOf(0x30.toByte(), 0x00.toByte()), wrapInSequence(byteArrayOf()))
    }

    @Test
    public fun testSmall() {
        assertContentEquals(byteArrayOf(0x30.toByte(), 0x04.toByte(), 0x00.toByte(), 0x11.toByte(), 0x22.toByte(), 0x33.toByte()), wrapInSequence(byteArrayOf(0x00.toByte(), 0x11.toByte(), 0x22.toByte(), 0x33.toByte())))
    }

    @Test
    public fun testMedium() {
        val value = ByteArray(255) { 0x12 }
        assertContentEquals(byteArrayOf(0x30.toByte(), 0x81.toByte(), 0xff.toByte(), 0x12.toByte(), 0x12.toByte(), 0x12.toByte()), wrapInSequence(value).sliceArray(0 until 6))
    }

    @Test
    public fun testLarge() {
        val value = ByteArray(4660) { 0x12 }
        wrapInSequence(value)
        assertContentEquals(byteArrayOf(0x30.toByte(), 0x82.toByte(), 0x12.toByte(), 0x34.toByte(), 0x12.toByte(), 0x12.toByte()), wrapInSequence(value).sliceArray(0 until 6))
    }

    @Test
    public fun testHuge() {
        val value = ByteArray(0xffff) { 0x12 }
        val result = wrapInSequence(value)
        assertContentEquals(byteArrayOf(0x30.toByte(), 0x82.toByte(), 0xff.toByte(), 0xff.toByte(), 0x12.toByte(), 0x12.toByte()), result.sliceArray(0 until 6))
        check(result.size == 0xffff + 4)
    }

    @Test
    public fun testGigantic() {
        val value = ByteArray(0x100000) { 0x12 }
        val result = wrapInSequence(value)
        assertContentEquals(byteArrayOf(0x30.toByte(), 0x83.toByte(), 0x10.toByte(), 0x00.toByte(), 0x00.toByte(), 0x12.toByte(), 0x12.toByte()), result.sliceArray(0 until 7))
        check(result.size == 0x100000 + 5)
    }

    @Test
    public fun testLudicrous() {
        val value = ByteArray(0x1000000) { 0x12 }
        val result = wrapInSequence(value)
        assertContentEquals(byteArrayOf(0x30.toByte(), 0x84.toByte(), 0x01.toByte(), 0x00.toByte(), 0x00.toByte(), 0x00.toByte(), 0x12.toByte(), 0x12.toByte()), result.sliceArray(0 until 8))
        check(result.size == 0x1000000 + 6)
    }

    @Test
    public fun testWrapInBitString() {
        // The BIT STRING encoding starts with a single octet on
        // the front saying how many bits to disregard from the
        // last octet. So this zero means "no bits" unused, which
        // is correct because our input is an string of octets.
        //
        // So if we encode the single octet 0x55 with this function, we should get:
        //
        // 0x03    0x02    0x00                0x55
        // ^ tag   ^ len   ^ no unused bits    ^ value
        assertContentEquals(wrapInBitString(byteArrayOf(0x55.toByte())), byteArrayOf(0x03.toByte(), 0x02.toByte(), 0x00.toByte(), 0x55.toByte()))
    }
}
