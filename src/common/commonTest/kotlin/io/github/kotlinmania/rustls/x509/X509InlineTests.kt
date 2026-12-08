// port-lint: tests x509.rs
package io.github.kotlinmania.rustls.x509

public class X509InlineTests {
    @kotlin.test.Test
    public fun testEmpty() {
        check(mutableListOf(0x30, 0x00) == wrapInSequence(listOf()))
    }

    @kotlin.test.Test
    public fun testSmall() {
        check(mutableListOf(0x30, 0x04, 0x00, 0x11, 0x22, 0x33) == wrapInSequence(listOf(0x00u.toUByte(), 0x11u.toUByte(), 0x22u.toUByte(), 0x33u.toUByte())))
    }

    @kotlin.test.Test
    public fun testMedium() {
        val value = mutableListOf()
        value.resize(255, 0x12)
        check(mutableListOf(0x30u.toUByte(), 0x81u.toUByte(), 0xffu.toUByte(), 0x12u.toUByte(), 0x12u.toUByte(), 0x12u.toUByte()) == ((wrapInSequence(value)).subList(0, 6)))
    }

    @kotlin.test.Test
    public fun testLarge() {
        val value = mutableListOf()
        value.resize(4660, 0x12)
        wrapInSequence(value)
        check(mutableListOf(0x30u.toUByte(), 0x82u.toUByte(), 0x12u.toUByte(), 0x34u.toUByte(), 0x12u.toUByte(), 0x12u.toUByte()) == ((wrapInSequence(value)).subList(0, 6)))
    }

    @kotlin.test.Test
    public fun testHuge() {
        val value = mutableListOf()
        value.resize(0xffff, 0x12)
        val result = wrapInSequence(value)
        check(mutableListOf(0x30u.toUByte(), 0x82u.toUByte(), 0xffu.toUByte(), 0xffu.toUByte(), 0x12u.toUByte(), 0x12u.toUByte()) == ((result).subList(0, 6)))
        check(result.size == 0xffff + 4)
    }

    @kotlin.test.Test
    public fun testGigantic() {
        val value = mutableListOf()
        value.resize(0x100000, 0x12)
        val result = wrapInSequence(value)
        check(mutableListOf(0x30u.toUByte(), 0x83u.toUByte(), 0x10u.toUByte(), 0x00u.toUByte(), 0x00u.toUByte(), 0x12u.toUByte(), 0x12u.toUByte()) == ((result).subList(0, 7)))
        check(result.size == 0x100000 + 5)
    }

    @kotlin.test.Test
    public fun testLudicrous() {
        val value = mutableListOf()
        value.resize(0x1000000, 0x12)
        val result = wrapInSequence(value)
        check(mutableListOf(0x30u.toUByte(), 0x84u.toUByte(), 0x01u.toUByte(), 0x00u.toUByte(), 0x00u.toUByte(), 0x00u.toUByte(), 0x12u.toUByte(), 0x12u.toUByte()) == ((result).subList(0, 8)))
        check(result.size == 0x1000000 + 6)
    }

    @kotlin.test.Test
    public fun testWrapInBitString() {
        // The BIT STRING encoding starts with a single octet on
        // the front saying how many bits to disregard from the
        // last octet. So this zero means "no bits" unused, which
        // is correct because our input is an string of octets.
        //
        // So if we encode &[0x55u8] with this function, we should get:
        //
        // 0x03    0x02    0x00                0x55
        // ^ tag   ^ len   ^ no unused bits    ^ value
        check(wrapInBitString(listOf(0x55u.toUByte())) == mutableListOf(0x03, 0x02, 0x00, 0x55))
    }
}
