// port-lint: tests src/crypto/tls12.rs
package io.github.kotlinmania.rustls.crypto.tls12

import io.github.kotlinmania.rustls.crypto.ring.hmac.HMAC_SHA256
import io.github.kotlinmania.rustls.crypto.ring.hmac.HMAC_SHA384
import io.github.kotlinmania.rustls.crypto.ring.hmac.HMAC_SHA512
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

// The checkout omits prf-result.*.bin; preserve the independently recovered expected
// bytes from the existing tests. Source b"\xNN" inputs are exact bytes, not UTF-8 text.
// Below known answer tests come from https://mailarchive.ietf.org/arch/msg/tls/fzVCzk-z3FShgGJ6DOXqM1ydxms/
class Tls12Test {
    @Test
    public fun checkSha256() {
        val secret = listOf<UByte>(0x9bu, 0xbeu, 0x43u, 0x6bu, 0xa9u, 0x40u, 0xf0u, 0x17u, 0xb1u, 0x76u, 0x52u, 0x84u, 0x9au, 0x71u, 0xdbu, 0x35u)
        val seed = listOf<UByte>(0xa0u, 0xbau, 0x9fu, 0x93u, 0x6cu, 0xdau, 0x31u, 0x18u, 0x27u, 0xa6u, 0xf7u, 0x96u, 0xffu, 0xd5u, 0x19u, 0x8cu)
        val label = "test label".encodeToByteArray().map { it.toUByte() }
        val expect = byteArrayOf(-29, -14, 41, -70, 114, 123, -31, 123, -115, 18, 38, 32, 85, 124, -44, 83, -62, -86, -78, 29, 7, -61, -44, -107, 50, -101, 82, -44, -26, 30, -37, 90, 107, 48, 23, -111, -23, 13, 53, -55, -55, -92, 107, 78, 20, -70, -7, -81, 15, -96, 34, -9, 7, 125, -17, 23, -85, -3, 55, -105, -64, 86, 75, -85, 79, -68, -111, 102, 110, -99, -17, -101, -105, -4, -29, 79, 121, 103, -119, -70, -92, -128, -126, -47, 34, -18, 66, -59, -89, 46, 90, 81, 16, -1, -9, 1, -121, 52, 123, 102)
        val output = ByteArray(100)
        prf(output, HMAC_SHA256.withKey(secret), label, seed)
        assertEquals(expect.size, output.size)
        assertContentEquals(expect, output)
    }

    @Test
    public fun checkSha512() {
        val secret = listOf<UByte>(0xb0u, 0x32u, 0x35u, 0x23u, 0xc1u, 0x85u, 0x35u, 0x99u, 0x58u, 0x4du, 0x88u, 0x56u, 0x8bu, 0xbbu, 0x05u, 0xebu)
        val seed = listOf<UByte>(0xd4u, 0x64u, 0x0eu, 0x12u, 0xe4u, 0xbcu, 0xdbu, 0xfbu, 0x43u, 0x7fu, 0x03u, 0xe6u, 0xaeu, 0x41u, 0x8eu, 0xe5u)
        val label = "test label".encodeToByteArray().map { it.toUByte() }
        val expect = byteArrayOf(18, 97, -11, -120, -57, -104, -59, -62, 1, -1, 3, 110, 122, -100, -75, -19, -51, 127, -29, -7, 76, 102, -102, 18, 42, 70, 56, -41, -43, 8, -78, -125, 4, 45, -10, 120, -104, 117, -57, 20, 126, -112, 109, -122, -117, -57, 92, 69, -30, 14, -76, 12, 28, -12, -95, 113, 59, 39, 55, 31, 104, 67, 37, -110, -9, -36, -114, -88, -17, 34, 62, 18, -22, -123, 7, -124, 19, 17, -65, 104, 101, 61, 12, -4, 64, 86, -40, 17, -16, 37, -60, 93, -33, -90, -26, -2, -57, 2, -16, 84, -76, 9, -42, -14, -115, -48, -93, 35, 62, 73, -115, -92, 26, 62, 117, -59, 99, 14, -19, -66, 34, -2, 37, 78, 51, -95, -80, -23, -10, -71, -126, 102, 117, -66, -57, -48, 26, -124, 86, 88, -36, -100, 57, 117, 69, 64, 29, 64, -71, -12, 108, 122, 64, 14, -31, -72, -8, 28, -96, -90, 13, 26, 57, 122, 16, 40, -65, -11, -46, -17, 80, 102, 18, 104, 66, -5, -115, -92, 25, 118, 50, -67, -75, 79, -10, 99, 63, -122, -69, -56, 54, -26, 64, -44, -40, -104)
        val output = ByteArray(196)
        prf(output, HMAC_SHA512.withKey(secret), label, seed)
        assertEquals(expect.size, output.size)
        assertContentEquals(expect, output)
    }

    @Test
    public fun checkSha384() {
        val secret = listOf<UByte>(0xb8u, 0x0bu, 0x73u, 0x3du, 0x6cu, 0xeeu, 0xfcu, 0xdcu, 0x71u, 0x56u, 0x6eu, 0xa4u, 0x8eu, 0x55u, 0x67u, 0xdfu)
        val seed = listOf<UByte>(0xcdu, 0x66u, 0x5cu, 0xf6u, 0xa8u, 0x44u, 0x7du, 0xd6u, 0xffu, 0x8bu, 0x27u, 0x55u, 0x5eu, 0xdbu, 0x74u, 0x65u)
        val label = "test label".encodeToByteArray().map { it.toUByte() }
        val expect = byteArrayOf(123, 12, 24, -23, -50, -44, 16, -19, 24, 4, -14, -49, -93, 74, 51, 106, 28, 20, -33, -5, 73, 0, -69, 95, -41, -108, 33, 7, -24, 28, -125, -51, -23, -54, 15, -86, 96, -66, -97, -29, 79, -126, -79, 35, 60, -111, 70, -96, -27, 52, -53, 64, 15, -19, 39, 0, -120, 79, -99, -62, 54, -8, 14, -35, -117, -6, -106, 17, 68, -55, -24, -41, -110, -20, -89, 34, -89, -77, 47, -61, -44, 22, -44, 115, -21, -62, -59, -3, 74, -65, -38, -48, 93, -111, -124, 37, -101, 91, -8, -51, 77, -112, -6, 13, 49, -30, -34, -60, 121, -28, -15, -94, 96, 102, -14, -18, -87, -90, -110, 54, -93, -27, 38, 85, -55, -23, -82, -26, -111, -56, -13, -94, 104, 84, 48, -115, 94, -86, 59, -24, 94, 9, -112, 112, 61, 115, -27, 111)
        val output = ByteArray(148)
        prf(output, HMAC_SHA384.withKey(secret), label, seed)
        assertEquals(expect.size, output.size)
        assertContentEquals(expect, output)
    }
// Rust Bencher/black_box is not represented as a commonTest timing assertion.
}
