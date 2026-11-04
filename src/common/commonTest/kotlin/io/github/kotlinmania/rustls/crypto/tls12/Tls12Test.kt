// port-lint: tests src/crypto/tls12.rs
package io.github.kotlinmania.rustls.crypto.tls12

import io.github.kotlinmania.rustls.crypto.ring.hmac.HMAC_SHA256
import io.github.kotlinmania.rustls.crypto.ring.hmac.HMAC_SHA384
import io.github.kotlinmania.rustls.crypto.ring.hmac.HMAC_SHA512
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

class Tls12Test {
    // The checkout omits prf-result.*.bin; expected bytes were independently recovered
    // with Python standard-library HMAC using the exact upstream inputs and lengths.
    // Below known answer tests come from https://mailarchive.ietf.org/arch/msg/tls/fzVCzk-z3FShgGJ6DOXqM1ydxms/
    @Test
    public fun checkSha256() {
        val secret = listOf(155u.toUByte(), 190u.toUByte(), 67u.toUByte(), 107u.toUByte(), 169u.toUByte(), 64u.toUByte(), 240u.toUByte(), 23u.toUByte(), 177u.toUByte(), 118u.toUByte(), 82u.toUByte(), 132u.toUByte(), 154u.toUByte(), 113u.toUByte(), 219u.toUByte(), 53u.toUByte())
        val seed = listOf(160u.toUByte(), 186u.toUByte(), 159u.toUByte(), 147u.toUByte(), 108u.toUByte(), 218u.toUByte(), 49u.toUByte(), 24u.toUByte(), 39u.toUByte(), 166u.toUByte(), 247u.toUByte(), 150u.toUByte(), 255u.toUByte(), 213u.toUByte(), 25u.toUByte(), 140u.toUByte())
        val label = "test label".encodeToByteArray().map { it.toUByte() }
        val expect = byteArrayOf(-29, -14, 41, -70, 114, 123, -31, 123, -115, 18, 38, 32, 85, 124, -44, 83, -62, -86, -78, 29, 7, -61, -44, -107, 50, -101, 82, -44, -26, 30, -37, 90, 107, 48, 23, -111, -23, 13, 53, -55, -55, -92, 107, 78, 20, -70, -7, -81, 15, -96, 34, -9, 7, 125, -17, 23, -85, -3, 55, -105, -64, 86, 75, -85, 79, -68, -111, 102, 110, -99, -17, -101, -105, -4, -29, 79, 121, 103, -119, -70, -92, -128, -126, -47, 34, -18, 66, -59, -89, 46, 90, 81, 16, -1, -9, 1, -121, 52, 123, 102)
        val output = ByteArray(100)
        prf(output, HMAC_SHA256.withKey(secret), label, seed)
        assertEquals(expect.size, output.size)
        assertContentEquals(expect, output)
    }

    @Test
    public fun checkSha512() {
        val secret = listOf(176u.toUByte(), 50u.toUByte(), 53u.toUByte(), 35u.toUByte(), 193u.toUByte(), 133u.toUByte(), 53u.toUByte(), 153u.toUByte(), 88u.toUByte(), 77u.toUByte(), 136u.toUByte(), 86u.toUByte(), 139u.toUByte(), 187u.toUByte(), 5u.toUByte(), 235u.toUByte())
        val seed = listOf(212u.toUByte(), 100u.toUByte(), 14u.toUByte(), 18u.toUByte(), 228u.toUByte(), 188u.toUByte(), 219u.toUByte(), 251u.toUByte(), 67u.toUByte(), 127u.toUByte(), 3u.toUByte(), 230u.toUByte(), 174u.toUByte(), 65u.toUByte(), 142u.toUByte(), 229u.toUByte())
        val label = "test label".encodeToByteArray().map { it.toUByte() }
        val expect = byteArrayOf(18, 97, -11, -120, -57, -104, -59, -62, 1, -1, 3, 110, 122, -100, -75, -19, -51, 127, -29, -7, 76, 102, -102, 18, 42, 70, 56, -41, -43, 8, -78, -125, 4, 45, -10, 120, -104, 117, -57, 20, 126, -112, 109, -122, -117, -57, 92, 69, -30, 14, -76, 12, 28, -12, -95, 113, 59, 39, 55, 31, 104, 67, 37, -110, -9, -36, -114, -88, -17, 34, 62, 18, -22, -123, 7, -124, 19, 17, -65, 104, 101, 61, 12, -4, 64, 86, -40, 17, -16, 37, -60, 93, -33, -90, -26, -2, -57, 2, -16, 84, -76, 9, -42, -14, -115, -48, -93, 35, 62, 73, -115, -92, 26, 62, 117, -59, 99, 14, -19, -66, 34, -2, 37, 78, 51, -95, -80, -23, -10, -71, -126, 102, 117, -66, -57, -48, 26, -124, 86, 88, -36, -100, 57, 117, 69, 64, 29, 64, -71, -12, 108, 122, 64, 14, -31, -72, -8, 28, -96, -90, 13, 26, 57, 122, 16, 40, -65, -11, -46, -17, 80, 102, 18, 104, 66, -5, -115, -92, 25, 118, 50, -67, -75, 79, -10, 99, 63, -122, -69, -56, 54, -26, 64, -44, -40, -104)
        val output = ByteArray(196)
        prf(output, HMAC_SHA512.withKey(secret), label, seed)
        assertEquals(expect.size, output.size)
        assertContentEquals(expect, output)
    }

    @Test
    public fun checkSha384() {
        val secret = listOf(184u.toUByte(), 11u.toUByte(), 115u.toUByte(), 61u.toUByte(), 108u.toUByte(), 238u.toUByte(), 252u.toUByte(), 220u.toUByte(), 113u.toUByte(), 86u.toUByte(), 110u.toUByte(), 164u.toUByte(), 142u.toUByte(), 85u.toUByte(), 103u.toUByte(), 223u.toUByte())
        val seed = listOf(205u.toUByte(), 102u.toUByte(), 92u.toUByte(), 246u.toUByte(), 168u.toUByte(), 68u.toUByte(), 125u.toUByte(), 214u.toUByte(), 255u.toUByte(), 139u.toUByte(), 39u.toUByte(), 85u.toUByte(), 94u.toUByte(), 219u.toUByte(), 116u.toUByte(), 101u.toUByte())
        val label = "test label".encodeToByteArray().map { it.toUByte() }
        val expect = byteArrayOf(123, 12, 24, -23, -50, -44, 16, -19, 24, 4, -14, -49, -93, 74, 51, 106, 28, 20, -33, -5, 73, 0, -69, 95, -41, -108, 33, 7, -24, 28, -125, -51, -23, -54, 15, -86, 96, -66, -97, -29, 79, -126, -79, 35, 60, -111, 70, -96, -27, 52, -53, 64, 15, -19, 39, 0, -120, 79, -99, -62, 54, -8, 14, -35, -117, -6, -106, 17, 68, -55, -24, -41, -110, -20, -89, 34, -89, -77, 47, -61, -44, 22, -44, 115, -21, -62, -59, -3, 74, -65, -38, -48, 93, -111, -124, 37, -101, 91, -8, -51, 77, -112, -6, 13, 49, -30, -34, -60, 121, -28, -15, -94, 96, 102, -14, -18, -87, -90, -110, 54, -93, -27, 38, 85, -55, -23, -82, -26, -111, -56, -13, -94, 104, 84, 48, -115, 94, -86, 59, -24, 94, 9, -112, 112, 61, 115, -27, 111)
        val output = ByteArray(148)
        prf(output, HMAC_SHA384.withKey(secret), label, seed)
        assertEquals(expect.size, output.size)
        assertContentEquals(expect, output)
    }

    // Rust test::Bencher and black_box have no Kotlin commonTest timing equivalent;
    // the same PRF operation is covered above without claiming benchmark parity.
}
