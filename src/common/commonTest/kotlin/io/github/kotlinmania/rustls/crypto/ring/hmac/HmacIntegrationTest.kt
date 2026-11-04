package io.github.kotlinmania.rustls.crypto.ring.hmac

import io.github.kotlinmania.rustls.crypto.hmac.Tag
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse

class HmacIntegrationTest {
    private data class Case(
        val hmac: Hmac,
        val basic: String,
        val longKey: String,
    )
    private val cases =
        listOf(
            Case(HMAC_SHA256, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
            Case(HMAC_SHA384, "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6", "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952"),
            Case(HMAC_SHA512, "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854", "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598"),
        )

    @Test
    fun actualRfc4231VectorsAndConcatenation() {
        for (case in cases) {
            val key = case.hmac.withKey(List(20) { 0x0bu })
            key.sign(listOf(bytes("Hi There"))).use { assertEquals(case.basic, it.hex()) }
            key.signConcat(bytes("Hi "), listOf(bytes("Th"), bytes("e")), bytes("re")).use { assertEquals(case.basic, it.hex()) }
            key.sign(listOf(bytes("Hi There"))).use { assertEquals(case.basic, it.hex()) }
            assertEquals(case.hmac.hashOutputLen(), key.tagLen())
            assertFalse(case.hmac.fips())
        }
    }

    @Test
    fun keysLongerThanTheHashBlockAreHashedFirst() {
        for (case in cases) {
            val key = case.hmac.withKey(List(131) { 0xaau })
            key.sign(listOf(bytes("Test Using Larger Than Block-Size Key - Hash Key First"))).use { assertEquals(case.longKey, it.hex()) }
        }
    }

    @Test
    fun tagCloneOwnsSeparateStorageAndCloseConsumesItsOwner() {
        val tag = Tag.new(listOf(1u, 2u, 3u))
        val copy = tag.clone()
        tag.close()
        assertFailsWith<IllegalStateException> { tag.asRef() }
        copy.use { assertEquals("010203", it.hex()) }
        assertFailsWith<IllegalStateException> { copy.clone() }
    }

    private fun bytes(value: String): List<UByte> = value.encodeToByteArray().map { it.toUByte() }
    private fun Tag.hex(): String = asRef().joinToString("") { it.toString(16).padStart(2, '0') }
}
