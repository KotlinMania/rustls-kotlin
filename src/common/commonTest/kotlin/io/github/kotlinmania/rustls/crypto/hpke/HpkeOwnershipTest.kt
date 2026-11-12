package io.github.kotlinmania.rustls.crypto.hpke

import io.github.kotlinmania.rustls.msgs.enums.HpkeAead
import io.github.kotlinmania.rustls.msgs.enums.HpkeKdf
import io.github.kotlinmania.rustls.msgs.enums.HpkeKem
import io.github.kotlinmania.rustls.msgs.handshake.HpkeSymmetricCipherSuite
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertNotSame
import kotlin.test.assertTrue

// crypto/hpke.rs has no inline tests. These checks exercise its real value and ownership contracts.
// They do not implement or simulate HPKE encryption.
class HpkeOwnershipTest {
    @Test
    fun suiteClonePreservesValueSemantics() {
        val symmetric = HpkeSymmetricCipherSuite(HpkeKdf.HkdfSha256, HpkeAead.Aes128Gcm)
        val suite = HpkeSuite(HpkeKem.DhkemP256HkdfSha256, symmetric)
        val clone = suite.clone()
        assertEquals(suite, clone)
        assertEquals(suite.hashCode(), clone.hashCode())
        assertNotSame(suite.sym, clone.sym)
        symmetric.aeadId = HpkeAead.Aes256Gcm
        assertEquals(HpkeAead.Aes128Gcm, suite.sym.aeadId)
        clone.sym.aeadId = HpkeAead.Aes256Gcm
        assertNotEquals(suite, clone)
        suite.sym = symmetric
        symmetric.kdfId = HpkeKdf.HkdfSha384
        assertEquals(HpkeKdf.HkdfSha256, suite.sym.kdfId)
    }

    @Test
    fun publicKeyCloneOwnsOctetsAndReplacement() {
        val input = mutableListOf<UByte>(1u, 128u, 255u)
        val key = HpkePublicKey(input)
        val clone = key.clone()
        input.clear()
        assertEquals(listOf<UByte>(1u, 128u, 255u), key.value)
        assertEquals(key.value, clone.value)
        assertEquals("HpkePublicKey([1, 128, 255])", clone.toString())
        val replacement = mutableListOf<UByte>(42u)
        key.value = replacement
        replacement[0] = 0u
        assertEquals(listOf<UByte>(42u), key.value)
        assertEquals(listOf<UByte>(1u, 128u, 255u), clone.value)
    }

    @Test
    fun privateKeyCopiesInputAndWipesBorrowedViewOnClose() {
        val input = byteArrayOf(1, -128, -1)
        val key = HpkePrivateKey.from(input)
        val borrowed = key.secretBytes()
        input.fill(42)
        assertEquals(listOf<UByte>(1u, 128u, 255u), borrowed)
        key.close()
        assertEquals(listOf<UByte>(0u, 0u, 0u), borrowed)
        assertFailsWith<IllegalStateException> { key.secretBytes() }
        key.close()
        assertEquals(listOf<UByte>(0u, 0u, 0u), borrowed)
    }

    @Test
    fun owningPairDropsReplacedAndFinalPrivateKeys() {
        val firstBytes = byteArrayOf(1, 2, 3)
        val first = HpkePrivateKey.fromOwnedBytes(firstBytes)
        val pair = HpkeKeyPair(HpkePublicKey(listOf<UByte>(4u)), first)
        pair.privateKey = pair.privateKey
        assertEquals(listOf<UByte>(1u, 2u, 3u), first.secretBytes())
        val secondBytes = byteArrayOf(5, 6)
        val second = HpkePrivateKey.fromOwnedBytes(secondBytes)
        pair.privateKey = second
        assertTrue(firstBytes.all { it == 0.toByte() })
        assertFailsWith<IllegalStateException> { first.secretBytes() }
        assertEquals(listOf<UByte>(5u, 6u), second.secretBytes())
        pair.close()
        pair.close()
        assertTrue(secondBytes.all { it == 0.toByte() })
        assertFailsWith<IllegalStateException> { second.secretBytes() }
        assertFailsWith<IllegalStateException> { pair.publicKey = HpkePublicKey(emptyList()) }
    }

    @Test
    fun privateKeyCanMoveOutOfItsPair() {
        val bytes = byteArrayOf(1, 2, 3)
        val pair = HpkeKeyPair(HpkePublicKey(emptyList()), HpkePrivateKey.fromOwnedBytes(bytes))
        val key = pair.takePrivateKey()
        assertFailsWith<IllegalStateException> { pair.privateKey }
        assertFailsWith<IllegalStateException> { pair.takePrivateKey() }
        pair.close()
        assertEquals(listOf<UByte>(1u, 2u, 3u), key.secretBytes())
        key.close()
        assertTrue(bytes.all { it == 0.toByte() })
    }

    @Test
    fun encapsulatedSecretOwnsPublicVector() {
        val input = mutableListOf<UByte>(255u, 0u)
        val enc = EncapsulatedSecret(input)
        input.clear()
        assertEquals(listOf<UByte>(255u, 0u), enc.value)
        val replacement = mutableListOf<UByte>(128u)
        enc.value = replacement
        replacement.clear()
        assertEquals(listOf<UByte>(128u), enc.value)
        assertEquals("EncapsulatedSecret([128])", enc.toString())
        val ciphertext = mutableListOf<UByte>(1u, 2u)
        val output = HpkeSealOutput(enc, ciphertext)
        ciphertext.clear()
        assertEquals(listOf<UByte>(1u, 2u), output.ciphertext)
    }
}
