@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.tls13

import io.github.kotlinmania.rustls.crypto.hash.Output
import io.github.kotlinmania.rustls.crypto.ring.hash.SHA256
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class VerifyMessageTest {
    private fun decodeHex(hex: String): List<UByte> = hex.chunked(2).map { it.toUByte(16) }

    @Test
    fun clientAndServerUseDistinctCompleteSigningInputs() {
        val hash = SHA256.hash(emptyList())
        assertEquals(decodeHex("20202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020544c5320312e332c20636c69656e7420436572746966696361746556657269667900e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"), constructClientVerifyMessage(hash).asRef())
        assertEquals(decodeHex("20202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020544c5320312e332c2073657276657220436572746966696361746556657269667900e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"), constructServerVerifyMessage(hash).asRef())
    }

    @Test
    fun maximumTranscriptHashIsPreservedAndContextWidthIsEnforced() {
        val hash = Output.new(decodeHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"))
        assertEquals(decodeHex("20202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020544c5320312e332c2073657276657220436572746966696361746556657269667900000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"), constructServerVerifyMessage(hash).asRef())
        assertFailsWith<IllegalArgumentException> { VerifyMessage.new(hash, "short".encodeToByteArray().toUByteArray()) }
    }
}
