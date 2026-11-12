@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.tls12

import io.github.kotlinmania.rustls.crypto.ring.hash.SHA384
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class SeedTest {
    private fun decodeHex(hex: String): UByteArray = hex.chunked(2).map { it.toUByte(16) }.toUByteArray()

    @Test
    fun clientAndServerRandomsStayOrderedAndOwned() {
        val client = decodeHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        val server = decodeHex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
        val expected = decodeHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
        val joined = joinRandoms(client, server)
        assertContentEquals(expected, joined)
        client.fill(0u)
        server.fill(0u)
        assertContentEquals(expected, joined)
        val seed = Seed.Randoms(joined)
        joined.fill(0u)
        assertEquals(expected.asList(), seed.asRef())
    }

    @Test
    fun extendedMasterSecretUsesTranscriptHashAndShapesAreChecked() {
        val transcript = SHA384.hash(emptyList())
        val expected = decodeHex("38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b")
        assertEquals(expected.asList(), Seed.Ems(transcript).asRef())
        assertFailsWith<IllegalArgumentException> { joinRandoms(UByteArray(31), UByteArray(32)) }
        assertFailsWith<IllegalArgumentException> { joinRandoms(UByteArray(32), UByteArray(33)) }
        assertFailsWith<IllegalArgumentException> { Seed.Randoms(UByteArray(63)) }
        assertFailsWith<IllegalArgumentException> { Seed.Randoms(UByteArray(65)) }
    }
}
