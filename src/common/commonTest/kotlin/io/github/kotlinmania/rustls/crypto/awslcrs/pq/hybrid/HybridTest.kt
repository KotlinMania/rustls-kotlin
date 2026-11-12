package io.github.kotlinmania.rustls.crypto.awslcrs.pq.hybrid

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNull

class HybridTest {
    @Test
    fun postQuantumFirstKeepsDifferentClientAndServerWidths() {
        val layout = Layout(2, 3, 4, true)
        val client = layout.splitReceivedClientShare(listOf<UByte>(1u, 2u, 3u, 9u, 8u))!!
        assertEquals(listOf<UByte>(1u, 2u, 3u), client.first)
        assertEquals(listOf<UByte>(9u, 8u), client.second)
        val server = layout.splitReceivedServerShare(listOf<UByte>(4u, 5u, 6u, 7u, 9u, 8u))!!
        assertEquals(listOf<UByte>(4u, 5u, 6u, 7u), server.first)
        assertEquals(listOf<UByte>(9u, 8u), server.second)
        assertContentEquals(byteArrayOf(1, 2, 3, 9, 8), layout.concat(client.first, client.second))
    }

    @Test
    fun classicalFirstStillReturnsPostQuantumComponentFirst() {
        val layout = Layout(2, 3, 4, false)
        val client = layout.splitReceivedClientShare(listOf<UByte>(9u, 8u, 1u, 2u, 3u))!!
        assertEquals(listOf<UByte>(1u, 2u, 3u), client.first)
        assertEquals(listOf<UByte>(9u, 8u), client.second)
        val server = layout.splitReceivedServerShare(listOf<UByte>(9u, 8u, 4u, 5u, 6u, 7u))!!
        assertEquals(listOf<UByte>(4u, 5u, 6u, 7u), server.first)
        assertEquals(listOf<UByte>(9u, 8u), server.second)
        assertContentEquals(byteArrayOf(9, 8, 1, 2, 3), layout.concat(client.first, client.second))
    }

    @Test
    fun invalidLengthsAreRejectedAndSplitsBorrowTheirInput() {
        for (pqFirst in listOf(true, false)) {
            val layout = Layout(2, 3, 4, pqFirst)
            for (size in 0..8) {
                if (size != 5) assertNull(layout.splitReceivedClientShare(List(size) { 0u }))
                if (size != 6) assertNull(layout.splitReceivedServerShare(List(size) { 0u }))
            }
        }
        val share = mutableListOf<UByte>(1u, 2u, 3u, 4u, 5u)
        val split = Layout(2, 3, 4, true).splitReceivedClientShare(share)!!
        share[1] = 9u
        share[4] = 8u
        assertEquals(listOf<UByte>(1u, 9u, 3u), split.first)
        assertEquals(listOf<UByte>(4u, 8u), split.second)
    }
}
