// port-lint: tests src/crypto/mod.rs
package io.github.kotlinmania.rustls.crypto

import kotlin.test.Test

class SharedSecretTest {
    @Test
    public fun testSharedSecretStripLeadingZeros() {
        val testCases: List<Pair<List<UByte>, List<UByte>>> = listOf(Pair(mutableListOf(0u, 1u), mutableListOf(1u)), Pair(mutableListOf(1u), mutableListOf(1u)), Pair(mutableListOf(1u, 0u, 2u), mutableListOf(1u, 0u, 2u)), Pair(mutableListOf(0u, 0u, 1u, 2u), mutableListOf(1u, 2u)), Pair(mutableListOf(0u, 0u, 0u), mutableListOf()), Pair(mutableListOf(), mutableListOf()))
        for ((buf, expected) in testCases) {
            val secret = SharedSecret.from(buf)
            check(secret.secretBytes() == buf)
            secret.stripLeadingZeros()
            check(secret.secretBytes() == expected)
            secret.close()
        }
    }

    @Test
    fun ownedBufferIsWipedIncludingStrippedPrefix() {
        val owned = byteArrayOf(0, 0, 1, 2)
        val secret = SharedSecret.fromVecUByte(owned)
        secret.stripLeadingZeros()
        kotlin.test.assertEquals(listOf(1u.toUByte(), 2u.toUByte()), secret.secretBytes())
        secret.close()
        kotlin.test.assertContentEquals(ByteArray(4), owned)
    }
}
