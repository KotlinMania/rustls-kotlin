package io.github.kotlinmania.rustls.crypto

public class CryptoInlineTests {
    @kotlin.test.Test
    public fun testSharedSecretStripLeadingZeros() {
        val testCases = listOf(Pair(mutableListOf(0, 1), mutableListOf(1)), Pair(mutableListOf(1), mutableListOf(1)), Pair(mutableListOf(1, 0, 2), mutableListOf(1, 0, 2)), Pair(mutableListOf(0, 0, 1, 2), mutableListOf(1, 2)), Pair(mutableListOf(0, 0, 0), mutableListOf()), Pair(mutableListOf(), mutableListOf()))
        for ((buf, expected) in testCases) {
            val secret = SharedSecret.from(buf)
            check(secret.secretBytes() == buf)
            secret.stripLeadingZeros()
            check(secret.secretBytes() == expected)
        }
    }
}
