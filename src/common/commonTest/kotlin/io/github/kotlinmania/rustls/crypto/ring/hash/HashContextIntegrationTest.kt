package io.github.kotlinmania.rustls.crypto.ring.hash

import io.github.kotlinmania.rustls.crypto.hash.Output
import io.github.kotlinmania.rustls.msgs.enums.HashAlgorithm
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse

class HashContextIntegrationTest {
    private data class Case(
        val hash: Hash,
        val empty: String,
        val abc: String,
        val ab: String,
        val longOriginal: String,
        val longFork: String,
    )
    private val cases =
        listOf(
            Case(SHA256, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "fb8e20fc2e4c3f248c60c39bd652f3c1347298bb977b8b4d5903b85055620603", "951de81d0755f9083683778fc323c8033a5aee31c5a081050784bf01db7d9140", "da17602c25b3465dd0b85bb3836def338d8624ec79f95b47c2a1c60240e07f0a"),
            Case(SHA384, "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b", "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7", "c7be03ba5bcaa384727076db0018e99248e1a6e8bd1b9ef58a9ec9dd4eeebb3f48b836201221175befa74ddc3d35afdd", "222adcc5f4f4506f183cf082337328f8985f03aa5caa19f9f1e1bfc95f41736fd813b0f448104ce2501cdecc77cc9b17", "ebaa68dd2ded4a6baccfb3822c9da7aca82c5ade8bb985e1bec4e6032b96fb904ee67e0cd0cded6e783090809a8c87d6"),
        )

    @Test
    fun actualDigestVectors() {
        for (case in cases) {
            assertEquals(case.empty, case.hash.hash(emptyList()).hex())
            assertEquals(case.abc, case.hash.hash(bytes("abc")).hex())
            assertEquals(if (case.hash.algorithm() == HashAlgorithm.Sha256) 32 else 48, case.hash.outputLen())
            assertFalse(case.hash.fips())
        }
    }

    @Test
    fun forkPreservesPrefixAndFinishConsumesOnlyItsContext() {
        for (case in cases) {
            val original = case.hash.start()
            original.update(bytes("a"))
            val fork = original.fork()
            original.update(bytes("b"))
            fork.update(bytes("bc"))
            assertEquals(case.ab, original.forkFinish().hex())
            original.update(bytes("c"))
            assertEquals(case.abc, original.finish().hex())
            assertEquals(case.abc, fork.finish().hex())
            assertFailsWith<IllegalStateException> { original.update(bytes("d")) }
            assertFailsWith<IllegalStateException> { original.fork() }
            assertFailsWith<IllegalStateException> { original.finish() }
        }
    }

    @Test
    fun forkCopiesCompressedStateAndPendingBuffer() {
        for (case in cases) {
            val original = case.hash.start()
            original.update(List(131) { it.toUByte() })
            val fork = original.fork()
            original.update(listOf(1u, 2u))
            fork.update(listOf(3u))
            assertEquals(case.longOriginal, original.finish().hex())
            assertEquals(case.longFork, fork.finish().hex())
        }
    }

    private fun bytes(value: String): List<UByte> = value.encodeToByteArray().map { it.toUByte() }
    private fun Output.hex(): String = asRef().joinToString("") { it.toString(16).padStart(2, '0') }
}
