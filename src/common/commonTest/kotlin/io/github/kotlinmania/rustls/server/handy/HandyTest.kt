package io.github.kotlinmania.rustls.server.handy

import kotlin.test.Test

// Four complete generated upstream tests from server/handy.rs::tests.
class HandyTest {
    @Test
    fun testNoserversessionstorageDropsPut() {
        val c = NoServerSessionStorage()
        check(!c.put(mutableListOf<UByte>(0x01u), mutableListOf<UByte>(0x02u)))
    }

    @Test
    fun testNoserversessionstorageDeniesGets() {
        val c = NoServerSessionStorage()
        c.put(mutableListOf<UByte>(0x01u), mutableListOf<UByte>(0x02u))
        check(c.get(listOf()) == null)
        check(c.get(listOf<UByte>(0x01u)) == null)
        check(c.get(listOf<UByte>(0x02u)) == null)
    }

    @Test
    fun testNoserversessionstorageDeniesTakes() {
        val c = NoServerSessionStorage()
        check(c.take(listOf()) == null)
        check(c.take(listOf<UByte>(0x01u)) == null)
        check(c.take(listOf<UByte>(0x02u)) == null)
    }

    @Test
    fun testNeverproducesticketsDoesNothing() {
        val npt = NeverProducesTickets()
        check(!npt.enabled())
        check(0u == npt.lifetime())
        check(null == npt.encrypt(listOf()))
        check(null == npt.decrypt(listOf()))
    }
}
