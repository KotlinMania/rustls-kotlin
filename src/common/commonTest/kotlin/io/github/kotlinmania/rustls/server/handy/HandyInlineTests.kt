// port-lint: tests server/handy.rs
package io.github.kotlinmania.rustls.server.handy

import io.github.kotlinmania.rustls.server.serverconn.ClientHello

public class HandyCacheInlineTests {
    @kotlin.test.Test
    public fun testServersessionmemorycacheAcceptsPut() {
        val c = ServerSessionMemoryCache.new(4)
        check(c.put(mutableListOf(0x01), mutableListOf(0x02)))
    }

    @kotlin.test.Test
    public fun testServersessionmemorycachePersistsPut() {
        val c = ServerSessionMemoryCache.new(4)
        check(c.put(mutableListOf(0x01), mutableListOf(0x02)))
        check(c.get(listOf(0x01)) == mutableListOf(0x02u.toUByte()))
        check(c.get(listOf(0x01)) == mutableListOf(0x02u.toUByte()))
    }

    @kotlin.test.Test
    public fun testServersessionmemorycacheOverwritesPut() {
        val c = ServerSessionMemoryCache.new(4)
        check(c.put(mutableListOf(0x01), mutableListOf(0x02)))
        check(c.put(mutableListOf(0x01), mutableListOf(0x04)))
        check(c.get(listOf(0x01)) == mutableListOf(0x04u.toUByte()))
    }

    @kotlin.test.Test
    public fun testServersessionmemorycacheDropsToMaintainSizeInvariant() {
        val c = ServerSessionMemoryCache.new(2)
        check(c.put(mutableListOf(0x01), mutableListOf(0x02)))
        check(c.put(mutableListOf(0x03), mutableListOf(0x04)))
        check(c.put(mutableListOf(0x05), mutableListOf(0x06)))
        check(c.put(mutableListOf(0x07), mutableListOf(0x08)))
        check(c.put(mutableListOf(0x09), mutableListOf(0x0a)))
        val count = c.get(listOf(0x01)).count() + c.get(listOf(0x03)).count() + c.get(listOf(0x05)).count() + c.get(listOf(0x07)).count() + c.get(listOf(0x09)).count()
        check(count < 5)
    }
}

public class HandySniResolverInlineTests {
    @kotlin.test.Test
    public fun testResolvesservercertusingsniRequiresSni() {
        val rscsni = ResolvesServerCertUsingSni.new()
        check(rscsni.resolve(ClientHello(serverName = null, signatureSchemes = listOf(), alpn = null, serverCertTypes = null, clientCertTypes = null, cipherSuites = listOf(), certificateAuthorities = null, namedGroups = null)) == null)
    }

    @kotlin.test.Test
    public fun testResolvesservercertusingsniHandlesUnknownName() {
        val rscsni = ResolvesServerCertUsingSni.new()
        val name = DnsName.tryFrom("hello.com").unwrap().toOwned()
        check(rscsni.resolve(ClientHello(serverName = name, signatureSchemes = listOf(), alpn = null, serverCertTypes = null, clientCertTypes = null, cipherSuites = listOf(), certificateAuthorities = null, namedGroups = null)) == null)
    }
}

public class HandyInlineTests {
    @kotlin.test.Test
    public fun testNoserversessionstorageDropsPut() {
        val c = NoServerSessionStorage()
        check(!c.put(mutableListOf(0x01), mutableListOf(0x02)))
    }

    @kotlin.test.Test
    public fun testNoserversessionstorageDeniesGets() {
        val c = NoServerSessionStorage()
        c.put(mutableListOf(0x01), mutableListOf(0x02))
        check(c.get(listOf()) == null)
        check(c.get(listOf(0x01)) == null)
        check(c.get(listOf(0x02)) == null)
    }

    @kotlin.test.Test
    public fun testNoserversessionstorageDeniesTakes() {
        val c = NoServerSessionStorage()
        check(c.take(listOf()) == null)
        check(c.take(listOf(0x01)) == null)
        check(c.take(listOf(0x02)) == null)
    }

    @kotlin.test.Test
    public fun testNeverproducesticketsDoesNothing() {
        val npt = NeverProducesTickets()
        check(!npt.enabled())
        check(0u == npt.lifetime())
        check(null == npt.encrypt(listOf()))
        check(null == npt.decrypt(listOf()))
    }
}
