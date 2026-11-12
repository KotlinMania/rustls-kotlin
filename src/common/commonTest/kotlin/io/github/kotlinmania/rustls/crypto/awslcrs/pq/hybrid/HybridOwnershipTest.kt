package io.github.kotlinmania.rustls.crypto.awslcrs.pq.hybrid

import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.PeerMisbehaved
import io.github.kotlinmania.rustls.crypto.ActiveKeyExchange
import io.github.kotlinmania.rustls.crypto.SharedSecret
import io.github.kotlinmania.rustls.crypto.SupportedKxGroup
import io.github.kotlinmania.rustls.msgs.enums.NamedGroup
import io.github.kotlinmania.rustls.versions.TLS12
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertSame

class HybridOwnershipTest {
    private val failure = IllegalStateException("injected key-exchange failure")

    private class RejectingExchange(
        private val failure: Throwable,
    ) : ActiveKeyExchange {
        var closeCalls = 0
        var completeCalls = 0
        override fun complete(peerPubKey: List<UByte>): Result<SharedSecret> {
            completeCalls += 1
            return Result.failure(failure)
        }
        override fun pubKey(): List<UByte> = listOf(1u)
        override fun group(): NamedGroup = NamedGroup.X25519
        override fun close() {
            closeCalls += 1
        }
    }

    private class Group(
        private val exchange: ActiveKeyExchange?,
        private val failure: Throwable,
    ) : SupportedKxGroup {
        override fun start(): Result<ActiveKeyExchange> = exchange?.let { Result.success(it) } ?: Result.failure(failure)
        override fun name(): NamedGroup = NamedGroup.X25519
    }

    @Test
    fun failedSecondStartReleasesTheFirstExchange() {
        val classical = RejectingExchange(failure)
        val hybrid = Hybrid(Group(classical, failure), Group(null, failure), NamedGroup.X25519, Layout(1, 1, 1, true))
        assertSame(failure, hybrid.start().exceptionOrNull())
        assertEquals(1, classical.closeCalls)
        assertEquals(0, classical.completeCalls)
    }

    @Test
    fun invalidShareConsumesAndReleasesBothChildrenWithoutCompletingEither() {
        val classical = RejectingExchange(failure)
        val pq = RejectingExchange(failure)
        val active = Hybrid(Group(classical, failure), Group(pq, failure), NamedGroup.X25519, Layout(1, 1, 1, true)).start().getOrThrow()
        assertEquals(Error.PeerMisbehaved(PeerMisbehaved.InvalidKeyShare), active.complete(emptyList()).exceptionOrNull())
        assertEquals(1, classical.closeCalls)
        assertEquals(1, pq.closeCalls)
        assertEquals(0, classical.completeCalls)
        assertEquals(0, pq.completeCalls)
        assertFailsWith<IllegalStateException> { active.complete(listOf(1u, 2u)) }
        active.close()
        assertEquals(1, classical.closeCalls)
        assertEquals(1, pq.closeCalls)
    }

    @Test
    fun failedClassicalFallbackReleasesTheUnusedPostQuantumExchange() {
        val classical = RejectingExchange(failure)
        val pq = RejectingExchange(failure)
        val active = Hybrid(Group(classical, failure), Group(pq, failure), NamedGroup.X25519, Layout(1, 1, 1, false)).start().getOrThrow()
        assertSame(failure, active.completeHybridComponent(listOf(1u)).exceptionOrNull())
        assertEquals(1, classical.completeCalls)
        assertEquals(0, pq.completeCalls)
        assertEquals(1, classical.closeCalls)
        assertEquals(1, pq.closeCalls)
    }

    @Test
    fun defaultCompletionPathsReleaseFailedExchanges() {
        val directlyCompleted = RejectingExchange(failure)
        assertSame(failure, directlyCompleted.completeForTlsVersion(listOf(1u), TLS12).exceptionOrNull())
        assertEquals(1, directlyCompleted.closeCalls)
        val throughGroup = RejectingExchange(failure)
        assertSame(failure, Group(throughGroup, failure).startAndComplete(listOf(1u)).exceptionOrNull())
        assertEquals(1, throughGroup.closeCalls)
    }
}
