package io.github.kotlinmania.rustls.client.clientconn

import io.github.kotlinmania.rustls.conn.TlsIoError
import io.github.kotlinmania.rustls.conn.TlsIoErrorKind
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

// Actual client quota/state behavior; this does not establish or authenticate a 0RTT session.
class EarlyDataTest {
    @Test fun disabledStateDoesNotPermitWrites() {
        val early = EarlyData.new()
        assertFalse(early.isEnabled())
        assertFalse(early.isAccepted())
        assertEquals(0, early.bytesLeft())
        assertEquals("EarlyData { state: Disabled, left: 0 }", early.toString())
        assertFailsWith<IllegalStateException> { early.checkWriteOpt(1) }
    }

    @Test fun readyAndAcceptedWritesShareOneCumulativeBudget() {
        val early = EarlyData.new()
        early.enable(5)
        assertTrue(early.isEnabled())
        assertFalse(early.isAccepted())
        assertEquals(2, early.checkWrite(2).getOrThrow())
        assertEquals(3, early.bytesLeft())
        early.accepted()
        assertTrue(early.isEnabled())
        assertTrue(early.isAccepted())
        assertEquals(3, early.checkWriteOpt(10))
        assertEquals(0, early.bytesLeft())
        assertEquals(0, early.checkWriteOpt(1))
        early.finished()
        assertFalse(early.isEnabled())
        assertTrue(early.isAccepted())
        assertNull(early.checkWriteOpt(1))
        assertEquals(TlsIoErrorKind.InvalidInput, assertIs<TlsIoError>(early.checkWrite(0).exceptionOrNull()).kind)
        assertEquals("EarlyData { state: AcceptedFinished, left: 0 }", early.toString())
    }

    @Test fun rejectionDisablesWritesWithoutChangingUnusedQuota() {
        val early = EarlyData.new()
        early.enable(7)
        assertEquals(2, early.checkWriteOpt(2))
        early.rejected()
        assertFalse(early.isEnabled())
        assertFalse(early.isAccepted())
        assertEquals(5, early.bytesLeft())
        assertNull(early.checkWriteOpt(0))
        assertNull(early.checkWriteOpt(3))
        assertEquals(TlsIoErrorKind.InvalidInput, assertIs<TlsIoError>(early.checkWrite(3).exceptionOrNull()).kind)
        assertFailsWith<IllegalStateException> { early.enable(8) }
        assertEquals("EarlyData { state: Rejected, left: 5 }", early.toString())
    }

    @Test fun transitionPreconditionsMatchSourceAssertions() {
        val early = EarlyData.new()
        assertFailsWith<IllegalStateException> { early.accepted() }
        assertFailsWith<IllegalStateException> { early.finished() }
        early.enable(1)
        assertFailsWith<IllegalStateException> { early.enable(2) }
        assertFailsWith<IllegalStateException> { early.finished() }
        early.accepted()
        assertFailsWith<IllegalStateException> { early.accepted() }
        early.finished()
        assertFailsWith<IllegalStateException> { early.finished() }
        val rejected = EarlyData.new()
        rejected.rejected()
        assertNull(rejected.checkWriteOpt(1))
        assertFalse(rejected.isEnabled())
        assertFalse(rejected.isAccepted())
    }

    @Test fun shortWritesAndZeroLengthWritesNeverExceedTheEnabledLimit() {
        for (limit in 0..8) {
            val early = EarlyData.new()
            early.enable(limit)
            var written = 0
            for (request in listOf(0, 1, 3, 12, 0)) {
                val accepted = checkNotNull(early.checkWriteOpt(request))
                assertTrue(accepted in 0..request)
                written += accepted
                assertTrue(written <= limit)
                assertEquals(limit - written, early.bytesLeft())
            }
            assertEquals(limit, written)
            early.accepted()
            assertEquals(0, early.checkWriteOpt(3))
            early.finished()
            assertNull(early.checkWriteOpt(0))
        }
    }
}
