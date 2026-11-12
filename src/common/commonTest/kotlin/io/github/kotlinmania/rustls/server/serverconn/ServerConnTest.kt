package io.github.kotlinmania.rustls.server.serverconn

import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.commonstate.CommonState
import io.github.kotlinmania.rustls.commonstate.Side
import io.github.kotlinmania.rustls.conn.ConnectionCore
import io.github.kotlinmania.rustls.conn.TlsIoError
import io.github.kotlinmania.rustls.conn.TlsIoErrorKind
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.codec.MutableByteSlice
import io.github.kotlinmania.rustls.vecbuf.ReadBuffer
import io.github.kotlinmania.rustlspkitypes.DnsName
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ServerConnTest {
    // Ported from server/server_conn.rs: test_read_in_new_state.
    @Test fun testReadInNewState() {
        val result = EarlyDataState.default().read(MutableByteSlice.from(ByteArray(5)))
        assertEquals(TlsIoErrorKind.BrokenPipe, assertIs<TlsIoError>(result.exceptionOrNull()).kind)
    }

    // Ported from the upstream cfg(read_buf) test; the generator omitted this configuration.
    @Test fun testReadBufInNewState() {
        val cursor = ReadBuffer(MutableByteSlice.from(ByteArray(5)))
        val result = EarlyDataState.default().readBuf(cursor)
        assertEquals(TlsIoErrorKind.BrokenPipe, assertIs<TlsIoError>(result.exceptionOrNull()).kind)
        assertTrue(cursor.filled().isEmpty())
    }

    @Test fun earlyDataBudgetDoesNotResetWhenTheBufferIsDrained() {
        val early = EarlyDataState.default()
        assertFalse(early.wasAccepted())
        assertFalse(early.wasRejected())
        assertFalse(early.takeReceivedPlaintext(Payload.Owned(listOf(0u))))
        early.accept(6)
        assertTrue(early.wasAccepted())
        assertTrue(early.takeReceivedPlaintext(Payload.Owned(listOf(1u, 2u, 3u, 4u))))
        val first = ByteArray(2)
        assertEquals(2, early.read(MutableByteSlice.from(first)).getOrThrow())
        assertContentEquals(byteArrayOf(1, 2), first)
        assertFalse(early.takeReceivedPlaintext(Payload.Owned(listOf(8u, 8u, 8u))))
        assertTrue(early.takeReceivedPlaintext(Payload.Owned(listOf(5u, 6u))))
        val remainder = ByteArray(4)
        assertEquals(4, early.read(MutableByteSlice.from(remainder)).getOrThrow())
        assertContentEquals(byteArrayOf(3, 4, 5, 6), remainder)
        assertFalse(early.takeReceivedPlaintext(Payload.Owned(listOf(7u))))
        assertEquals(0, early.read(MutableByteSlice.from(ByteArray(1))).getOrThrow())
        assertEquals("EarlyDataState::Accepted { received: 0, left: 0 }", early.toString())
    }

    @Test fun rejectingAndReacceptingReplaceTheActualEarlyDataStorage() {
        val early = EarlyDataState.default()
        early.accept(3)
        assertTrue(early.takeReceivedPlaintext(Payload.Owned(listOf(1u, 2u, 3u))))
        early.reject()
        assertTrue(early.wasRejected())
        assertFalse(early.wasAccepted())
        assertNull(early.peek())
        assertNull(early.pop())
        assertEquals(TlsIoErrorKind.BrokenPipe, assertIs<TlsIoError>(early.read(MutableByteSlice.from(ByteArray(0))).exceptionOrNull()).kind)
        assertEquals("EarlyDataState::Rejected", early.toString())
        early.accept(2)
        assertTrue(early.takeReceivedPlaintext(Payload.Owned(listOf(9u, 10u))))
        assertContentEquals(byteArrayOf(9, 10), checkNotNull(early.peek()).toByteArray())
        assertContentEquals(byteArrayOf(9, 10), checkNotNull(early.pop()))
        assertNull(early.pop())
        assertFalse(early.takeReceivedPlaintext(Payload.Owned(listOf(11u))))
    }

    @Test fun serverDataAndReadEarlyDataUseTheActualStateAndCoreLifetime() {
        val data = ServerConnectionData.default()
        assertNull(data.getSniStr())
        assertNull(data.receivedResumptionData)
        assertTrue(data.resumptionData.isEmpty())
        assertEquals("ServerConnectionData { sni: None, received_resumption_data: None, resumption_data: [], early_data: EarlyDataState::New }", data.toString())
        data.sni = DnsName.tryFromString("example.test").getOrThrow()
        val common = CommonState.new(Side.Server)
        val core = ConnectionCore<ServerConnectionData>(Result.failure(Error.HandshakeNotComplete), data, common)
        assertEquals("example.test", core.getSniStr())
        data.earlyData.accept(3)
        assertTrue(data.earlyData.takeReceivedPlaintext(Payload.Owned(listOf(5u, 6u, 7u))))
        val reader = ReadEarlyData(data.earlyData) { core.commonState }
        val bytes = ByteArray(3)
        assertEquals(3, reader.read(MutableByteSlice.from(bytes)).getOrThrow())
        assertContentEquals(byteArrayOf(5, 6, 7), bytes)
        core.rejectEarlyData()
        assertTrue(data.earlyData.wasRejected())
        core.close()
        assertFailsWith<IllegalStateException> { core.getSniStr() }
        assertFailsWith<IllegalStateException> { reader.read(MutableByteSlice.from(ByteArray(1))) }
    }
}
