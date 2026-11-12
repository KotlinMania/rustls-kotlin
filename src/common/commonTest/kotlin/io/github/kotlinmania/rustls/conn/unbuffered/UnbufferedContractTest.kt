package io.github.kotlinmania.rustls.conn.unbuffered

import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.InvalidMessage
import io.github.kotlinmania.rustls.commonstate.CommonState
import io.github.kotlinmania.rustls.commonstate.Side
import io.github.kotlinmania.rustls.conn.ConnectionCore
import io.github.kotlinmania.rustls.conn.UnbufferedConnectionCommon
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.msgs.alert.AlertMessagePayload
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.enums.AlertLevel
import io.github.kotlinmania.rustls.msgs.message.Message
import io.github.kotlinmania.rustls.server.serverconn.ServerConnectionData
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

// Actual core framing, record queues, ownership and storage adapters. No State, cipher,
// signer, verifier or successful TLS/0RTT session is manufactured. Terminal stored errors
// are genuine core states; buffered plaintext/early-data cases test their storage adapters.
class UnbufferedContractTest {
    private fun bytes(vararg values: Int): ByteArray = values.map { it.toByte() }.toByteArray()
    private fun record(type: Int, body: ByteArray): ByteArray = bytes(type, 3, 3, body.size ushr 8, body.size and 255) + body
    private fun connection(common: CommonState = CommonState.new(Side.Server), data: ServerConnectionData = ServerConnectionData.default(), failure: Error = Error.HandshakeNotComplete): UnbufferedConnectionCommon<ServerConnectionData> = UnbufferedConnectionCommon(ConnectionCore(Result.failure(failure), data, common))
    private fun encoder(status: UnbufferedStatus<ServerConnectionData>): EncodeTlsData<ServerConnectionData> = assertIs<ConnectionState.EncodeTlsData<ServerConnectionData>>(status.state.getOrThrow()).value
    private fun transmitter(status: UnbufferedStatus<ServerConnectionData>): TransmitTlsData<ServerConnectionData> = assertIs<ConnectionState.TransmitTlsData<ServerConnectionData>>(status.state.getOrThrow()).value

    @Test fun blockedStatusMustBeReleasedBeforeReentryOrConnectionMutation() {
        connection().use { conn ->
            val status = conn.processTlsRecords(byteArrayOf())
            assertEquals(0, status.discard)
            assertSame(ConnectionState.BlockedHandshake, status.state.getOrThrow())
            assertEquals("BlockedHandshake", status.state.getOrThrow().toString())
            assertFailsWith<IllegalStateException> { conn.processTlsRecords(byteArrayOf()) }
            assertFailsWith<IllegalStateException> { conn.commonState }
            status.close()
            status.close()
            conn.processTlsRecords(byteArrayOf()).use { assertSame(ConnectionState.BlockedHandshake, it.state.getOrThrow()) }
        }
    }

    @Test fun realCloseAlertEncodingRetriesWithoutMutationAndTransmitsExactlyOnce() {
        connection().use { conn ->
            conn.commonState.sendCloseNotify()
            lateinit var old: EncodeTlsData<ServerConnectionData>
            conn.processTlsRecords(byteArrayOf()).use { status ->
                val encode = encoder(status)
                old = encode
                val small = ByteArray(6) { 0x55 }
                assertEquals(7, assertIs<EncodeError.InsufficientSize>(encode.encode(small).exceptionOrNull()).value.requiredSize)
                assertContentEquals(ByteArray(6) { 0x55 }, small)
                val output = ByteArray(10) { 0x55 }
                assertEquals(7, encode.encode(output).getOrThrow())
                assertContentEquals(bytes(21, 3, 3, 0, 2, 1, 0), output.copyOf(7))
                assertContentEquals(bytes(0x55, 0x55, 0x55), output.copyOfRange(7, 10))
                assertSame(EncodeError.AlreadyEncoded, encode.encode(output).exceptionOrNull())
            }
            assertFailsWith<IllegalStateException> { old.encode(ByteArray(7)) }
            conn.processTlsRecords(byteArrayOf()).use { status ->
                val transmit = transmitter(status)
                assertNull(transmit.mayEncryptAppData())
                transmit.done()
                assertFailsWith<IllegalStateException> { transmit.done() }
                assertFailsWith<IllegalStateException> { transmit.mayEncryptAppData() }
            }
            conn.processTlsRecords(byteArrayOf()).use { assertSame(ConnectionState.BlockedHandshake, it.state.getOrThrow()) }
        }
    }

    @Test fun everyQueuedRecordIsEncodedBeforeTheTransmitStatus() {
        connection().use { conn ->
            conn.commonState.sendMsg(Message.buildAlert(AlertLevel.Warning, AlertDescription.UserCanceled), false)
            conn.commonState.sendCloseNotify()
            for (expected in listOf(bytes(21, 3, 3, 0, 2, 1, 90), bytes(21, 3, 3, 0, 2, 1, 0))) {
                conn.processTlsRecords(byteArrayOf()).use { status ->
                    val out = ByteArray(7)
                    assertEquals(7, encoder(status).encode(out).getOrThrow())
                    assertContentEquals(expected, out)
                }
            }
            conn.processTlsRecords(byteArrayOf()).use { transmitter(it).done() }
        }
    }

    @Test fun malformedWireQueuesTheRealDecodeAlertAndDoesNotDiscardUnparsedInput() {
        connection().use { conn ->
            val input = bytes(0, 3, 3, 0, 1, 9)
            conn.processTlsRecords(input).use { status ->
                assertEquals(0, status.discard)
                assertEquals(InvalidMessage.InvalidContentType, assertIs<Error.InvalidMessage>(status.state.exceptionOrNull()).error)
                assertContentEquals(bytes(0, 3, 3, 0, 1, 9), input)
            }
            conn.processTlsRecords(byteArrayOf()).use { status ->
                val out = ByteArray(7)
                assertEquals(7, encoder(status).encode(out).getOrThrow())
                assertContentEquals(bytes(21, 3, 3, 0, 2, 2, 50), out)
            }
            conn.processTlsRecords(byteArrayOf()).use { transmitter(it).done() }
        }
    }

    @Test fun completeRecordReturnsAndRetainsTheStoredErrorWithTheCorrectDiscard() {
        val failure = Error.General("stored failure")
        connection(failure = failure).use { conn ->
            val input = record(21, bytes(1, 0))
            repeat(2) {
                conn.processTlsRecords(input.copyOf()).use { status ->
                    assertSame(failure, status.state.exceptionOrNull())
                    assertEquals(input.size, status.discard)
                }
            }
            conn.processTlsRecords(byteArrayOf()).use { assertSame(ConnectionState.BlockedHandshake, it.state.getOrThrow()) }
            assertFalse(conn.commonState.hasReceivedCloseNotify)
        }
    }

    @Test fun incompleteRecordWaitsWithoutDiscardAndThenUsesTheActualDecoder() {
        connection().use { conn ->
            val input = record(21, bytes(1, 0))
            val prefix = input.copyOf(input.size - 1)
            conn.processTlsRecords(prefix).use { status ->
                assertSame(ConnectionState.BlockedHandshake, status.state.getOrThrow())
                assertEquals(0, status.discard)
                assertContentEquals(input.copyOf(input.size - 1), prefix)
            }
            conn.processTlsRecords(input).use { status ->
                assertSame(Error.HandshakeNotComplete, status.state.exceptionOrNull())
                assertEquals(input.size, status.discard)
            }
        }
    }

    @Test fun fragmentedHandshakeRunsTheRealCoalescerBeforeStateDispatch() {
        val common = CommonState.new(Side.Server)
        connection(common).use { conn ->
            val message = bytes(20, 0, 0, 3, 1, 2, 3)
            val input = record(22, message.copyOfRange(0, 2)) + record(22, message.copyOfRange(2, message.size))
            conn.processTlsRecords(input).use { status ->
                assertSame(Error.HandshakeNotComplete, status.state.exceptionOrNull())
                assertEquals(input.size, status.discard)
                assertTrue(common.alignedHandshake)
                assertFalse(conn.core.hsDeframer.hasMessageReady())
            }
        }
    }

    @Test fun bufferedPlaintextPrecedesTlsOutputAndPoppedViewsKeepTheirStorage() {
        val common = CommonState.new(Side.Server)
        common.receivedPlaintext.append(bytes(1, 2))
        common.receivedPlaintext.append(bytes(3, 4, 5))
        common.sendCloseNotify()
        connection(common).use { conn ->
            lateinit var old: ReadTraffic<ServerConnectionData>
            conn.processTlsRecords(byteArrayOf()).use { status ->
                val read = assertIs<ConnectionState.ReadTraffic<ServerConnectionData>>(status.state.getOrThrow()).value
                old = read
                assertEquals(2, read.peekLen())
                val first = checkNotNull(read.nextRecord()).getOrThrow()
                assertEquals(0, first.discard)
                assertContentEquals(bytes(1, 2), first.payload.toByteArray())
                assertEquals(3, read.peekLen())
                assertContentEquals(bytes(3, 4, 5), checkNotNull(read.nextRecord()).getOrThrow().payload.toByteArray())
                assertContentEquals(bytes(1, 2), first.payload.toByteArray())
                assertNull(read.peekLen())
                assertNull(read.nextRecord())
            }
            assertFailsWith<IllegalStateException> { old.peekLen() }
            conn.processTlsRecords(byteArrayOf()).use { assertIs<ConnectionState.EncodeTlsData<ServerConnectionData>>(it.state.getOrThrow()) }
        }
    }

    @Test fun serverEarlyDataStoragePrecedesOrdinaryPlaintextAndTlsOutput() {
        val common = CommonState.new(Side.Server)
        val data = ServerConnectionData.default()
        data.earlyData.accept(2)
        assertTrue(data.earlyData.takeReceivedPlaintext(Payload.new(listOf(7u, 8u))))
        common.receivedPlaintext.append(bytes(9))
        common.sendCloseNotify()
        connection(common, data).use { conn ->
            lateinit var old: ReadEarlyData<ServerConnectionData>
            conn.processTlsRecords(byteArrayOf()).use { status ->
                val read = assertIs<ConnectionState.ReadEarlyData<ServerConnectionData>>(status.state.getOrThrow()).value
                old = read
                assertEquals(2, read.peekLen())
                assertContentEquals(bytes(7, 8), checkNotNull(read.nextRecord()).getOrThrow().payload.toByteArray())
                assertNull(read.peekLen())
                assertNull(read.nextRecord())
            }
            assertFailsWith<IllegalStateException> { old.nextRecord() }
            conn.processTlsRecords(byteArrayOf()).use { status ->
                val read = assertIs<ConnectionState.ReadTraffic<ServerConnectionData>>(status.state.getOrThrow()).value
                assertContentEquals(bytes(9), checkNotNull(read.nextRecord()).getOrThrow().payload.toByteArray())
            }
            conn.processTlsRecords(byteArrayOf()).use { assertIs<ConnectionState.EncodeTlsData<ServerConnectionData>>(it.state.getOrThrow()) }
        }
    }

    @Test fun unauthenticatedPeerCloseCannotProducePeerClosedOrClosed() {
        val common = CommonState.new(Side.Server)
        common.processAlert(AlertMessagePayload(AlertLevel.Warning, AlertDescription.CloseNotify)).getOrThrow()
        connection(common).use { conn ->
            assertFalse(common.hasReceivedCloseNotify)
            conn.processTlsRecords(byteArrayOf()).use { assertSame(ConnectionState.BlockedHandshake, it.state.getOrThrow()) }
            conn.processTlsRecords(byteArrayOf()).use { assertSame(ConnectionState.BlockedHandshake, it.state.getOrThrow()) }
            conn.commonState.sendCloseNotify()
            conn.processTlsRecords(byteArrayOf()).use { encoder(it).encode(ByteArray(7)).getOrThrow() }
            conn.processTlsRecords(byteArrayOf()).use { transmitter(it).done() }
            assertFalse(common.hasReceivedCloseNotify)
            repeat(2) { conn.processTlsRecords(byteArrayOf()).use { status -> assertSame(ConnectionState.BlockedHandshake, status.state.getOrThrow()) } }
        }
    }

    @Test fun closeInvalidatesLiveAdaptersAndSecretExtractionConsumesItsOwnerOnError() {
        val conn = connection()
        conn.commonState.sendCloseNotify()
        val status = conn.processTlsRecords(byteArrayOf())
        val encode = encoder(status)
        conn.close()
        assertFailsWith<IllegalStateException> { encode.encode(ByteArray(7)) }
        status.close()
        conn.close()
        assertFailsWith<IllegalStateException> { conn.processTlsRecords(byteArrayOf()) }
        val consumed = connection()
        assertTrue(consumed.dangerousExtractSecrets().isFailure)
        assertFailsWith<IllegalStateException> { consumed.commonState }
        assertFailsWith<IllegalStateException> { consumed.dangerousExtractSecrets() }
        consumed.close()
    }
}
