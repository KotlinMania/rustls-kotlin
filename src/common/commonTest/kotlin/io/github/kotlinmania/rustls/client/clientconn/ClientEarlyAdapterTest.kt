package io.github.kotlinmania.rustls.client.clientconn

import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.InvalidMessage
import io.github.kotlinmania.rustls.client.ech.EchStatus
import io.github.kotlinmania.rustls.commonstate.CommonState
import io.github.kotlinmania.rustls.commonstate.Side
import io.github.kotlinmania.rustls.conn.ConnectionCore
import io.github.kotlinmania.rustls.conn.UnbufferedConnectionCommon
import io.github.kotlinmania.rustls.conn.unbuffered.ConnectionState
import io.github.kotlinmania.rustls.conn.unbuffered.EncryptError
import io.github.kotlinmania.rustls.conn.unbuffered.InsufficientSizeError
import io.github.kotlinmania.rustls.conn.unbuffered.TransmitTlsData
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.msgs.enums.AlertLevel
import io.github.kotlinmania.rustls.msgs.message.Message
import io.github.kotlinmania.rustls.server.serverconn.ServerConnectionData
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

// Actual client data, existing EarlyData FSM, terminal core and real transmit/record APIs.
// Counter-state setup is not an authenticated handshake. No fake State/cipher/provider is used;
// nonempty writes exercise the real unkeyed record layer's fail-closed path, never ciphertext.
class ClientEarlyAdapterTest {
    private fun bytes(vararg values: Int): ByteArray = values.map { it.toByte() }.toByteArray()
    private fun connection(data: ClientConnectionData = ClientConnectionData.new(), common: CommonState = CommonState.new(Side.Client)): UnbufferedConnectionCommon<ClientConnectionData> = UnbufferedConnectionCommon(ConnectionCore(Result.failure(Error.HandshakeNotComplete), data, common))
    private inline fun withTransmit(conn: UnbufferedConnectionCommon<ClientConnectionData>, action: (TransmitTlsData<ClientConnectionData>) -> Unit) {
        conn.commonState.sendMsg(Message.buildAlert(AlertLevel.Warning, AlertDescription.UserCanceled), false)
        conn.processTlsRecords(byteArrayOf()).use { status ->
            val out = ByteArray(7)
            assertEquals(7, assertIs<ConnectionState.EncodeTlsData<ClientConnectionData>>(status.state.getOrThrow()).value.encode(out).getOrThrow())
            assertContentEquals(bytes(21, 3, 3, 0, 2, 1, 90), out)
        }
        conn.processTlsRecords(byteArrayOf()).use { status -> action(assertIs<ConnectionState.TransmitTlsData<ClientConnectionData>>(status.state.getOrThrow()).value) }
    }

    @Test fun clientDataStartsDisabledAndEchStatusRetainsEverySourceCase() {
        val data = ClientConnectionData.new()
        assertFalse(data.earlyData.isEnabled())
        assertFalse(data.earlyData.isAccepted())
        assertEquals(0, data.earlyData.bytesLeft())
        assertSame(EchStatus.NotOffered, data.echStatus)
        assertEquals(listOf("NotOffered", "Grease", "Offered", "Accepted", "Rejected"), EchStatus.entries.map { it.name })
        assertEquals(listOf(0, 1, 2, 3, 4), EchStatus.entries.map { it.ordinal })
        assertTrue(data.toString().contains("state: Disabled"))
        assertTrue(data.toString().contains("ech_status: NotOffered"))
    }

    @Test fun transmitCapabilityFollowsTheRealClientCounterStateWithoutUnlockingTraffic() {
        for (state in listOf("disabled", "ready", "accepted", "finished", "rejected")) {
            val data = ClientConnectionData.new()
            if (state != "disabled") data.earlyData.enable(3)
            if (state == "accepted" || state == "finished") data.earlyData.accepted()
            if (state == "finished") data.earlyData.finished()
            if (state == "rejected") data.earlyData.rejected()
            connection(data).use { conn ->
                assertEquals(state == "accepted" || state == "finished", conn.core.isEarlyDataAccepted())
                withTransmit(conn) { transmit ->
                    assertEquals(state == "ready" || state == "accepted", transmit.mayEncryptEarlyData() != null)
                    assertNull(transmit.mayEncryptAppData())
                }
                assertTrue(conn.commonState.isHandshaking())
                assertFalse(conn.commonState.recordLayer.isEncrypting())
            }
        }
    }

    @Test fun unkeyedWriteFailureChargesQuotaFirstAndNeverModifiesOutput() {
        val common = CommonState.new(Side.Client)
        val data = ClientConnectionData.new()
        data.earlyData.enable(5)
        connection(data, common).use { conn ->
            withTransmit(conn) { transmit ->
                val early = assertNotNull(transmit.mayEncryptEarlyData())
                val output = ByteArray(1) { 0x55 }
                assertEquals(0, early.encrypt(byteArrayOf(), output).getOrThrow())
                assertEquals(5, data.earlyData.bytesLeft())
                for (left in listOf(2, 0)) {
                    val failure = assertIs<EarlyDataError.Encrypt>(early.encrypt(bytes(1, 2, 3), output).exceptionOrNull())
                    assertSame(EncryptError.EncryptExhausted, failure.value)
                    assertEquals(left, data.earlyData.bytesLeft())
                    assertContentEquals(bytes(0x55), output)
                }
                // Source checkWriteOpt returns Some(0) at zero quota, rather than None.
                assertEquals(0, early.encrypt(bytes(4), output).getOrThrow())
                assertContentEquals(bytes(0x55), output)
                assertFalse(common.recordLayer.isEncrypting())
                assertEquals(0uL, common.recordLayer.writeSeq())
                assertTrue(common.isHandshaking())
                assertEquals(7, common.sendableTls.len()) // Real unkeyed exhaustion queues one close alert.
            }
        }
    }

    @Test fun earlyWriteCannotAliasItsBorrowedInputAndDoesNotChargeAnInvalidCall() {
        val data = ClientConnectionData.new()
        data.earlyData.enable(2)
        connection(data).use { conn ->
            withTransmit(conn) { transmit ->
                val early = assertNotNull(transmit.mayEncryptEarlyData())
                val same = bytes(0x55)
                assertFailsWith<IllegalArgumentException> { early.encrypt(same, same) }
                assertEquals(2, data.earlyData.bytesLeft())
                assertContentEquals(bytes(0x55), same)
            }
        }
    }

    @Test fun parentCompletionAndStatusReleaseExpireTheEarlyAdapter() {
        val data = ClientConnectionData.new()
        data.earlyData.enable(1)
        connection(data).use { conn ->
            lateinit var retained: MayEncryptEarlyData
            withTransmit(conn) { transmit ->
                retained = assertNotNull(transmit.mayEncryptEarlyData())
                transmit.done()
                assertFailsWith<IllegalStateException> { retained.encrypt(byteArrayOf(), ByteArray(1)) }
                assertFailsWith<IllegalStateException> { transmit.mayEncryptEarlyData() }
                assertEquals(1, data.earlyData.bytesLeft())
            }
            assertFailsWith<IllegalStateException> { retained.encrypt(byteArrayOf(), ByteArray(1)) }
            conn.processTlsRecords(byteArrayOf()).use { assertSame(ConnectionState.BlockedHandshake, it.state.getOrThrow()) }
        }
    }

    @Test fun earlyErrorsPreserveTypedEncryptionFailureAndSourceDisplay() {
        assertEquals("cannot send any more early data", EarlyDataError.ExceededAllowedEarlyData.toString())
        for (inner in listOf(EncryptError.EncryptExhausted, EncryptError.InsufficientSize(InsufficientSizeError(17)))) {
            val wrapped = assertIs<EarlyDataError.Encrypt>(EarlyDataError.from(inner))
            assertSame(inner, wrapped.value)
            assertEquals(inner.toString(), wrapped.toString())
            val output = StringBuilder("prefix:")
            wrapped.fmt(output)
            assertEquals("prefix:" + inner.toString(), output.toString())
        }
    }

    @Test fun clientEntryUsesTheActualDecoderAndServerTransmitHasNoClientCapability() {
        connection().use { conn ->
            val core = conn.core
            conn.processTlsRecords(bytes(0, 3, 3, 0, 1, 9)).use { status ->
                assertEquals(InvalidMessage.InvalidContentType, assertIs<Error.InvalidMessage>(status.state.exceptionOrNull()).error)
                assertEquals(0, status.discard)
            }
            assertFalse(core.isEarlyDataAccepted())
            conn.close()
            assertFailsWith<IllegalStateException> { core.isEarlyDataAccepted() }
        }
        val common = CommonState.new(Side.Server)
        UnbufferedConnectionCommon(ConnectionCore(Result.failure(Error.HandshakeNotComplete), ServerConnectionData.default(), common)).use { server ->
            server.commonState.sendCloseNotify()
            server.processTlsRecords(byteArrayOf()).use { status -> assertIs<ConnectionState.EncodeTlsData<ServerConnectionData>>(status.state.getOrThrow()).value.encode(ByteArray(7)).getOrThrow() }
            server.processTlsRecords(byteArrayOf()).use { status -> assertNull(assertIs<ConnectionState.TransmitTlsData<ServerConnectionData>>(status.state.getOrThrow()).value.mayEncryptEarlyData()) }
        }
    }
}
