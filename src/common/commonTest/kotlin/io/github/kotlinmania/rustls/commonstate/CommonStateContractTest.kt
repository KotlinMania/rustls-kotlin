package io.github.kotlinmania.rustls.commonstate

import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.InvalidMessage
import io.github.kotlinmania.rustls.PeerMisbehaved
import io.github.kotlinmania.rustls.conn.unbuffered.EncryptError
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.alert.AlertMessagePayload
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.codec.MutableByteSlice
import io.github.kotlinmania.rustls.msgs.enums.AlertLevel
import io.github.kotlinmania.rustls.msgs.enums.KeyUpdateRequest
import io.github.kotlinmania.rustls.msgs.message.Message
import io.github.kotlinmania.rustls.msgs.message.MessagePayload
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundChunks
import io.github.kotlinmania.rustls.vecbuf.ChunkVecBuffer
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

// Additional real-state contracts for the generated common_state.rs implementation.
// No handshake handler, successful cipher, key-exchange, or crypto provider is simulated.
class CommonStateContractTest {
    @Test fun newConnectionRequiresHandshakeAndHasNoNegotiatedMetadata() {
        for (side in Side.entries) {
            CommonState.new(side).use { common ->
                assertTrue(common.isHandshaking())
                assertTrue(common.wantsRead())
                assertFalse(common.wantsWrite())
                assertNull(common.peerCertificates())
                assertNull(common.alpnProtocol())
                assertNull(common.negotiatedCipherSuite())
                assertNull(common.negotiatedKeyExchangeGroup())
                assertNull(common.protocolVersion())
                assertNull(common.handshakeKind())
                assertEquals(0, common.currentIoState().tlsBytesToWrite())
                assertEquals(0, common.currentIoState().plaintextBytesToRead())
                assertFalse(common.currentIoState().peerHasClosed())
            }
        }
    }

    @Test fun closeNotifyIsIdempotentAndHasExactTlsWireEncoding() {
        CommonState.new(Side.Client).use { common ->
            common.sendCloseNotify()
            common.sendCloseNotify()
            assertTrue(common.hasSentCloseNotify)
            assertTrue(common.wantsWrite())
            assertFalse(common.wantsRead())
            val output = ByteArray(7)
            assertEquals(7, common.eagerSendCloseNotify(MutableByteSlice.from(output)).getOrThrow())
            assertContentEquals(byteArrayOf(21, 3, 3, 0, 2, 1, 0), output)
            assertFalse(common.wantsWrite())
            assertTrue(common.wantsRead())
        }
    }

    @Test fun insufficientCloseNotifyOutputPreservesQueueAndSliceBoundaries() {
        CommonState.new(Side.Server).use { common ->
            val sentinel = ByteArray(11) { 85 }
            val error = assertIs<EncryptError.InsufficientSize>(common.eagerSendCloseNotify(MutableByteSlice.from(sentinel).slice(2, 8)).exceptionOrNull())
            assertEquals(7, error.value.requiredSize)
            assertContentEquals(ByteArray(11) { 85 }, sentinel)
            assertEquals(7, common.currentIoState().tlsBytesToWrite())
            assertEquals(7, common.eagerSendCloseNotify(MutableByteSlice.from(sentinel).slice(2, 9)).getOrThrow())
            assertContentEquals(byteArrayOf(85, 85, 21, 3, 3, 0, 2, 1, 0, 85, 85), sentinel)
        }
    }

    @Test fun peerCloseNotifyIsAcceptedOnlyAfterTrafficStarts() {
        val alert = AlertMessagePayload(AlertLevel.Warning, AlertDescription.CloseNotify)
        CommonState.new(Side.Client).use { common ->
            common.processAlert(alert).getOrThrow()
            assertFalse(common.hasReceivedCloseNotify)
            common.startTraffic(null)
            assertFalse(common.isHandshaking())
            common.processAlert(alert).getOrThrow()
            assertTrue(common.hasReceivedCloseNotify)
            assertTrue(common.currentIoState().peerHasClosed())
            assertFalse(common.wantsRead())
        }
    }

    @Test fun warningAlertBudgetIsFourAndApplicationDataDoesNotResetIt() {
        CommonState.new(Side.Client).use { common ->
            val warning = AlertMessagePayload(AlertLevel.Warning, AlertDescription.UserCanceled)
            repeat(4) { common.processAlert(warning).getOrThrow() }
            common.takeReceivedPlaintext(Payload.new(listOf(42u)))
            assertEquals(PeerMisbehaved.TooManyWarningAlertsReceived, assertIs<Error.PeerMisbehaved>(common.processAlert(warning).exceptionOrNull()).error)
        }
    }

    @Test fun tls13RejectsNonUserCanceledWarningWithDecodeError() {
        CommonState.new(Side.Client).use { common ->
            common.negotiatedVersion = ProtocolVersion.Tlsv13
            assertEquals(AlertDescription.NoRenegotiation, assertIs<Error.AlertReceived>(common.processAlert(AlertMessagePayload(AlertLevel.Warning, AlertDescription.NoRenegotiation)).exceptionOrNull()).alert)
            assertContentEquals(byteArrayOf(21, 3, 3, 0, 2, 2, 50), common.sendableTls.pop())
        }
    }

    @Test fun unknownAlertLevelCausesIllegalParameterAndFatalAlertsAreNotEchoed() {
        CommonState.new(Side.Client).use { common ->
            assertIs<Error.AlertReceived>(common.processAlert(AlertMessagePayload(AlertLevel.from(7u), AlertDescription.HandshakeFailure)).exceptionOrNull())
            assertContentEquals(byteArrayOf(21, 3, 3, 0, 2, 2, 47), common.sendableTls.pop())
        }
        CommonState.new(Side.Client).use { common ->
            assertIs<Error.AlertReceived>(common.processAlert(AlertMessagePayload(AlertLevel.Fatal, AlertDescription.HandshakeFailure)).exceptionOrNull())
            assertFalse(common.wantsWrite())
        }
    }

    @Test fun pendingHandshakeFragmentRejectsKeyEpochChangeWithAlert() {
        CommonState.new(Side.Server).use { common ->
            common.alignedHandshake = false
            assertEquals(PeerMisbehaved.KeyEpochWithPendingFragment, assertIs<Error.PeerMisbehaved>(common.checkAlignedHandshake().exceptionOrNull()).error)
            assertContentEquals(byteArrayOf(21, 3, 3, 0, 2, 2, 10), common.sendableTls.pop())
        }
    }

    @Test fun applicationDataResetsOnlyTheKeyUpdateBudget() {
        CommonState.new(Side.Client).use { common ->
            repeat(32) { assertFalse(common.shouldUpdateKey(KeyUpdateRequest.UpdateNotRequested).getOrThrow()) }
            assertEquals(PeerMisbehaved.TooManyKeyUpdateRequests, assertIs<Error.PeerMisbehaved>(common.shouldUpdateKey(KeyUpdateRequest.UpdateRequested).exceptionOrNull()).error)
            repeat(2) { common.receivedTls13ChangeCipherSpec().getOrThrow() }
            common.takeReceivedPlaintext(Payload.new(listOf(1u, 2u)))
            assertTrue(common.shouldUpdateKey(KeyUpdateRequest.UpdateRequested).getOrThrow())
            assertEquals(PeerMisbehaved.IllegalMiddleboxChangeCipherSpec, assertIs<Error.PeerMisbehaved>(common.receivedTls13ChangeCipherSpec().exceptionOrNull()).error)
            assertEquals(2, common.currentIoState().plaintextBytesToRead())
            assertFalse(common.wantsRead())
            assertContentEquals(byteArrayOf(1, 2), common.receivedPlaintext.pop())
            assertTrue(common.wantsRead())
        }
    }

    @Test fun unknownKeyUpdateRequestProducesInvalidMessageAndIllegalParameter() {
        CommonState.new(Side.Client).use { common ->
            assertEquals(InvalidMessage.InvalidKeyUpdate, assertIs<Error.InvalidMessage>(common.shouldUpdateKey(KeyUpdateRequest.from(9u)).exceptionOrNull()).error)
            assertContentEquals(byteArrayOf(21, 3, 3, 0, 2, 2, 47), common.sendableTls.pop())
        }
    }

    @Test fun handshakePlaintextBufferingHonorsLimitWithoutProducingCiphertext() {
        CommonState.new(Side.Client).use { common ->
            val pending = ChunkVecBuffer.new(3)
            assertEquals(3, common.bufferPlaintext(OutboundChunks.from(listOf(1u, 2u, 3u, 4u)), pending))
            assertEquals(0, common.bufferPlaintext(OutboundChunks.from(listOf(5u)), pending))
            assertContentEquals(byteArrayOf(1, 2, 3), pending.pop())
            assertFalse(common.wantsWrite())
        }
    }

    @Test fun quicQueuesHandshakePayloadsWithoutTlsHeadersAndStoresAlertsSeparately() {
        CommonState.new(Side.Client).use { common ->
            common.protocol = Protocol.Quic
            common.sendMsg(Message(ProtocolVersion.Tlsv13, MessagePayload.HandshakeFlight(Payload.new(listOf(1u, 2u)))), false)
            common.sendMsg(Message(ProtocolVersion.Tlsv13, MessagePayload.HandshakeFlight(Payload.new(listOf(3u, 4u)))), true)
            assertFalse(common.wantsWrite())
            val output = mutableListOf<UByte>()
            assertNull(common.quic.writeHs(output))
            assertEquals(listOf<UByte>(1u, 2u, 3u, 4u), output)
            assertTrue(common.quic.hsQueue.isEmpty())
            common.sendCloseNotify()
            assertEquals(AlertDescription.CloseNotify, common.quic.alert)
            assertFalse(common.wantsWrite())
        }
    }

    @Test fun closedCommonStateRejectsOutputOperations() {
        val common = CommonState.new(Side.Client)
        common.close()
        common.close()
        assertFailsWith<IllegalStateException> { common.sendCloseNotify() }
        assertFailsWith<IllegalStateException> { common.wantsRead() }
        assertFailsWith<IllegalStateException> { common.processAlert(AlertMessagePayload(AlertLevel.Fatal, AlertDescription.CloseNotify)) }
    }
}
