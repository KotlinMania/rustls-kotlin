package io.github.kotlinmania.rustls.commonstate

import io.github.kotlinmania.rustls.client.tls13.emitEndOfEarlyDataTls13
import io.github.kotlinmania.rustls.client.tls13.emitFinishedTls13
import io.github.kotlinmania.rustls.crypto.hmac.Tag
import io.github.kotlinmania.rustls.crypto.ring.hash.SHA256
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.hashhs.HandshakeHash
import io.github.kotlinmania.rustls.hashhs.HandshakeHashBuffer
import io.github.kotlinmania.rustls.msgs.codec.MutableByteSlice
import io.github.kotlinmania.rustls.msgs.deframer.DeframerIter
import io.github.kotlinmania.rustls.msgs.handshake.CertificateChain
import io.github.kotlinmania.rustls.msgs.handshake.HandshakeMessagePayload
import io.github.kotlinmania.rustls.msgs.handshake.HandshakePayload
import io.github.kotlinmania.rustlspkitypes.CertificateDer
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

// Real codecs, SHA256, CommonState and QUIC queues. Opaque certificate/tag bytes
// test wire representation only, without simulating a certificate, signer or AEAD.
class HandshakeFlightTest {
    private fun bytes(vararg v: Int): ByteArray = v.map { it.toByte() }.toByteArray()
    private fun transcript(): HandshakeHash = HandshakeHashBuffer.new().also { it.setClientAuthEnabled() }.startHash(SHA256)
    private fun hash(t: HandshakeHash): String = t.currentHash().asRef().joinToString("") { it.toString(16).padStart(2, '0') }
    private fun output(c: CommonState): ByteArray {
        val chunks = mutableListOf<Byte>()
        while (true) {
            val chunk = c.sendableTls.pop() ?: break
            chunks.addAll(chunk.toList())
        }
        return chunks.toByteArray()
    }
    private fun cert() = HandshakeMessagePayload(HandshakePayload.Certificate(CertificateChain()))
    private fun done() = HandshakeMessagePayload(HandshakePayload.ServerHelloDone)

    @Test fun completeFlightHashesOnlyNewBytesAndQueuesOnePlainRecord() {
        CommonState.new(Side.Server).use { c ->
            val t = transcript()
            val f = HandshakeFlightTls12.new(t)
            f.add(cert())
            f.add(done())
            val expected = bytes(11, 0, 0, 3, 0, 0, 0, 14, 0, 0, 0)
            assertEquals("3cf88cf89804e2bc113389e6f8caf19cc2c384882b09521bfaea24fbcf446073", hash(t))
            assertTrue(c.sendableTls.isEmpty())
            f.finish(c)
            assertContentEquals(bytes(22, 3, 3, 0, 11) + expected, output(c))
            assertEquals("3cf88cf89804e2bc113389e6f8caf19cc2c384882b09521bfaea24fbcf446073", hash(t))
            assertContentEquals(expected, checkNotNull(t.takeHandshakeBuf()).map { it.toByte() }.toByteArray())
        }
    }

    @Test fun actualFragmenterCanSplitAcrossHandshakeBoundariesWithoutRehashing() {
        CommonState.new(Side.Server).use { c ->
            c.setMaxFragmentSize(32).getOrThrow()
            val t = transcript()
            val f = HandshakeFlightTls12.new(t)
            f.add(HandshakeMessagePayload(HandshakePayload.Certificate(CertificateChain(listOf(CertificateDer.fromSlice(ByteArray(64) { it.toByte() }))))))
            f.add(done())
            f.finish(c)
            val iter = DeframerIter.new(MutableByteSlice.from(output(c)))
            val payload = mutableListOf<UByte>()
            val sizes = mutableListOf<Int>()
            while (true) {
                val msg = iter.next()?.getOrThrow()?.intoPlainMessage() ?: break
                assertEquals(ContentType.Handshake, msg.typ)
                assertEquals(ProtocolVersion.Tlsv12, msg.version)
                payload.addAll(msg.payload)
                sizes.add(msg.payload.size)
            }
            assertEquals(listOf(27, 27, 24), sizes)
            assertContentEquals(bytes(11, 0, 0, 70, 0, 0, 67, 0, 0, 64) + ByteArray(64) { it.toByte() } + bytes(14, 0, 0, 0), payload.map { it.toByte() }.toByteArray())
            assertEquals("080c497374704d9fd9101d3b4fc9279746737a63702ec05476535ea246cfb0ae", hash(t))
        }
    }

    @Test fun finishConsumesTheFlightButNotItsBorrowedTranscript() {
        CommonState.new(Side.Server).use { c ->
            val t = transcript()
            val f = HandshakeFlightTls12.new(t)
            f.add(done())
            f.finish(c)
            assertFailsWith<IllegalStateException> { f.add(cert()) }
            assertFailsWith<IllegalStateException> { f.finish(c) }
            assertFailsWith<IllegalStateException> { f.transcript }
            val next = HandshakeFlightTls12.new(t)
            next.add(cert())
            next.finish(c)
            assertEquals("9b69404ea1a8193c614b572e68b60c982c36d936cd07ee532eed6fc3af558f1b", hash(t))
        }
    }

    @Test fun quicQueuePreservesTheImmutableProtocolEncryptionMarker() {
        for (tls13 in listOf(false, true)) {
            CommonState.new(Side.Client).use { c ->
                c.protocol = Protocol.Quic
                val t = transcript()
                val f = if (tls13) HandshakeFlightTls13.new(t) else HandshakeFlightTls12.new(t)
                f.add(done())
                f.finish(c)
                val queued = c.quic.hsQueue.removeFirst()
                assertEquals(tls13, queued.mustEncrypt)
                assertContentEquals(bytes(14, 0, 0, 0), queued.bytes.map { it.toByte() }.toByteArray())
                assertTrue(c.sendableTls.isEmpty())
                assertTrue(c.quic.hsQueue.isEmpty())
            }
        }
    }

    @Test fun opaqueFinishedTagIsEncodedAndDetachedBeforeTheTagIsClosed() {
        CommonState.new(Side.Client).use { c ->
            c.protocol = Protocol.Quic
            val t = transcript()
            val f = HandshakeFlightTls13.new(t)
            Tag.new(listOf(1u, 2u, 3u)).use { emitFinishedTls13(f, it) }
            assertEquals("d0f28cfe45fd291b01dbb475e7a697d8a114d0389c455902ab10520e0e8f383c", hash(t))
            assertTrue(c.quic.hsQueue.isEmpty())
            f.finish(c)
            val queued = c.quic.hsQueue.removeFirst()
            assertTrue(queued.mustEncrypt)
            assertContentEquals(bytes(20, 0, 0, 3, 1, 2, 3), queued.bytes.map { it.toByte() }.toByteArray())
            assertEquals("d0f28cfe45fd291b01dbb475e7a697d8a114d0389c455902ab10520e0e8f383c", hash(t))
        }
    }

    @Test fun endOfEarlyDataIsOmittedForQuicWithoutChangingTranscriptOrQueue() {
        CommonState.new(Side.Client).use { c ->
            c.protocol = Protocol.Quic
            val t = transcript()
            emitEndOfEarlyDataTls13(t, c)
            assertEquals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", hash(t))
            assertTrue(c.quic.hsQueue.isEmpty())
            assertTrue(c.sendableTls.isEmpty())
        }
    }

    @Test fun emptyFlightStillQueuesAnEmptyQuicHandshakeWithoutTranscriptMutation() {
        CommonState.new(Side.Client).use { c ->
            c.protocol = Protocol.Quic
            val t = transcript()
            HandshakeFlightTls13.new(t).finish(c)
            val queued = c.quic.hsQueue.removeFirst()
            assertTrue(queued.mustEncrypt)
            assertTrue(queued.bytes.isEmpty())
            assertEquals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", hash(t))
        }
    }

    @Test fun failedSendStillConsumesTheFlight() {
        val t = transcript()
        val f = HandshakeFlightTls13.new(t)
        Tag.new(listOf(1u, 2u, 3u)).use { emitFinishedTls13(f, it) }
        val c = CommonState.new(Side.Client)
        c.close()
        assertFailsWith<IllegalStateException> { f.finish(c) }
        assertFailsWith<IllegalStateException> { f.transcript }
        assertFailsWith<IllegalStateException> { f.finish(c) }
        assertFailsWith<IllegalStateException> { f.add(done()) }
        assertEquals("d0f28cfe45fd291b01dbb475e7a697d8a114d0389c455902ab10520e0e8f383c", hash(t))
    }
}
