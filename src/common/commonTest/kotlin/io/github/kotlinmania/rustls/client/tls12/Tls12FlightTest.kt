package io.github.kotlinmania.rustls.client.tls12

import io.github.kotlinmania.rustls.commonstate.CommonState
import io.github.kotlinmania.rustls.commonstate.Side
import io.github.kotlinmania.rustls.crypto.ring.hash.SHA256
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.enums.SignatureScheme
import io.github.kotlinmania.rustls.hashhs.HandshakeHash
import io.github.kotlinmania.rustls.hashhs.HandshakeHashBuffer
import io.github.kotlinmania.rustls.msgs.codec.MutableByteSlice
import io.github.kotlinmania.rustls.msgs.codec.Reader
import io.github.kotlinmania.rustls.msgs.deframer.DeframerIter
import io.github.kotlinmania.rustls.msgs.handshake.CertificateChain
import io.github.kotlinmania.rustls.msgs.handshake.ClientKeyExchangeParams
import io.github.kotlinmania.rustls.msgs.handshake.HandshakeMessagePayload
import io.github.kotlinmania.rustls.msgs.handshake.HandshakePayload
import io.github.kotlinmania.rustls.msgs.handshake.KeyExchangeAlgorithm
import io.github.kotlinmania.rustls.msgs.message.inbound.InboundPlainMessage
import io.github.kotlinmania.rustls.verify.DigitallySignedStruct
import io.github.kotlinmania.rustlspkitypes.CertificateDer
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

// Actual client-flight helpers, codecs, transcript SHA256 and record fragmentation.
// Opaque certificate/public-key/signature bytes test encoding/storage, not cryptographic validity.
// CertificateVerify/Finished need accepted real providers; no signer, cipher or State is faked.
class Tls12FlightTest {
    private fun bytes(vararg values: Int): ByteArray = values.map { it.toByte() }.toByteArray()
    private fun record(payload: ByteArray): ByteArray = bytes(22, 3, 3, payload.size ushr 8, payload.size and 255) + payload
    private fun transcript(): HandshakeHash = HandshakeHashBuffer.new().also { it.setClientAuthEnabled() }.startHash(SHA256)
    private fun hash(value: HandshakeHash): String = value.currentHash().asRef().joinToString("") { it.toString(16).padStart(2, '0') }
    private fun output(common: CommonState): ByteArray {
        val all = mutableListOf<Byte>()
        while (true) {
            val chunk = common.sendableTls.pop() ?: break
            all.addAll(chunk.toList())
        }
        return all.toByteArray()
    }
    private fun frames(wire: ByteArray): List<InboundPlainMessage> {
        val iter = DeframerIter.new(MutableByteSlice.from(wire))
        val result = mutableListOf<InboundPlainMessage>()
        while (true) {
            val frame = iter.next()?.getOrThrow() ?: break
            result.add(frame.intoPlainMessage())
        }
        assertEquals(wire.size, iter.bytesConsumed())
        return result
    }

    @Test fun emptyClientCertificateUsesTheRealTls12VectorAndTranscriptBytes() {
        CommonState.new(Side.Client).use { common ->
            val transcript = transcript()
            val expected = bytes(11, 0, 0, 3, 0, 0, 0)
            emitCertificate(transcript, CertificateChain(), common)
            assertContentEquals(record(expected), output(common))
            assertContentEquals(expected, checkNotNull(transcript.takeHandshakeBuf()).map { it.toByte() }.toByteArray())
            assertEquals("1e8ee5644d5a3307f1900b43f1ceee7cab8376ec1ef79f40b21b7baac046c227", hash(transcript))
        }
    }

    @Test fun certificateChainEncodesEveryEntryAndQueuedBytesDoNotAliasCallerData() {
        CommonState.new(Side.Client).use { common ->
            val transcript = transcript()
            val first = "ab".encodeToByteArray()
            val second = "xyz".encodeToByteArray()
            emitCertificate(transcript, CertificateChain(listOf(CertificateDer.fromSlice(first), CertificateDer.fromSlice(second))), common)
            first[0] = 0
            second[0] = 0
            val expected = bytes(11, 0, 0, 14, 0, 0, 11, 0, 0, 2, 97, 98, 0, 0, 3, 120, 121, 122)
            val wire = output(common)
            assertContentEquals(record(expected), wire)
            val decoded = HandshakeMessagePayload.readVersion(Reader.init(frames(wire).single().payload), ProtocolVersion.Tlsv12).getOrThrow()
            val chain = assertIs<HandshakePayload.Certificate>(decoded.value).value
            assertContentEquals("ab".encodeToByteArray(), chain.value[0].asRef())
            assertContentEquals("xyz".encodeToByteArray(), chain.value[1].asRef())
            assertEquals("169a322d637dd5e10165f1b4ebbe8b3a892b0b504a5cd99febe1d8db3bfc1cc9", hash(transcript))
        }
    }

    @Test fun ecdheClientKeyExchangeUsesAnEightBitLengthAndOwnsItsEncodedInput() {
        CommonState.new(Side.Client).use { common ->
            val transcript = transcript()
            val publicKey = mutableListOf(1u.toUByte(), 2u.toUByte(), 3u.toUByte())
            emitClientKx(transcript, KeyExchangeAlgorithm.ECDHE, common, publicKey)
            publicKey[0] = 99u
            val expected = bytes(16, 0, 0, 4, 3, 1, 2, 3)
            assertContentEquals(record(expected), output(common))
            assertEquals("a2e12681dc3ec8d1b33cd69bba5ab40e50b5f851204fd0d2903f18393469975b", hash(transcript))
            val reader = Reader.init(expected.drop(4).map { it.toUByte() })
            assertEquals(listOf(1u.toUByte(), 2u.toUByte(), 3u.toUByte()), ClientKeyExchangeParams.decode(reader, KeyExchangeAlgorithm.ECDHE).getOrThrow().pubKey())
            reader.expectEmpty("ECDHE client key").getOrThrow()
        }
    }

    @Test fun dheClientKeyExchangeKeepsSixteenBitLengthsAboveTheEightBitBoundary() {
        CommonState.new(Side.Client).use { common ->
            val transcript = transcript()
            val publicKey = ByteArray(256) { it.toByte() }
            emitClientKx(transcript, KeyExchangeAlgorithm.DHE, common, publicKey.map { it.toUByte() })
            val expected = bytes(16, 0, 1, 2, 1, 0) + publicKey
            assertContentEquals(record(expected), output(common))
            assertEquals("da81b02fa2ad21ea996b84780d9b67cf9d00b5527d4b799a443fdc692aa77a97", hash(transcript))
            val reader = Reader.init(expected.drop(4).map { it.toUByte() })
            assertContentEquals(
                publicKey,
                ClientKeyExchangeParams
                    .decode(reader, KeyExchangeAlgorithm.DHE)
                    .getOrThrow()
                    .pubKey()
                    .map { it.toByte() }
                    .toByteArray(),
            )
            reader.expectEmpty("DHE client key").getOrThrow()
        }
    }

    @Test fun flightOrderIsCertificateThenKeyExchangeAndCcsNeverEntersTheTranscript() {
        CommonState.new(Side.Client).use { common ->
            val transcript = transcript()
            val cert = bytes(11, 0, 0, 3, 0, 0, 0)
            val key = bytes(16, 0, 0, 4, 3, 1, 2, 3)
            emitCertificate(transcript, CertificateChain(), common)
            emitClientKx(transcript, KeyExchangeAlgorithm.ECDHE, common, listOf(1u, 2u, 3u))
            val before = hash(transcript)
            emitCcs(common)
            emitCcs(common) // TLS1.2 emitter has no TLS1.3 middlebox once-only flag.
            assertEquals(before, hash(transcript))
            assertEquals("ab25ae7d2596fd19df170f815fb3fa91a13521d6d026d9126368d11efad48a45", before)
            assertContentEquals(record(cert) + record(key) + bytes(20, 3, 3, 0, 1, 1, 20, 3, 3, 0, 1, 1), output(common))
            assertContentEquals(cert + key, checkNotNull(transcript.takeHandshakeBuf()).map { it.toByte() }.toByteArray())
            assertNull(transcript.takeHandshakeBuf())
        }
    }

    @Test fun certificateFragmentationDoesNotHashRecordHeadersOrRepeatHandshakeBytes() {
        CommonState.new(Side.Client).use { common ->
            common.setMaxFragmentSize(32).getOrThrow()
            val transcript = transcript()
            val opaqueDer = ByteArray(64) { it.toByte() }
            emitCertificate(transcript, CertificateChain(listOf(CertificateDer.fromSlice(opaqueDer))), common)
            val records = frames(output(common))
            assertEquals(listOf(27, 27, 20), records.map { it.payload.size })
            assertTrue(records.all { it.typ == ContentType.Handshake && it.version == ProtocolVersion.Tlsv12 })
            val joined = records.flatMap { it.payload }
            val expected = bytes(11, 0, 0, 70, 0, 0, 67, 0, 0, 64) + opaqueDer
            assertContentEquals(expected, joined.map { it.toByte() }.toByteArray())
            assertEquals("1de89a2a09558ab42ead1856a06b094a8599350a5de4770036e00c6b49938987", hash(transcript))
            val decoded = HandshakeMessagePayload.readVersion(Reader.init(joined), ProtocolVersion.Tlsv12).getOrThrow()
            assertContentEquals(
                opaqueDer,
                assertIs<HandshakePayload.Certificate>(decoded.value)
                    .value.value
                    .single()
                    .asRef(),
            )
        }
    }

    @Test fun serverKeyExchangeDetailsDetachMovedParameterAndSignatureValues() {
        val params = mutableListOf(1u.toUByte(), 2u.toUByte())
        val signature = DigitallySignedStruct.new(SignatureScheme.RsaPssSha256, listOf(17u, 34u))
        val details = ServerKxDetails.new(params, signature)
        params[0] = 99u
        signature.scheme = SignatureScheme.Ed25519
        assertEquals(listOf(1u.toUByte(), 2u.toUByte()), details.kxParams)
        assertSameScheme(SignatureScheme.RsaPssSha256, details.kxSig.scheme)
        assertEquals(listOf(17u.toUByte(), 34u.toUByte()), details.kxSig.signature())
    }
    private fun assertSameScheme(expected: SignatureScheme, actual: SignatureScheme) {
        assertEquals(expected, actual)
    }
}
