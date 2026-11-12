package io.github.kotlinmania.rustls.server.hs

import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.PeerIncompatible
import io.github.kotlinmania.rustls.PeerMisbehaved
import io.github.kotlinmania.rustls.commonstate.CommonState
import io.github.kotlinmania.rustls.commonstate.Side
import io.github.kotlinmania.rustls.conn.ConnectionCommon
import io.github.kotlinmania.rustls.conn.ConnectionCore
import io.github.kotlinmania.rustls.conn.TlsReader
import io.github.kotlinmania.rustls.conn.TlsWriter
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.enums.CertificateType
import io.github.kotlinmania.rustls.enums.SignatureScheme
import io.github.kotlinmania.rustls.msgs.codec.ByteSlice
import io.github.kotlinmania.rustls.msgs.codec.MutableByteSlice
import io.github.kotlinmania.rustls.msgs.enums.AlertLevel
import io.github.kotlinmania.rustls.msgs.message.Message
import io.github.kotlinmania.rustls.server.serverconn.ClientHello
import io.github.kotlinmania.rustls.server.serverconn.ServerConnectionData
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

// Encoded ClientHello records use the actual deframer, handshake parser and server data.
// No State, signer, verifier, cipher, provider or successful TLS handshake is simulated.
class ClientHelloValidationTest {
    private fun bytes(vararg n: Int): ByteArray = n.map { it.toByte() }.toByteArray()
    private fun u16(n: Int): ByteArray = bytes(n ushr 8, n and 255)
    private fun ext(type: Int, value: ByteArray): ByteArray = u16(type) + u16(value.size) + value
    private fun hello(name: String? = "Example.TEST", signatures: Boolean = true, nullCompression: Boolean = true, metadata: Boolean = false, partialFollowingHandshake: Boolean = false): ByteArray {
        var extensions = byteArrayOf()
        if (name != null) {
            val dns = name.encodeToByteArray()
            val entry = bytes(0) + u16(dns.size) + dns
            extensions += ext(0, u16(entry.size) + entry)
        }
        if (signatures) extensions += ext(13, u16(4) + bytes(4, 3, 8, 4))
        if (metadata) {
            val alpn = bytes(2) + "h2".encodeToByteArray() + bytes(8) + "http/1.1".encodeToByteArray()
            extensions += ext(16, u16(alpn.size) + alpn)
            extensions += ext(19, bytes(1, 2))
            extensions += ext(20, bytes(2, 0, 2))
            extensions += ext(10, u16(2) + u16(23))
            val dn = u16(2) + bytes(0x30, 0)
            extensions += ext(47, u16(dn.size) + dn)
        }
        val body = bytes(3, 3) + ByteArray(32) + bytes(0) + u16(2) + bytes(0x13, 1) + bytes(1, if (nullCompression) 0 else 1) + u16(extensions.size) + extensions
        var handshake = bytes(1, body.size ushr 16, (body.size ushr 8) and 255, body.size and 255) + body
        if (partialFollowingHandshake) handshake += bytes(20, 0, 0, 1)
        return bytes(22, 3, 3) + u16(handshake.size) + handshake
    }
    private fun connection(): ConnectionCommon<ServerConnectionData> = ConnectionCommon.from(ConnectionCore(Result.failure(Error.HandshakeNotComplete), ServerConnectionData.default(), CommonState.new(Side.Server)))
    private fun feed(conn: ConnectionCommon<ServerConnectionData>, wire: ByteArray): Message {
        var offset = 0
        val reader =
            object : TlsReader {
                override fun read(destination: MutableByteSlice): Result<Int> {
                    val n = minOf(destination.size, wire.size - offset)
                    repeat(n) { destination[it] = wire[offset + it].toUByte() }
                    offset += n
                    return Result.success(n)
                }
            }
        assertEquals(wire.size, conn.readTls(reader).getOrThrow())
        return checkNotNull(conn.firstHandshakeMessage().getOrThrow())
    }
    private fun alert(conn: ConnectionCommon<ServerConnectionData>): ByteArray {
        val output = mutableListOf<Byte>()
        conn
            .writeTls(
                object : TlsWriter {
                    override fun writeVectored(buffers: List<ByteSlice>): Result<Int> {
                        for (buffer in buffers) for (byte in buffer) output.add(byte.toByte())
                        return Result.success(buffers.sumOf { it.size })
                    }
                    override fun flush(): Result<Unit> = Result.success(Unit)
                },
            ).getOrThrow()
        return output.toByteArray()
    }

    @Test fun validWireHelloAndFacadeRetainSourceNegotiationMetadata() {
        connection().use { conn ->
            val message = feed(conn, hello(metadata = true))
            val (payload, schemes) = processClientHello(message, false, conn.context()).getOrThrow()
            assertEquals("example.test", conn.core.data.getSniStr())
            assertEquals(listOf(SignatureScheme.EcdsaNistp256Sha256, SignatureScheme.RsaPssSha256), schemes)
            val exts = payload.extensions
            val facade = ClientHello(conn.core.data.sni, schemes, exts.protocols, exts.serverCertificateTypes, exts.clientCertificateTypes, payload.cipherSuites, exts.certificateAuthorityNames, exts.namedGroups)
            assertEquals("example.test", facade.serverName())
            assertEquals(schemes, facade.signatureSchemes())
            assertEquals(listOf("h2", "http/1.1"), checkNotNull(facade.alpn()).asSequence().map { it.map { byte -> byte.toByte() }.toByteArray().decodeToString() }.toList())
            assertEquals(listOf(CertificateType.X509, CertificateType.RawPublicKey), facade.serverCertTypes())
            assertEquals(listOf(CertificateType.RawPublicKey), facade.clientCertTypes())
            assertEquals(payload.cipherSuites, facade.cipherSuites())
            assertEquals(exts.namedGroups, facade.namedGroups())
            assertEquals(exts.certificateAuthorityNames, facade.certificateAuthorities())
            assertFalse(conn.commonState().wantsWrite())
            assertTrue(conn.commonState().alignedHandshake)
        }
    }

    @Test fun missingNullCompressionPrecedesAlignmentAndSniValidation() {
        connection().use { conn ->
            val message = feed(conn, hello(name = "bad name", nullCompression = false, partialFollowingHandshake = true))
            assertFalse(conn.commonState().alignedHandshake)
            val failure = assertIs<Error.PeerIncompatible>(processClientHello(message, false, conn.context()).exceptionOrNull())
            assertEquals(PeerIncompatible.NullCompressionRequired, failure.error)
            assertNull(conn.core.data.sni)
            assertContentEquals(bytes(21, 3, 3, 0, 2, 2, 47), alert(conn))
        }
    }

    @Test fun partialFollowingHandshakeIsRejectedBeforeStoringSni() {
        connection().use { conn ->
            val message = feed(conn, hello(partialFollowingHandshake = true))
            val failure = assertIs<Error.PeerMisbehaved>(processClientHello(message, false, conn.context()).exceptionOrNull())
            assertEquals(PeerMisbehaved.KeyEpochWithPendingFragment, failure.error)
            assertNull(conn.core.data.sni)
            assertContentEquals(bytes(21, 3, 3, 0, 2, 2, 10), alert(conn))
        }
    }

    @Test fun invalidSniFailsButIpAddressAndAbsentSniAreIgnored() {
        connection().use { conn ->
            val message = feed(conn, hello(name = "bad name"))
            val failure = assertIs<Error.PeerMisbehaved>(processClientHello(message, false, conn.context()).exceptionOrNull())
            assertEquals(PeerMisbehaved.ServerNameMustContainOneHostName, failure.error)
            assertNull(conn.core.data.sni)
            assertContentEquals(bytes(21, 3, 3, 0, 2, 2, 47), alert(conn))
        }
        for (name in listOf("127.0.0.1", null)) {
            connection().use { conn ->
                assertTrue(processClientHello(feed(conn, hello(name = name)), false, conn.context()).isSuccess)
                assertNull(conn.core.data.sni)
                assertFalse(conn.commonState().wantsWrite())
            }
        }
    }

    @Test fun retryNameMustMatchAndFirstSniCannotBeOverwritten() {
        connection().use { conn ->
            assertTrue(processClientHello(feed(conn, hello()), false, conn.context()).isSuccess)
            assertTrue(processClientHello(feed(conn, hello(name = "EXAMPLE.test")), true, conn.context()).isSuccess)
            for (name in listOf("other.test", null)) {
                val failure = assertIs<Error.PeerMisbehaved>(processClientHello(feed(conn, hello(name = name)), true, conn.context()).exceptionOrNull())
                assertEquals(PeerMisbehaved.ServerNameDifferedOnRetry, failure.error)
                assertEquals("example.test", conn.core.data.getSniStr())
                assertFalse(conn.commonState().wantsWrite())
            }
            assertFailsWith<IllegalStateException> { processClientHello(feed(conn, hello()), false, conn.context()) }
        }
    }

    @Test fun missingSignatureExtensionStoresSniBeforeReturningHandshakeFailure() {
        connection().use { conn ->
            val failure = assertIs<Error.PeerIncompatible>(processClientHello(feed(conn, hello(signatures = false)), false, conn.context()).exceptionOrNull())
            assertEquals(PeerIncompatible.SignatureAlgorithmsExtensionRequired, failure.error)
            assertEquals("example.test", conn.core.data.getSniStr())
            assertContentEquals(bytes(21, 3, 3, 0, 2, 2, 40), alert(conn))
        }
    }

    @Test fun wrongMessageTypeReturnsTheSourceErrorWithoutAnAlert() {
        connection().use { conn ->
            val message = Message.buildAlert(AlertLevel.Warning, AlertDescription.CloseNotify)
            assertIs<Error.InappropriateMessage>(processClientHello(message, false, conn.context()).exceptionOrNull())
            assertFalse(conn.commonState().wantsWrite())
            assertNull(conn.core.data.sni)
        }
    }
}
