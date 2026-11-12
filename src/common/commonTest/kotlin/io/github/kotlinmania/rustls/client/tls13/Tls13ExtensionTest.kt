package io.github.kotlinmania.rustls.client.tls13

import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.PeerMisbehaved
import io.github.kotlinmania.rustls.client.common.ClientHelloDetails
import io.github.kotlinmania.rustls.commonstate.CommonState
import io.github.kotlinmania.rustls.commonstate.Protocol
import io.github.kotlinmania.rustls.commonstate.Side
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.codec.Reader
import io.github.kotlinmania.rustls.msgs.enums.ExtensionType
import io.github.kotlinmania.rustls.msgs.handshake.ServerExtensions
import io.github.kotlinmania.rustls.msgs.handshake.ServerHelloPayload
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

// Source policy contracts using actual wire decoding, CommonState and record output.
// The upstream client integration tests need configured handshake engines/providers;
// these focused checks do not stand in for those tests or authenticate a connection.
class Tls13ExtensionTest {
    private fun wire(vararg values: Int): List<UByte> = values.map { it.toUByte() }
    private fun field(typ: Int, vararg body: Int): Pair<ExtensionType, List<UByte>> = ExtensionType.from(typ.toUShort()) to body.map { it.toUByte() }
    private val plaintext = listOf(field(0x33, 0, 0x1d, 0, 1, 1), field(0x29, 0, 0), field(0x2b, 3, 4))
    private val legacy = listOf(field(0x0b, 1, 0), field(0x23), field(0xff01, 0), field(0x17))
    private val encrypted = listOf(field(0), field(0x10, 0, 3, 2, 0x68, 0x32), field(0x13, 2), field(0x14, 2), field(0x05), field(0x39, 1, 2), field(0xffa5, 3), field(0x2a))
    private fun encodedExtensions(fields: List<Pair<ExtensionType, List<UByte>>>): List<UByte> {
        val body = mutableListOf<UByte>()
        for ((typ, data) in fields) {
            typ.encode(body)
            body.add((data.size ushr 8).toUByte())
            body.add(data.size.toUByte())
            body.addAll(data)
        }
        return wire(body.size ushr 8, body.size) + body
    }
    private fun extensions(fields: List<Pair<ExtensionType, List<UByte>>>): ServerExtensions = ServerExtensions.readBytes(encodedExtensions(fields)).getOrThrow()
    private fun serverHello(fields: List<Pair<ExtensionType, List<UByte>>>): ServerHelloPayload = ServerHelloPayload.read(Reader.init(wire(0, 0x13, 1, 0) + encodedExtensions(fields))).getOrThrow()
    private fun hello(fields: List<Pair<ExtensionType, List<UByte>>>): ClientHelloDetails = ClientHelloDetails.new(emptyList(), 0u).also { it.sentExtensions = fields.map { field -> field.first } }
    private fun output(common: CommonState): ByteArray {
        val bytes = mutableListOf<Byte>()
        common.sendableTls
            .writeTo { chunks ->
                for (chunk in chunks) for (byte in chunk) bytes.add(byte.toByte())
                Result.success(chunks.sumOf { it.size })
            }.getOrThrow()
        return bytes.toByteArray()
    }
    private fun assertRejection(common: CommonState, result: Result<Unit>, reason: PeerMisbehaved, quic: Boolean) {
        assertEquals(reason, assertIs<Error.PeerMisbehaved>(result.exceptionOrNull()).error)
        if (quic) {
            assertEquals(AlertDescription.UnsupportedExtension, common.quic.alert)
            assertFalse(common.wantsWrite())
        } else {
            assertContentEquals(byteArrayOf(21, 3, 3, 0, 2, 2, 110), output(common))
            assertNull(common.quic.alert)
        }
    }

    @Test fun serverHelloAllowsEverySubsetOfTheThreePlaintextExtensions() {
        for (mask in 0..7) {
            CommonState.new(Side.Client).use { common ->
                val selected = plaintext.filterIndexed { index, _ -> mask and (1 shl index) != 0 }
                assertTrue(validateServerHello(common, serverHello(selected)).isSuccess)
                assertFalse(common.wantsWrite())
            }
        }
        // As in the source extension macro, onlyContains inspects handled fields.
        // This helper alone does not enforce unsolicited-unknown-extension policy.
        CommonState.new(Side.Client).use { common ->
            val unknown = serverHello(listOf(field(0xfae5, 1)))
            assertEquals(setOf(0xfae5u.toUShort()), unknown.extensions.unknownExtensions)
            assertTrue(validateServerHello(common, unknown).isSuccess)
        }
    }

    @Test fun serverHelloRejectsCleartextEncryptedAndLegacyFieldsWithRealAlerts() {
        for (quic in listOf(false, true)) {
            for (bad in encrypted + legacy) {
                CommonState.new(Side.Client).use { common ->
                    common.protocol = if (quic) Protocol.Quic else Protocol.Tcp
                    assertRejection(common, validateServerHello(common, serverHello(plaintext + bad)), PeerMisbehaved.UnexpectedCleartextExtension, quic)
                }
            }
        }
    }

    @Test fun encryptedExtensionsAcceptAdvertisedHandledAndOpaqueExtensions() {
        val fields = encrypted + field(0xfae5, 0, 0xff)
        for (selected in listOf(emptyList(), fields) + fields.map { listOf(it) }) {
            CommonState.new(Side.Client).use { common ->
                val exts = extensions(selected)
                assertTrue(validateEncryptedExtensions(common, hello(selected), exts).isSuccess)
                assertFalse(common.wantsWrite())
                assertNull(common.getAlpnProtocol()) // Validation does not perform subsequent ALPN negotiation.
            }
        }
    }

    @Test fun encryptedExtensionsRejectUnadvertisedHandledAndOpaqueFields() {
        for (quic in listOf(false, true)) {
            for (bad in encrypted + field(0xfae5, 1)) {
                CommonState.new(Side.Client).use { common ->
                    common.protocol = if (quic) Protocol.Quic else Protocol.Tcp
                    assertRejection(common, validateEncryptedExtensions(common, hello(emptyList()), extensions(listOf(bad))), PeerMisbehaved.UnsolicitedEncryptedExtension, quic)
                }
            }
        }
    }

    @Test fun encryptedExtensionsRejectEveryOfferedPlaintextAndLegacyField() {
        for (quic in listOf(false, true)) {
            for (bad in plaintext + legacy) {
                CommonState.new(Side.Client).use { common ->
                    common.protocol = if (quic) Protocol.Quic else Protocol.Tcp
                    assertRejection(common, validateEncryptedExtensions(common, hello(listOf(bad)), extensions(listOf(bad))), PeerMisbehaved.DisallowedEncryptedExtension, quic)
                }
            }
        }
    }

    @Test fun unsolicitedCheckPrecedesTheDisallowedEncryptedCheck() {
        for (advertised in listOf(false, true)) {
            CommonState.new(Side.Client).use { common ->
                val fields = listOf(legacy.last())
                assertRejection(common, validateEncryptedExtensions(common, hello(if (advertised) fields else emptyList()), extensions(fields)), if (advertised) PeerMisbehaved.DisallowedEncryptedExtension else PeerMisbehaved.UnsolicitedEncryptedExtension, false)
            }
        }
    }

    @Test fun compatibilityCcsIsOneUnencryptedTls12RecordAndRetainsTheSentFlag() {
        CommonState.new(Side.Client).use { common ->
            common.negotiatedVersion = ProtocolVersion.Tlsv13
            var sent = false
            sent = emitFakeCcs(sent, common)
            assertTrue(sent)
            assertContentEquals(byteArrayOf(20, 3, 3, 0, 1, 1), output(common))
            assertFalse(common.recordLayer.isEncrypting())
            repeat(3) { sent = emitFakeCcs(sent, common) }
            assertTrue(sent)
            assertFalse(common.wantsWrite())
        }
        CommonState.new(Side.Client).use { common ->
            assertTrue(emitFakeCcs(true, common))
            assertFalse(common.wantsWrite())
        }
    }

    @Test fun quicNeverEmitsCompatibilityCcsOrChangesItsSentFlag() {
        for (sent in listOf(false, true)) {
            CommonState.new(Side.Client).use { common ->
                common.protocol = Protocol.Quic
                assertEquals(sent, emitFakeCcs(sent, common))
                assertFalse(common.wantsWrite())
                assertTrue(common.quic.hsQueue.isEmpty())
                assertNull(common.quic.alert)
            }
        }
    }
}
