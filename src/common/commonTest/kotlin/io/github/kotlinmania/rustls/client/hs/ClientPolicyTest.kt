package io.github.kotlinmania.rustls.client.hs

import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.PeerIncompatible
import io.github.kotlinmania.rustls.PeerMisbehaved
import io.github.kotlinmania.rustls.client.common.ClientHelloDetails
import io.github.kotlinmania.rustls.client.common.ServerCertDetails
import io.github.kotlinmania.rustls.commonstate.CommonState
import io.github.kotlinmania.rustls.commonstate.Protocol
import io.github.kotlinmania.rustls.commonstate.Side
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.enums.CertificateType
import io.github.kotlinmania.rustls.msgs.base.NonEmpty
import io.github.kotlinmania.rustls.msgs.base.PayloadU8
import io.github.kotlinmania.rustls.msgs.codec.Reader
import io.github.kotlinmania.rustls.msgs.enums.ExtensionType
import io.github.kotlinmania.rustls.msgs.handshake.CertificateChain
import io.github.kotlinmania.rustls.msgs.handshake.ProtocolName
import io.github.kotlinmania.rustls.msgs.handshake.ServerExtensions
import io.github.kotlinmania.rustlspkitypes.CertificateDer
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

// Source policy and ownership contracts. No signer, verifier, State or crypto provider is simulated.
class ClientPolicyTest {
    private fun protocol(name: String): ProtocolName = ProtocolName.from(name.encodeToByteArray().map { it.toUByte() })
    private fun wire(vararg bytes: Int): List<UByte> = bytes.map { it.toUByte() }
    private fun output(common: CommonState): ByteArray {
        val bytes = mutableListOf<Byte>()
        common.sendableTls
            .writeTo { chunks ->
                for (chunk in chunks) for (byte in chunk) bytes.add(byte.toByte())
                Result.success(chunks.sumOf { it.size })
            }.getOrThrow()
        return bytes.toByteArray()
    }

    @Test fun alpnSelectionIsClonedAndStoredBeforeAnUnofferedSelectionFails() {
        CommonState.new(Side.Client).use { common ->
            val chosen = protocol("h2")
            assertTrue(processAlpnProtocol(common, listOf(protocol("h2")), chosen).isSuccess)
            chosen.value = PayloadU8.new("h3".encodeToByteArray().map { it.toUByte() }, NonEmpty)
            assertEquals("h2", checkNotNull(common.getAlpnProtocol()).map { it.toByte() }.toByteArray().decodeToString())
            assertFalse(common.wantsWrite())
        }
        CommonState.new(Side.Client).use { common ->
            val failure = assertIs<Error.PeerMisbehaved>(processAlpnProtocol(common, listOf(protocol("h2")), protocol("h2\u0000")).exceptionOrNull())
            assertEquals(PeerMisbehaved.SelectedUnofferedApplicationProtocol, failure.error)
            assertEquals(listOf(104u.toUByte(), 50u.toUByte(), 0u.toUByte()), common.getAlpnProtocol())
            assertContentEquals(byteArrayOf(21, 3, 3, 0, 2, 2, 47), output(common))
        }
    }

    @Test fun quicRequiresAlpnOnlyWhenProtocolsWereConfigured() {
        for (quic in listOf(false, true)) {
            for (offered in listOf(false, true)) {
                CommonState.new(Side.Client).use { common ->
                    common.protocol = if (quic) Protocol.Quic else Protocol.Tcp
                    common.alpnProtocol = protocol("old")
                    val result = processAlpnProtocol(common, if (offered) listOf(protocol("h2")) else emptyList(), null)
                    assertNull(common.getAlpnProtocol())
                    if (quic && offered) {
                        assertEquals(Error.NoApplicationProtocol, result.exceptionOrNull())
                        assertEquals(AlertDescription.NoApplicationProtocol, common.quic.alert)
                    } else {
                        assertTrue(result.isSuccess)
                        assertNull(common.quic.alert)
                    }
                    assertFalse(common.wantsWrite())
                }
            }
        }
    }

    @Test fun rawPublicKeyRequirementMatrixPreservesFailureAndUnreachableBranches() {
        val negotiated = listOf(null, CertificateType.X509, CertificateType.RawPublicKey, CertificateType.Unknown(255u))
        for (type in listOf(ExtensionType.ServerCertificateType, ExtensionType.ClientCertificateType)) {
            for (required in listOf(false, true)) {
                for (selected in negotiated) {
                    CommonState.new(Side.Client).use { common ->
                        if (!required && selected == CertificateType.RawPublicKey) {
                            assertFailsWith<IllegalStateException> { processCertTypeExtension(common, false, selected, type) }
                            assertFalse(common.wantsWrite())
                        } else {
                            val result = processCertTypeExtension(common, required, selected, type)
                            if (required && selected != CertificateType.RawPublicKey) {
                                assertEquals(PeerIncompatible.IncorrectCertificateTypeExtension, assertIs<Error.PeerIncompatible>(result.exceptionOrNull()).error)
                                assertContentEquals(byteArrayOf(21, 3, 3, 0, 2, 2, 40), output(common))
                            } else {
                                assertEquals(if (required) type to CertificateType.RawPublicKey else null, result.getOrThrow())
                                assertFalse(common.wantsWrite())
                            }
                        }
                    }
                }
            }
        }
    }

    @Test fun decodedKnownAndUnknownExtensionsRequireAdvertisementOrExplicitAllowance() {
        // SNI acknowledgement followed by an opaque unknown extension; both use the real decoder.
        val decoded = ServerExtensions.read(Reader.init(wire(0, 9, 0, 0, 0, 0, 0xfa, 0xe5, 0, 1, 1))).getOrThrow()
        val unknown = ExtensionType.Unknown(0xfae5u)
        assertTrue(decoded.collectUsed().contains(ExtensionType.ServerName))
        assertTrue(decoded.unknownExtensions.contains(0xfae5u))
        val protocol = protocol("h2")
        val hello = ClientHelloDetails.new(listOf(protocol), 0xffffu)
        protocol.value = PayloadU8.new(listOf(1u), NonEmpty)
        assertEquals(
            "h2",
            hello.alpnProtocols
                .single()
                .asRef()
                .map { it.toByte() }
                .toByteArray()
                .decodeToString(),
        )
        assertEquals(0xffffu.toUShort(), hello.extensionOrderSeed)
        assertFalse(hello.offeredCertCompression)
        assertTrue(hello.serverSentUnsolicitedExtensions(decoded, emptyList()))
        hello.sentExtensions = listOf(ExtensionType.ServerName)
        assertTrue(hello.serverSentUnsolicitedExtensions(decoded, emptyList()))
        assertFalse(hello.serverSentUnsolicitedExtensions(decoded, listOf(unknown)))
        hello.sentExtensions = listOf(ExtensionType.ServerName, unknown)
        assertFalse(hello.serverSentUnsolicitedExtensions(decoded, emptyList()))
        hello.sentExtensions = emptyList()
        assertFalse(hello.serverSentUnsolicitedExtensions(decoded, listOf(unknown, ExtensionType.ServerName)))
    }

    @Test fun serverCertificateDetailsDetachUnparsedBytesAndConsumeTheSource() {
        // CertificateDer is an opaque container; these bytes are intentionally not asserted to be a valid certificate.
        val original = byteArrayOf(0x30, 0)
        val ocsp = mutableListOf(1u.toUByte(), 2u.toUByte())
        val details = ServerCertDetails.new(CertificateChain(listOf(CertificateDer.fromSlice(original))), ocsp)
        val owned = details.intoOwned()
        original[0] = 0
        ocsp[0] = 9u
        assertContentEquals(
            byteArrayOf(0x30, 0),
            owned.certChain.value
                .single()
                .asRef(),
        )
        assertEquals(listOf(1u.toUByte(), 2u.toUByte()), owned.ocspResponse)
        assertFailsWith<IllegalStateException> { details.certChain }
        assertFailsWith<IllegalStateException> { details.ocspResponse }
        assertFailsWith<IllegalStateException> { details.intoOwned() }
    }
}
