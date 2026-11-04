package io.github.kotlinmania.rustls.msgs

import io.github.kotlinmania.rustls.msgs.codec.Codec
import io.github.kotlinmania.rustls.msgs.codec.CodecReader
import io.github.kotlinmania.rustls.msgs.enums.AlertLevel
import io.github.kotlinmania.rustls.msgs.enums.CertificateStatusType
import io.github.kotlinmania.rustls.msgs.enums.ClientCertificateType
import io.github.kotlinmania.rustls.msgs.enums.Compression
import io.github.kotlinmania.rustls.msgs.enums.ECCurveType
import io.github.kotlinmania.rustls.msgs.enums.ECPointFormat
import io.github.kotlinmania.rustls.msgs.enums.ExtensionType
import io.github.kotlinmania.rustls.msgs.enums.HashAlgorithm
import io.github.kotlinmania.rustls.msgs.enums.HeartbeatMessageType
import io.github.kotlinmania.rustls.msgs.enums.HeartbeatMode
import io.github.kotlinmania.rustls.msgs.enums.KeyUpdateRequest
import io.github.kotlinmania.rustls.msgs.enums.NamedCurve
import io.github.kotlinmania.rustls.msgs.enums.NamedGroup
import io.github.kotlinmania.rustls.msgs.enums.PskKeyExchangeMode
import io.github.kotlinmania.rustls.msgs.enums.ServerNameType
import io.github.kotlinmania.rustls.msgs.enums.fromUByte
import io.github.kotlinmania.rustls.msgs.enums.fromUShort
import io.github.kotlinmania.rustls.msgs.handshake.KeyExchangeAlgorithm
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class EnumsTest {
    @Test
    fun testEnums() {
        testEnum8(fromUByte(HashAlgorithm.None), fromUByte(HashAlgorithm.Sha512), HashAlgorithm)
        testEnum8(
            fromUByte(ClientCertificateType.RSASign),
            fromUByte(ClientCertificateType.ECDSAFixedECDH),
            ClientCertificateType,
        )
        testEnum8(fromUByte(Compression.Null), fromUByte(Compression.Lsz), Compression)
        testEnum8(fromUByte(AlertLevel.Warning), fromUByte(AlertLevel.Fatal), AlertLevel)
        testEnum8(fromUByte(HeartbeatMessageType.Request), fromUByte(HeartbeatMessageType.Response), HeartbeatMessageType)
        testEnum16(fromUShort(ExtensionType.ServerName), fromUShort(ExtensionType.RenegotiationInfo), ExtensionType)
        testEnum8(fromUByte(ServerNameType.HostName), fromUByte(ServerNameType.HostName), ServerNameType)
        testEnum16(fromUShort(NamedGroup.Secp256r1), fromUShort(NamedGroup.Ffdhe8192), NamedGroup)
        testEnum8(
            fromUByte(ECPointFormat.Uncompressed),
            fromUByte(ECPointFormat.ANSIX962CompressedChar2),
            ECPointFormat,
        )
        testEnum8(
            fromUByte(HeartbeatMode.PeerAllowedToSend),
            fromUByte(HeartbeatMode.PeerNotAllowedToSend),
            HeartbeatMode,
        )
        testEnum8(fromUByte(ECCurveType.ExplicitPrime), fromUByte(ECCurveType.NamedCurve), ECCurveType)
        testEnum8(
            fromUByte(PskKeyExchangeMode.PskKe),
            fromUByte(PskKeyExchangeMode.PskDheKe),
            PskKeyExchangeMode,
        )
        testEnum8(
            fromUByte(KeyUpdateRequest.UpdateNotRequested),
            fromUByte(KeyUpdateRequest.UpdateRequested),
            KeyUpdateRequest,
        )
        testEnum8(
            fromUByte(CertificateStatusType.Ocsp),
            fromUByte(CertificateStatusType.Ocsp),
            CertificateStatusType,
        )
    }

    @Test
    fun hashForEmptyInput() {
        val sha256 = assertNotNull(HashAlgorithm.Sha256.hashForEmptyInput())
        val sha384 = assertNotNull(HashAlgorithm.Sha384.hashForEmptyInput())
        assertEquals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", sha256.asRef().joinToString("") { it.toString(16).padStart(2, '0') })
        assertEquals("38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b", sha384.asRef().joinToString("") { it.toString(16).padStart(2, '0') })
        assertNull(HashAlgorithm.Sha512.hashForEmptyInput())
    }

    @Test
    fun testExtensionEchCompress() {
        assertTrue(ExtensionType.StatusRequest.echCompress())
        assertTrue(ExtensionType.EllipticCurves.echCompress())
        assertTrue(ExtensionType.SignatureAlgorithms.echCompress())
        assertTrue(ExtensionType.SignatureAlgorithmsCert.echCompress())
        assertTrue(ExtensionType.ALProtocolNegotiation.echCompress())
        assertTrue(ExtensionType.SupportedVersions.echCompress())
        assertTrue(ExtensionType.Cookie.echCompress())
        assertTrue(ExtensionType.KeyShare.echCompress())
        assertTrue(ExtensionType.PSKKeyExchangeModes.echCompress())

        assertFalse(ExtensionType.ServerName.echCompress())
        assertFalse(ExtensionType.CompressCertificate.echCompress())
    }

    @Test
    fun testNamedGroupKxAlgorithm() {
        assertEquals(KeyExchangeAlgorithm.ECDHE, NamedGroup.Secp256r1.keyExchangeAlgorithm())
        assertEquals(KeyExchangeAlgorithm.ECDHE, NamedGroup.X25519.keyExchangeAlgorithm())
        assertEquals(KeyExchangeAlgorithm.DHE, NamedGroup.Ffdhe2048.keyExchangeAlgorithm())
        assertEquals(KeyExchangeAlgorithm.DHE, NamedGroup.Ffdhe4096.keyExchangeAlgorithm())
    }

    private fun <T : Codec> testEnum8(first: UByte, last: UByte, codec: CodecReader<T>) {
        for (v in first.toInt()..last.toInt()) {
            val bytes = byteArrayOf(v.toByte())
            val decoded = codec.readBytes(bytes).getOrThrow()
            val encoded = decoded.getEncoding()
            assertEquals(1, encoded.size)
            assertEquals(v.toUByte(), encoded[0])
        }
    }

    private fun <T : Codec> testEnum16(first: UShort, last: UShort, codec: CodecReader<T>) {
        for (v in first.toInt()..last.toInt()) {
            val bytes = byteArrayOf(((v shr 8) and 0xFF).toByte(), (v and 0xFF).toByte())
            val decoded = codec.readBytes(bytes).getOrThrow()
            val encoded = decoded.getEncoding()
            assertEquals(2, encoded.size)
            assertEquals(bytes[0].toUByte(), encoded[0])
            assertEquals(bytes[1].toUByte(), encoded[1])
        }
    }
}
