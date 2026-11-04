package io.github.kotlinmania.rustls

import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.enums.CertificateCompressionAlgorithm
import io.github.kotlinmania.rustls.enums.CertificateType
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.HandshakeType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.enums.SignatureAlgorithm
import io.github.kotlinmania.rustls.enums.SignatureScheme
import io.github.kotlinmania.rustls.msgs.codec.Reader
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class EnumsTest {
    @Test
    fun testEnums() {
        val signatureAlgorithms =
            listOf(
                SignatureAlgorithm.Anonymous,
                SignatureAlgorithm.Rsa,
                SignatureAlgorithm.Dsa,
                SignatureAlgorithm.Ecdsa,
                SignatureAlgorithm.Ed25519,
                SignatureAlgorithm.Ed448,
            )
        for (item in signatureAlgorithms) {
            val encoded = item.getEncoding()
            assertEquals(1, encoded.size)
            val decoded = SignatureAlgorithm.read(Reader.init(encoded)).getOrThrow()
            assertEquals(item, decoded)
        }

        val contentTypes =
            listOf(
                ContentType.ChangeCipherSpec,
                ContentType.Alert,
                ContentType.Handshake,
                ContentType.ApplicationData,
                ContentType.Heartbeat,
            )
        for (item in contentTypes) {
            val encoded = item.getEncoding()
            assertEquals(1, encoded.size)
            val decoded = ContentType.read(Reader.init(encoded)).getOrThrow()
            assertEquals(item, decoded)
        }

        val handshakeTypes =
            listOf(
                HandshakeType.HelloRequest,
                HandshakeType.ClientHello,
                HandshakeType.ServerHello,
                HandshakeType.HelloVerifyRequest,
                HandshakeType.NewSessionTicket,
                HandshakeType.EndOfEarlyData,
                HandshakeType.HelloRetryRequest,
                HandshakeType.EncryptedExtensions,
                HandshakeType.Certificate,
                HandshakeType.ServerKeyExchange,
                HandshakeType.CertificateRequest,
                HandshakeType.ServerHelloDone,
                HandshakeType.CertificateVerify,
                HandshakeType.ClientKeyExchange,
                HandshakeType.Finished,
                HandshakeType.CertificateURL,
                HandshakeType.CertificateStatus,
                HandshakeType.KeyUpdate,
                HandshakeType.CompressedCertificate,
                HandshakeType.MessageHash,
            )
        for (item in handshakeTypes) {
            val encoded = item.getEncoding()
            assertEquals(1, encoded.size)
            val decoded = HandshakeType.read(Reader.init(encoded)).getOrThrow()
            assertEquals(item, decoded)
        }

        val alertDescriptions =
            listOf(
                AlertDescription.CloseNotify,
                AlertDescription.UnexpectedMessage,
                AlertDescription.BadRecordMac,
                AlertDescription.DecryptionFailed,
                AlertDescription.RecordOverflow,
                AlertDescription.DecompressionFailure,
                AlertDescription.HandshakeFailure,
                AlertDescription.NoCertificate,
                AlertDescription.BadCertificate,
                AlertDescription.UnsupportedCertificate,
                AlertDescription.CertificateRevoked,
                AlertDescription.CertificateExpired,
                AlertDescription.CertificateUnknown,
                AlertDescription.IllegalParameter,
                AlertDescription.UnknownCA,
                AlertDescription.AccessDenied,
                AlertDescription.DecodeError,
                AlertDescription.DecryptError,
                AlertDescription.ExportRestriction,
                AlertDescription.ProtocolVersion,
                AlertDescription.InsufficientSecurity,
                AlertDescription.InternalError,
                AlertDescription.InappropriateFallback,
                AlertDescription.UserCanceled,
                AlertDescription.NoRenegotiation,
                AlertDescription.MissingExtension,
                AlertDescription.UnsupportedExtension,
                AlertDescription.CertificateUnobtainable,
                AlertDescription.UnrecognisedName,
                AlertDescription.BadCertificateStatusResponse,
                AlertDescription.BadCertificateHashValue,
                AlertDescription.UnknownPSKIdentity,
                AlertDescription.CertificateRequired,
                AlertDescription.NoApplicationProtocol,
                AlertDescription.EncryptedClientHelloRequired,
            )
        for (item in alertDescriptions) {
            val encoded = item.getEncoding()
            assertEquals(1, encoded.size)
            val decoded = AlertDescription.read(Reader.init(encoded)).getOrThrow()
            assertEquals(item, decoded)
        }

        val certCompAlgs =
            listOf(
                CertificateCompressionAlgorithm.Zlib,
                CertificateCompressionAlgorithm.Brotli,
                CertificateCompressionAlgorithm.Zstd,
            )
        for (item in certCompAlgs) {
            val encoded = item.getEncoding()
            assertEquals(2, encoded.size)
            val decoded = CertificateCompressionAlgorithm.read(Reader.init(encoded)).getOrThrow()
            assertEquals(item, decoded)
        }

        val certTypes =
            listOf(
                CertificateType.X509,
                CertificateType.RawPublicKey,
            )
        for (item in certTypes) {
            val encoded = item.getEncoding()
            assertEquals(1, encoded.size)
            val decoded = CertificateType.read(Reader.init(encoded)).getOrThrow()
            assertEquals(item, decoded)
        }
    }

    @Test
    fun tls13SignatureRestrictions() {
        // rsa-pkcs1 denied
        assertFalse(SignatureScheme.RsaPkcs1Sha1.supportedInTls13())
        assertFalse(SignatureScheme.RsaPkcs1Sha256.supportedInTls13())
        assertFalse(SignatureScheme.RsaPkcs1Sha384.supportedInTls13())
        assertFalse(SignatureScheme.RsaPkcs1Sha512.supportedInTls13())

        // dsa / anonymous denied
        assertFalse(SignatureScheme.from(0x0202u).supportedInTls13())
        assertFalse(SignatureScheme.from(0x0402u).supportedInTls13())
        assertFalse(SignatureScheme.from(0x0502u).supportedInTls13())
        assertFalse(SignatureScheme.from(0x0602u).supportedInTls13())

        // sha1, md5, none, sha224 denied
        assertFalse(SignatureScheme.EcdsaSha1Legacy.supportedInTls13())
        assertFalse(SignatureScheme.from(0x0101u).supportedInTls13())
        assertFalse(SignatureScheme.from(0x0103u).supportedInTls13())
        assertFalse(SignatureScheme.from(0x0301u).supportedInTls13())
        assertFalse(SignatureScheme.from(0x0303u).supportedInTls13())

        // allowable
        assertTrue(SignatureScheme.RsaPssSha256.supportedInTls13())
        assertTrue(SignatureScheme.RsaPssSha384.supportedInTls13())
        assertTrue(SignatureScheme.RsaPssSha512.supportedInTls13())
        assertTrue(SignatureScheme.Ed25519.supportedInTls13())
        assertTrue(SignatureScheme.Ed448.supportedInTls13())
        assertTrue(SignatureScheme.EcdsaNistp256Sha256.supportedInTls13())
        assertTrue(SignatureScheme.EcdsaNistp384Sha384.supportedInTls13())
        assertTrue(SignatureScheme.EcdsaNistp521Sha512.supportedInTls13())
    }

    @Test
    fun signatureSchemeAlgorithm() {
        assertEquals(SignatureAlgorithm.Rsa, SignatureScheme.RsaPkcs1Sha1.algorithm())
        assertEquals(SignatureAlgorithm.Rsa, SignatureScheme.RsaPssSha256.algorithm())
        assertEquals(SignatureAlgorithm.Ecdsa, SignatureScheme.EcdsaNistp256Sha256.algorithm())
        assertEquals(SignatureAlgorithm.Ed25519, SignatureScheme.Ed25519.algorithm())
        assertEquals(SignatureAlgorithm.Ed448, SignatureScheme.Ed448.algorithm())
        assertEquals(SignatureAlgorithm.Unknown(0u), SignatureScheme.from(0x1234u).algorithm())
    }
}
