// port-lint: tests error.rs
package io.github.kotlinmania.rustls

import io.github.kotlinmania.rustlspkitypes.ServerName
import io.github.kotlinmania.rustlspkitypes.UnixTime
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals

class CertificateErrorParityTest {
    @Test
    public fun certificateErrorEquality() {
        assertEquals<CertificateError>(CertificateError.BadEncoding, CertificateError.BadEncoding)
        assertEquals<CertificateError>(CertificateError.Expired, CertificateError.Expired)
        val context = CertificateError.ExpiredContext(time = UnixTime(1234uL), notAfter = UnixTime(123uL))
        assertEquals<CertificateError>(context, context)
        assertNotEquals<CertificateError>(context, CertificateError.ExpiredContext(time = UnixTime(12345uL), notAfter = UnixTime(123uL)))
        assertNotEquals<CertificateError>(context, CertificateError.ExpiredContext(time = UnixTime(1234uL), notAfter = UnixTime(1234uL)))
        assertEquals<CertificateError>(CertificateError.NotValidYet, CertificateError.NotValidYet)
        val context1 = CertificateError.NotValidYetContext(time = UnixTime(123uL), notBefore = UnixTime(1234uL))
        assertEquals<CertificateError>(context1, context1)
        assertNotEquals<CertificateError>(context1, CertificateError.NotValidYetContext(time = UnixTime(1234uL), notBefore = UnixTime(1234uL)))
        assertNotEquals<CertificateError>(context1, CertificateError.NotValidYetContext(time = UnixTime(123uL), notBefore = UnixTime(12345uL)))
        assertEquals<CertificateError>(CertificateError.Revoked, CertificateError.Revoked)
        assertEquals<CertificateError>(CertificateError.UnhandledCriticalExtension, CertificateError.UnhandledCriticalExtension)
        assertEquals<CertificateError>(CertificateError.UnknownIssuer, CertificateError.UnknownIssuer)
        assertEquals<CertificateError>(CertificateError.ExpiredRevocationList, CertificateError.ExpiredRevocationList)
        assertEquals<CertificateError>(CertificateError.UnknownRevocationStatus, CertificateError.UnknownRevocationStatus)
        val context2 = CertificateError.ExpiredRevocationListContext(time = UnixTime(1234uL), nextUpdate = UnixTime(123uL))
        assertEquals<CertificateError>(context2, context2)
        assertNotEquals<CertificateError>(context2, CertificateError.ExpiredRevocationListContext(time = UnixTime(12345uL), nextUpdate = UnixTime(123uL)))
        assertNotEquals<CertificateError>(context2, CertificateError.ExpiredRevocationListContext(time = UnixTime(1234uL), nextUpdate = UnixTime(1234uL)))
        assertEquals<CertificateError>(CertificateError.BadSignature, CertificateError.BadSignature)
        run {
            assertEquals<CertificateError>(CertificateError.UnsupportedSignatureAlgorithm, CertificateError.UnsupportedSignatureAlgorithm)
        }
        assertEquals<CertificateError>(CertificateError.UnsupportedSignatureAlgorithmContext(signatureAlgorithmId = byteArrayOf(1, 2, 3), supportedAlgorithms = mutableListOf()), CertificateError.UnsupportedSignatureAlgorithmContext(signatureAlgorithmId = byteArrayOf(1, 2, 3), supportedAlgorithms = mutableListOf()))
        assertEquals<CertificateError>(CertificateError.UnsupportedSignatureAlgorithmForPublicKeyContext(signatureAlgorithmId = byteArrayOf(1, 2, 3), publicKeyAlgorithmId = byteArrayOf(4, 5, 6)), CertificateError.UnsupportedSignatureAlgorithmForPublicKeyContext(signatureAlgorithmId = byteArrayOf(1, 2, 3), publicKeyAlgorithmId = byteArrayOf(4, 5, 6)))
        assertEquals<CertificateError>(CertificateError.NotValidForName, CertificateError.NotValidForName)
        val context3 = CertificateError.NotValidForNameContext(expected = ServerName.tryFrom("example.com").getOrThrow().toOwned(), presented = mutableListOf("other.com"))
        assertEquals<CertificateError>(context3, context3)
        assertNotEquals<CertificateError>(context3, CertificateError.NotValidForNameContext(expected = ServerName.tryFrom("example.com").getOrThrow().toOwned(), presented = mutableListOf()))
        assertNotEquals<CertificateError>(context3, CertificateError.NotValidForNameContext(expected = ServerName.tryFrom("huh.com").getOrThrow().toOwned(), presented = mutableListOf("other.com")))
        assertEquals<CertificateError>(CertificateError.InvalidPurpose, CertificateError.InvalidPurpose)
        assertEquals<CertificateError>(CertificateError.ApplicationVerificationFailure, CertificateError.ApplicationVerificationFailure)
        assertEquals<CertificateError>(CertificateError.InvalidOcspResponse, CertificateError.InvalidOcspResponse)
        val other = CertificateError.Other(OtherError(""))
        assertNotEquals<CertificateError>(other, other)
        assertNotEquals<CertificateError>(CertificateError.BadEncoding, CertificateError.Expired)
    }

    @Test
    public fun crlErrorEquality() {
        assertEquals<CertRevocationListError>(CertRevocationListError.BadSignature, CertRevocationListError.BadSignature)
        run {
            assertEquals<CertRevocationListError>(CertRevocationListError.UnsupportedSignatureAlgorithm, CertRevocationListError.UnsupportedSignatureAlgorithm)
        }
        assertEquals<CertRevocationListError>(CertRevocationListError.UnsupportedSignatureAlgorithmContext(signatureAlgorithmId = byteArrayOf(1, 2, 3), supportedAlgorithms = mutableListOf()), CertRevocationListError.UnsupportedSignatureAlgorithmContext(signatureAlgorithmId = byteArrayOf(1, 2, 3), supportedAlgorithms = mutableListOf()))
        assertEquals<CertRevocationListError>(CertRevocationListError.UnsupportedSignatureAlgorithmForPublicKeyContext(signatureAlgorithmId = byteArrayOf(1, 2, 3), publicKeyAlgorithmId = byteArrayOf(4, 5, 6)), CertRevocationListError.UnsupportedSignatureAlgorithmForPublicKeyContext(signatureAlgorithmId = byteArrayOf(1, 2, 3), publicKeyAlgorithmId = byteArrayOf(4, 5, 6)))
        assertEquals<CertRevocationListError>(CertRevocationListError.InvalidCrlNumber, CertRevocationListError.InvalidCrlNumber)
        assertEquals<CertRevocationListError>(CertRevocationListError.InvalidRevokedCertSerialNumber, CertRevocationListError.InvalidRevokedCertSerialNumber)
        assertEquals<CertRevocationListError>(CertRevocationListError.IssuerInvalidForCrl, CertRevocationListError.IssuerInvalidForCrl)
        assertEquals<CertRevocationListError>(CertRevocationListError.ParseError, CertRevocationListError.ParseError)
        assertEquals<CertRevocationListError>(CertRevocationListError.UnsupportedCriticalExtension, CertRevocationListError.UnsupportedCriticalExtension)
        assertEquals<CertRevocationListError>(CertRevocationListError.UnsupportedCrlVersion, CertRevocationListError.UnsupportedCrlVersion)
        assertEquals<CertRevocationListError>(CertRevocationListError.UnsupportedDeltaCrl, CertRevocationListError.UnsupportedDeltaCrl)
        assertEquals<CertRevocationListError>(CertRevocationListError.UnsupportedIndirectCrl, CertRevocationListError.UnsupportedIndirectCrl)
        assertEquals<CertRevocationListError>(CertRevocationListError.UnsupportedRevocationReason, CertRevocationListError.UnsupportedRevocationReason)
        val other = CertRevocationListError.Other(OtherError(""))
        assertNotEquals<CertRevocationListError>(other, other)
        assertNotEquals<CertRevocationListError>(CertRevocationListError.BadSignature, CertRevocationListError.InvalidCrlNumber)
    }

    @Test
    public fun otherErrorEquality() {
        val otherError = OtherError("")
        assertNotEquals(otherError, otherError)
        val other: Error = Error.Other(otherError)
        assertNotEquals(other, other)
    }

    private data class DisplayCase(
        val label: String,
        val error: CertificateError,
        val expected: String,
        val wrapped: String,
    )

    @Test
    fun contextualCertificateDiagnosticsMatchActualRustDisplay() {
        val cases =
            listOf(
                DisplayCase("ExpiredContext-past", CertificateError.ExpiredContext(UnixTime(320uL), UnixTime(300uL)), "certificate expired: verification time 320 (UNIX), but certificate is not valid after 300 (20 seconds ago)", "invalid peer certificate: certificate expired: verification time 320 (UNIX), but certificate is not valid after 300 (20 seconds ago)"),
                DisplayCase("ExpiredContext-future", CertificateError.ExpiredContext(UnixTime(300uL), UnixTime(320uL)), "certificate expired: verification time 300 (UNIX), but certificate is not valid after 320 (0 seconds ago)", "invalid peer certificate: certificate expired: verification time 300 (UNIX), but certificate is not valid after 320 (0 seconds ago)"),
                DisplayCase("ExpiredContext-max", CertificateError.ExpiredContext(UnixTime(18446744073709551615uL), UnixTime(0uL)), "certificate expired: verification time 18446744073709551615 (UNIX), but certificate is not valid after 0 (18446744073709551615 seconds ago)", "invalid peer certificate: certificate expired: verification time 18446744073709551615 (UNIX), but certificate is not valid after 0 (18446744073709551615 seconds ago)"),
                DisplayCase("NotValidYetContext-past", CertificateError.NotValidYetContext(UnixTime(320uL), UnixTime(300uL)), "certificate not valid yet: verification time 320 (UNIX), but certificate is not valid before 300 (0 seconds in future)", "invalid peer certificate: certificate not valid yet: verification time 320 (UNIX), but certificate is not valid before 300 (0 seconds in future)"),
                DisplayCase("NotValidYetContext-future", CertificateError.NotValidYetContext(UnixTime(300uL), UnixTime(320uL)), "certificate not valid yet: verification time 300 (UNIX), but certificate is not valid before 320 (20 seconds in future)", "invalid peer certificate: certificate not valid yet: verification time 300 (UNIX), but certificate is not valid before 320 (20 seconds in future)"),
                DisplayCase("NotValidYetContext-max", CertificateError.NotValidYetContext(UnixTime(18446744073709551615uL), UnixTime(0uL)), "certificate not valid yet: verification time 18446744073709551615 (UNIX), but certificate is not valid before 0 (0 seconds in future)", "invalid peer certificate: certificate not valid yet: verification time 18446744073709551615 (UNIX), but certificate is not valid before 0 (0 seconds in future)"),
                DisplayCase("ExpiredRevocationListContext-past", CertificateError.ExpiredRevocationListContext(UnixTime(320uL), UnixTime(300uL)), "certificate revocation list expired: verification time 320 (UNIX), but CRL is not valid after 300 (20 seconds ago)", "invalid peer certificate: certificate revocation list expired: verification time 320 (UNIX), but CRL is not valid after 300 (20 seconds ago)"),
                DisplayCase("ExpiredRevocationListContext-future", CertificateError.ExpiredRevocationListContext(UnixTime(300uL), UnixTime(320uL)), "certificate revocation list expired: verification time 300 (UNIX), but CRL is not valid after 320 (0 seconds ago)", "invalid peer certificate: certificate revocation list expired: verification time 300 (UNIX), but CRL is not valid after 320 (0 seconds ago)"),
                DisplayCase("ExpiredRevocationListContext-max", CertificateError.ExpiredRevocationListContext(UnixTime(18446744073709551615uL), UnixTime(0uL)), "certificate revocation list expired: verification time 18446744073709551615 (UNIX), but CRL is not valid after 0 (18446744073709551615 seconds ago)", "invalid peer certificate: certificate revocation list expired: verification time 18446744073709551615 (UNIX), but CRL is not valid after 0 (18446744073709551615 seconds ago)"),
                DisplayCase("name-none", CertificateError.NotValidForNameContext(ServerName.tryFrom("example.com").getOrThrow().toOwned(), listOf()), "certificate not valid for name \"example.com\"; certificate is not valid for any names (according to its subjectAltName extension)", "invalid peer certificate: certificate not valid for name \"example.com\"; certificate is not valid for any names (according to its subjectAltName extension)"),
                DisplayCase("name-one", CertificateError.NotValidForNameContext(ServerName.tryFrom("example.com").getOrThrow().toOwned(), listOf("DnsName(\"hello.com\")")), "certificate not valid for name \"example.com\"; certificate is only valid for DnsName(\"hello.com\")", "invalid peer certificate: certificate not valid for name \"example.com\"; certificate is only valid for DnsName(\"hello.com\")"),
                DisplayCase("name-two", CertificateError.NotValidForNameContext(ServerName.tryFrom("example.com").getOrThrow().toOwned(), listOf("DnsName(\"hello.com\")", "DnsName(\"goodbye.com\")")), "certificate not valid for name \"example.com\"; certificate is only valid for DnsName(\"hello.com\") or DnsName(\"goodbye.com\")", "invalid peer certificate: certificate not valid for name \"example.com\"; certificate is only valid for DnsName(\"hello.com\") or DnsName(\"goodbye.com\")"),
                DisplayCase("name-three", CertificateError.NotValidForNameContext(ServerName.tryFrom("example.com").getOrThrow().toOwned(), listOf("first", "second", "third")), "certificate not valid for name \"example.com\"; certificate is only valid for first, second or third", "invalid peer certificate: certificate not valid for name \"example.com\"; certificate is only valid for first, second or third"),
                DisplayCase("ipv4", CertificateError.NotValidForNameContext(ServerName.tryFrom("127.0.0.1").getOrThrow().toOwned(), listOf()), "certificate not valid for name \"127.0.0.1\"; certificate is not valid for any names (according to its subjectAltName extension)", "invalid peer certificate: certificate not valid for name \"127.0.0.1\"; certificate is not valid for any names (according to its subjectAltName extension)"),
                DisplayCase("ipv6", CertificateError.NotValidForNameContext(ServerName.tryFrom("2001:db8::1").getOrThrow().toOwned(), listOf()), "certificate not valid for name \"2001:db8::1\"; certificate is not valid for any names (according to its subjectAltName extension)", "invalid peer certificate: certificate not valid for name \"2001:db8::1\"; certificate is not valid for any names (according to its subjectAltName extension)"),
                DisplayCase("purpose-empty", CertificateError.InvalidPurposeContext(ExtendedKeyPurpose.ServerAuth, emptyList()), "certificate does not allow extended key usage for server authentication, allows ", "invalid peer certificate: certificate does not allow extended key usage for server authentication, allows "),
                DisplayCase("purpose-client", CertificateError.InvalidPurposeContext(ExtendedKeyPurpose.ClientAuth, listOf(ExtendedKeyPurpose.ServerAuth)), "certificate does not allow extended key usage for client authentication, allows server authentication", "invalid peer certificate: certificate does not allow extended key usage for client authentication, allows server authentication"),
                DisplayCase("purpose-other", CertificateError.InvalidPurposeContext(ExtendedKeyPurpose.Other(listOf(1, 2, 3)), listOf(ExtendedKeyPurpose.ClientAuth, ExtendedKeyPurpose.Other(listOf(2, 3)))), "certificate does not allow extended key usage for 1, 2, 3, allows client authentication, 2, 3", "invalid peer certificate: certificate does not allow extended key usage for 1, 2, 3, allows client authentication, 2, 3"),
            )
        val mismatches =
            cases.mapNotNull { case ->
                val actual = case.error.toString()
                val wrapped = Error.InvalidCertificate(case.error).message
                if (actual == case.expected && wrapped == case.wrapped) null else "${case.label}: expected=${case.expected}; actual=$actual; expectedWrapped=${case.wrapped}; actualWrapped=$wrapped"
            }
        assertEquals<List<String>>(emptyList(), mismatches)
    }
}
