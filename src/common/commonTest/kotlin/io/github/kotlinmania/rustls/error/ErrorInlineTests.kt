// port-lint: tests error.rs
package io.github.kotlinmania.rustls.error

import io.github.kotlinmania.rustlang.core.time.Duration
import io.github.kotlinmania.rustlang.std.time.SystemTime
import io.github.kotlinmania.rustls.Arc
import io.github.kotlinmania.rustls.UnixTime
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.HandshakeType
import io.github.kotlinmania.rustls.error.CertRevocationListError.*
import io.github.kotlinmania.rustls.error.CertificateError.*

// Omitted quickcheck/rand property test items pending quickcheck-kotlin / rand-kotlin port (Hermes Kanban card 19971811).

public class ErrorInlineTests {
    @kotlin.test.Test
    public fun certificateErrorEquality() {
        check(BadEncoding == BadEncoding)
        check(Expired == Expired)
        val context = ExpiredContext(time = UnixTime.sinceUnixEpoch(Duration.fromSecs(1234)), notAfter = UnixTime.sinceUnixEpoch(Duration.fromSecs(123)))
        check(context == context)
        check(context != ExpiredContext(time = UnixTime.sinceUnixEpoch(Duration.fromSecs(12345)), notAfter = UnixTime.sinceUnixEpoch(Duration.fromSecs(123))))
        check(context != ExpiredContext(time = UnixTime.sinceUnixEpoch(Duration.fromSecs(1234)), notAfter = UnixTime.sinceUnixEpoch(Duration.fromSecs(1234))))
        check(NotValidYet == NotValidYet)
        val context1 = NotValidYetContext(time = UnixTime.sinceUnixEpoch(Duration.fromSecs(123)), notBefore = UnixTime.sinceUnixEpoch(Duration.fromSecs(1234)))
        check(context1 == context1)
        check(context1 != NotValidYetContext(time = UnixTime.sinceUnixEpoch(Duration.fromSecs(1234)), notBefore = UnixTime.sinceUnixEpoch(Duration.fromSecs(1234))))
        check(context1 != NotValidYetContext(time = UnixTime.sinceUnixEpoch(Duration.fromSecs(123)), notBefore = UnixTime.sinceUnixEpoch(Duration.fromSecs(12345))))
        check(Revoked == Revoked)
        check(UnhandledCriticalExtension == UnhandledCriticalExtension)
        check(UnknownIssuer == UnknownIssuer)
        check(ExpiredRevocationList == ExpiredRevocationList)
        check(UnknownRevocationStatus == UnknownRevocationStatus)
        val context2 = ExpiredRevocationListContext(time = UnixTime.sinceUnixEpoch(Duration.fromSecs(1234)), nextUpdate = UnixTime.sinceUnixEpoch(Duration.fromSecs(123)))
        check(context2 == context2)
        check(context2 != ExpiredRevocationListContext(time = UnixTime.sinceUnixEpoch(Duration.fromSecs(12345)), nextUpdate = UnixTime.sinceUnixEpoch(Duration.fromSecs(123))))
        check(context2 != ExpiredRevocationListContext(time = UnixTime.sinceUnixEpoch(Duration.fromSecs(1234)), nextUpdate = UnixTime.sinceUnixEpoch(Duration.fromSecs(1234))))
        check(BadSignature == BadSignature)
        run {
            check(UnsupportedSignatureAlgorithm == UnsupportedSignatureAlgorithm)
        }
        check(UnsupportedSignatureAlgorithmContext(signatureAlgorithmId = mutableListOf(1, 2, 3), supportedAlgorithms = mutableListOf()) == UnsupportedSignatureAlgorithmContext(signatureAlgorithmId = mutableListOf(1, 2, 3), supportedAlgorithms = mutableListOf()))
        check(UnsupportedSignatureAlgorithmForPublicKeyContext(signatureAlgorithmId = mutableListOf(1, 2, 3), publicKeyAlgorithmId = mutableListOf(4, 5, 6)) == UnsupportedSignatureAlgorithmForPublicKeyContext(signatureAlgorithmId = mutableListOf(1, 2, 3), publicKeyAlgorithmId = mutableListOf(4, 5, 6)))
        check(NotValidForName == NotValidForName)
        val context3 = NotValidForNameContext(expected = ServerName.tryFrom("example.com").unwrap().toOwned(), presented = mutableListOf("other.com".into()))
        check(context3 == context3)
        check(context3 != NotValidForNameContext(expected = ServerName.tryFrom("example.com").unwrap().toOwned(), presented = mutableListOf()))
        check(context3 != NotValidForNameContext(expected = ServerName.tryFrom("huh.com").unwrap().toOwned(), presented = mutableListOf("other.com".into())))
        check(InvalidPurpose == InvalidPurpose)
        check(ApplicationVerificationFailure == ApplicationVerificationFailure)
        check(InvalidOcspResponse == InvalidOcspResponse)
        val other = Other(OtherError(Arc.from(Box.from(""))))
        check(other != other)
        check(BadEncoding != Expired)
    }

    @kotlin.test.Test
    public fun crlErrorEquality() {
        check(BadSignature == BadSignature)
        run {
            check(UnsupportedSignatureAlgorithm == UnsupportedSignatureAlgorithm)
        }
        check(UnsupportedSignatureAlgorithmContext(signatureAlgorithmId = mutableListOf(1, 2, 3), supportedAlgorithms = mutableListOf()) == UnsupportedSignatureAlgorithmContext(signatureAlgorithmId = mutableListOf(1, 2, 3), supportedAlgorithms = mutableListOf()))
        check(UnsupportedSignatureAlgorithmForPublicKeyContext(signatureAlgorithmId = mutableListOf(1, 2, 3), publicKeyAlgorithmId = mutableListOf(4, 5, 6)) == UnsupportedSignatureAlgorithmForPublicKeyContext(signatureAlgorithmId = mutableListOf(1, 2, 3), publicKeyAlgorithmId = mutableListOf(4, 5, 6)))
        check(InvalidCrlNumber == InvalidCrlNumber)
        check(InvalidRevokedCertSerialNumber == InvalidRevokedCertSerialNumber)
        check(IssuerInvalidForCrl == IssuerInvalidForCrl)
        check(ParseError == ParseError)
        check(UnsupportedCriticalExtension == UnsupportedCriticalExtension)
        check(UnsupportedCrlVersion == UnsupportedCrlVersion)
        check(UnsupportedDeltaCrl == UnsupportedDeltaCrl)
        check(UnsupportedIndirectCrl == UnsupportedIndirectCrl)
        check(UnsupportedRevocationReason == UnsupportedRevocationReason)
        val other = Other(OtherError(Arc.from(Box.from(""))))
        check(other != other)
        check(BadSignature != InvalidCrlNumber)
    }

    @kotlin.test.Test
    public fun otherErrorEquality() {
        val otherError = OtherError(Arc.from(Box.from("")))
        check(otherError != otherError)
        val other: Error = otherError.into()
        check(other != other)
    }

    @kotlin.test.Test
    public fun smoke() {
        val all = mutableListOf(Error.InappropriateMessage(expectTypes = mutableListOf(ContentType.Alert), gotType = ContentType.Handshake), Error.InappropriateHandshakeMessage(expectTypes = mutableListOf(HandshakeType.ClientHello, HandshakeType.Finished), gotType = HandshakeType.ServerHello), Error.InvalidMessage(InvalidMessage.InvalidCcs), Error.NoCertificatesPresented, Error.DecryptError, PeerIncompatible.Tls12NotOffered.into(), PeerMisbehaved.UnsolicitedCertExtension.into(), Error.AlertReceived(AlertDescription.ExportRestriction), CertificateError.Expired.into(), CertificateError.NotValidForNameContext(expected = ServerName.tryFrom("example.com").unwrap().toOwned(), presented = mutableListOf()).into(), CertificateError.NotValidForNameContext(expected = ServerName.tryFrom("example.com").unwrap().toOwned(), presented = mutableListOf("DnsName(\"hello.com\")".into())).into(), CertificateError.NotValidForNameContext(expected = ServerName.tryFrom("example.com").unwrap().toOwned(), presented = mutableListOf("DnsName(\"hello.com\")".into(), "DnsName(\"goodbye.com\")".into())).into(), CertificateError.NotValidYetContext(time = UnixTime.sinceUnixEpoch(Duration.fromSecs(300)), notBefore = UnixTime.sinceUnixEpoch(Duration.fromSecs(320))).into(), CertificateError.ExpiredContext(time = UnixTime.sinceUnixEpoch(Duration.fromSecs(320)), notAfter = UnixTime.sinceUnixEpoch(Duration.fromSecs(300))).into(), CertificateError.ExpiredRevocationListContext(time = UnixTime.sinceUnixEpoch(Duration.fromSecs(320)), nextUpdate = UnixTime.sinceUnixEpoch(Duration.fromSecs(300))).into(), CertificateError.InvalidOcspResponse.into(), Error.General("undocumented error".toString()), Error.FailedToGetCurrentTime, Error.FailedToGetRandomBytes, Error.HandshakeNotComplete, Error.PeerSentOversizedRecord, Error.NoApplicationProtocol, Error.BadMaxFragmentSize, Error.InconsistentKeys(InconsistentKeys.KeyMismatch), Error.InconsistentKeys(InconsistentKeys.Unknown), Error.InvalidCertRevocationList(CertRevocationListError.BadSignature), Error.Other(OtherError(Arc.from(Box.from("")))))
        for (err in all) {
            println("$err:")
            println("  fmt '$err'")
        }
    }

    @kotlin.test.Test
    public fun timeErrorMapping() {
        val timeError = SystemTime.UNIX_EPOCH.durationSince(SystemTime.now()).unwrapErr()
        val err: Error = timeError.into()
        check(err == Error.FailedToGetCurrentTime)
    }
}
