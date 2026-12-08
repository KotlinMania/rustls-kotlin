package io.github.kotlinmania.rustls.webpki

import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustls.error.CertRevocationListError
import io.github.kotlinmania.rustls.error.CertRevocationListError.*
import io.github.kotlinmania.rustls.error.CertificateError
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.error.Error.*

public class WebpkiInlineTests {
    @kotlin.test.Test
    public fun pkiCrlErrors() {
        // CRL signature errors should be turned into BadSignature.
        check(pkiError(Error.InvalidCrlSignatureForPublicKey) == Error.InvalidCertRevocationList(CertRevocationListError.BadSignature))
        run {
            check(pkiError(Error.UnsupportedCrlSignatureAlgorithm) == Error.InvalidCertRevocationList(CertRevocationListError.UnsupportedSignatureAlgorithm))
            check(pkiError(Error.UnsupportedCrlSignatureAlgorithmForPublicKey) == Error.InvalidCertRevocationList(CertRevocationListError.UnsupportedSignatureAlgorithm))
        }
        check(pkiError(Error.UnsupportedCrlSignatureAlgorithmContext(UnsupportedSignatureAlgorithmContext(signatureAlgorithmId = mutableListOf(), supportedAlgorithms = mutableListOf()))) == Error.InvalidCertRevocationList(CertRevocationListError.UnsupportedSignatureAlgorithmContext(signatureAlgorithmId = mutableListOf(), supportedAlgorithms = mutableListOf())))
        check(pkiError(Error.UnsupportedCrlSignatureAlgorithmForPublicKeyContext(UnsupportedSignatureAlgorithmForPublicKeyContext(signatureAlgorithmId = mutableListOf(), publicKeyAlgorithmId = mutableListOf()))) == Error.InvalidCertRevocationList(CertRevocationListError.UnsupportedSignatureAlgorithmForPublicKeyContext(signatureAlgorithmId = mutableListOf(), publicKeyAlgorithmId = mutableListOf())))
        // Revoked cert errors should be turned into Revoked.
        check(pkiError(Error.CertRevoked) == Error.InvalidCertificate(CertificateError.Revoked))
        // Issuer not CRL signer errors should be turned into IssuerInvalidForCrl
        check(pkiError(Error.IssuerNotCrlSigner) == Error.InvalidCertRevocationList(CertRevocationListError.IssuerInvalidForCrl))
    }

    @kotlin.test.Test
    public fun crlErrorFromWebpki() {
        val testcases = listOf(Pair(Error.InvalidCrlSignatureForPublicKey, BadSignature), Pair(Error.UnsupportedCrlSignatureAlgorithm, UnsupportedSignatureAlgorithm), Pair(Error.UnsupportedCrlSignatureAlgorithmForPublicKey, UnsupportedSignatureAlgorithm), Pair(Error.InvalidCrlNumber, InvalidCrlNumber), Pair(Error.InvalidSerialNumber, InvalidRevokedCertSerialNumber), Pair(Error.IssuerNotCrlSigner, IssuerInvalidForCrl), Pair(Error.MalformedExtensions, ParseError), Pair(Error.BadDer, ParseError), Pair(Error.BadDerTime, ParseError), Pair(Error.UnsupportedCriticalExtension, UnsupportedCriticalExtension), Pair(Error.UnsupportedCrlVersion, UnsupportedCrlVersion), Pair(Error.UnsupportedDeltaCrl, UnsupportedDeltaCrl), Pair(Error.UnsupportedIndirectCrl, UnsupportedIndirectCrl), Pair(Error.UnsupportedRevocationReason, UnsupportedRevocationReason))
        for (t in testcases) {
            check(crlError(t.first.clone()) == t.second)
        }
        check(when (val matchVal = crlError(Error.NameConstraintViolation)) {
            is Other -> true
            else -> false
        })
    }
}
