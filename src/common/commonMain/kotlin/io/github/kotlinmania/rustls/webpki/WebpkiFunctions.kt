package io.github.kotlinmania.rustls.webpki

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.error.CertRevocationListError
import io.github.kotlinmania.rustls.error.CertificateError
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.error.Error.*
import io.github.kotlinmania.rustls.error.ExtendedKeyPurpose
import io.github.kotlinmania.rustls.error.OtherError

public fun pkiError(error: Error): Error =
    when {
        error == BadDer -> CertificateError.BadEncoding.into()
        error == BadDerTime -> CertificateError.BadEncoding.into()
        error is TrailingData -> CertificateError.BadEncoding.into()
        error is CertNotValidYet -> {
            val time = error.time
            val notBefore = error.notBefore
            CertificateError.NotValidYetContext(time = time, notBefore = notBefore).into()
        }
        error is CertExpired -> {
            val time1 = error.time
            val notAfter = error.notAfter
            CertificateError.ExpiredContext(time = time1, notAfter = notAfter).into()
        }
        error == InvalidCertValidity -> CertificateError.Expired.into()
        error == UnknownIssuer -> CertificateError.UnknownIssuer.into()
        error is CertNotValidForName -> {
            val expected = error.value.expected
            val presented = error.value.presented
            CertificateError.NotValidForNameContext(expected = expected, presented = presented).into()
        }
        error == CertRevoked -> CertificateError.Revoked.into()
        error == UnknownRevocationStatus -> CertificateError.UnknownRevocationStatus.into()
        error is CrlExpired -> {
            val time2 = error.time
            val nextUpdate = error.nextUpdate
            CertificateError.ExpiredRevocationListContext(time = time2, nextUpdate = nextUpdate).into()
        }
        error == IssuerNotCrlSigner -> CertRevocationListError.IssuerInvalidForCrl.into()
        error == InvalidSignatureForPublicKey -> CertificateError.BadSignature.into()
        error == UnsupportedSignatureAlgorithm || error == UnsupportedSignatureAlgorithmForPublicKey -> {
            CertificateError.UnsupportedSignatureAlgorithm.into()
        }
        error is UnsupportedSignatureAlgorithmContext -> {
            val (cx) = error
            CertificateError.UnsupportedSignatureAlgorithmContext(signatureAlgorithmId = cx.signatureAlgorithmId, supportedAlgorithms = cx.supportedAlgorithms).into()
        }
        error is UnsupportedSignatureAlgorithmForPublicKeyContext -> {
            val (cx1) = error
            CertificateError.UnsupportedSignatureAlgorithmForPublicKeyContext(signatureAlgorithmId = cx1.signatureAlgorithmId, publicKeyAlgorithmId = cx1.publicKeyAlgorithmId).into()
        }
        error == InvalidCrlSignatureForPublicKey -> CertRevocationListError.BadSignature.into()
        error == UnsupportedCrlSignatureAlgorithm || error == UnsupportedCrlSignatureAlgorithmForPublicKey -> {
            CertRevocationListError.UnsupportedSignatureAlgorithm.into()
        }
        error is UnsupportedCrlSignatureAlgorithmContext -> {
            val (cx2) = error
            CertRevocationListError.UnsupportedSignatureAlgorithmContext(signatureAlgorithmId = cx2.signatureAlgorithmId, supportedAlgorithms = cx2.supportedAlgorithms).into()
        }
        error is UnsupportedCrlSignatureAlgorithmForPublicKeyContext -> {
            val (cx3) = error
            CertRevocationListError.UnsupportedSignatureAlgorithmForPublicKeyContext(signatureAlgorithmId = cx3.signatureAlgorithmId, publicKeyAlgorithmId = cx3.publicKeyAlgorithmId).into()
        }
        error == RequiredEkuNotFound -> CertificateError.InvalidPurpose.into()
        error is RequiredEkuNotFoundContext && error.value is RequiredEkuNotFoundContext -> {
            val required = (error.value as RequiredEkuNotFoundContext).required
            val present = (error.value as RequiredEkuNotFoundContext).present
            CertificateError.InvalidPurposeContext(required = ExtendedKeyPurpose.forValues(required.oidValues()), presented = present.intoIter().map({ eku -> ExtendedKeyPurpose.forValues(eku.intoIter()) }).collect()).into()
        }
        else -> CertificateError.Other(OtherError(error)).into()
    }

public fun crlError(e: Error): CertRevocationListError =
    when (e) {
        InvalidCrlSignatureForPublicKey -> CertRevocationListError.BadSignature
        UnsupportedCrlSignatureAlgorithm, UnsupportedCrlSignatureAlgorithmForPublicKey -> {
            CertRevocationListError.UnsupportedSignatureAlgorithm
        }
        is UnsupportedCrlSignatureAlgorithmContext -> {
            val (cx) = e
            CertRevocationListError.UnsupportedSignatureAlgorithmContext(signatureAlgorithmId = cx.signatureAlgorithmId, supportedAlgorithms = cx.supportedAlgorithms)
        }
        is UnsupportedSignatureAlgorithmForPublicKeyContext -> {
            val (cx1) = e
            CertRevocationListError.UnsupportedSignatureAlgorithmForPublicKeyContext(signatureAlgorithmId = cx1.signatureAlgorithmId, publicKeyAlgorithmId = cx1.publicKeyAlgorithmId)
        }
        InvalidCrlNumber -> CertRevocationListError.InvalidCrlNumber
        InvalidSerialNumber -> CertRevocationListError.InvalidRevokedCertSerialNumber
        IssuerNotCrlSigner -> CertRevocationListError.IssuerInvalidForCrl
        MalformedExtensions, BadDer, BadDerTime -> CertRevocationListError.ParseError
        UnsupportedCriticalExtension -> CertRevocationListError.UnsupportedCriticalExtension
        UnsupportedCrlVersion -> CertRevocationListError.UnsupportedCrlVersion
        UnsupportedDeltaCrl -> CertRevocationListError.UnsupportedDeltaCrl
        UnsupportedIndirectCrl -> CertRevocationListError.UnsupportedIndirectCrl
        UnsupportedRevocationReason -> CertRevocationListError.UnsupportedRevocationReason
        else -> CertRevocationListError.Other(OtherError(e))
    }

public fun parseCrls(crls: List<CertificateRevocationListDer>): Result<List<CertRevocationList>, CertRevocationListError> = crls.map({ der -> OwnedCertRevocationList.fromDer(der.asRef()).map(Into::into) }).collect<Result<Vec>>().mapErr(::crlError)
