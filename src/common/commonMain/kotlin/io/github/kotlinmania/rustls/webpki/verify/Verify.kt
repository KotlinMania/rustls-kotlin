// port-lint: source webpki/verify.rs
package io.github.kotlinmania.rustls.webpki.verify

import io.github.kotlinmania.rustlang.core.fmt.DebugList
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.enums.SignatureScheme
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.error.PeerMisbehaved
import io.github.kotlinmania.rustls.verify.DigitallySignedStruct
import io.github.kotlinmania.rustls.verify.HandshakeSignatureValid
import io.github.kotlinmania.rustls.webpki.EndEntityCert
import io.github.kotlinmania.rustls.webpki.RevocationOptions
import io.github.kotlinmania.rustls.webpki.anchors.RootCertStore
import io.github.kotlinmania.rustls.webpki.pkiError

/**
 * Verify that the end-entity certificate `endEntity` is a valid server cert
 * and chains to at least one of the trust anchors in the `roots` [RootCertStore].
 *
 * This function is primarily useful when building a custom certificate verifier. It
 * performs **no revocation checking**. Implementers must handle this themselves,
 * along with checking that the server certificate is valid for the subject name
 * being used (see [verifyServerName]).
 *
 * `intermediates` contains all certificates other than `endEntity` that
 * were sent as part of the server's `Certificate` message. It is in the
 * same order that the server sent them and may be empty.
 */
public fun verifyServerCertSignedByTrustAnchor(cert: ParsedCertificate, roots: RootCertStore, intermediates: List<CertificateDer>, now: UnixTime, supportedAlgs: List<SignatureVerificationAlgorithm>): Result<Unit, Error> = verifyServerCertSignedByTrustAnchorImpl(cert, roots, intermediates, null, now, supportedAlgs)

/**
 * Verify that the `endEntity` has an alternative name matching the `serverName`.
 *
 * Note: this only verifies the name and should be used in conjunction with more verification
 * like [verifyServerCertSignedByTrustAnchor]
 */
public fun verifyServerName(cert: ParsedCertificate, serverName: ServerName): Result<Unit, Error> = cert.value.verifyIsValidForSubjectName(serverName).mapErr(pkiError)

/**
 * Describes which `webpki` signature verification algorithms are supported and
 * how they map to TLS [SignatureScheme]s.
 */
public open class WebPkiSupportedAlgorithms(
    /**
     * A list of all supported signature verification algorithms.
     *
     * Used for verifying certificate chains.
     *
     * The order of this list is not significant.
     */
    public var all: List<SignatureVerificationAlgorithm>,
    /**
     * A mapping from TLS `SignatureScheme`s to matching webpki signature verification algorithms.
     *
     * This is one (`SignatureScheme`) to many ([SignatureVerificationAlgorithm]) because
     * (depending on the protocol version) there is not necessary a 1-to-1 mapping.
     *
     * For TLS1.2, all `SignatureVerificationAlgorithm`s are tried in sequence.
     *
     * For TLS1.3, only the first is tried.
     *
     * The supported schemes in this mapping is communicated to the peer and the order is significant.
     * The first mapping is our highest preference.
     */
    public var mapping: List<Pair<SignatureScheme, List<SignatureVerificationAlgorithm>>>,
) {
    public open fun clone(): WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms(all, mapping)

    /**
     * Return all the `scheme` items in `mapping`, maintaining order.
     */
    public open fun supportedSchemes(): List<SignatureScheme> = this.mapping.map({ item -> item.first }).toMutableList()

    /**
     * Return the first item in `mapping` that matches `scheme`.
     */
    public open fun convertScheme(scheme: SignatureScheme): Result<List<SignatureVerificationAlgorithm>, Error> =
        (this.mapping.mapNotNull({ item -> if (item.first == scheme) {
            item.second
        } else {
            null
        } }).next()?.let { Result.Ok<List<SignatureVerificationAlgorithm>, Error>(it) } ?: Result.Err<List<SignatureVerificationAlgorithm>, Error>(PeerMisbehaved.SignedHandshakeWithUnadvertisedSigScheme.into()))

    /**
     * Return `true` if all cryptography is FIPS-approved.
     */
    public open fun fips(): Boolean = this.all.all({ alg -> alg.fips() }) && this.mapping.all({ item -> item.second.iter().all({ alg -> alg.fips() }) })

    public open fun fmt(f: StringBuilder) {
        f.append("WebPkiSupportedAlgorithms { all: [ .. ], mapping: ")
        DebugList(f).entries(this.mapping.map({ item -> item.first })).finish()
        f.append(" }")
    }

    public companion object
}

/**
 * Wrapper around internal representation of a parsed certificate.
 *
 * This is used in order to avoid parsing twice when specifying custom verification
 */
public open class ParsedCertificate(
    public var value: EndEntityCert,
) {
    public var field0: EndEntityCert
        get() = value
        set(v) {
            value = v
        }

    /**
     * Get the parsed certificate's SubjectPublicKeyInfo (SPKI)
     */
    public open fun subjectPublicKeyInfo(): SubjectPublicKeyInfoDer = this.value.subjectPublicKeyInfo()

    public companion object {
        public fun tryFrom(value: CertificateDer): Result<ParsedCertificate, Error> = EndEntityCert.tryFrom(value).mapErr(pkiError).map({ ParsedCertificate(it) })
    }
}

/**
 * Verify a message signature using the `cert` public key and any supported scheme.
 *
 * This function verifies the `dss` signature over `message` using the subject public key from
 * `cert`. Since TLS 1.2 doesn't provide enough information to map the `dss.scheme` into a single
 * [SignatureVerificationAlgorithm], this function will map to several candidates and try each in
 * succession until one succeeds or we exhaust all candidates.
 *
 * See [WebPkiSupportedAlgorithms.mapping] for more information.
 */
public fun verifyTls12Signature(message: List<UByte>, cert: CertificateDer, dss: DigitallySignedStruct, supportedSchemes: WebPkiSupportedAlgorithms): Result<HandshakeSignatureValid, Error> {
    val possibleAlgs = when (val tryResult = supportedSchemes.convertScheme(dss.scheme)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HandshakeSignatureValid, Error>(tryResult.errValue()) }
    val cert1 = when (val tryResult = EndEntityCert.tryFrom(cert).mapErr(pkiError)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HandshakeSignatureValid, Error>(tryResult.errValue()) }
    var error = null
    for (alg in possibleAlgs) {
        run {
            val matchVal = cert1.verifySignature(alg, message, dss.signature())
            when {
                matchVal is Result.Err<*, *> && matchVal.errValue() is Error.UnsupportedSignatureAlgorithmForPublicKeyContext -> {
                    val err = matchVal.errValue()
                    error = err
                    continue
                }
                matchVal is Result.Err<*, *> -> {
                    val e = matchVal.errValue()
                    return Result.Err<HandshakeSignatureValid, Error>(pkiError(e))
                }
                else -> {
                    val okValueVal = matchVal.okValue()
                    return Result.Ok<HandshakeSignatureValid, Error>(HandshakeSignatureValid.assertion())
                }
            }
        }
    }
    return Result.Err<HandshakeSignatureValid, Error>(pkiError((error ?: Error.UnsupportedSignatureAlgorithmForPublicKey)))
}

/**
 * Verify a message signature using the `cert` public key and the first TLS 1.3 compatible
 * supported scheme.
 *
 * This function verifies the `dss` signature over `message` using the subject public key from
 * `cert`. Unlike [verifyTls12Signature], this function only tries the first matching scheme. See
 * [WebPkiSupportedAlgorithms.mapping] for more information.
 */
public fun verifyTls13Signature(msg: List<UByte>, cert: CertificateDer, dss: DigitallySignedStruct, supportedSchemes: WebPkiSupportedAlgorithms): Result<HandshakeSignatureValid, Error> {
    if (!dss.scheme.supportedInTls13()) {
        return Result.Err<HandshakeSignatureValid, Error>(PeerMisbehaved.SignedHandshakeWithUnadvertisedSigScheme.into())
    }
    val alg = when (val tryResult = supportedSchemes.convertScheme(dss.scheme)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HandshakeSignatureValid, Error>(tryResult.errValue()) }[0]
    val cert1 = when (val tryResult = EndEntityCert.tryFrom(cert).mapErr(pkiError)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HandshakeSignatureValid, Error>(tryResult.errValue()) }
    return cert1.verifySignature(alg, msg, dss.signature()).mapErr(pkiError).map({ HandshakeSignatureValid.assertion() })
}

/**
 * Verify a message signature using a raw public key and the first TLS 1.3 compatible
 * supported scheme.
 */
public fun verifyTls13SignatureWithRawKey(msg: List<UByte>, spki: SubjectPublicKeyInfoDer, dss: DigitallySignedStruct, supportedSchemes: WebPkiSupportedAlgorithms): Result<HandshakeSignatureValid, Error> {
    if (!dss.scheme.supportedInTls13()) {
        return Result.Err<HandshakeSignatureValid, Error>(PeerMisbehaved.SignedHandshakeWithUnadvertisedSigScheme.into())
    }
    val rawKey = when (val tryResult = RawPublicKeyEntity.tryFrom(spki).mapErr(pkiError)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HandshakeSignatureValid, Error>(tryResult.errValue()) }
    val alg = when (val tryResult = supportedSchemes.convertScheme(dss.scheme)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HandshakeSignatureValid, Error>(tryResult.errValue()) }[0]
    return rawKey.verifySignature(alg, msg, dss.signature()).mapErr(pkiError).map({ HandshakeSignatureValid.assertion() })
}

/**
 * Verify that the end-entity certificate `endEntity` is a valid server cert
 * and chains to at least one of the trust anchors in the `roots` [RootCertStore].
 *
 * `intermediates` contains all certificates other than `endEntity` that
 * were sent as part of the server's `Certificate` message. It is in the
 * same order that the server sent them and may be empty.
 *
 * `revocation` controls how revocation checking is performed, if at all.
 *
 * This function exists to be used by [verifyServerCertSignedByTrustAnchor],
 * and differs only in providing a `Option<webpki.RevocationOptions>` argument. We
 * can't include this argument in `verifyServerCertSignedByTrustAnchor` because
 * it will leak the webpki types into Rustls' public API.
 */
public fun verifyServerCertSignedByTrustAnchorImpl(cert: ParsedCertificate, roots: RootCertStore, intermediates: List<CertificateDer>, revocation: RevocationOptions?, now: UnixTime, supportedAlgs: List<SignatureVerificationAlgorithm>): Result<Unit, Error> {
    val result = cert.value.verifyForUsage(supportedAlgs, roots.roots, intermediates, now, KeyUsage.serverAuth(), revocation, null)
    return when (result) { is Result.Ok<*, *> -> {
        Result.Ok<Unit, Error>(Unit)
    }; is Result.Err<*, *> -> {
        val e = result.errValue()
        Result.Err<Unit, Error>(pkiError(e))
    } }
}
