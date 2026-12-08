// port-lint: source verify.rs
package io.github.kotlinmania.rustls.verify

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.enums.SignatureScheme
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.error.InvalidMessage
import io.github.kotlinmania.rustls.msgs.base.PayloadU16
import io.github.kotlinmania.rustls.msgs.codec.Codec
import io.github.kotlinmania.rustls.msgs.codec.Reader
import io.github.kotlinmania.rustls.msgs.handshake.DistinguishedName

// Marker types.  These are used to bind the fact some verification
// (certificate chain or handshake signature) has taken place into
// protocol states.  We use this to have the compiler check that there
// are no goto fail'-style elisions of important checks before we
// reach the traffic stage.
//
// These types are public, but cannot be directly constructed.  This
// means their origins can be precisely determined by looking
// for their `assertion` constructors.

/**
 * Zero-sized marker type representing verification of a signature.
 */
public open class HandshakeSignatureValid(
    public var value: Unit,
) {
    public var field0: Unit
        get() = value
        set(v) {
            value = v
        }

    public companion object {
        /**
         * Make a `HandshakeSignatureValid`
         */
        public fun assertion(): HandshakeSignatureValid = HandshakeSignatureValid(Unit)
    }
}

public open class FinishedMessageVerified(
    public var value: Unit,
) {
    public var field0: Unit
        get() = value
        set(v) {
            value = v
        }

    public companion object {
        public fun assertion(): FinishedMessageVerified = FinishedMessageVerified(Unit)
    }
}

/**
 * Zero-sized marker type representing verification of a server cert chain.
 */
public open class ServerCertVerified(
    public var value: Unit,
) {
    public var field0: Unit
        get() = value
        set(v) {
            value = v
        }

    public companion object {
        /**
         * Make a `ServerCertVerified`
         */
        public fun assertion(): ServerCertVerified = ServerCertVerified(Unit)
    }
}

/**
 * Zero-sized marker type representing verification of a client cert chain.
 */
public open class ClientCertVerified(
    public var value: Unit,
) {
    public var field0: Unit
        get() = value
        set(v) {
            value = v
        }

    public companion object {
        /**
         * Make a `ClientCertVerified`
         */
        public fun assertion(): ClientCertVerified = ClientCertVerified(Unit)
    }
}

/**
 * Something that can verify a server certificate chain, and verify
 * signatures made by certificates.
 */
public interface ServerCertVerifier {
    /**
     * Verify the end-entity certificate `endEntity` is valid for the
     * hostname `dnsName` and chains to at least one trust anchor.
     *
     * `intermediates` contains all certificates other than `endEntity` that
     * were sent as part of the server's [Certificate] message. It is in the
     * same order that the server sent them and may be empty.
     *
     * Note that none of the certificates have been parsed yet, so it is the responsibility of
     * the implementer to handle invalid data. It is recommended that the implementer returns
     * [Error.InvalidCertificate] containing [CertificateError.BadEncoding] when these cases are encountered.
     *
     * [Certificate]: https://datatracker.ietf.org/doc/html/rfc8446#section-4.4.2
     */
    public fun verifyServerCert(endEntity: CertificateDer, intermediates: List<CertificateDer>, serverName: ServerName, ocspResponse: List<UByte>, now: UnixTime): Result<ServerCertVerified, Error>

    /**
     * Verify a signature allegedly by the given server certificate.
     *
     * `message` is not hashed, and needs hashing during the verification.
     * The signature and algorithm are within `dss`.  `cert` contains the
     * public key to use.
     *
     * `cert` has already been validated by [ServerCertVerifier.verifyServerCert].
     *
     * If and only if the signature is valid, return `Ok(HandshakeSignatureValid)`.
     * Otherwise, return an error -- rustls will send an alert and abort the
     * connection.
     *
     * This method is only called for TLS1.2 handshakes.  Note that, in TLS1.2,
     * SignatureSchemes such as `SignatureScheme.ECDSA_NISTP256_SHA256` are not
     * in fact bound to the specific curve implied in their name.
     */
    public fun verifyTls12Signature(message: List<UByte>, cert: CertificateDer, dss: DigitallySignedStruct): Result<HandshakeSignatureValid, Error>

    /**
     * Verify a signature allegedly by the given server certificate.
     *
     * This method is only called for TLS1.3 handshakes.
     *
     * This method is very similar to `verifyTls12Signature`: but note the
     * tighter ECDSA SignatureScheme semantics -- e.g. `SignatureScheme.ECDSA_NISTP256_SHA256`
     * must only validate signatures using public keys on the right curve --
     * rustls does not enforce this requirement for you.
     *
     * `cert` has already been validated by [ServerCertVerifier.verifyServerCert].
     *
     * If and only if the signature is valid, return `Ok(HandshakeSignatureValid)`.
     * Otherwise, return an error -- rustls will send an alert and abort the
     * connection.
     */
    public fun verifyTls13Signature(message: List<UByte>, cert: CertificateDer, dss: DigitallySignedStruct): Result<HandshakeSignatureValid, Error>

    /**
     * Return the list of SignatureSchemes that this verifier will handle,
     * in `verifyTls12Signature` and `verifyTls13Signature` calls.
     *
     * This should be in priority order, with the most preferred first.
     */
    public fun supportedVerifySchemes(): List<SignatureScheme>

    /**
     * Returns whether this verifier requires raw public keys as defined
     * in [RFC 7250](https://tools.ietf.org/html/rfc7250).
     */
    public fun requiresRawPublicKeys(): Boolean = false

    /**
     * Return the [DistinguishedName]s of certificate authorities that this verifier trusts.
     *
     * If specified, will be sent as the [certificateAuthorities] extension in ClientHello.
     * Note that this is only applicable to TLS 1.3.
     *
     * [certificateAuthorities]: https://datatracker.ietf.org/doc/html/rfc8446#section-4.2.4
     */
    public fun rootHintSubjects(): List<DistinguishedName>? = null
}

/**
 * Something that can verify a client certificate chain
 */
public interface ClientCertVerifier {
    /**
     * Returns `true` to enable the server to request a client certificate and
     * `false` to skip requesting a client certificate. Defaults to `true`.
     */
    public fun offerClientAuth(): Boolean = true

    /**
     * Return `true` to require a client certificate and `false` to make
     * client authentication optional.
     * Defaults to `self.offerClientAuth()`.
     */
    public fun clientAuthMandatory(): Boolean = this.offerClientAuth()

    /**
     * Returns the [DistinguishedName] [subjects] that the server will hint to clients to
     * identify acceptable authentication trust anchors.
     *
     * These hint values help the client pick a client certificate it believes the server will
     * accept. The hints must be DER-encoded X.500 distinguished names, per [RFC 5280 A.1]. They
     * are sent in the [certificateAuthorities] extension of a [CertificateRequest] message
     * when [ClientCertVerifier.offerClientAuth] is true. When an empty list is sent the client
     * should always provide a client certificate if it has one.
     *
     * Generally this list should contain the [DistinguishedName] of each root trust
     * anchor in the root cert store that the server is configured to use for authenticating
     * presented client certificates.
     *
     * In some circumstances this list may be customized to include [DistinguishedName] entries
     * that do not correspond to a trust anchor in the server's root cert store. For example,
     * the server may be configured to trust a root CA that cross-signed an issuer certificate
     * that the client considers a trust anchor. From the server's perspective the cross-signed
     * certificate is an intermediate, and not present in the server's root cert store. The client
     * may have the cross-signed certificate configured as a trust anchor, and be unaware of the
     * root CA that cross-signed it. If the server's hints list only contained the subjects of the
     * server's root store the client would consider a client certificate issued by the cross-signed
     * issuer unacceptable, since its subject was not hinted. To avoid this circumstance the server
     * should customize the hints list to include the subject of the cross-signed issuer in addition
     * to the subjects from the root cert store.
     *
     * [subjects]: https://datatracker.ietf.org/doc/html/rfc5280#section-4.1.2.6
     * [RFC 5280 A.1]: https://www.rfc-editor.org/rfc/rfc5280#appendix-A.1
     * [CertificateRequest]: https://datatracker.ietf.org/doc/html/rfc8446#section-4.3.2
     * [certificateAuthorities]: https://datatracker.ietf.org/doc/html/rfc8446#section-4.2.4
     */
    public fun rootHintSubjects(): List<DistinguishedName>

    /**
     * Verify the end-entity certificate `endEntity` is valid, acceptable,
     * and chains to at least one of the trust anchors trusted by
     * this verifier.
     *
     * `intermediates` contains the intermediate certificates the
     * client sent along with the end-entity certificate; it is in the same
     * order that the peer sent them and may be empty.
     *
     * Note that none of the certificates have been parsed yet, so it is the responsibility of
     * the implementer to handle invalid data. It is recommended that the implementer returns
     * an [InvalidCertificate] error with the [BadEncoding] variant when these cases are encountered.
     *
     * [InvalidCertificate]: Error#variant.InvalidCertificate
     */
    public fun verifyClientCert(endEntity: CertificateDer, intermediates: List<CertificateDer>, now: UnixTime): Result<ClientCertVerified, Error>

    /**
     * Verify a signature allegedly by the given client certificate.
     *
     * `message` is not hashed, and needs hashing during the verification.
     * The signature and algorithm are within `dss`.  `cert` contains the
     * public key to use.
     *
     * `cert` has already been validated by [ClientCertVerifier.verifyClientCert].
     *
     * If and only if the signature is valid, return `Ok(HandshakeSignatureValid)`.
     * Otherwise, return an error -- rustls will send an alert and abort the
     * connection.
     *
     * This method is only called for TLS1.2 handshakes.  Note that, in TLS1.2,
     * SignatureSchemes such as `SignatureScheme.ECDSA_NISTP256_SHA256` are not
     * in fact bound to the specific curve implied in their name.
     */
    public fun verifyTls12Signature(message: List<UByte>, cert: CertificateDer, dss: DigitallySignedStruct): Result<HandshakeSignatureValid, Error>

    /**
     * Verify a signature allegedly by the given client certificate.
     *
     * This method is only called for TLS1.3 handshakes.
     *
     * This method is very similar to `verifyTls12Signature`, but note the
     * tighter ECDSA SignatureScheme semantics in TLS 1.3. For example,
     * `SignatureScheme.ECDSA_NISTP256_SHA256`
     * must only validate signatures using public keys on the right curve --
     * rustls does not enforce this requirement for you.
     */
    public fun verifyTls13Signature(message: List<UByte>, cert: CertificateDer, dss: DigitallySignedStruct): Result<HandshakeSignatureValid, Error>

    /**
     * Return the list of SignatureSchemes that this verifier will handle,
     * in `verifyTls12Signature` and `verifyTls13Signature` calls.
     *
     * This should be in priority order, with the most preferred first.
     */
    public fun supportedVerifySchemes(): List<SignatureScheme>

    /**
     * Returns whether this verifier requires raw public keys as defined
     * in [RFC 7250](https://tools.ietf.org/html/rfc7250).
     */
    public fun requiresRawPublicKeys(): Boolean = false
}

/**
 * Turns off client authentication.
 *
 * In contrast to using
 * `WebPkiClientVerifier.builder(roots).allowUnauthenticated().build()`, the `NoClientAuth`
 * `ClientCertVerifier` will not offer client authentication at all, vs offering but not
 * requiring it.
 */
public open class NoClientAuth : ClientCertVerifier {
    public override fun offerClientAuth(): Boolean = false

    public override fun rootHintSubjects(): List<DistinguishedName> {
        error("unsupported")
    }

    public override fun verifyClientCert(endEntity: CertificateDer, intermediates: List<CertificateDer>, now: UnixTime): Result<ClientCertVerified, Error> {
        error("unsupported")
    }

    public override fun verifyTls12Signature(message: List<UByte>, cert: CertificateDer, dss: DigitallySignedStruct): Result<HandshakeSignatureValid, Error> {
        error("unsupported")
    }

    public override fun verifyTls13Signature(message: List<UByte>, cert: CertificateDer, dss: DigitallySignedStruct): Result<HandshakeSignatureValid, Error> {
        error("unsupported")
    }

    public override fun supportedVerifySchemes(): List<SignatureScheme> {
        error("unsupported")
    }

    public companion object
}

/**
 * This type combines a [SignatureScheme] and a signature payload produced with that scheme.
 */
public open class DigitallySignedStruct(
    /**
     * The [SignatureScheme] used to produce the signature.
     */
    public var scheme: SignatureScheme,
    public var sig: PayloadU16,
) : Codec<DigitallySignedStruct> {
    public open fun clone(): DigitallySignedStruct = DigitallySignedStruct(scheme, sig)

    /**
     * Get the signature.
     */
    public open fun signature(): List<UByte> = this.sig.field0

    public override fun encode(bytes: MutableList<UByte>) {
        this.scheme.encode(bytes)
        this.sig.encode(bytes)
    }

    public companion object {
        public fun new(scheme: SignatureScheme, sig: List<UByte>): DigitallySignedStruct = DigitallySignedStruct(scheme = scheme, sig = PayloadU16.new(sig))

        public fun read(r: Reader): Result<DigitallySignedStruct, InvalidMessage> {
            val scheme = when (val tryResult = SignatureScheme.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<DigitallySignedStruct, InvalidMessage>(tryResult.errValue()) }
            val sig = when (val tryResult = PayloadU16.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<DigitallySignedStruct, InvalidMessage>(tryResult.errValue()) }
            return Result.Ok<DigitallySignedStruct, InvalidMessage>(DigitallySignedStruct(scheme = scheme, sig = sig))
        }
    }
}
