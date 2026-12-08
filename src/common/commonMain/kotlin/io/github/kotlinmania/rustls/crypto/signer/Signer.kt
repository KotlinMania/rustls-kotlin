// port-lint: source crypto/signer.rs
package io.github.kotlinmania.rustls.crypto.signer

import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.client.clientconn.ResolvesClientCert
import io.github.kotlinmania.rustls.crypto.CryptoProvider
import io.github.kotlinmania.rustls.enums.SignatureAlgorithm
import io.github.kotlinmania.rustls.enums.SignatureScheme
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.error.InconsistentKeys
import io.github.kotlinmania.rustls.server.serverconn.ClientHello
import io.github.kotlinmania.rustls.server.serverconn.ResolvesServerCert
import io.github.kotlinmania.rustls.webpki.verify.ParsedCertificate
import io.github.kotlinmania.rustls.x509.wrapInBitString
import io.github.kotlinmania.rustls.x509.wrapInSequence

/**
 * An abstract signing key.
 *
 * This interface is used by rustls to use a private signing key
 * for authentication.  This includes server and client authentication.
 *
 * Objects of this type are always used within Rustls as
 * `Arc<dynamic SigningKey>`. There are no concrete public structs in Rustls
 * that implement this trait.
 *
 * There are two main ways to get a signing key:
 *
 *  - [KeyProvider.loadPrivateKey], or
 *  - some other method outside of the `KeyProvider` extension trait,
 *    for instance:
 *    - [crypto.ring.sign.anyEcdsaType]
 *    - [crypto.ring.sign.anyEddsaType]
 *    - [crypto.ring.sign.anySupportedType]
 *    - [crypto.awsLcRs.sign.anyEcdsaType]
 *    - [crypto.awsLcRs.sign.anyEddsaType]
 *    - [crypto.awsLcRs.sign.anySupportedType]
 *
 * The `KeyProvider` method `loadPrivateKey()` is called under the hood by
 * [ConfigBuilder.withSingleCert],
 * [ConfigBuilder.withClientAuthCert], and
 * [ConfigBuilder.withSingleCertWithOcsp].
 *
 * A signing key created outside of the `KeyProvider` extension trait can be used
 * to create a [CertifiedKey], which in turn can be used to create a
 * [ResolvesServerCertUsingSni]. Alternately, a `CertifiedKey` can be returned from a
 * custom implementation of the [ResolvesServerCert] or [ResolvesClientCert] traits.
 */
public interface SigningKey {
    /**
     * Choose a `SignatureScheme` from those offered.
     *
     * Expresses the choice by returning something that implements `Signer`,
     * using the chosen scheme.
     */
    public fun chooseScheme(offered: List<SignatureScheme>): Signer?

    /**
     * Get the RFC 5280-compliant SubjectPublicKeyInfo (SPKI) of this [SigningKey] if available.
     */
    public fun publicKey(): SubjectPublicKeyInfoDer? {
        // Opt-out by default
        return null
    }

    /**
     * What kind of key we have.
     */
    public fun algorithm(): SignatureAlgorithm
}

/**
 * A thing that can sign a message.
 */
public interface Signer {
    /**
     * Signs `message` using the selected scheme.
     *
     * `message` is not hashed; the implementer must hash it using the hash function
     * implicit in [Self.scheme].
     *
     * The returned signature format is also defined by [Self.scheme].
     */
    public fun sign(message: List<UByte>): Result<List<UByte>, Error>

    /**
     * Reveals which scheme will be used when you call [Self.sign].
     */
    public fun scheme(): SignatureScheme
}

/**
 * Server certificate resolver which always resolves to the same certificate and key.
 *
 * For use with [ConfigBuilder.withCertResolver].
 */
public open class SingleCertAndKey(
    public var value: CertifiedKey,
) : ResolvesClientCert, ResolvesServerCert {
    public var field0: CertifiedKey
        get() = value
        set(v) {
            value = v
        }

    public override fun resolve(rootHintSubjects: List<List<UByte>>, sigschemes: List<SignatureScheme>): CertifiedKey? = this.value.clone()

    public override fun hasCerts(): Boolean = true

    public override fun resolve(clientHello: ClientHello): CertifiedKey? = this.value.clone()

    public companion object {
        public fun from(certifiedKey: CertifiedKey): SingleCertAndKey = SingleCertAndKey(certifiedKey)

        public fun fromArcCertifiedKey(certifiedKey: CertifiedKey): SingleCertAndKey = SingleCertAndKey(certifiedKey)
    }
}

/**
 * A packaged-together certificate chain, matching `SigningKey` and
 * optional stapled OCSP response.
 *
 * Note: this struct is also used to represent an [RFC 7250] raw public key,
 * when the client/server is configured to use raw public keys instead of
 * certificates.
 *
 * [RFC 7250]: https://tools.ietf.org/html/rfc7250
 */
public open class CertifiedKey(
    /**
     * The certificate chain or raw public key.
     */
    public var cert: List<CertificateDer>,
    /**
     * The certified key.
     */
    public var key: SigningKey,
    /**
     * An optional OCSP response from the certificate issuer,
     * attesting to its continued validity.
     */
    public var ocsp: List<UByte>?,
) {
    public open fun clone(): CertifiedKey = CertifiedKey(cert, key, ocsp)

    /**
     * Verify the consistency of this [CertifiedKey]s public and private keys.
     * This is done by performing a comparison of SubjectPublicKeyInfo bytes.
     */
    public open fun keysMatch(): Result<Unit, Error> {
        val keySpki = this.key.publicKey() ?: return Result.Err<Unit, Error>(InconsistentKeys.Unknown.into())
        val cert = when (val tryResult = ParsedCertificate.tryFrom(when (val tryResult = this.endEntityCert()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
        return when (keySpki == cert.subjectPublicKeyInfo()) {
            true -> Result.Ok<Unit, Error>(Unit)
            false -> Result.Err<Unit, Error>(InconsistentKeys.KeyMismatch.into())
        }
    }

    /**
     * The end-entity certificate.
     */
    public open fun endEntityCert(): Result<CertificateDer, Error> = (this.cert.first()?.let { Result.Ok<CertificateDer, Error>(it) } ?: Result.Err<CertificateDer, Error>(Error.NoCertificatesPresented))

    public companion object {
        /**
         * Create a new `CertifiedKey` from a certificate chain and DER-encoded private key.
         *
         * Attempt to parse the private key with the given [CryptoProvider]s [KeyProvider] and
         * verify that it matches the public key in the first certificate of the `certChain`
         * if possible.
         */
        public fun fromDer(certChain: List<CertificateDer>, key: PrivateKeyDer, provider: CryptoProvider): Result<CertifiedKey, Error> {
            val privateKey = when (val tryResult = provider.keyProvider.loadPrivateKey(key)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CertifiedKey, Error>(tryResult.errValue()) }
            val certifiedKey = CertifiedKey.new(certChain, privateKey)
            return run {
                val matchVal = certifiedKey.keysMatch()
                when {
                    // Don't treat unknown consistency as an error
                    matchVal is Result.Ok<*, *> -> {
                        val okValueVal = matchVal.okValue()
                        Result.Ok<CertifiedKey, Error>(certifiedKey)
                    }
                    matchVal is Result.Err<*, *> && matchVal.errValue() is Error.InconsistentKeys && (matchVal.errValue() as Error.InconsistentKeys).value == InconsistentKeys.Unknown -> {
                        val errValueVal = matchVal.errValue()
                        Result.Ok<CertifiedKey, Error>(certifiedKey)
                    }
                    else -> {
                        val err = matchVal.errValue()
                        Result.Err<CertifiedKey, Error>(err)
                    }
                }
            }
        }

        /**
         * Make a new CertifiedKey, with the given chain and key.
         *
         * The cert chain must not be empty. The first certificate in the chain
         * must be the end-entity certificate.
         */
        public fun new(cert: List<CertificateDer>, key: SigningKey): CertifiedKey = CertifiedKey(cert = cert, key = key, ocsp = null)
    }
}

/**
 * Convert a public key and algorithm identifier into [SubjectPublicKeyInfoDer].
 */
public fun publicKeyToSpki(algId: AlgorithmIdentifier, publicKey: AsRef<List<UByte>>): SubjectPublicKeyInfoDer {
    // SubjectPublicKeyInfo  ::=  SEQUENCE  (
    // algorithm            AlgorithmIdentifier,
    // subjectPublicKey     BIT STRING  )
    //
    // AlgorithmIdentifier  ::=  SEQUENCE  (
    // algorithm               OBJECT IDENTIFIER,
    // parameters              ANY DEFINED BY algorithm OPTIONAL  )
    //
    // note that the `pkiTypes.AlgorithmIdentifier` type is the
    // concatenation of `algorithm` and `parameters`, but misses the
    // outer `Sequence`.
    val spkiInner = wrapInSequence(algId.asRef())
    spkiInner.extend(wrapInBitString(publicKey.asRef()))
    val spki = wrapInSequence(spkiInner)
    return SubjectPublicKeyInfoDer.from(spki)
}
