// port-lint: source crypto/signer.rs
package io.github.kotlinmania.rustls.crypto.signer

import io.github.kotlinmania.rustls.enums.SignatureAlgorithm
import io.github.kotlinmania.rustls.enums.SignatureScheme
import io.github.kotlinmania.rustls.x509.wrapInBitString
import io.github.kotlinmania.rustls.x509.wrapInSequence
import io.github.kotlinmania.rustlspkitypes.AlgorithmIdentifier
import io.github.kotlinmania.rustlspkitypes.SubjectPublicKeyInfoDer

/**
 * An abstract signing key.
 *
 * This interface is used by rustls to use a private signing key
 * for authentication.  This includes server and client authentication.
 *
 * Objects of this type are always used within Rustls as
 * shared signing-key references. There are no concrete public structs in Rustls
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
public interface SigningKey : AutoCloseable {
    public override fun close()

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
public interface Signer : AutoCloseable {
    public override fun close()

    /**
     * Signs `message` using the selected scheme.
     *
     * `message` is not hashed; the implementer must hash it using the hash function
     * implicit in [Signer.scheme].
     *
     * The returned signature format is also defined by [Signer.scheme].
     */
    public fun sign(message: List<UByte>): Result<List<UByte>>

    /**
     * Reveals which scheme will be used when you call [Signer.sign].
     */
    public fun scheme(): SignatureScheme
}

/**
 * Convert a public key and algorithm identifier into [SubjectPublicKeyInfoDer].
 */

public fun publicKeyToSpki(algId: AlgorithmIdentifier, publicKey: ByteArray): SubjectPublicKeyInfoDer {
    // SubjectPublicKeyInfo  ::=  SEQUENCE  {
    // algorithm            AlgorithmIdentifier,
    // subjectPublicKey     BIT STRING  }
    //
    // AlgorithmIdentifier  ::=  SEQUENCE  {
    // algorithm               OBJECT IDENTIFIER,
    // parameters              ANY DEFINED BY algorithm OPTIONAL  }
    //
    // note that the `pkiTypes.AlgorithmIdentifier` type is the
    // concatenation of `algorithm` and `parameters`, but misses the
    // outer `Sequence`.
    val spkiInner = wrapInSequence(algId.asRef()) + wrapInBitString(publicKey)
    return SubjectPublicKeyInfoDer.from(wrapInSequence(spkiInner))
}
