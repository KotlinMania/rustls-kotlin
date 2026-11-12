package io.github.kotlinmania.rustls.crypto

import io.github.kotlinmania.rustls.crypto.signer.SigningKey
import io.github.kotlinmania.rustlspkitypes.PrivateKeyDer

/**
 * A mechanism for loading private [SigningKey]s from [PrivateKeyDer].
 *
 * This trait is intended to be used with private key material that is sourced from DER,
 * such as a private-key that may be present on-disk. It is not intended to be used with
 * keys held in hardware security modules (HSMs) or physical tokens. For these use-cases
 * see the Rustls manual section on [customizing private key usage].
 *
 * [customizing private key usage]: <https://docs.rs/rustls/latest/rustls/manual/_03_howto/index.html#customising-private-key-usage>
 */
public interface KeyProvider {
    /**
     * Decode and validate a private signing key from `keyDer`.
     *
     * This is used by [ConfigBuilder.withClientAuthCert], [ConfigBuilder.withSingleCert],
     * and [ConfigBuilder.withSingleCertWithOcsp].  The key types and formats supported by this
     * function directly defines the key types and formats supported in those APIs.
     *
     * Return an error if the key type encoding is not supported, or if the key fails validation.
     */
    public fun loadPrivateKey(keyDer: PrivateKeyDer): Result<SigningKey>

    /**
     * Return `true` if this is backed by a FIPS-approved implementation.
     *
     * If this returns `true`, that must be the case for all possible key types
     * supported by [KeyProvider.loadPrivateKey].
     */
    public fun fips(): Boolean = false
}
