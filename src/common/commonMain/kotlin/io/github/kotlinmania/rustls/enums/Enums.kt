// port-lint: source enums.rs
package io.github.kotlinmania.rustls.enums

import io.github.kotlinmania.rustls.msgs.enums.HashAlgorithm

public fun SignatureScheme.algorithm(): SignatureAlgorithm =
    when (this) {
        SignatureScheme.RsaPkcs1Sha1, SignatureScheme.RsaPkcs1Sha256, SignatureScheme.RsaPkcs1Sha384, SignatureScheme.RsaPkcs1Sha512, SignatureScheme.RsaPssSha256, SignatureScheme.RsaPssSha384, SignatureScheme.RsaPssSha512 -> SignatureAlgorithm.Rsa
        SignatureScheme.EcdsaSha1Legacy, SignatureScheme.EcdsaNistp256Sha256, SignatureScheme.EcdsaNistp384Sha384, SignatureScheme.EcdsaNistp521Sha512 -> SignatureAlgorithm.Ecdsa
        SignatureScheme.Ed25519 -> SignatureAlgorithm.Ed25519
        SignatureScheme.Ed448 -> SignatureAlgorithm.Ed448
        else -> SignatureAlgorithm.Unknown(0)
    }

/**
 * Whether a particular `SignatureScheme` is allowed for TLS protocol signatures
 * in TLS1.3.
 *
 * This prevents (eg) RSA_PKCS1_SHA256 being offered or accepted, even if our
 * verifier supports it for other protocol versions.
 *
 * See RFC8446 s4.2.3: <https://datatracker.ietf.org/doc/html/rfc8446#section-4.2.3>
 *
 * This is a denylist so that newly-allocated `SignatureScheme`s values are
 * allowed in TLS1.3 by default.
 */
public fun SignatureScheme.supportedInTls13(): Boolean {
    val (hash, sign) = this.toArray()
    // This covers both disallowing SHA1 items in `SignatureScheme`, and
    // old hash functions.  See the section beginning "Legacy algorithms:"
    // and item starting "In TLS 1.2, the extension contained hash/signature
    // pairs" in RFC8446 section 4.2.3.
    when (HashAlgorithm.from(hash)) {
        HashAlgorithm.None, HashAlgorithm.Md5, HashAlgorithm.Sha1, HashAlgorithm.Sha224 -> { return false }
        else -> Unit
    }
    // RSA-PKCS1 is also disallowed for TLS1.3, see the section beginning
    // "RSASSA-PKCS1-v15 algorithms:" in RFC8446 section 4.2.3.
    //
    // (nb. SignatureAlgorithm.Rsa is RSA-PKCS1, and does not cover RSA-PSS
    // or RSAE-PSS.)
    //
    // This also covers the outlawing of DSA mentioned elsewhere in 4.2.3.
    return !when (SignatureAlgorithm.from(sign)) {
        SignatureAlgorithm.Anonymous, SignatureAlgorithm.Rsa, SignatureAlgorithm.Dsa -> true
        else -> false
    }
}
