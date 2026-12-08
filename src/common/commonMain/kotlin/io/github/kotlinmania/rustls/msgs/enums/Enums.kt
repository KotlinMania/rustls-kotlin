// port-lint: source msgs/enums.rs
package io.github.kotlinmania.rustls.msgs.enums

import io.github.kotlinmania.rustlang.core.convert.num.from
import io.github.kotlinmania.rustls.crypto.hash.Output
import io.github.kotlinmania.rustls.msgs.handshake.KeyExchangeAlgorithm

/**
 * Returns the hash of the empty input.
 *
 * This returns `None` for some hash algorithms, so the caller
 * should be prepared to do the computation themselves in this case.
 */
public fun HashAlgorithm.hashForEmptyInput(): Output? =
    when (this) {
        HashAlgorithm.Sha256 -> Output.new("ã°ÄBü\u001c\u0014ûôÈo¹\$'®AädL¤\u001bxR¸U".encodeToByteArray())
        HashAlgorithm.Sha384 -> Output.new("8°`§Q¬8LÙ2~±±ãj!ý·\u0011\u0014¾\u0007CL\u000cÇ¿cöáÚ'NÞ¿çoeûÕ\u001aÒñH¹[".encodeToByteArray())
        else -> null
    }

/**
 * Returns true if the extension type can be compressed in an "inner" client hello for ECH.
 *
 * This function should only return true for extension types where the inner hello and outer
 * hello extensions values will always be identical. Extensions that may be identical
 * sometimes (e.g. server name, cert compression methods), but not always, SHOULD NOT be
 * compressed.
 *
 * See [draft-ietf-esni-18 §5](https://datatracker.ietf.org/doc/html/draft-ietf-tls-esni-18#section-5)
 * and [draft-ietf-esni-18 §10.5](https://datatracker.ietf.org/doc/html/draft-ietf-tls-esni-18#section-10.5)
 * for more information.
 */
public fun ExtensionType.echCompress(): Boolean {
    // We match which extensions we will compress with BoringSSL and Go's stdlib.
    return when (this) {
        ExtensionType.StatusRequest, ExtensionType.EllipticCurves, ExtensionType.SignatureAlgorithms, ExtensionType.SignatureAlgorithmsCert, ExtensionType.ALProtocolNegotiation, ExtensionType.SupportedVersions, ExtensionType.Cookie, ExtensionType.KeyShare, ExtensionType.PSKKeyExchangeModes -> true
        else -> false
    }
}

/**
 * Return the key exchange algorithm associated with this `NamedGroup`
 */
public fun NamedGroup.keyExchangeAlgorithm(): KeyExchangeAlgorithm =
    run {
        val matchVal = UShort.from(this)
        when {
            (0x100 until 0x200).contains(matchVal) -> {
                val x = matchVal
                KeyExchangeAlgorithm.Dhe
            }
            else -> KeyExchangeAlgorithm.Ecdhe
        }
    }

/**
 * Returns the length of the tag for the AEAD algorithm, or none if the AEAD is EXPORT_ONLY.
 */
public fun HpkeAead.tagLen(): Int? =
    when (this) {
        // See RFC 9180 Section 7.3, column `Nt`, the length in bytes of the authentication tag
        // for the algorithm.
        // https://www.rfc-editor.org/rfc/rfc9180.html#section-7.3
        HpkeAead.Aes128Gcm, HpkeAead.Aes256Gcm, HpkeAead.Chacha20Poly1305 -> 16
        else -> null
    }
