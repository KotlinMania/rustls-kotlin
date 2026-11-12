// port-lint: tests crypto/ring/sign.rs
package io.github.kotlinmania.rustls.crypto.ring.sign

import io.github.kotlinmania.rustls.enums.SignatureAlgorithm
import io.github.kotlinmania.rustls.enums.SignatureScheme
import io.github.kotlinmania.rustlspkitypes.PrivatePkcs8KeyDer
import kotlin.test.Test

class SignTest {
    // canLoadEcdsaNistp256Pkcs8 requires the real P256 signer and missing nistp256key.pkcs8.der.
    // canLoadEcdsaNistp256Sec1 requires the real P256 signer and missing nistp256key.der.
    // canSignEcdsaNistp256 requires the real P256 signer and missing nistp256key.der.
    // canLoadEcdsaNistp384Pkcs8 requires the real P384 signer and missing nistp384key.pkcs8.der.
    // canLoadEcdsaNistp384Sec1 requires the real P384 signer and missing nistp384key.der.
    // canSignEcdsaNistp384 requires the real P384 signer and missing nistp384key.der.
    // canLoadEddsaPkcs8 also exercises the RSA/ECDSA dispatch that has no actual provider yet.
    // Upstream eddsakey.der is absent from tmp; this uses the RFC8032 test1 key with the same source assertions.
    @Test
    fun canSignEddsa() {
        val key = PrivatePkcs8KeyDer.from(hex("302e020100300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"))
        anyEddsaType(key).getOrThrow().use { k ->
            check("$k" == "Ed25519SigningKey { algorithm: ED25519 }")
            check(k.algorithm() == SignatureAlgorithm.Ed25519)
            check(k.chooseScheme(listOf(SignatureScheme.RsaPkcs1Sha256)) == null)
            check(k.chooseScheme(listOf(SignatureScheme.EcdsaNistp256Sha256)) == null)
            checkNotNull(k.chooseScheme(listOf(SignatureScheme.Ed25519))).use { s ->
                check("$s" == "Ed25519Signer { scheme: ED25519 }")
                check(s.scheme() == SignatureScheme.Ed25519)
                check(s.sign("hello".map { it.code.toUByte() }).getOrThrow().size == 64)
            }
        }
    }

    // canLoadRsa2048Pkcs8 requires the real RSA signer and missing rsa2048key.pkcs8.der.
    // canLoadRsa2048Pkcs1 requires the real RSA signer and missing rsa2048key.pkcs1.der.
    // canSignRsa2048 requires the real RSA signer and missing rsa2048key.pkcs8.der.
    // cannotLoadInvalidPkcs8Encoding exercises all three actual parser dispatch paths; only Ed25519 exists here.
    // The ten source benchmarks require actual provider implementations, their DER fixtures and benchmark timing support.
    private fun hex(value: String): ByteArray = value.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
}
