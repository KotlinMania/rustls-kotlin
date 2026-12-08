// port-lint: tests webpki/verify.rs
package io.github.kotlinmania.rustls.webpki.verify

import io.github.kotlinmania.rustls.crypto.ring.defaultProvider

public class VerifyInlineTests {
    @kotlin.test.Test
    public fun certificateDebug() {
        check("CertificateDer(0x6162)" == (CertificateDer.from("ab".encodeToByteArray().toVec())).toString())
    }

    @kotlin.test.Test
    public fun webpkiSupportedAlgorithmsIsDebug() {
        check("WebPkiSupportedAlgorithms { all: [ .. ], mapping: [ECDSA_NISTP384_SHA384, ECDSA_NISTP256_SHA256, ED25519, RSA_PSS_SHA512, RSA_PSS_SHA384, RSA_PSS_SHA256, RSA_PKCS1_SHA512, RSA_PKCS1_SHA384, RSA_PKCS1_SHA256] }" == "${defaultProvider().signatureVerificationAlgorithms}")
    }
}
