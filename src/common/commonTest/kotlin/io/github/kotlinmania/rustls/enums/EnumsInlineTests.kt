// port-lint: tests enums.rs
package io.github.kotlinmania.rustls.enums

import io.github.kotlinmania.rustls.msgs.enums.tests.testEnum16
import io.github.kotlinmania.rustls.msgs.enums.tests.testEnum8

public class EnumsInlineTests {
    @kotlin.test.Test
    public fun testEnums() {
        testEnum8<SignatureAlgorithm>(SignatureAlgorithm.Anonymous, SignatureAlgorithm.Ecdsa)
        testEnum8<ContentType>(ContentType.ChangeCipherSpec, ContentType.Heartbeat)
        testEnum8<HandshakeType>(HandshakeType.HelloRequest, HandshakeType.MessageHash)
        testEnum8<AlertDescription>(AlertDescription.CloseNotify, AlertDescription.NoApplicationProtocol)
        testEnum16<CertificateCompressionAlgorithm>(CertificateCompressionAlgorithm.Zlib, CertificateCompressionAlgorithm.Zstd)
        testEnum8<CertificateType>(CertificateType.X509, CertificateType.RawPublicKey)
    }

    @kotlin.test.Test
    public fun tls13SignatureRestrictions() {
        // rsa-pkcs1 denied
        check(!SignatureScheme.RsaPkcs1Sha1.supportedInTls13())
        check(!SignatureScheme.RsaPkcs1Sha256.supportedInTls13())
        check(!SignatureScheme.RsaPkcs1Sha384.supportedInTls13())
        check(!SignatureScheme.RsaPkcs1Sha512.supportedInTls13())
        // dsa denied
        check(!SignatureScheme.from(0x0201).supportedInTls13())
        check(!SignatureScheme.from(0x0202).supportedInTls13())
        check(!SignatureScheme.from(0x0203).supportedInTls13())
        check(!SignatureScheme.from(0x0204).supportedInTls13())
        check(!SignatureScheme.from(0x0205).supportedInTls13())
        check(!SignatureScheme.from(0x0206).supportedInTls13())
        // common
        check(SignatureScheme.Ed25519.supportedInTls13())
        check(SignatureScheme.Ed448.supportedInTls13())
        check(SignatureScheme.RsaPssSha256.supportedInTls13())
        check(SignatureScheme.RsaPssSha384.supportedInTls13())
        check(SignatureScheme.RsaPssSha512.supportedInTls13())
        // rsa_pss_rsae_*
        check(SignatureScheme.from(0x0804).supportedInTls13())
        check(SignatureScheme.from(0x0805).supportedInTls13())
        check(SignatureScheme.from(0x0806).supportedInTls13())
        // ecdsaBrainpool*
        check(SignatureScheme.from(0x081a).supportedInTls13())
        check(SignatureScheme.from(0x081b).supportedInTls13())
        check(SignatureScheme.from(0x081c).supportedInTls13())
    }
}
