// port-lint: tests src/enums.rs
package io.github.kotlinmania.rustls.enums.tests

import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.enums.CertificateCompressionAlgorithm
import io.github.kotlinmania.rustls.enums.CertificateType
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.HandshakeType
import io.github.kotlinmania.rustls.enums.SignatureAlgorithm
import io.github.kotlinmania.rustls.enums.SignatureScheme
import io.github.kotlinmania.rustls.msgs.enums.tests.testEnum16
import io.github.kotlinmania.rustls.msgs.enums.tests.testEnum8
import kotlin.test.Test

class ProtocolEnumsTest {
    @Test
    public fun testEnums() {
        testEnum8<SignatureAlgorithm>(SignatureAlgorithm.Anonymous, SignatureAlgorithm.Ecdsa, SignatureAlgorithm)
        testEnum8<ContentType>(ContentType.ChangeCipherSpec, ContentType.Heartbeat, ContentType)
        testEnum8<HandshakeType>(HandshakeType.HelloRequest, HandshakeType.MessageHash, HandshakeType)
        testEnum8<AlertDescription>(AlertDescription.CloseNotify, AlertDescription.NoApplicationProtocol, AlertDescription)
        testEnum16<CertificateCompressionAlgorithm>(CertificateCompressionAlgorithm.Zlib, CertificateCompressionAlgorithm.Zstd, CertificateCompressionAlgorithm)
        testEnum8<CertificateType>(CertificateType.X509, CertificateType.RawPublicKey, CertificateType)
    }

    @Test
    public fun tls13SignatureRestrictions() {
        // rsa-pkcs1 denied
        check(!SignatureScheme.RsaPkcs1Sha1.supportedInTls13())
        check(!SignatureScheme.RsaPkcs1Sha256.supportedInTls13())
        check(!SignatureScheme.RsaPkcs1Sha384.supportedInTls13())
        check(!SignatureScheme.RsaPkcs1Sha512.supportedInTls13())
        // dsa denied
        check(!SignatureScheme.from(0x0201u).supportedInTls13())
        check(!SignatureScheme.from(0x0202u).supportedInTls13())
        check(!SignatureScheme.from(0x0203u).supportedInTls13())
        check(!SignatureScheme.from(0x0204u).supportedInTls13())
        check(!SignatureScheme.from(0x0205u).supportedInTls13())
        check(!SignatureScheme.from(0x0206u).supportedInTls13())
        // common
        check(SignatureScheme.Ed25519.supportedInTls13())
        check(SignatureScheme.Ed448.supportedInTls13())
        check(SignatureScheme.RsaPssSha256.supportedInTls13())
        check(SignatureScheme.RsaPssSha384.supportedInTls13())
        check(SignatureScheme.RsaPssSha512.supportedInTls13())
        // rsaPssRsae variants
        check(SignatureScheme.from(0x0804u).supportedInTls13())
        check(SignatureScheme.from(0x0805u).supportedInTls13())
        check(SignatureScheme.from(0x0806u).supportedInTls13())
        // ecdsaBrainpool*
        check(SignatureScheme.from(0x081au).supportedInTls13())
        check(SignatureScheme.from(0x081bu).supportedInTls13())
        check(SignatureScheme.from(0x081cu).supportedInTls13())
    }
}
