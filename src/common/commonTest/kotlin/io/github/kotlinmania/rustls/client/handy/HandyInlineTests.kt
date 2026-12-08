// port-lint: tests client/handy.rs
package io.github.kotlinmania.rustls.client.handy

import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.client.clientconn.ResolvesClientCert
import io.github.kotlinmania.rustls.client.provider.CipherSuite
import io.github.kotlinmania.rustls.crypto.hmac.CertifiedKey
import io.github.kotlinmania.rustls.enums.SignatureScheme
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.msgs.base.PayloadU16
import io.github.kotlinmania.rustls.msgs.enums.NamedGroup
import io.github.kotlinmania.rustls.msgs.handshake.CertificateChain
import io.github.kotlinmania.rustls.msgs.handshake.SessionId
import io.github.kotlinmania.rustls.msgs.persist.Tls12ClientSessionValue
import io.github.kotlinmania.rustls.msgs.persist.Tls13ClientSessionValue
import io.github.kotlinmania.rustls.pkitypes.CertificateDer
import io.github.kotlinmania.rustls.verify.DigitallySignedStruct
import io.github.kotlinmania.rustls.verify.HandshakeSignatureValid
import io.github.kotlinmania.rustls.verify.ServerCertVerified
import io.github.kotlinmania.rustls.verify.ServerCertVerifier

public open class DummyServerCertVerifier : ServerCertVerifier {
    public override fun verifyServerCert(endEntity: CertificateDer, intermediates: List<CertificateDer>, serverName: ServerName, ocspResponse: List<UByte>, now: UnixTime): Result<ServerCertVerified, Error> {
        error("unreachable")
    }

    public override fun verifyTls12Signature(message: List<UByte>, cert: CertificateDer, dss: DigitallySignedStruct): Result<HandshakeSignatureValid, Error> {
        error("unreachable")
    }

    public override fun verifyTls13Signature(message: List<UByte>, cert: CertificateDer, dss: DigitallySignedStruct): Result<HandshakeSignatureValid, Error> {
        error("unreachable")
    }

    public override fun supportedVerifySchemes(): List<SignatureScheme> {
        error("unreachable")
    }

    public companion object
}

public open class DummyResolvesClientCert : ResolvesClientCert {
    public override fun resolve(rootHintSubjects: List<List<UByte>>, sigschemes: List<SignatureScheme>): CertifiedKey? {
        error("unreachable")
    }

    public override fun hasCerts(): Boolean {
        error("unreachable")
    }

    public companion object
}

public class HandyInlineTests {
    @kotlin.test.Test
    public fun testNoclientsessionstorageDoesNothing() {
        val c = NoClientSessionStorage()
        val name = ServerName.tryFrom("example.com").unwrap()
        val now = UnixTime.now()
        val serverCertVerifier: ServerCertVerifier = DummyServerCertVerifier()
        val resolvesClientCert: ResolvesClientCert = DummyResolvesClientCert()
        c.setKxHint(name.clone(), NamedGroup.X25519)
        check(null == c.kxHint(name))
        run {
            val tls12Suite = CipherSuite.TlsEcdheEcdsaWithAes256GcmSha384 ?: error("unreachable")
            c.setTls12Session(name.clone(), Tls12ClientSessionValue.new(tls12Suite, SessionId.empty(), PayloadU16.empty(), listOf(), CertificateChain.default(), serverCertVerifier, resolvesClientCert, now, 0u, true))
            check(c.tls12Session(name) == null)
            c.removeTls12Session(name)
        }
        val tls13Suite = CipherSuite.Tls13Aes256GcmSha384 ?: error("unreachable")
        c.insertTls13Ticket(name.clone(), Tls13ClientSessionValue.new(tls13Suite, PayloadU16.empty(), listOf(), CertificateChain.default(), serverCertVerifier, resolvesClientCert, now, 0u, 0u, 0u))
        check(c.takeTls13Ticket(name) == null)
    }
}
