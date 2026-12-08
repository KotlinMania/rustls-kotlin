// port-lint: tests verify.rs
package io.github.kotlinmania.rustls.verify

public class VerifyInlineTests {
    @kotlin.test.Test
    public fun assertionsAreDebug() {
        check("${ClientCertVerified.assertion()}" == "ClientCertVerified(())")
        check("${HandshakeSignatureValid.assertion()}" == "HandshakeSignatureValid(())")
        check("${FinishedMessageVerified.assertion()}" == "FinishedMessageVerified(())")
        check("${ServerCertVerified.assertion()}" == "ServerCertVerified(())")
    }
}
