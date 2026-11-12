// port-lint: tests verify.rs
package io.github.kotlinmania.rustls.verify
import kotlin.test.Test
class VerifyTest {
    @Test
    public fun assertionsAreDebug() {
        check("${ClientCertVerified.assertion()}" == "ClientCertVerified(())")
        check("${HandshakeSignatureValid.assertion()}" == "HandshakeSignatureValid(())")
        check("${FinishedMessageVerified.assertion()}" == "FinishedMessageVerified(())")
        check("${ServerCertVerified.assertion()}" == "ServerCertVerified(())")
    }
}
