// port-lint: tests webpki/anchors.rs
package io.github.kotlinmania.rustls.webpki.anchors

public class AnchorsInlineTests {
    @kotlin.test.Test
    public fun rootCertStoreDebug() {
        val ta = TrustAnchor(subject = Der.fromSlice(listOf()), subjectPublicKeyInfo = Der.fromSlice(listOf()), nameConstraints = null)
        val store = RootCertStore.fromIter(Iter.repeat(ta).take(138))
        check("$store" == "RootCertStore { roots: \"(138 roots)\" }")
    }
}
