// port-lint: tests suites.rs
package io.github.kotlinmania.rustls.suites

import io.github.kotlinmania.rustls.crypto.awslcrs.ALL_CIPHER_SUITES
import io.github.kotlinmania.rustls.crypto.awslcrs.tls13.TLS13_AES_128_GCM_SHA256
import io.github.kotlinmania.rustls.crypto.awslcrs.tls13.TLS13_AES_256_GCM_SHA384
import io.github.kotlinmania.rustls.crypto.awslcrs.tls13.TLS13_CHACHA20_POLY1305_SHA256_INTERNAL

public class SuitesInlineTests {
    @kotlin.test.Test
    public fun testScsIsDebug() {
        println("$ALL_CIPHER_SUITES")
    }

    @kotlin.test.Test
    public fun testCanResumeTo() {
        check(TLS13_AES_128_GCM_SHA256.tls13().unwrap().canResumeFrom(TLS13_CHACHA20_POLY1305_SHA256_INTERNAL) != null)
        check(TLS13_AES_256_GCM_SHA384.tls13().unwrap().canResumeFrom(TLS13_CHACHA20_POLY1305_SHA256_INTERNAL) == null)
    }
}
