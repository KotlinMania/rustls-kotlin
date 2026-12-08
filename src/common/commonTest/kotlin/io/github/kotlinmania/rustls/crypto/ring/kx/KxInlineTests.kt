// port-lint: tests crypto/ring/kx.rs
package io.github.kotlinmania.rustls.crypto.ring.kx

public class KxInlineTests {
    @kotlin.test.Test
    public fun kxgroupFmtYieldsName() {
        check("X25519" == "$X25519")
    }
}
