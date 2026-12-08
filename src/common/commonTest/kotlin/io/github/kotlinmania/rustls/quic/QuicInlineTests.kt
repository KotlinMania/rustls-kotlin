// port-lint: tests quic.rs
package io.github.kotlinmania.rustls.quic

public class QuicInlineTests {
    @kotlin.test.Test
    public fun autoTraits() {
        fun <T> assertAuto() {}
        assertAuto<PacketKey>()
        assertAuto<HeaderProtectionKey>()
    }
}
