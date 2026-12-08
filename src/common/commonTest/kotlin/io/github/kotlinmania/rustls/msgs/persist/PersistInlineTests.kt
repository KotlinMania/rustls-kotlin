// port-lint: tests msgs/persist.rs
package io.github.kotlinmania.rustls.msgs.persist

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.enums.CipherSuite
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.codec.Reader

public class PersistInlineTests {
    // for UnixTime.now
    @kotlin.test.Test
    public fun serversessionvalueIsDebug() {
        val ssv = ServerSessionValue.new(null, ProtocolVersion.Tlsv13, CipherSuite.Tls13Aes128GcmSha256, listOf(1u.toUByte(), 2u.toUByte(), 3u.toUByte()), null, null, mutableListOf(4u.toUByte(), 5u.toUByte(), 6u.toUByte()), UnixTime.now(), 0x12345678u)
        println("$ssv")
    }

    @kotlin.test.Test
    public fun serversessionvalueNoSni() {
        val bytes = listOf(0x00, 0x03, 0x03, 0xc0, 0x23, 0x03, 0x01, 0x02, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89, 0xfe, 0xed, 0xf0, 0x0d)
        val rd = Reader.init(bytes)
        val ssv = ServerSessionValue.read(rd).unwrap()
        check(ssv.getEncoding() == bytes)
    }

    @kotlin.test.Test
    public fun serversessionvalueWithCert() {
        val bytes = listOf(0x00, 0x03, 0x03, 0xc0, 0x23, 0x03, 0x01, 0x02, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89, 0xfe, 0xed, 0xf0, 0x0d)
        val rd = Reader.init(bytes)
        val ssv = ServerSessionValue.read(rd).unwrap()
        check(ssv.getEncoding() == bytes)
    }
}
