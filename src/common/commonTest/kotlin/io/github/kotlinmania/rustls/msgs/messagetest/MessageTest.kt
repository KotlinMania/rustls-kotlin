// port-lint: tests msgs/message_test.rs
package io.github.kotlinmania.rustls.msgs.messagetest
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.enums.HandshakeType
import io.github.kotlinmania.rustls.msgs.base.NonEmpty
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.base.PayloadU16
import io.github.kotlinmania.rustls.msgs.base.PayloadU24
import io.github.kotlinmania.rustls.msgs.base.PayloadU8
import io.github.kotlinmania.rustls.msgs.codec.Reader
import io.github.kotlinmania.rustls.msgs.enums.AlertLevel
import io.github.kotlinmania.rustls.msgs.message.Message
import io.github.kotlinmania.rustls.msgs.message.PlainMessage
import io.github.kotlinmania.rustls.msgs.message.intoWireBytes
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundOpaqueMessage
import kotlin.test.Test
class MessageTest {
// Upstream test_read_fuzz_corpus awaits absent upstream fuzz/corpus/message assets.

    @Test
    public fun canReadSafariClientHelloWithIpAddressInSniExtension() {
        // Rust env_logger initialization is test infrastructure; parsing below is unchanged.
        val bytes = hex("16030100eb010000e70303b61fe43a55903ec0289c12e05c84ea901bfb11fcbd2555da9f51931b8d9266fd00002ec02cc02bc024c023c00ac009cca9c030c02fc028c027c014c013cca8009d009c003d003c0035002fc008c012000a01000090ff010001000000000e000c0000093132372e302e302e3100170000000d0018001604030804040105030203080508050501080606010201000500050100000000337400000012000000100030002e0268320568322d31360568322d31350568322d313408737064792f332e3106737064792f3308687474702f312e31000b00020100000a000a0008001d001700180019")
        val rd = Reader.init(bytes)
        val m = OutboundOpaqueMessage.read(rd).getOrThrow()
        println("m = $m")
        Message.tryFrom(m.intoPlainMessage()).getOrThrow()
    }

    @Test
    public fun alertIsNotHandshake() {
        val m = Message.buildAlert(AlertLevel.Fatal, AlertDescription.DecodeError)
        check(!m.isHandshakeType(HandshakeType.ClientHello))
    }

    @Test
    public fun constructAllTypes() {
        val samples = listOf("\u0014\u0003\u0004\u0000\u0001\u0001".map { it.code.toUByte() }, "\u0015\u0003\u0004\u0000\u0002\u0001\u0016".map { it.code.toUByte() }, "\u0016\u0003\u0004\u0000\u0005\u0018\u0000\u0000\u0001\u0000".map { it.code.toUByte() }, "\u0017\u0003\u0004\u0000\u0004\u0011\"3D".map { it.code.toUByte() }, "\u0018\u0003\u0004\u0000\u0004\u0011\"3D".map { it.code.toUByte() })
        for (bytes in samples) {
            val m = OutboundOpaqueMessage.read(Reader.init(bytes)).getOrThrow()
            println("m = $m")
            val m1 = Message.tryFrom(m.intoPlainMessage())
            println("m' = $m1")
        }
    }

    @Test
    public fun debugPayload() {
        check("01020304" == "${Payload.new(mutableListOf<UByte>(1u, 2u, 3u, 4u))}")
        check("01020304" == "${PayloadU8.new(mutableListOf<UByte>(1u, 2u, 3u, 4u), NonEmpty)}")
        check("01020304" == "${PayloadU16.new(mutableListOf<UByte>(1u, 2u, 3u, 4u))}")
        check("01020304" == "${PayloadU24(Payload.new(mutableListOf<UByte>(1u, 2u, 3u, 4u)))}")
    }

    @Test
    public fun intoWireFormat() {
        // Message::intoWireBytes() include both message-level and handshake-level headers
        check(Message.buildKeyUpdateRequest().intoWireBytes() == listOf<UByte>(0x16u, 0x3u, 0x4u, 0x0u, 0x5u, 0x18u, 0x0u, 0x0u, 0x1u, 0x1u))
    }

    private fun hex(value: String): List<UByte> = value.chunked(2).map { it.toInt(16).toUByte() }
}
