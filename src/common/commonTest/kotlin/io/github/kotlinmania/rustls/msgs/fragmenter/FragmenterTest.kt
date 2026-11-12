// port-lint: tests msgs/fragmenter.rs
package io.github.kotlinmania.rustls.msgs.fragmenter
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.message.PlainMessage
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundChunks
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundPlainMessage
import kotlin.test.Test
class FragmenterTest {
    private fun msgEq(m: OutboundPlainMessage, totalLen: Int, typ: ContentType, version: ProtocolVersion, bytes: List<UByte>) {
        check(m.typ == typ)
        check(m.version == version)
        check(m.payload.toVec() == bytes)
        val buf = m.toUnencryptedOpaque().encode()
        check(totalLen == buf.size)
    }

    @Test
    public fun smoke() {
        val typ = ContentType.Handshake
        val version = ProtocolVersion.Tlsv12
        val data: List<UByte> = (1 until 70).map { it.toUByte() }
        val m = PlainMessage(typ = typ, version = version, payload = Payload.new(data))
        val frag = MessageFragmenter.default()
        frag.setMaxFragmentSize(32).getOrThrow()
        val q = frag.fragmentMessage(m).asSequence().toList()
        check(q.size == 3)
        msgEq(q[0], 32, typ, version, listOf<UByte>(1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u, 11u, 12u, 13u, 14u, 15u, 16u, 17u, 18u, 19u, 20u, 21u, 22u, 23u, 24u, 25u, 26u, 27u))
        msgEq(q[1], 32, typ, version, listOf<UByte>(28u, 29u, 30u, 31u, 32u, 33u, 34u, 35u, 36u, 37u, 38u, 39u, 40u, 41u, 42u, 43u, 44u, 45u, 46u, 47u, 48u, 49u, 50u, 51u, 52u, 53u, 54u))
        msgEq(q[2], 20, typ, version, listOf<UByte>(55u, 56u, 57u, 58u, 59u, 60u, 61u, 62u, 63u, 64u, 65u, 66u, 67u, 68u, 69u))
    }

    @Test
    public fun nonFragment() {
        val m = PlainMessage(typ = ContentType.Handshake, version = ProtocolVersion.Tlsv12, payload = Payload.new("\u0001\u0002\u0003\u0004\u0005\u0006\u0007\u0008".map { it.code.toUByte() }))
        val frag = MessageFragmenter.default()
        frag.setMaxFragmentSize(32).getOrThrow()
        val q = frag.fragmentMessage(m).asSequence().toList()
        check(q.size == 1)
        msgEq(q[0], PACKET_OVERHEAD + 8, ContentType.Handshake, ProtocolVersion.Tlsv12, "\u0001\u0002\u0003\u0004\u0005\u0006\u0007\u0008".map { it.code.toUByte() })
    }

    @Test
    public fun fragmentMultipleSlices() {
        val typ = ContentType.Handshake
        val version = ProtocolVersion.Tlsv12
        val payloadOwner: List<List<UByte>> = mutableListOf(List<UByte>(8) { 97u }, List<UByte>(12) { 98u }, List<UByte>(32) { 99u }, List<UByte>(20) { 100u })
        val borrowedPayload = OutboundChunks.new(payloadOwner)
        val frag = MessageFragmenter.default()
        frag.setMaxFragmentSize(37).getOrThrow()
        val fragments = frag.fragmentPayload(typ, version, borrowedPayload).asSequence().toList()
        check(fragments.size == 3)
        msgEq(fragments[0], 37, typ, version, "aaaaaaaabbbbbbbbbbbbcccccccccccc".map { it.code.toUByte() })
        msgEq(fragments[1], 37, typ, version, "ccccccccccccccccccccdddddddddddd".map { it.code.toUByte() })
        msgEq(fragments[2], 13, typ, version, "dddddddd".map { it.code.toUByte() })
    }
}
