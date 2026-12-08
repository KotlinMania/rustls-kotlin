// port-lint: tests msgs/fragmenter.rs
package io.github.kotlinmania.rustls.msgs.fragmenter

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.message.PlainMessage
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundChunks
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundPlainMessage

public fun msgEq(m: OutboundPlainMessage, totalLen: Int, typ: ContentType, version: ProtocolVersion, bytes: List<UByte>) {
    check(m.typ == typ)
    check(m.version == version)
    check(m.payload.toVec() == bytes)
    val buf = m.toUnencryptedOpaque().encode()
    check(totalLen == buf.len())
}

public class FragmenterInlineTests {
    @kotlin.test.Test
    public fun smoke() {
        val typ = ContentType.Handshake
        val version = ProtocolVersion.Tlsv12
        val data: List<UByte> = (1 until 70u.toUByte()).toMutableList()
        val m = PlainMessage(typ = typ, version = version, payload = Payload.new(data))
        val frag = MessageFragmenter.default()
        frag.setMaxFragmentSize(32).unwrap()
        val q = frag.fragmentMessage(m).collect<Vec>()
        check(q.len() == 3)
        msgEq(q[0], 32, typ, version, listOf(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27))
        msgEq(q[1], 32, typ, version, listOf(28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54))
        msgEq(q[2], 20, typ, version, listOf(55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69))
    }

    @kotlin.test.Test
    public fun nonFragment() {
        val m = PlainMessage(typ = ContentType.Handshake, version = ProtocolVersion.Tlsv12, payload = Payload.new("\u0001\u0002\u0003\u0004\u0005\u0006\u0007\u0008".encodeToByteArray().toVec()))
        val frag = MessageFragmenter.default()
        frag.setMaxFragmentSize(32).unwrap()
        val q = frag.fragmentMessage(m).collect<Vec>()
        check(q.len() == 1)
        msgEq(q[0], PACKET_OVERHEAD + 8, ContentType.Handshake, ProtocolVersion.Tlsv12, "\u0001\u0002\u0003\u0004\u0005\u0006\u0007\u0008".encodeToByteArray())
    }

    @kotlin.test.Test
    public fun fragmentMultipleSlices() {
        val typ = ContentType.Handshake
        val version = ProtocolVersion.Tlsv12
        val payloadOwner: List<List<UByte>> = mutableListOf(List(8) { 97u.toUByte() }, List(12) { 98u.toUByte() }, List(32) { 99u.toUByte() }, List(20) { 100u.toUByte() })
        val borrowedPayload = OutboundChunks.new(payloadOwner)
        val frag = MessageFragmenter.default()
        frag.setMaxFragmentSize(37).unwrap()
        val fragments = frag.fragmentPayload(typ, version, borrowedPayload).collect<Vec>()
        check(fragments.len() == 3)
        msgEq(fragments[0], 37, typ, version, "aaaaaaaabbbbbbbbbbbbcccccccccccc".encodeToByteArray())
        msgEq(fragments[1], 37, typ, version, "ccccccccccccccccccccdddddddddddd".encodeToByteArray())
        msgEq(fragments[2], 13, typ, version, "dddddddd".encodeToByteArray())
    }
}
