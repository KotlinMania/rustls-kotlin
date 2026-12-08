// port-lint: tests hash_hs.rs
package io.github.kotlinmania.rustls.hashhs

import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.handshake.HandshakeMessagePayload
import io.github.kotlinmania.rustls.msgs.handshake.HandshakePayload
import io.github.kotlinmania.rustls.msgs.message.Message
import io.github.kotlinmania.rustls.msgs.message.MessagePayload
import io.github.kotlinmania.rustls.provider.hash.SHA256

public class HashHsInlineTests {
    @kotlin.test.Test
    public fun hashesCorrectly() {
        val hhb = HandshakeHashBuffer.new()
        hhb.addRaw("hello".encodeToByteArray())
        check(hhb.buffer.size == 5)
        val hh = hhb.startHash(SHA256)
        check(hh.clientAuth == null)
        hh.addRaw("world".encodeToByteArray())
        val h = hh.currentHash()
        val h1 = h.asRef()
        check(h1[0] == 0x93)
        check(h1[1] == 0x6a)
        check(h1[2] == 0x18)
        check(h1[3] == 0x5c)
    }

    @kotlin.test.Test
    public fun hashesMessageTypes() {
        // handshake protocol encoding of 0x0e 00 00 00
        val serverHelloDoneMessage = Message(version = ProtocolVersion.Tlsv12, payload = MessagePayload.handshake(HandshakeMessagePayload(HandshakePayload.ServerHelloDone)))
        val appDataIgnored = Message(version = ProtocolVersion.Tlsv13, payload = MessagePayload.ApplicationData(Payload.Borrowed("hello".encodeToByteArray())))
        val endOfEarlyDataFlight = Message(version = ProtocolVersion.Tlsv13, payload = MessagePayload.HandshakeFlight(Payload.Borrowed("\u0005\u0000\u0000\u0000".encodeToByteArray())))
        // buffered mode
        val hhb = HandshakeHashBuffer.new()
        hhb.addMessage(serverHelloDoneMessage)
        hhb.addMessage(appDataIgnored)
        hhb.addMessage(endOfEarlyDataFlight)
        check(hhb.startHash(SHA256).currentHash().asRef() == SHA256.hash("\u000e\u0000\u0000\u0000\u0005\u0000\u0000\u0000".encodeToByteArray()).asRef())
        // non-buffered mode
        val hh = HandshakeHashBuffer.new().startHash(SHA256)
        hh.addMessage(serverHelloDoneMessage)
        hh.addMessage(appDataIgnored)
        hh.addMessage(endOfEarlyDataFlight)
        check(hh.currentHash().asRef() == SHA256.hash("\u000e\u0000\u0000\u0000\u0005\u0000\u0000\u0000".encodeToByteArray()).asRef())
    }

    @kotlin.test.Test
    public fun buffersCorrectly() {
        val hhb = HandshakeHashBuffer.new()
        hhb.setClientAuthEnabled()
        hhb.addRaw("hello".encodeToByteArray())
        check(hhb.buffer.size == 5)
        val hh = hhb.startHash(SHA256)
        check(hh.clientAuth?.let({ buf -> buf.len() }) == 5)
        hh.addRaw("world".encodeToByteArray())
        check(hh.clientAuth?.let({ buf -> buf.len() }) == 10)
        val h = hh.currentHash()
        val h1 = h.asRef()
        check(h1[0] == 0x93)
        check(h1[1] == 0x6a)
        check(h1[2] == 0x18)
        check(h1[3] == 0x5c)
        val buf = hh.takeHandshakeBuf()
        check("helloworld".encodeToByteArray().toVec() == buf)
    }

    @kotlin.test.Test
    public fun abandon() {
        val hhb = HandshakeHashBuffer.new()
        hhb.setClientAuthEnabled()
        hhb.addRaw("hello".encodeToByteArray())
        check(hhb.buffer.size == 5)
        val hh = hhb.startHash(SHA256)
        check(hh.clientAuth?.let({ buf -> buf.len() }) == 5)
        hh.abandonClientAuth()
        check(hh.clientAuth == null)
        hh.addRaw("world".encodeToByteArray())
        check(hh.clientAuth == null)
        val h = hh.currentHash()
        val h1 = h.asRef()
        check(h1[0] == 0x93)
        check(h1[1] == 0x6a)
        check(h1[2] == 0x18)
        check(h1[3] == 0x5c)
    }

    @kotlin.test.Test
    public fun clonesCorrectly() {
        val hhb = HandshakeHashBuffer.new()
        hhb.setClientAuthEnabled()
        hhb.addRaw("hello".encodeToByteArray())
        check(hhb.buffer.size == 5)
        // Cloning the HHB should result in the same buffer and client auth state.
        val hhbPrime = hhb.clone()
        check(hhbPrime.buffer == hhb.buffer)
        check(hhbPrime.clientAuthEnabled)
        // Updating the HHB clone shouldn't affect the original.
        hhbPrime.addRaw("world".encodeToByteArray())
        check(hhbPrime.buffer.size == 10)
        check(hhb.buffer != hhbPrime.buffer)
        val hh = hhb.startHash(SHA256)
        val hhHash = hh.currentHash()
        val hhHash1 = hhHash.asRef()
        // Cloning the HH should result in the same current hash.
        val hhPrime = hh.clone()
        val hhPrimeHash = hhPrime.currentHash()
        val hhPrimeHash1 = hhPrimeHash.asRef()
        check(hhHash1 == hhPrimeHash1)
        // Updating the HH clone shouldn't affect the original.
        hhPrime.addRaw("goodbye".encodeToByteArray())
        check(hh.currentHash().asRef() == hhHash1)
        check(hhPrime.currentHash().asRef() != hhHash1)
    }
}
