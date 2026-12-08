// port-lint: tests client/ech.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.client.ech

import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustls.enums.CipherSuite
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.enums.Compression
import io.github.kotlinmania.rustls.msgs.handshake.HandshakeMessagePayload
import io.github.kotlinmania.rustls.msgs.handshake.HandshakePayload
import io.github.kotlinmania.rustls.msgs.handshake.Random
import io.github.kotlinmania.rustls.msgs.handshake.ServerExtensions
import io.github.kotlinmania.rustls.msgs.handshake.ServerHelloPayload
import io.github.kotlinmania.rustls.msgs.handshake.SessionId
import io.github.kotlinmania.rustls.msgs.message.Message
import io.github.kotlinmania.rustls.msgs.message.MessagePayload

public class EchInlineTests {
    @kotlin.test.Test
    public fun serverHelloConfAltersServerHelloRandom() {
        val serverHello = ServerHelloPayload(legacyVersion = ProtocolVersion.Tlsv12, random = Random(UByteArray(32) { 0xffu.toUByte() }), sessionId = SessionId.empty(), cipherSuite = CipherSuite.Tls13Aes256GcmSha384, compressionMethod = Compression.Null, extensions = ServerExtensions.default())
        val message = Message(version = ProtocolVersion.Tlsv13, payload = MessagePayload.handshake(HandshakeMessagePayload(HandshakePayload.ServerHello(serverHello.clone()))))
        val serverHelloEncodedBefore = message ?: error("ServerHello is a handshake message")
        val message1 = EchState.serverHelloConf(serverHello, serverHelloEncodedBefore)
        val serverHelloEncodedAfter = message1 ?: error("ServerHello is a handshake message")
        check("$serverHelloEncodedBefore" == "020000280303ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff001302000000")
        check("$serverHelloEncodedAfter" == "020000280303ffffffffffffffffffffffffffffffffffffffffffffffff0000000000000000001302000000")
    }
}
