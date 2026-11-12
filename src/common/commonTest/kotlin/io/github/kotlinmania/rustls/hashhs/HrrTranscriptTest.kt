package io.github.kotlinmania.rustls.hashhs

import io.github.kotlinmania.rustls.crypto.ring.hash.SHA256
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.enums.HashAlgorithm
import io.github.kotlinmania.rustls.msgs.message.Message
import io.github.kotlinmania.rustls.msgs.message.MessagePayload
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

// Fixed SHA-256 expectations independently computed from the literal message_hash wire bytes.
class HrrTranscriptTest {
    private val hello = ascii("hello")
    private val world = ascii("world")
    private val helloHash = hex("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
    private val helloWorldHash = hex("936a185caaa266bb9cbe981e9e05cb78cd732b0b3280eb944412bb6f8f8f07af")
    private val synthetic = hex("fe000020936a185caaa266bb9cbe981e9e05cb78cd732b0b3280eb944412bb6f8f8f07af")
    private val hrrHash = hex("14071c9bf2498767a60c89280e91e2de83aaa6cfe9b476f31e04ae0e679a07b5")

    @Test
    fun hypotheticalHashesDoNotAdvanceTranscript() {
        val buffer = HandshakeHashBuffer.new()
        buffer.setClientAuthEnabled()
        buffer.addRaw(hello)
        assertEquals(helloWorldHash, buffer.hashGiven(SHA256, world).asRef())
        assertEquals(hello, buffer.buffer)
        val hash = buffer.startHash(SHA256)
        assertFailsWith<IllegalStateException> { buffer.addRaw(world) }
        assertFailsWith<IllegalStateException> { buffer.addMessage(Message(ProtocolVersion.Tlsv13, MessagePayload.ApplicationData(Payload.empty()))) }
        assertEquals(helloHash, hash.currentHash().asRef())
        assertEquals(helloWorldHash, hash.hashGiven(world).asRef())
        assertEquals(helloHash, hash.currentHash().asRef())
        assertEquals(HashAlgorithm.Sha256, hash.algorithm())
        assertEquals(hello, hash.takeHandshakeBuf())
        assertNull(hash.takeHandshakeBuf())
        hash.add(world)
        assertEquals(helloWorldHash, hash.currentHash().asRef())
        assertNull(hash.takeHandshakeBuf())
    }

    @Test
    fun rollupResetsHashButAppendsToClientAuthLog() {
        val buffer = HandshakeHashBuffer.new()
        buffer.setClientAuthEnabled()
        buffer.addRaw(hello + world)
        val hash = buffer.startHash(SHA256)
        hash.rollupForHrr()
        assertEquals(hrrHash, hash.currentHash().asRef())
        assertEquals(hello + world + synthetic, hash.takeHandshakeBuf())
        assertNull(hash.takeHandshakeBuf())
        hash.add(world)
        assertEquals(hex("cf5ccc2e32dd94416c39953c3fceaa00591c60075e29c20e48b88fd30ca9c770"), hash.currentHash().asRef())
        assertNull(hash.takeHandshakeBuf())
    }

    @Test
    fun hrrBufferReplacesTranscriptAndPreservesAuthFlag() {
        val buffer = HandshakeHashBuffer.new()
        buffer.setClientAuthEnabled()
        buffer.addRaw(hello + world)
        val hash = buffer.startHash(SHA256)
        val restarted = hash.intoHrrBuffer()
        assertFailsWith<IllegalStateException> { hash.currentHash() }
        assertTrue(restarted.clientAuthEnabled)
        assertEquals(synthetic, restarted.buffer)
        val restartedHash = restarted.startHash(SHA256)
        assertEquals(hrrHash, restartedHash.currentHash().asRef())
        assertEquals(synthetic, restartedHash.takeHandshakeBuf())
        assertNull(restartedHash.takeHandshakeBuf())

        val noAuth = HandshakeHashBuffer.new()
        noAuth.addRaw(hello + world)
        val noAuthRestarted = noAuth.startHash(SHA256).intoHrrBuffer()
        assertFalse(noAuthRestarted.clientAuthEnabled)
        val noAuthHash = noAuthRestarted.startHash(SHA256)
        assertEquals(hrrHash, noAuthHash.currentHash().asRef())
        assertNull(noAuthHash.takeHandshakeBuf())
    }

    private fun ascii(value: String): List<UByte> = value.encodeToByteArray().map { it.toUByte() }
    private fun hex(value: String): List<UByte> = value.chunked(2).map { it.toInt(16).toUByte() }
}
