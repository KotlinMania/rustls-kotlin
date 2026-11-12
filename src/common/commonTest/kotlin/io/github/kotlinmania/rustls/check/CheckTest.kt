package io.github.kotlinmania.rustls.check

import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.HandshakeType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.enums.AlertLevel
import io.github.kotlinmania.rustls.msgs.enums.KeyUpdateRequest
import io.github.kotlinmania.rustls.msgs.handshake.HandshakeMessagePayload
import io.github.kotlinmania.rustls.msgs.handshake.HandshakePayload
import io.github.kotlinmania.rustls.msgs.message.Message
import io.github.kotlinmania.rustls.msgs.message.MessagePayload
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class CheckTest {
    @Test
    fun borrowedChecksMatchVariantAndKeepMessageUsable() {
        val message = Message.buildKeyUpdateRequest()
        // As in the Rust macro, the diagnostic type does not override the selector's actual variant.
        val value = requireHandshakeMsg(message, HandshakeType.ClientHello) { (it as? HandshakePayload.KeyUpdate)?.value }.getOrThrow()
        assertEquals(KeyUpdateRequest.UpdateRequested, value)
        assertTrue(message.isHandshakeType(HandshakeType.KeyUpdate))
    }

    @Test
    fun errorsDistinguishContentAndHandshakeVariants() {
        val contentTypes = mutableListOf<ContentType>(ContentType.Handshake)
        val app = Message(ProtocolVersion.Tlsv13, MessagePayload.ApplicationData(Payload.empty()))
        val contentError = inappropriateHandshakeMessage(app.payload, contentTypes, listOf(HandshakeType.KeyUpdate))
        contentTypes.clear()
        assertEquals(Error.InappropriateMessage(listOf(ContentType.Handshake), ContentType.ApplicationData), contentError)
        val wrong = Message(ProtocolVersion.Tlsv12, MessagePayload.handshake(HandshakeMessagePayload(HandshakePayload.ServerHelloDone)))
        val handshakeError = requireHandshakeMsg(wrong, HandshakeType.KeyUpdate) { (it as? HandshakePayload.KeyUpdate)?.value }.exceptionOrNull()
        assertEquals(Error.InappropriateHandshakeMessage(listOf(HandshakeType.KeyUpdate), HandshakeType.ServerHelloDone), handshakeError)
        assertTrue(wrong.isHandshakeType(HandshakeType.ServerHelloDone))
    }

    @Test
    fun movedChecksConsumeOnSuccessAndFailure() {
        val message = Message.buildKeyUpdateNotify()
        assertEquals(KeyUpdateRequest.UpdateNotRequested, requireHandshakeMsgMove(message, HandshakeType.KeyUpdate) { (it as? HandshakePayload.KeyUpdate)?.value }.getOrThrow())
        assertFailsWith<IllegalStateException> { message.payload }
        val wrong = Message.buildAlert(AlertLevel.Fatal, AlertDescription.DecodeError)
        val error = requireHandshakeMsgMove(wrong, HandshakeType.KeyUpdate) { (it as? HandshakePayload.KeyUpdate)?.value }.exceptionOrNull()
        assertEquals(Error.InappropriateMessage(listOf(ContentType.Handshake), ContentType.Alert), error)
        assertFailsWith<IllegalStateException> { wrong.payload }
    }
}
