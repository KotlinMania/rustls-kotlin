package io.github.kotlinmania.rustls.msgs.message

import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.enums.HandshakeType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.alert.AlertMessagePayload
import io.github.kotlinmania.rustls.msgs.enums.AlertLevel
import io.github.kotlinmania.rustls.msgs.enums.KeyUpdateRequest
import io.github.kotlinmania.rustls.msgs.handshake.HandshakeMessagePayload
import io.github.kotlinmania.rustls.msgs.handshake.HandshakePayload
import io.github.kotlinmania.rustls.msgs.message.inbound.InboundPlainMessage

/** A message with decoded payload. */
public class Message(
    public var version: ProtocolVersion,
    payload: MessagePayload,
) {
    private var ownedPayload: MessagePayload? = payload

    /** The payload. Moving it out leaves this field unavailable until replaced. */
    public var payload: MessagePayload
        get() = checkNotNull(ownedPayload) { "message payload has been moved" }
        set(value) {
            ownedPayload = value
        }

    public fun isHandshakeType(hstyp: HandshakeType): Boolean {
        // Bit of a layering violation, but OK.
        return when (val value = payload) {
            is MessagePayload.Handshake -> value.parsed.value.handshakeType() == hstyp
            else -> false
        }
    }

    internal fun takePayload(): MessagePayload {
        val value = payload
        ownedPayload = null
        return value
    }

    internal fun intoOwned(): Message = Message(version, takePayload().intoOwned())

    public override fun toString(): String = "Message { version: $version, payload: $payload }"

    public companion object {
        public fun tryFrom(plain: PlainMessage): Result<Message> {
            val payload = plain.takePayload()
            return MessagePayload.new(plain.typ, plain.version, payload.bytes()).map { Message(plain.version, it.intoOwned()) }
        }
        public fun buildAlert(level: AlertLevel, desc: AlertDescription): Message =
            Message(ProtocolVersion.Tlsv12, MessagePayload.Alert(AlertMessagePayload(level, desc)))
        public fun buildKeyUpdateNotify(): Message =
            Message(ProtocolVersion.Tlsv13, MessagePayload.handshake(HandshakeMessagePayload(HandshakePayload.KeyUpdate(KeyUpdateRequest.UpdateNotRequested))))
        public fun buildKeyUpdateRequest(): Message =
            Message(ProtocolVersion.Tlsv13, MessagePayload.handshake(HandshakeMessagePayload(HandshakePayload.KeyUpdate(KeyUpdateRequest.UpdateRequested))))

        /**
         * Parses an inbound plaintext message into a well-typed [Message].
         * Ciphertext must be decrypted before it is stored in an inbound plaintext message.
         */
        public fun tryFrom(plain: InboundPlainMessage): Result<Message> =
            MessagePayload.new(plain.typ, plain.version, plain.payload).map { Message(plain.version, it) }
    }
}
