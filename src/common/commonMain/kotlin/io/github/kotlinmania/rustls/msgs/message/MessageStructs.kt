package io.github.kotlinmania.rustls.msgs.message

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.HandshakeType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.error.InvalidMessage
import io.github.kotlinmania.rustls.msgs.alert.AlertMessagePayload
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.enums.AlertLevel
import io.github.kotlinmania.rustls.msgs.enums.KeyUpdateRequest
import io.github.kotlinmania.rustls.msgs.handshake.HandshakeMessagePayload
import io.github.kotlinmania.rustls.msgs.handshake.HandshakePayload
import io.github.kotlinmania.rustls.msgs.message.MessagePayload.*
import io.github.kotlinmania.rustls.msgs.message.inbound.InboundPlainMessage
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundOpaqueMessage
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundPlainMessage
import io.github.kotlinmania.rustls.msgs.message.outbound.PrefixedPayload

/**
 * A decrypted TLS frame
 *
 * This type owns all memory for its interior parts. It can be decrypted from an OpaqueMessage
 * or encrypted into an OpaqueMessage, and it is also used for joining and fragmenting.
 */
public open class PlainMessage(
    public var typ: ContentType,
    public var version: ProtocolVersion,
    public var payload: Payload,
) {
    public open fun clone(): PlainMessage = PlainMessage(typ, version, payload)

    public open fun intoUnencryptedOpaque(): OutboundOpaqueMessage = OutboundOpaqueMessage(version = this.version, typ = this.typ, payload = PrefixedPayload.from(this.payload.bytes()))

    public open fun borrowInbound(): InboundPlainMessage = InboundPlainMessage(version = this.version, typ = this.typ, payload = this.payload.bytes())

    public open fun borrowOutbound(): OutboundPlainMessage = OutboundPlainMessage(version = this.version, typ = this.typ, payload = this.payload.bytes().into())

    public companion object {
        public fun from(msg: Message): PlainMessage {
            val typ = msg.payload.contentType()
            val payload1 =
                when (val matchVal = msg.payload) {
                    is MessagePayload.ApplicationData -> {
                        val (payload) = matchVal
                        payload.intoOwned()
                    }
                    else -> {
                        val buf = mutableListOf()
                        msg.payload.encode(buf)
                        Payload.Owned(buf)
                    }
                }
            return PlainMessage(typ = typ, version = msg.version, payload = payload1)
        }
    }
}

/**
 * A message with decoded payload
 */
public open class Message(
    public var version: ProtocolVersion,
    public var payload: MessagePayload,
) {
    public open fun isHandshakeType(hstyp: HandshakeType): Boolean {
        // Bit of a layering violation, but OK.
        return when (val matchVal = this.payload) {
            is MessagePayload.Handshake -> {
                val parsed = matchVal.parsed
                parsed.first.handshakeType() == hstyp
            }
            else -> {
                false
            }
        }
    }

    public open fun intoOwned(): Message {
        val version = this.version
        val payload = this.payload
        return Message(version = version, payload = payload.intoOwned())
    }

    public companion object {
        public fun buildAlert(level: AlertLevel, desc: AlertDescription): Message = Message(version = ProtocolVersion.Tlsv12, payload = MessagePayload.Alert(AlertMessagePayload(level = level, description = desc)))

        public fun buildKeyUpdateNotify(): Message = Message(version = ProtocolVersion.Tlsv13, payload = MessagePayload.Handshake(HandshakeMessagePayload(HandshakePayload.KeyUpdate(KeyUpdateRequest.UpdateNotRequested))))

        public fun buildKeyUpdateRequest(): Message = Message(version = ProtocolVersion.Tlsv13, payload = MessagePayload.Handshake(HandshakeMessagePayload(HandshakePayload.KeyUpdate(KeyUpdateRequest.UpdateRequested))))

        public fun tryFrom(plain: PlainMessage): Result<Message, InvalidMessage> {
            return Result.Ok<Message, InvalidMessage>(Message(version = plain.version, payload = when (val tryResult = MessagePayload.new(plain.typ, plain.version, plain.payload.bytes())) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Message, InvalidMessage>(tryResult.errValue()) }.intoOwned()))
        }

        /**
         * Parses a plaintext message into a well-typed [Message].
         *
         * A [PlainMessage] must contain plaintext content. Encrypted content should be stored in an
         * [InboundOpaqueMessage] and decrypted before being stored into a [PlainMessage].
         */
        public fun tryFrom(plain: InboundPlainMessage): Result<Message, InvalidMessage> {
            return Result.Ok<Message, InvalidMessage>(Message(version = plain.version, payload = when (val tryResult = MessagePayload.new(plain.typ, plain.version, plain.payload)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Message, InvalidMessage>(tryResult.errValue()) }))
        }
    }
}
