package io.github.kotlinmania.rustls.msgs.message

import io.github.kotlinmania.rustls.InvalidMessage
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.alert.AlertMessagePayload
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.ccs.ChangeCipherSpecPayload
import io.github.kotlinmania.rustls.msgs.codec.Reader
import io.github.kotlinmania.rustls.msgs.handshake.HandshakeMessagePayload

public sealed class MessagePayload {
    public data class Alert(
        public var value: AlertMessagePayload,
    ) : MessagePayload()

    // one handshake message, parsed
    public data class Handshake(
        public var parsed: HandshakeMessagePayload,
        public var encoded: Payload,
    ) : MessagePayload()

    // (potentially) multiple handshake messages, unparsed
    public data class HandshakeFlight(
        public var value: Payload,
    ) : MessagePayload()
    public data class ChangeCipherSpec(
        public var value: ChangeCipherSpecPayload,
    ) : MessagePayload()
    public data class ApplicationData(
        public var value: Payload,
    ) : MessagePayload()

    public fun encode(bytes: MutableList<UByte>) {
        when (this) {
            is Alert -> {
                val (x) = this
                x.encode(bytes)
            }
            is Handshake -> {
                val encoded = this.encoded
                bytes.addAll(encoded.bytes())
            }
            is HandshakeFlight -> {
                val (x1) = this
                bytes.addAll(x1.bytes())
            }
            is ChangeCipherSpec -> {
                val (x2) = this
                x2.encode(bytes)
            }
            is ApplicationData -> {
                val (x3) = this
                x3.encode(bytes)
            }
        }
    }

    public fun contentType(): ContentType =
        when (this) {
            is Alert -> ContentType.Alert
            is Handshake -> ContentType.Handshake
            is HandshakeFlight -> ContentType.Handshake
            is ChangeCipherSpec -> ContentType.ChangeCipherSpec
            is ApplicationData -> ContentType.ApplicationData
        }

    internal fun intoOwned(): MessagePayload =
        when (this) {
            is Alert -> {
                val (x) = this
                Alert(x)
            }
            is Handshake -> {
                val parsed = this.parsed
                val encoded = this.encoded
                Handshake(parsed = parsed.intoOwned(), encoded = encoded.intoOwned())
            }
            is HandshakeFlight -> {
                val (x1) = this
                HandshakeFlight(x1.intoOwned())
            }
            is ChangeCipherSpec -> {
                val (x2) = this
                ChangeCipherSpec(x2)
            }
            is ApplicationData -> {
                val (x3) = this
                ApplicationData(x3.intoOwned())
            }
        }

    public companion object {
        public fun handshake(parsed: HandshakeMessagePayload): MessagePayload = MessagePayload.Handshake(encoded = Payload.new(parsed.getEncoding()), parsed = parsed)

        public fun new(typ: ContentType, vers: ProtocolVersion, payload: List<UByte>): Result<MessagePayload> {
            val r = Reader.init(payload)
            return when (typ) {
                ContentType.ApplicationData -> Result.success(MessagePayload.ApplicationData(Payload.Borrowed(payload)))
                ContentType.Alert -> AlertMessagePayload.read(r).map({ MessagePayload.Alert(it) })
                ContentType.Handshake -> {
                    HandshakeMessagePayload.readVersion(r, vers).map({ parsed -> MessagePayload.Handshake(parsed = parsed, encoded = Payload.Borrowed(payload)) })
                }
                ContentType.ChangeCipherSpec -> {
                    ChangeCipherSpecPayload.read(r).map({ MessagePayload.ChangeCipherSpec(it) })
                }
                else -> Result.failure(InvalidMessage.InvalidContentType)
            }
        }
    }
}
