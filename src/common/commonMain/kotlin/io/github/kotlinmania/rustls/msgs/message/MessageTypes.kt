package io.github.kotlinmania.rustls.msgs.message

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.error.InvalidMessage
import io.github.kotlinmania.rustls.msgs.alert.AlertMessagePayload
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.ccs.ChangeCipherSpecPayload
import io.github.kotlinmania.rustls.msgs.codec.Reader
import io.github.kotlinmania.rustls.msgs.handshake.HandshakeMessagePayload
import io.github.kotlinmania.rustls.msgs.message.MessagePayload.*

public sealed class MessagePayload {
    public data class Alert(public var value: AlertMessagePayload) : MessagePayload()
    // one handshake message, parsed
    public data class Handshake(public var parsed: HandshakeMessagePayload, public var encoded: Payload) : MessagePayload()
    // (potentially) multiple handshake messages, unparsed
    public data class HandshakeFlight(public var value: Payload) : MessagePayload()
    public data class ChangeCipherSpec(public var value: ChangeCipherSpecPayload) : MessagePayload()
    public data class ApplicationData(public var value: Payload) : MessagePayload()

    public open fun encode(bytes: MutableList<UByte>) {
        when (this) {
            is Alert -> {
                val (x) = this as Alert
                x.encode(bytes)
            }
            is Handshake -> {
                val encoded = (this as Handshake).encoded
                bytes.extend(encoded.bytes())
            }
            is HandshakeFlight -> {
                val (x1) = this as HandshakeFlight
                bytes.extend(x1.bytes())
            }
            is ChangeCipherSpec -> {
                val (x2) = this as ChangeCipherSpec
                x2.encode(bytes)
            }
            is ApplicationData -> {
                val (x3) = this as ApplicationData
                x3.encode(bytes)
            }
        }
    }

    public open fun contentType(): ContentType =
        when (this) {
            is Alert -> ContentType.Alert
            is Handshake -> ContentType.Handshake
            is HandshakeFlight -> ContentType.Handshake
            is ChangeCipherSpec -> ContentType.ChangeCipherSpec
            is ApplicationData -> ContentType.ApplicationData
        }

    public open fun intoOwned(): MessagePayload =
        when (this) {
            is Alert -> {
                val (x) = this as Alert
                Alert(x)
            }
            is Handshake -> {
                val parsed = (this as Handshake).parsed
                val encoded = (this as Handshake).encoded
                Handshake(parsed = parsed.intoOwned(), encoded = encoded.intoOwned())
            }
            is io.github.kotlinmania.rustls.commonstate.HandshakeFlight -> {
                val (x1) = this as io.github.kotlinmania.rustls.commonstate.HandshakeFlight
                HandshakeFlight(x1.intoOwned())
            }
            is ChangeCipherSpec -> {
                val (x2) = this as ChangeCipherSpec
                ChangeCipherSpec(x2)
            }
            is ApplicationData -> {
                val (x3) = this as ApplicationData
                ApplicationData(x3.intoOwned())
            }
        }

    public companion object {
        public fun handshake(parsed: HandshakeMessagePayload): MessagePayload = MessagePayload.Handshake(encoded = Payload.new(parsed.getEncoding()), parsed = parsed)

        public fun new(typ: ContentType, vers: ProtocolVersion, payload: List<UByte>): Result<MessagePayload, InvalidMessage> {
            val r = Reader.init(payload)
            return when (typ) {
                ContentType.ApplicationData -> Result.Ok<MessagePayload, InvalidMessage>(MessagePayload.ApplicationData(Payload.Borrowed(payload)))
                ContentType.Alert -> AlertMessagePayload.read(r).map({ MessagePayload.Alert(it) })
                ContentType.Handshake -> {
                    HandshakeMessagePayload.readVersion(r, vers).map({ parsed -> MessagePayload.Handshake(parsed = parsed, encoded = Payload.Borrowed(payload)) })
                }
                ContentType.ChangeCipherSpec -> {
                    ChangeCipherSpecPayload.read(r).map({ MessagePayload.ChangeCipherSpec(it) })
                }
                else -> Result.Err<MessagePayload, InvalidMessage>(InvalidMessage.InvalidContentType)
            }
        }
    }
}

public sealed class MessageError {
    public data object TooShortForHeader : MessageError()
    public data object TooShortForLength : MessageError()
    public data object InvalidEmptyPayload : MessageError()
    public data object MessageTooLarge : MessageError()
    public data object InvalidContentType : MessageError()
    public data object UnknownProtocolVersion : MessageError()

    private fun kmDiscriminant(): Int =
        when (this) {
        TooShortForHeader -> 0
        TooShortForLength -> 1
        InvalidEmptyPayload -> 2
        MessageTooLarge -> 3
        InvalidContentType -> 4
        UnknownProtocolVersion -> 5
        }

    public fun toByte(): Byte = kmDiscriminant().toByte()

    public fun toUByte(): UByte = kmDiscriminant().toUByte()

    public fun toShort(): Short = kmDiscriminant().toShort()

    public fun toUShort(): UShort = kmDiscriminant().toUShort()

    public fun toInt(): Int = kmDiscriminant()

    public fun toUInt(): UInt = kmDiscriminant().toUInt()

    public fun toLong(): Long = kmDiscriminant().toLong()

    public fun toULong(): ULong = kmDiscriminant().toULong()
}
