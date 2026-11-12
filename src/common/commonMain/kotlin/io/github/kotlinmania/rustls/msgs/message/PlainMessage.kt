package io.github.kotlinmania.rustls.msgs.message

import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.codec.ByteSlice
import io.github.kotlinmania.rustls.msgs.message.inbound.InboundPlainMessage
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundChunks
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundOpaqueMessage
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundPlainMessage
import io.github.kotlinmania.rustls.msgs.message.outbound.PrefixedPayload

/**
 * A decrypted TLS frame owning its interior parts, used for joining and fragmenting.
 * Ciphertext must be decrypted before constructing this type.
 */
public class PlainMessage(
    public var typ: ContentType,
    public var version: ProtocolVersion,
    payload: Payload,
) {
    private var ownedPayload: Payload? = payload
    private var cachedList: List<UByte>? = null
    private var cachedSlice: ByteSlice? = null
    public var payload: Payload
        get() = checkNotNull(ownedPayload) { "plaintext payload has been moved" }
        set(value) {
            ownedPayload = value
            cachedList = null
            cachedSlice = null
        }
    internal fun takePayload(): Payload {
        val value = payload
        ownedPayload = null
        cachedList = null
        cachedSlice = null
        return value
    }
    public fun clone(): PlainMessage = PlainMessage(typ, version, payload.clone())
    public fun intoUnencryptedOpaque(): OutboundOpaqueMessage = OutboundOpaqueMessage(typ, version, PrefixedPayload.from(takePayload().bytes()))

    /**
     * Borrow owned/ByteSlice-backed storage without copying. Generic static read-only lists
     * need one cached primitive-storage view; their caller must keep those lists immutable.
     */
    public fun borrowInbound(): InboundPlainMessage {
        val bytes = payload.bytes()
        val view =
            if (bytes is ByteSlice) {
                bytes
            } else {
                if (cachedList !== bytes) {
                    cachedList = bytes
                    cachedSlice = ByteSlice.from(bytes.map { it.toByte() }.toByteArray())
                }
                checkNotNull(cachedSlice)
            }
        return InboundPlainMessage(typ, version, view)
    }
    public fun borrowOutbound(): OutboundPlainMessage = OutboundPlainMessage(typ, version, OutboundChunks.from(payload.bytes()))
    public override fun toString(): String = "PlainMessage { typ: $typ, version: $version, payload: $payload }"
    public companion object {
        public fun from(msg: Message): PlainMessage {
            val current = msg.takePayload()
            val body =
                when (current) {
                    is MessagePayload.ApplicationData -> current.value.intoOwned()
                    else -> {
                        val bytes = mutableListOf<UByte>()
                        current.encode(bytes)
                        Payload.Owned(bytes)
                    }
                }
            return PlainMessage(current.contentType(), msg.version, body)
        }
    }
}
