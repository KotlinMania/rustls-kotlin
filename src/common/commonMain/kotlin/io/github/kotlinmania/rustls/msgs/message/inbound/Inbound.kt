// port-lint: source msgs/message/inbound.rs
package io.github.kotlinmania.rustls.msgs.message.inbound

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.slice.splitAtMut
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.error.PeerMisbehaved
import io.github.kotlinmania.rustls.msgs.fragmenter.MAX_FRAGMENT_LEN

/**
 * A TLS frame, named TLSPlaintext in the standard.
 *
 * This inbound type borrows its encrypted payload from a buffer elsewhere.
 * It is used for joining and is consumed by decryption.
 */
public open class InboundOpaqueMessage(
    public var typ: ContentType,
    public var version: ProtocolVersion,
    public var payload: BorrowedPayload,
) {
    /**
     * Force conversion into a plaintext message.
     *
     * This should only be used for messages that are known to be in plaintext. Otherwise, the
     * `InboundOpaqueMessage` should be decrypted into a `PlainMessage` using a `MessageDecrypter`.
     */
    public open fun intoPlainMessage(): InboundPlainMessage = InboundPlainMessage(typ = this.typ, version = this.version, payload = this.payload.intoInner())

    /**
     * Force conversion into a plaintext message.
     *
     * `range` restricts the resulting message: this function panics if it is out of range for
     * the underlying message payload.
     *
     * This should only be used for messages that are known to be in plaintext. Otherwise, the
     * `InboundOpaqueMessage` should be decrypted into a `PlainMessage` using a `MessageDecrypter`.
     */
    public open fun intoPlainMessageRange(range: IntRange): InboundPlainMessage = InboundPlainMessage(typ = this.typ, version = this.version, payload = this.payload.intoInner()[range])

    /**
     * For TLS1.3 (only), checks the length msg.payload is valid and removes the padding.
     *
     * Returns an error if the message (pre-unpadding) is too long, or the padding is invalid,
     * or the message (post-unpadding) is too long.
     */
    public open fun intoTls13UnpaddedMessage(): Result<InboundPlainMessage, Error> {
        val payload = this.payload
        if (payload.len() > MAX_FRAGMENT_LEN + 1) {
            return Result.Err<InboundPlainMessage, Error>(Error.PeerSentOversizedRecord)
        }
        this.typ = unpadTls13Payload(payload)
        if (this.typ == ContentType.Unknown(0)) {
            return Result.Err<InboundPlainMessage, Error>(PeerMisbehaved.IllegalTlsInnerPlaintext.into())
        }
        if (payload.len() > MAX_FRAGMENT_LEN) {
            return Result.Err<InboundPlainMessage, Error>(Error.PeerSentOversizedRecord)
        }
        this.version = ProtocolVersion.Tlsv13
        return Result.Ok<InboundPlainMessage, Error>(this.intoPlainMessage())
    }

    public companion object {
        /**
         * Construct a new `InboundOpaqueMessage` from constituent fields.
         *
         * `payload` is borrowed.
         */
        public fun new(typ: ContentType, version: ProtocolVersion, payload: MutableList<UByte>): InboundOpaqueMessage = InboundOpaqueMessage(typ = typ, version = version, payload = BorrowedPayload(payload))
    }
}

public open class BorrowedPayload(
    public var value: MutableList<UByte>,
) {
    public var field0: MutableList<UByte>
        get() = value
        set(v) {
            value = v
        }

    public open fun deref(): List<UByte> = this.value

    public open fun derefMut(): List<UByte> = this.value

    public open fun truncate(len: Int) {
        if (len >= this.len()) {
            return
        }
        this.value = take(this.value).splitAtMut(len).first
    }

    public open fun intoInner(): MutableList<UByte> = this.value

    public open fun pop(): UByte? {
        if (this.isEmpty()) {
            return null
        }
        val len = this.len()
        val last = this[len - 1]
        this.truncate(len - 1)
        return last
    }

    public companion object
}

/**
 * A TLS frame, named `TLSPlaintext` in the standard.
 *
 * This inbound type borrows its decrypted payload from the original buffer.
 * It results from decryption.
 */
public open class InboundPlainMessage(
    public var typ: ContentType,
    public var version: ProtocolVersion,
    public var payload: List<UByte>,
) {
    /**
     * Returns true if the payload is a CCS message.
     *
     * We passthrough ChangeCipherSpec messages in the deframer without decrypting them.
     * Note: this is prior to the record layer, so is unencrypted. See
     * third paragraph of section 5 in RFC8446.
     */
    public open fun isValidCcs(): Boolean = this.typ == ContentType.ChangeCipherSpec && this.payload == listOf(0x01)

    public companion object
}

/**
 * Decode a TLS1.3 `TLSInnerPlaintext` encoding.
 *
 * `p` is a message payload, immediately post-decryption.  This function
 * removes zero padding bytes, until a non-zero byte is encountered which is
 * the content type, which is returned.  See RFC8446 s5.2.
 *
 * ContentType(0) is returned if the message payload is empty or all zeroes.
 */
public fun unpadTls13Payload(p: BorrowedPayload): ContentType {
    while (true) {
        run {
            val matchVal = p.pop()
            when {
                matchVal != null && matchVal == 0u.toUByte() -> {}
                matchVal != null -> {
                    val contentType = matchVal
                    return ContentType.from(contentType)
                }
                else -> { return ContentType.Unknown(0) }
            }
        }
    }
}
