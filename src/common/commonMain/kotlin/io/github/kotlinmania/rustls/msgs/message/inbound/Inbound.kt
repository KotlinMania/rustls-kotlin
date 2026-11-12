// port-lint: source msgs/message/inbound.rs
package io.github.kotlinmania.rustls.msgs.message.inbound

import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.PeerMisbehaved
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.codec.ByteRange
import io.github.kotlinmania.rustls.msgs.codec.ByteSlice
import io.github.kotlinmania.rustls.msgs.codec.MutableByteSlice
import io.github.kotlinmania.rustls.msgs.fragmenter.MAX_FRAGMENT_LEN

/**
 * A TLS frame, named TLSPlaintext in the standard.
 *
 * This inbound type borrows its encrypted payload from a buffer elsewhere.
 * It is used for joining and is consumed by decryption.
 */
public class InboundOpaqueMessage(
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
    public fun intoPlainMessage(): InboundPlainMessage = InboundPlainMessage(typ = this.typ, version = this.version, payload = this.payload.intoInner())

    /**
     * Force conversion into a plaintext message.
     *
     * `range` restricts the resulting message: this function panics if it is out of range for
     * the underlying message payload.
     *
     * This should only be used for messages that are known to be in plaintext. Otherwise, the
     * `InboundOpaqueMessage` should be decrypted into a `PlainMessage` using a `MessageDecrypter`.
     */
    public fun intoPlainMessageRange(range: ByteRange): InboundPlainMessage = InboundPlainMessage(typ = this.typ, version = this.version, payload = this.payload.intoInner().slice(range))

    /**
     * For TLS1.3 (only), checks the length msg.payload is valid and removes the padding.
     *
     * Returns an error if the message (pre-unpadding) is too long, or the padding is invalid,
     * or the message (post-unpadding) is too long.
     */
    public fun intoTls13UnpaddedMessage(): Result<InboundPlainMessage> {
        val payload = this.payload
        if (payload.size > MAX_FRAGMENT_LEN + 1) {
            return Result.failure(Error.PeerSentOversizedRecord)
        }
        this.typ = unpadTls13Payload(payload)
        if (this.typ == ContentType.Unknown(0u)) {
            return Result.failure(Error.PeerMisbehaved(PeerMisbehaved.IllegalTlsInnerPlaintext))
        }
        if (payload.size > MAX_FRAGMENT_LEN) {
            return Result.failure(Error.PeerSentOversizedRecord)
        }
        this.version = ProtocolVersion.Tlsv13
        return Result.success(this.intoPlainMessage())
    }

    public companion object {
        /**
         * Construct a new `InboundOpaqueMessage` from constituent fields.
         *
         * `payload` is borrowed.
         */
        public fun new(typ: ContentType, version: ProtocolVersion, payload: MutableByteSlice): InboundOpaqueMessage = InboundOpaqueMessage(typ = typ, version = version, payload = BorrowedPayload(payload))
    }
}

public class BorrowedPayload internal constructor(
    private var value: MutableByteSlice,
) : AbstractList<UByte>() {
    public override val size: Int get() = value.size
    public override fun get(index: Int): UByte = value[index]
    public operator fun set(index: Int, byte: UByte) {
        value[index] = byte
    }
    public fun deref(): ByteSlice = value
    public fun derefMut(): MutableByteSlice = value
    public fun truncate(len: Int) {
        require(len >= 0)
        if (len >= size) return
        value = value.slice(0, len)
    }
    internal fun intoInner(): MutableByteSlice = value
    internal fun pop(): UByte? {
        if (isEmpty()) return null
        val last = this[size - 1]
        truncate(size - 1)
        return last
    }
}

/**
 * A TLS frame, named `TLSPlaintext` in the standard.
 *
 * This inbound type borrows its decrypted payload from the original buffer.
 * It results from decryption.
 */
public class InboundPlainMessage(
    public var typ: ContentType,
    public var version: ProtocolVersion,
    public var payload: ByteSlice,
) {
    /**
     * Returns true if the payload is a CCS message.
     *
     * We passthrough ChangeCipherSpec messages in the deframer without decrypting them.
     * Note: this is prior to the record layer, so is unencrypted. See
     * third paragraph of section 5 in RFC8446.
     */
    internal fun isValidCcs(): Boolean = this.typ == ContentType.ChangeCipherSpec && this.payload.size == 1 && this.payload[0] == 1u.toUByte()
    public override fun toString(): String = "InboundPlainMessage { typ: $typ, version: $version, payload: $payload }"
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
private fun unpadTls13Payload(p: BorrowedPayload): ContentType {
    while (true) {
        val contentType = p.pop() ?: return ContentType.Unknown(0u)
        if (contentType != 0u.toUByte()) return ContentType.from(contentType)
    }
}
