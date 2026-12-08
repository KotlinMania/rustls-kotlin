// port-lint: source msgs/message/outbound.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.msgs.message.outbound

import io.github.kotlinmania.rustlang.core.cmp.min
import io.github.kotlinmania.rustlang.core.mem.get
import io.github.kotlinmania.rustlang.core.num.saturatingSub
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.codec.Reader
import io.github.kotlinmania.rustls.msgs.message.HEADER_SIZE
import io.github.kotlinmania.rustls.msgs.message.MAX_PAYLOAD
import io.github.kotlinmania.rustls.msgs.message.MessageError
import io.github.kotlinmania.rustls.msgs.message.PlainMessage
import io.github.kotlinmania.rustls.recordlayer.RecordLayer

/**
 * A TLS frame, named `TLSPlaintext` in the standard.
 *
 * This outbound type borrows its "to be encrypted" payload from the "user".
 * It is used for fragmenting and is consumed by encryption.
 */
public open class OutboundPlainMessage(
    public var typ: ContentType,
    public var version: ProtocolVersion,
    public var payload: OutboundChunks,
) {
    public open fun encodedLen(recordLayer: RecordLayer): Int = HEADER_SIZE + recordLayer.encryptedLen(this.payload.len())

    public open fun toUnencryptedOpaque(): OutboundOpaqueMessage {
        var payload = PrefixedPayload.withCapacity(this.payload.len())
        payload.extendFromChunks(this.payload)
        return OutboundOpaqueMessage(version = this.version, typ = this.typ, payload = payload)
    }

    public companion object
}

/**
 * A collection of borrowed plaintext slices.
 *
 * Warning: OutboundChunks does not guarantee that the simplest variant is used.
 * Multiple can hold non fragmented or empty payloads.
 */
public sealed class OutboundChunks {
    /**
     * A single byte slice. Contrary to `Multiple`, this uses a single pointer indirection
     */
    public data class Single(public var value: List<UByte>) : OutboundChunks()
    /**
     * A collection of chunks (byte slices)
     * and cursors to single out a fragmented range of bytes.
     * OutboundChunks assumes that start <= end
     */
    public data class Multiple(public var chunks: List<List<UByte>>, public var start: Int, public var end: Int) : OutboundChunks()

    /**
     * Flatten the slice of byte slices to an owned vector of bytes
     */
    public open fun toVec(): List<UByte> {
        val vec = ArrayList<UByte>(this.len())
        this.copyToVec(vec)
        return vec
    }

    /**
     * Append all bytes to a vector
     */
    public open fun copyToVec(vec: MutableList<UByte>) {
        when (this) {
            is Single -> {
                val (chunk) = this as Single
                vec.addAll(chunk)
            }
            is Multiple -> {
                val chunks = (this as Multiple).chunks
                val start = (this as Multiple).start
                val end = (this as Multiple).end
                var size = 0
                for (chunk1 in chunks.iter()) {
                    val psize = size
                    val len = chunk1.len()
                    size += len
                    if (size <= start || psize >= end) {
                        continue
                    }
                    val start1 = start.saturatingSub(psize)
                    val end1 =
                        if (end - psize < len) {
                            end - psize
                        } else {
                            len
                        }
                    vec.addAll(chunk1[start1 until end1])
                }
            }
        }
    }

    /**
     * Split self in two, around an index
     * Works similarly to `splitAt` in the core library, except it doesn't panic if out of bound
     */
    public open fun splitAt(mid: Int): Pair<OutboundChunks, OutboundChunks> =
        when (this) {
            is Single -> {
                val (chunk) = this as Single
                val mid1 = Ord.min(mid, chunk.size)
                Pair(OutboundChunks.Single(((chunk).subList(0, mid1))), OutboundChunks.Single(((chunk).subList(mid1, (chunk).size))))
            }
            is Multiple -> {
                val chunks = (this as Multiple).chunks
                val start = (this as Multiple).start
                val end = (this as Multiple).end
                val mid2 = Ord.min(start + mid, end)
                Pair(OutboundChunks.Multiple(chunks = chunks, start = start, end = mid2), OutboundChunks.Multiple(chunks = chunks, start = mid2, end = end))
            }
        }

    /**
     * Returns true if the payload is empty
     */
    public open fun isEmpty(): Boolean = this.len() == 0

    /**
     * Returns the cumulative length of all chunks
     */
    public open fun len(): Int =
        when (this) {
            is Single -> {
                val (chunk) = this as Single
                chunk.size
            }
            is Multiple -> {
                val start = (this as Multiple).start
                val end = (this as Multiple).end
                end - start
            }
        }

    public companion object {
        /**
         * Create a payload from a slice of byte slices.
         * If fragmented the cursors are added by default: start = 0, end = length
         */
        public fun new(chunks: List<List<UByte>>): OutboundChunks =
            if (chunks.size == 1) {
                OutboundChunks.Single(chunks[0])
            } else {
                OutboundChunks.Multiple(chunks = chunks, start = 0, end = chunks.map({ chunk -> chunk.len() }).sum())
            }

        /**
         * Create a payload with a single empty slice
         */
        public fun newEmpty(): OutboundChunks = OutboundChunks.Single(listOf())

        public fun from(payload: List<UByte>): OutboundChunks = OutboundChunks.Single(payload)
    }
}

/**
 * A TLS frame, named `TLSPlaintext` in the standard.
 *
 * This outbound type owns all memory for its interior parts.
 * It results from encryption and is used for io write.
 */
public open class OutboundOpaqueMessage(
    public var typ: ContentType,
    public var version: ProtocolVersion,
    public var payload: PrefixedPayload,
) {
    public open fun clone(): OutboundOpaqueMessage = OutboundOpaqueMessage(typ, version, payload)

    public open fun encode(): List<UByte> {
        val length = this.payload.len().toUShort()
        val encodedPayload = this.payload.value
        encodedPayload[0] = this.typ.into()
        run { val dstTmp0 = encodedPayload; val srcTmp0 = this.version.toArray(); for (idxTmp0 in srcTmp0.indices) dstTmp0[(1) + idxTmp0] = srcTmp0[idxTmp0] }
        run { val dstTmp1 = encodedPayload; val srcTmp1 = (run { val rawBits = (length).toUInt(); ubyteArrayOf((rawBits shr 8).toUByte(), rawBits.toUByte()) }); for (idxTmp1 in srcTmp1.indices) dstTmp1[(3) + idxTmp1] = srcTmp1[idxTmp1] }
        return encodedPayload
    }

    /**
     * Force conversion into a plaintext message.
     *
     * This should only be used for messages that are known to be in plaintext. Otherwise, the
     * `OutboundOpaqueMessage` should be decrypted into a `PlainMessage` using a `MessageDecrypter`.
     */
    public open fun intoPlainMessage(): PlainMessage = PlainMessage(version = this.version, typ = this.typ, payload = Payload.Owned(this.payload.asRef().toMutableList()))

    public companion object {
        /**
         * Construct a new `OpaqueMessage` from constituent fields.
         *
         * `body` is moved into the `payload` field.
         */
        public fun new(typ: ContentType, version: ProtocolVersion, payload: PrefixedPayload): OutboundOpaqueMessage = OutboundOpaqueMessage(typ = typ, version = version, payload = payload)

        /**
         * Construct by decoding from a [Reader].
         *
         * `MessageError` allows callers to distinguish between valid prefixes (might
         * become valid if we read more data) and invalid data.
         */
        public fun read(r: Reader): Result<OutboundOpaqueMessage, MessageError> {
            val (typ, version, len) = when (val tryResult = readOpaqueMessageHeader(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<OutboundOpaqueMessage, MessageError>(tryResult.errValue()) }
            val content = when (val tryResult = (r.take(len.toInt())?.let { Result.Ok<OutboundOpaqueMessage, MessageError>(it) } ?: Result.Err<OutboundOpaqueMessage, MessageError>(MessageError.TooShortForLength))) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<OutboundOpaqueMessage, MessageError>(tryResult.errValue()) }
            return Result.Ok<OutboundOpaqueMessage, MessageError>(OutboundOpaqueMessage(typ = typ, version = version, payload = PrefixedPayload.from(content)))
        }
    }
}

public open class PrefixedPayload(
    public var value: List<UByte>,
) : AsRef<List<UByte>>, AsMut<List<UByte>> {
    public var field0: List<UByte>
        get() = value
        set(v) {
            value = v
        }

    public open fun clone(): PrefixedPayload = PrefixedPayload(value)

    public open fun extendFromSlice(slice: List<UByte>) {
        this.value.extendFromSlice(slice)
    }

    public open fun extendFromChunks(chunks: OutboundChunks) {
        chunks.copyToVec(this.value)
    }

    public open fun truncate(len: Int) {
        this.value.truncate(len + HEADER_SIZE)
    }

    public open fun len(): Int = this.value.size - HEADER_SIZE

    public open fun asRef(): List<UByte> = ((this.value).subList(HEADER_SIZE, (this.value).size))

    public open fun asMut(): MutableList<UByte> = ((this.value).subList(HEADER_SIZE, (this.value).size))

    public open fun <T : Iterable<UByte>> extend(iter: T) {
        this.value.extend(iter)
    }

    public companion object {
        public fun withCapacity(capacity: Int): PrefixedPayload {
            val prefixedPayload = ArrayList<UByte>(HEADER_SIZE + capacity)
            prefixedPayload.resize(HEADER_SIZE, 0)
            return PrefixedPayload(prefixedPayload)
        }

        public fun from(content: List<UByte>): PrefixedPayload {
            val payload = ArrayList<UByte>(HEADER_SIZE + content.size)
            payload.extend(UByteArray(HEADER_SIZE) { 0u.toUByte() })
            payload.extend(content)
            return PrefixedPayload(payload)
        }

        public fun from(content: UByteArray, n: Int = 0): PrefixedPayload = PrefixedPayload.from(content, n)
    }
}

public fun readOpaqueMessageHeader(r: Reader): Result<Triple<ContentType, ProtocolVersion, UShort>, MessageError> {
    val typ = when (val tryResult = ContentType.read(r).mapErr({ MessageError.TooShortForHeader })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Triple<ContentType, ProtocolVersion, UShort>, MessageError>(tryResult.errValue()) }
    // Don't accept any new content-types.
    if (typ is ContentType.Unknown) {
        return Result.Err<Triple<ContentType, ProtocolVersion, UShort>, MessageError>(MessageError.InvalidContentType)
    }
    val version = when (val tryResult = ProtocolVersion.read(r).mapErr({ MessageError.TooShortForHeader })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Triple<ContentType, ProtocolVersion, UShort>, MessageError>(tryResult.errValue()) }
    // Accept only versions 0x03XX for any XX.
    when {
        version is ProtocolVersion.Unknown && (version.value and 0xff00) != 0x0300 -> {
            val (v) = version
            return Result.Err<Triple<ContentType, ProtocolVersion, UShort>, MessageError>(MessageError.UnknownProtocolVersion)
        }
        else -> {}
    }
    val len = when (val tryResult = UShort.read(r).mapErr({ MessageError.TooShortForHeader })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Triple<ContentType, ProtocolVersion, UShort>, MessageError>(tryResult.errValue()) }
    // Reject undersize messages
    // implemented per section 5.1 of RFC8446 (TLSv1.3)
    // per section 6.2.1 of RFC5246 (TLSv1.2)
    if (typ != ContentType.ApplicationData && len == 0) {
        return Result.Err<Triple<ContentType, ProtocolVersion, UShort>, MessageError>(MessageError.InvalidEmptyPayload)
    }
    // Reject oversize messages
    if (len >= MAX_PAYLOAD) {
        return Result.Err<Triple<ContentType, ProtocolVersion, UShort>, MessageError>(MessageError.MessageTooLarge)
    }
    return Result.Ok<Triple<ContentType, ProtocolVersion, UShort>, MessageError>(Triple(typ, version, len))
}
