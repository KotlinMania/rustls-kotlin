// port-lint: source msgs/message/outbound.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.msgs.message.outbound

import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.enums.fromUByte
import io.github.kotlinmania.rustls.enums.fromUShort
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.codec.ByteSlice
import io.github.kotlinmania.rustls.msgs.codec.MutableByteSlice
import io.github.kotlinmania.rustls.msgs.codec.Reader
import io.github.kotlinmania.rustls.msgs.codec.codecUShort
import io.github.kotlinmania.rustls.msgs.message.MessageError
import io.github.kotlinmania.rustls.msgs.message.PlainMessage
import io.github.kotlinmania.rustls.msgs.message.headerSize
import io.github.kotlinmania.rustls.msgs.message.maxPayload
import io.github.kotlinmania.rustls.recordlayer.RecordLayer

/**
 * A TLS frame, named `TLSPlaintext` in the standard.
 *
 * This outbound type borrows its "to be encrypted" payload from the "user".
 * It is used for fragmenting and is consumed by encryption.
 */
public class OutboundPlainMessage(
    public var typ: ContentType,
    public var version: ProtocolVersion,
    public var payload: OutboundChunks,
) {
    internal fun encodedLen(recordLayer: RecordLayer): Int = headerSize + recordLayer.encryptedLen(payload.len())
    internal fun toUnencryptedOpaque(): OutboundOpaqueMessage {
        val body = PrefixedPayload.withCapacity(payload.len())
        body.extendFromChunks(payload)
        return OutboundOpaqueMessage(typ, version, body)
    }
    public override fun toString(): String = "OutboundPlainMessage { typ: $typ, version: $version, payload: $payload }"
}

/**
 * A collection of borrowed plaintext slices.
 *
 * Warning: OutboundChunks does not guarantee that the simplest variant is used.
 * Multiple can hold non fragmented or empty payloads.
 */
public sealed class OutboundChunks {
    /** A single byte slice. Contrary to Multiple, this uses a single pointer indirection. */
    public data class Single(
        public val value: List<UByte>,
    ) : OutboundChunks()

    /** Borrowed chunks and cursors selecting a fragmented range. Assumes start <= end. */
    public data class Multiple(
        public val chunks: List<List<UByte>>,
        public val start: Int,
        public val end: Int,
    ) : OutboundChunks()

    public fun clone(): OutboundChunks =
        when (this) {
            is Single -> Single(value)
            is Multiple -> Multiple(chunks, start, end)
        }

    /** Flatten the slices to an owned vector of bytes. */
    public fun toVec(): List<UByte> = ArrayList<UByte>(len()).also { copyToVec(it) }

    /** Append all bytes to a vector. */
    public fun copyToVec(vec: MutableList<UByte>) {
        forEachSegment { vec.addAll(it) }
    }
    internal fun forEachSegment(action: (List<UByte>) -> Unit) {
        when (this) {
            is Single -> action(value)
            is Multiple -> {
                var size = 0
                for (chunk in chunks) {
                    val previous = size
                    size += chunk.size
                    if (size <= start || previous >= end) continue
                    val from = maxOf(0, start - previous)
                    val to = minOf(chunk.size, end - previous)
                    action(chunk.subList(from, to))
                }
            }
        }
    }

    /** Split around an index, clamping indices beyond the end. */
    public fun splitAt(mid: Int): ChunkSplit {
        require(mid >= 0)
        return when (this) {
            is Single -> {
                val at = minOf(mid, value.size)
                ChunkSplit(Single(value.subList(0, at)), Single(value.subList(at, value.size)))
            }
            is Multiple -> {
                val at = minOf(start.toLong() + mid, end.toLong()).toInt()
                ChunkSplit(Multiple(chunks, start, at), Multiple(chunks, at, end))
            }
        }
    }
    public fun isEmpty(): Boolean = len() == 0
    public fun len(): Int =
        when (this) {
            is Single -> value.size
            is Multiple -> end - start
        }
    public companion object {
        /** Create borrowed chunks, adding default cursors for a fragmented payload. */
        public fun new(chunks: List<List<UByte>>): OutboundChunks = if (chunks.size == 1) Single(chunks[0]) else Multiple(chunks, 0, chunks.sumOf { it.size })

        /** Create a payload with a single empty slice. */
        public fun newEmpty(): OutboundChunks = Single(emptyList())
        public fun from(payload: List<UByte>): OutboundChunks = Single(payload)
    }
}

/** Concrete typed representation of the two borrowed halves of a split. */
public data class ChunkSplit(
    public val before: OutboundChunks,
    public val after: OutboundChunks,
)

/**
 * A TLS frame, named `TLSPlaintext` in the standard.
 *
 * This outbound type owns all memory for its interior parts.
 * It results from encryption and is used for io write.
 */
public class OutboundOpaqueMessage(
    public var typ: ContentType,
    public var version: ProtocolVersion,
    public var payload: PrefixedPayload,
) {
    public fun clone(): OutboundOpaqueMessage = OutboundOpaqueMessage(typ, version, payload.clone())

    /** Consume this payload and return its encoded record vector. */
    public fun encode(): List<UByte> {
        val length = payload.len()
        val encoded = payload.takeStorage()
        val versionValue = fromUShort(this.version).toInt()
        encoded[0] = fromUByte(typ).toByte()
        encoded[1] = (versionValue ushr 8).toByte()
        encoded[2] = versionValue.toByte()
        encoded[3] = (length ushr 8).toByte()
        encoded[4] = length.toByte()
        return encoded.asUByteArray().asList()
    }

    /**
     * Force conversion into a plaintext message.
     * Only use this for known plaintext. Ciphertext must be decrypted by a MessageDecrypter.
     */
    public fun intoPlainMessage(): PlainMessage = PlainMessage(typ, version, Payload.Owned.fromOwnedBytes(payload.takeBody()))
    public override fun toString(): String = "OutboundOpaqueMessage { typ: $typ, version: $version, payload: $payload }"
    public companion object {
        /** Construct an opaque message, moving its body into the payload field. */
        public fun new(typ: ContentType, version: ProtocolVersion, payload: PrefixedPayload): OutboundOpaqueMessage = OutboundOpaqueMessage(typ, version, payload)

        /** Decode a record. MessageError distinguishes valid prefixes from invalid data. */
        public fun read(r: Reader): Result<OutboundOpaqueMessage> {
            val header = readOpaqueMessageHeader(r).getOrElse { return Result.failure(it) }
            val content = r.take(header.len) ?: return Result.failure(MessageError.TooShortForLength)
            return Result.success(OutboundOpaqueMessage(header.typ, header.version, PrefixedPayload.from(content)))
        }
    }
}

public class PrefixedPayload private constructor(
    bytes: ByteArray,
    private var used: Int,
) {
    private var storage: ByteArray? = bytes
    private fun active(): ByteArray = checkNotNull(storage) { "prefixed payload has been consumed" }
    public fun clone(): PrefixedPayload = PrefixedPayload(active().copyOf(used), used)
    private fun reserve(additional: Int) {
        require(additional >= 0 && additional <= Int.MAX_VALUE - used)
        val bytes = active()
        val required = used + additional
        if (required > bytes.size) storage = bytes.copyOf(maxOf(required.toLong(), bytes.size.toLong() * 2).coerceAtMost(Int.MAX_VALUE.toLong()).toInt())
    }
    public fun extendFromSlice(slice: List<UByte>) {
        reserve(slice.size)
        val bytes = active()
        if (slice is ByteSlice) {
            slice.storage.copyInto(bytes, used, slice.offset, slice.offset + slice.size)
        } else {
            for (i in slice.indices) bytes[used + i] = slice[i].toByte()
        }
        used += slice.size
    }
    public fun extendFromChunks(chunks: OutboundChunks) {
        reserve(chunks.len())
        chunks.forEachSegment { extendFromSlice(it) }
    }
    public fun truncate(len: Int) {
        require(len >= 0)
        active()
        used = minOf(used.toLong(), len.toLong() + headerSize).toInt()
    }
    internal fun len(): Int {
        active()
        return used - headerSize
    }

    /** Borrowed views exclude the reserved record header and cannot survive mutation/reallocation. */
    public fun asRef(): ByteSlice = ByteSlice.from(active()).slice(headerSize, used)
    public fun asMut(): MutableByteSlice = MutableByteSlice.from(active()).slice(headerSize, used)
    public fun extend(iter: Iterable<UByte>) {
        for (byte in iter) {
            reserve(1)
            active()[used++] = byte.toByte()
        }
    }
    internal fun takeStorage(): ByteArray {
        val bytes = active()
        storage = null
        return if (bytes.size == used) bytes else bytes.copyOf(used)
    }
    internal fun takeBody(): ByteArray {
        val bytes = active()
        val body = bytes.copyOfRange(headerSize, used)
        storage = null
        return body
    }
    public override fun toString(): String = "PrefixedPayload(${active().take(used).map { it.toUByte() }})"
    public companion object {
        public fun withCapacity(capacity: Int): PrefixedPayload {
            require(capacity >= 0 && capacity <= Int.MAX_VALUE - headerSize)
            return PrefixedPayload(ByteArray(headerSize + capacity), headerSize)
        }
        public fun from(content: List<UByte>): PrefixedPayload = withCapacity(content.size).also { it.extendFromSlice(content) }
    }
}

internal data class RecordHeader(
    val typ: ContentType,
    val version: ProtocolVersion,
    val len: Int,
)
internal fun readOpaqueMessageHeader(r: Reader): Result<RecordHeader> {
    val typ = ContentType.read(r).getOrElse { return Result.failure(MessageError.TooShortForHeader) }
    // Don't accept any new content-types.
    if (typ is ContentType.Unknown) return Result.failure(MessageError.InvalidContentType)
    val version = ProtocolVersion.read(r).getOrElse { return Result.failure(MessageError.TooShortForHeader) }
    // Preserve the source enum guard: unknown versions must be 0x03XX.
    if (version is ProtocolVersion.Unknown && (fromUShort(version).toInt() and 0xff00) != 0x0300) return Result.failure(MessageError.UnknownProtocolVersion)
    val len = codecUShort(r).getOrElse { return Result.failure(MessageError.TooShortForHeader) }.toInt()
    // Reject undersize messages, per RFC8446 section 5.1 and RFC5246 section 6.2.1.
    if (typ != ContentType.ApplicationData && len == 0) return Result.failure(MessageError.InvalidEmptyPayload)
    if (len >= maxPayload) return Result.failure(MessageError.MessageTooLarge)
    return Result.success(RecordHeader(typ, version, len))
}
