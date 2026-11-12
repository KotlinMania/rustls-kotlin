// port-lint: source msgs/fragmenter.rs
package io.github.kotlinmania.rustls.msgs.fragmenter

import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.message.PlainMessage
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundChunks
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundPlainMessage

internal const val MAX_FRAGMENT_LEN: Int = 16384

internal const val PACKET_OVERHEAD: Int = 1 + 2 + 2

internal const val MAX_FRAGMENT_SIZE: Int = MAX_FRAGMENT_LEN + PACKET_OVERHEAD

public class MessageFragmenter private constructor(
    private var maxFrag: Int,
) {
    /**
     * Take `msg` and fragment it into new messages with the same type and version.
     *
     * Each returned message size is no more than `maxFrag`.
     *
     * Return an iterator across those messages.
     *
     * Payloads are borrowed from `msg`.
     */
    public fun fragmentMessage(msg: PlainMessage): Iterator<OutboundPlainMessage> = this.fragmentPayload(msg.typ, msg.version, OutboundChunks.from(msg.payload.bytes()))

    /**
     * Take `payload` and fragment it into new messages with given type and version.
     *
     * Each returned message size is no more than `maxFrag`.
     *
     * Return an iterator across those messages.
     *
     * Payloads are borrowed from `payload`.
     */
    internal fun fragmentPayload(typ: ContentType, version: ProtocolVersion, payload: OutboundChunks): FragmentIterator = FragmentIterator.new(typ, version, payload, maxFrag)

    /**
     * Set the maximum fragment size that will be produced.
     *
     * This includes overhead. A `maxFragmentSize` of 10 will produce TLS fragments
     * up to 10 bytes long.
     *
     * A `maxFragmentSize` of `null` sets the highest allowable fragment size.
     *
     * Returns BadMaxFragmentSize if the size is smaller than 32 or larger than 16389.
     */
    public fun setMaxFragmentSize(maxFragmentSize: Int?): Result<Unit> {
        val next =
            if (maxFragmentSize == null) {
                MAX_FRAGMENT_LEN
            } else {
                if (maxFragmentSize !in 32..MAX_FRAGMENT_SIZE) return Result.failure(Error.BadMaxFragmentSize)
                maxFragmentSize - PACKET_OVERHEAD
            }
        maxFrag = next
        return Result.success(Unit)
    }
    public companion object {
        public fun default(): MessageFragmenter = MessageFragmenter(MAX_FRAGMENT_LEN)
    }
}

/**
 * An iterator over borrowed fragments of a payload
 */
private class Chunker private constructor(
    private var payload: OutboundChunks,
    private val limit: Int,
) {
    fun next(): OutboundChunks? {
        if (payload.isEmpty()) return null
        val (before, after) = payload.splitAt(limit)
        payload = after
        return before
    }
    fun len(): Int {
        val len = payload.len()
        return len / limit + if (len % limit == 0) 0 else 1
    }
    companion object {
        fun new(payload: OutboundChunks, limit: Int): Chunker {
            require(limit > 0)
            return Chunker(payload, limit)
        }
    }
}

/** Mapped exact-size iterator implementation; the public source API exposes only Iterator. */
internal class FragmentIterator private constructor(
    private val typ: ContentType,
    private val version: ProtocolVersion,
    private val chunks: Chunker,
) : Iterator<OutboundPlainMessage> {
    public override fun hasNext(): Boolean = chunks.len() != 0
    public override fun next(): OutboundPlainMessage = OutboundPlainMessage(typ, version, chunks.next() ?: throw NoSuchElementException())
    public fun len(): Int = chunks.len()
    internal companion object {
        internal fun new(typ: ContentType, version: ProtocolVersion, payload: OutboundChunks, limit: Int): FragmentIterator = FragmentIterator(typ, version, Chunker.new(payload, limit))
    }
}
