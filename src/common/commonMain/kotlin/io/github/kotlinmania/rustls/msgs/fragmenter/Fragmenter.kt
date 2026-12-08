// port-lint: source msgs/fragmenter.rs
package io.github.kotlinmania.rustls.msgs.fragmenter

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.slice.splitAt
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustlang.core.str.splitAt
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.msgs.message.PlainMessage
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundChunks
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundPlainMessage

public val MAX_FRAGMENT_LEN: Int = 16384

public val PACKET_OVERHEAD: Int = 1 + 2 + 2

public val MAX_FRAGMENT_SIZE: Int = MAX_FRAGMENT_LEN + PACKET_OVERHEAD

public open class MessageFragmenter(
    public var maxFrag: Int,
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
    public open fun fragmentMessage(msg: PlainMessage): Any = this.fragmentPayload(msg.typ, msg.version, msg.payload.bytes().into())

    /**
     * Take `payload` and fragment it into new messages with given type and version.
     *
     * Each returned message size is no more than `maxFrag`.
     *
     * Return an iterator across those messages.
     *
     * Payloads are borrowed from `payload`.
     */
    public open fun fragmentPayload(typ: ContentType, version: ProtocolVersion, payload: OutboundChunks): Any = Chunker.new(payload, this.maxFrag).map({ payload1 -> OutboundPlainMessage(typ = typ, version = version, payload = payload1) })

    /**
     * Set the maximum fragment size that will be produced.
     *
     * This includes overhead. A `maxFragmentSize` of 10 will produce TLS fragments
     * up to 10 bytes long.
     *
     * A `maxFragmentSize` of `None` sets the highest allowable fragment size.
     *
     * Returns BadMaxFragmentSize if the size is smaller than 32 or larger than 16389.
     */
    public open fun setMaxFragmentSize(maxFragmentSize: Int?): Result<Unit, Error> {
        this.maxFrag = when (maxFragmentSize) {
            in 32..MAX_FRAGMENT_SIZE -> {
                val sz = maxFragmentSize
                sz - PACKET_OVERHEAD
            }
            null -> MAX_FRAGMENT_LEN
            else -> { return Result.Err<Unit, Error>(Error.BadMaxFragmentSize) }
        }
        return Result.Ok<Unit, Error>(Unit)
    }

    public companion object {
        public fun default(): MessageFragmenter = MessageFragmenter(maxFrag = MAX_FRAGMENT_LEN)
    }
}

/**
 * An iterator over borrowed fragments of a payload
 */
public open class Chunker(
    public var payload: OutboundChunks,
    public var limit: Int,
) : Iterable<OutboundChunks> {
    override fun iterator(): Iterator<OutboundChunks> = object : AbstractIterator<OutboundChunks>() {
        override fun computeNext() {
            when (val v = this@Chunker.next()) {
                null -> done()
                else -> setNext(v)
            }
        }
    }

    public open fun next(): OutboundChunks? {
        if (this.payload.isEmpty()) {
            return null
        }
        val (before, after) = this.payload.splitAt(this.limit)
        this.payload = after
        return before
    }

    public open fun len(): Int = (this.payload.len() + this.limit - 1) / this.limit

    public companion object {
        public fun new(payload: OutboundChunks, limit: Int): Chunker = Chunker(payload = payload, limit = limit)
    }
}
