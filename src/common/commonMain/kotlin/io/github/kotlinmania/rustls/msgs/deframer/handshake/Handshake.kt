// port-lint: source msgs/deframer/handshake.rs
package io.github.kotlinmania.rustls.msgs.deframer.handshake

import io.github.kotlinmania.rustls.InvalidMessage
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.codec.ByteRange
import io.github.kotlinmania.rustls.msgs.codec.ByteSlice
import io.github.kotlinmania.rustls.msgs.codec.MutableByteSlice
import io.github.kotlinmania.rustls.msgs.deframer.buffers.BufferProgress
import io.github.kotlinmania.rustls.msgs.deframer.buffers.Coalescer
import io.github.kotlinmania.rustls.msgs.deframer.buffers.Delocator
import io.github.kotlinmania.rustls.msgs.deframer.buffers.Locator
import io.github.kotlinmania.rustls.msgs.message.inbound.InboundPlainMessage

internal class HandshakeDeframer {
/**
     * Spans covering individual handshake payloads, in order of receipt.
     */
    internal val spans: MutableList<FragmentSpan> = ArrayList(16)

/**
     * Discard value, tracking the rightmost extent of the last message
     * in `spans`.
     */
    private var outerDiscard: Int = 0
    private var iterating: Boolean = false

/**
     * Accepts a message into the deframer.
     *
     * `containingBuffer` allows mapping the message payload to its position
     * in the input buffer, and thereby avoid retaining a borrow on the input
     * buffer.
     *
     * That is required because our processing of handshake messages requires
     * them to be contiguous (and avoiding that would mean supporting gather-based
     * parsing in a large number of places, including `core`, `webpki`, and the
     * `CryptoProvider` interface).  `coalesce()` arranges for that to happen, but
     * to do so it needs to move the fragments together in the original buffer.
     * This would not be possible if the messages were borrowing from that buffer.
     *
     * `outerDiscard` is the rightmost extent of the original message.
     */
    internal fun inputMessage(msg: InboundPlainMessage, containingBuffer: Locator, outerDiscard: Int) {
        check(!iterating)
        check(msg.typ == ContentType.Handshake)
        check(containingBuffer.fullyContains(msg.payload))
        check(this.outerDiscard <= outerDiscard)
        this.outerDiscard = outerDiscard
        // If our last span is incomplete, add a new span without dissecting it.
        // Coalescing later moves this message next to the incomplete span and reparses.
        // Input and coalescing stay separate because the input borrows the buffer.
        if (spans.lastOrNull()?.isComplete() == false) {
            spans.add(FragmentSpan(msg.version, null, containingBuffer.locate(msg.payload)))
            return
        }
        // Otherwise expect a header introducing one or more new handshake messages.
        val dissect = DissectHandshakeIter(msg, containingBuffer)
        while (true) spans.add(dissect.next() ?: break)
    }

/**
     * Returns a `BufferProgress` that skips over unprocessed handshake data.
     */
    internal fun progress(): BufferProgress = BufferProgress.new(outerDiscard)

/**
     * Do we have a message ready? ie, would `iter().next()` return a value?
     */
    internal fun hasMessageReady(): Boolean = spans.firstOrNull()?.isComplete() == true

/**
     * Do we have any message data, partial or otherwise?
     */
    internal fun isActive(): Boolean = spans.isNotEmpty()

/**
     * We are "aligned" if there is no partial fragment of a handshake
     * message.
     */
    internal fun isAligned(): Boolean = spans.all { it.isComplete() }

/**
     * Iterate over the complete messages.
     */
    internal fun iter(containingBuffer: ByteSlice): HandshakeIter {
        check(!iterating)
        iterating = true
        return HandshakeIter(this, Delocator.new(containingBuffer))
    }

/**
     * Coalesce the handshake portions of the given buffer,
     * if needed.
     *
     * This does nothing if there is nothing to do.
     *
     * In a normal TLS stream, handshake messages need not be contiguous.
     * For example, each handshake message could be delivered in its own
     * outer TLS message.  This would mean the handshake messages are
     * separated by the outer TLS message headers, and likely also
     * separated by encryption overhead (any explicit nonce in front,
     * any padding and authentication tag afterwards).
     *
     * For a toy example of one handshake message in two fragments, and:
     *
     * - the letter `h` for handshake header octets
     * - the letter `H` for handshake payload octets
     * - the letter `x` for octets in the buffer ignored by this code,
     *
     * the buffer and `spans` data structure could look like:
     *
     * ```text
     * 0 1 2 3 4 5 6 7 8 9 a b c d e f 0 1 2 3 4 5 6 7 8 9
     * x x x x x h h h h H H H x x x x x H H H H H H x x x
     *           '------------'          '----------'
     *            |                               |
     * spans = [ { bounds = (5, 12),              |
     *              size = 9, .. },         |
     *                                 { bounds = (17, 23), .. } ]
     * ```
     *
     * In this case, `requiresCoalesce` returns index zero.  Then
     * `coalesceOne` moves the second range leftwards:
     *
     * ```text
     * 0 1 2 3 4 5 6 7 8 9 a b c d e f 0 1 2 3 4 5 6 7 8 9
     * x x x x x h h h h H H H x x x x x H H H H H H x x x
     *                         '----------'
     *                          ^        '----------'
     *                          |         v
     *                          '--<---<--'
     *                 copyWithin(from = (17, 23),
     *                             to = (12, 18))
     * ```
     *
     * Leaving the buffer and spans:
     *
     * ```text
     * 0 1 2 3 4 5 6 7 8 9 a b c d e f 0 1 2 3 4 5 6 7 8 9
     * x x x x x h h h h H H H H H H H H H x x x x x x x x
     *           '------------------------'
     *            |
     * spans = [ { bounds = (5, 18), size = 9, .. } ]
     * ```
     */
    internal fun coalesce(containingBuffer: MutableByteSlice): Result<Unit> {
        check(!iterating)
        // Find an incomplete span followed by another, move the second beside
        // the first, then reparse their combined contents. Repeat until aligned.
        while (true) coalesceOne(requiresCoalesce() ?: break, Coalescer.new(containingBuffer))
        return if (spans.any { (it.size ?: 0) > maxHandshakeSize }) Result.failure(InvalidMessage.HandshakePayloadTooLarge) else Result.success(Unit)
    }

/**
     * Within `containingBuffer`, move `span[index + 1]` to be contiguous
     * with `span[index]`.
     */
    private fun coalesceOne(index: Int, containingBuffer: Coalescer) {
        val second = spans.removeAt(index + 1)
        val first = spans.removeAt(index)
        val len = second.bounds.size
        val target = ByteRange(first.bounds.end, first.bounds.end + len)
        containingBuffer.copyWithin(second.bounds, target)
        val delocator = containingBuffer.delocator()
        val bounds = ByteRange(first.bounds.start, first.bounds.end + len)
        val msg = InboundPlainMessage(ContentType.Handshake, first.version, delocator.sliceFromRange(bounds))
        val dissect = DissectHandshakeIter(msg, delocator.locator())
        var offset = 0
        while (true) spans.add(index + offset++, dissect.next() ?: break)
    }

/**
     * We require coalescing if any span except the last is not complete.
     *
     * Returns an index into `spans` for the first non-complete span:
     * this will never be the last item.
     */
    internal fun requiresCoalesce(): Int? = (0 until (spans.size - 1)).firstOrNull { !spans[it].isComplete() }

    internal fun next(index: Int, containingBuffer: Delocator): Pair<InboundPlainMessage, Int>? {
        val nextSpan = spans.getOrNull(index) ?: return null
        if (!nextSpan.isComplete()) return null
        // Only the last message releases the remainder of the containing input.
        val discard = if (index == spans.size - 1) outerDiscard.also { outerDiscard = 0 } else 0
        return InboundPlainMessage(ContentType.Handshake, nextSpan.version, containingBuffer.sliceFromRange(nextSpan.bounds)) to discard
    }
    internal fun finishIteration(count: Int) {
        spans.subList(0, count).clear()
        iterating = false
    }
}

private class DissectHandshakeIter(
    msg: InboundPlainMessage,
    private val containingBuffer: Locator,
) {
    private val version: ProtocolVersion = msg.version
    private var payload: ByteSlice = msg.payload
    fun next(): FragmentSpan? {
        if (payload.isEmpty()) return null
        // Less than a whole header leaves the body length unknown.
        if (payload.size < handshakeHeaderLen) {
            val buf = payload
            payload = payload.slice(payload.size, payload.size)
            return FragmentSpan(version, null, containingBuffer.locate(buf))
        }
        val header = payload.slice(0, handshakeHeaderLen)
        val rest = payload.slice(handshakeHeaderLen, payload.size)
        payload = payload.slice(payload.size, payload.size)
        // The last three header octets hold the unsigned body length.
        val size = (header[1].toInt() shl 16) or (header[2].toInt() shl 8) or header[3].toInt()
        val available =
            if (size < rest.size) {
                payload = rest.slice(size, rest.size)
                size
            } else {
                rest.size
            }
        val bounds = containingBuffer.locate(header)
        return FragmentSpan(version, size, ByteRange(bounds.start, bounds.end + available))
    }
}

internal class HandshakeIter(
    private val deframer: HandshakeDeframer,
    private val containingBuffer: Delocator,
) : AutoCloseable {
    private var index: Int = 0
    private var closed: Boolean = false
    internal fun next(): Pair<InboundPlainMessage, Int>? {
        check(!closed)
        val next = deframer.next(index, containingBuffer) ?: return null
        index += 1
        return next
    }
    override fun close() {
        if (!closed) {
            deframer.finishIteration(index)
            closed = true
        }
    }
}

internal data class FragmentSpan(
/**
     * version taken from containing message.
     */
    val version: ProtocolVersion,
/**
     * size of the handshake message body (excluding header)
     *
     * null means the size is unknown, because `bounds` is not
     * large enough to encompass a whole header.
     */
    val size: Int?,
/**
     * bounds of the handshake message, including header
     */
    val bounds: ByteRange,
) {
/**
     * A `FragmentSpan` is "complete" if its size is known, and its
     * bounds exactly encompasses one handshake message.
     */
    fun isComplete(): Boolean = size != null && size + handshakeHeaderLen == bounds.size
}

private const val handshakeHeaderLen: Int = 1 + 3

/**
 * TLS allows for handshake messages of up to 16MB.  We
 * restrict that to 64KB to limit potential for denial-of-
 * service.
 */
private const val maxHandshakeSize: Int = 0xffff
