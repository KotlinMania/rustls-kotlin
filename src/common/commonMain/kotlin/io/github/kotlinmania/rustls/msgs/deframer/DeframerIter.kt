package io.github.kotlinmania.rustls.msgs.deframer

import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.InvalidMessage
import io.github.kotlinmania.rustls.msgs.codec.MutableByteSlice
import io.github.kotlinmania.rustls.msgs.codec.Reader
import io.github.kotlinmania.rustls.msgs.message.MessageError
import io.github.kotlinmania.rustls.msgs.message.headerSize
import io.github.kotlinmania.rustls.msgs.message.inbound.InboundOpaqueMessage
import io.github.kotlinmania.rustls.msgs.message.outbound.RecordHeader
import io.github.kotlinmania.rustls.msgs.message.outbound.readOpaqueMessageHeader

/**
 * A deframer of TLS wire messages.
 *
 * Returns a successful non-null `Result` containing each `InboundOpaqueMessage` deframed
 * from the buffer.
 *
 * Returns null if no further messages can be deframed from the
 * buffer.  More data is required for further progress.
 *
 * Returns a failed non-null `Result` if the peer is not talking TLS, but some
 * other protocol.  The caller should abort the connection, because
 * the deframer cannot recover.
 *
 * Call `bytesConsumed()` to learn how many bytes the iterator has
 * processed from the front of the original buffer.  This is only updated
 * when a message is successfully deframed (ie. a successful non-null `Result` is returned).
 */
internal class DeframerIter private constructor(
    private var buf: MutableByteSlice,
) : Iterable<Result<InboundOpaqueMessage>> {
    private var consumed: Int = 0

    /** How many bytes were processed successfully from the front of the buffer passed to new()? */
    internal fun bytesConsumed(): Int = consumed

    private fun nextHeader(): Result<RecordHeader>? {
        val header =
            readOpaqueMessageHeader(Reader.init(buf)).getOrElse { error ->
                val invalid =
                    when (error) {
                        MessageError.TooShortForHeader, MessageError.TooShortForLength -> return null
                        MessageError.InvalidEmptyPayload -> InvalidMessage.InvalidEmptyPayload
                        MessageError.MessageTooLarge -> InvalidMessage.MessageTooLarge
                        MessageError.InvalidContentType -> InvalidMessage.InvalidContentType
                        MessageError.UnknownProtocolVersion -> InvalidMessage.UnknownProtocolVersion
                        else -> return Result.failure(error)
                    }
                return Result.failure(Error.InvalidMessage(invalid))
            }
        if (header.len > buf.size - headerSize) return null
        return Result.success(header)
    }

    internal fun next(): Result<InboundOpaqueMessage>? {
        val header = nextHeader()?.getOrElse { return Result.failure(it) } ?: return null
        val end = headerSize + header.len
        // We now have a TLS header and body on the front of buf. Remove it from the front.
        val body = buf.slice(headerSize, end)
        buf = buf.slice(end, buf.size)
        consumed += end
        return Result.success(InboundOpaqueMessage.new(header.typ, header.version, body))
    }

    /** Kotlin iteration probes availability without consuming a record in hasNext(). */
    public override fun iterator(): Iterator<Result<InboundOpaqueMessage>> =
        object : Iterator<Result<InboundOpaqueMessage>> {
            override fun hasNext(): Boolean = nextHeader() != null
            override fun next(): Result<InboundOpaqueMessage> = this@DeframerIter.next() ?: throw NoSuchElementException()
        }

    internal companion object {
        /** Make a new DeframerIter, borrowing the original writable storage. */
        internal fun new(buf: MutableByteSlice): DeframerIter = DeframerIter(buf)
    }
}
