// port-lint: source conn.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.conn

import io.github.kotlinmania.log.Arguments
import io.github.kotlinmania.log.trace
import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.InvalidMessage
import io.github.kotlinmania.rustls.PeerMisbehaved
import io.github.kotlinmania.rustls.commonstate.CommonState
import io.github.kotlinmania.rustls.commonstate.Context
import io.github.kotlinmania.rustls.commonstate.DEFAULT_BUFFER_LIMIT
import io.github.kotlinmania.rustls.commonstate.IoState
import io.github.kotlinmania.rustls.commonstate.State
import io.github.kotlinmania.rustls.conn.kernel.KernelConnection
import io.github.kotlinmania.rustls.conn.kernel.KernelState
import io.github.kotlinmania.rustls.conn.unbuffered.UnbufferedLease
import io.github.kotlinmania.rustls.conn.unbuffered.UnbufferedStatus
import io.github.kotlinmania.rustls.conn.unbuffered.processTlsRecordsCommon
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.codec.BufferReader
import io.github.kotlinmania.rustls.msgs.codec.ByteRange
import io.github.kotlinmania.rustls.msgs.codec.ByteSlice
import io.github.kotlinmania.rustls.msgs.codec.InvalidBufferedData
import io.github.kotlinmania.rustls.msgs.codec.MutableByteSlice
import io.github.kotlinmania.rustls.msgs.deframer.DeframerIter
import io.github.kotlinmania.rustls.msgs.deframer.buffers.BufferProgress
import io.github.kotlinmania.rustls.msgs.deframer.buffers.DeframerVecBuffer
import io.github.kotlinmania.rustls.msgs.deframer.buffers.Delocator
import io.github.kotlinmania.rustls.msgs.deframer.buffers.Locator
import io.github.kotlinmania.rustls.msgs.deframer.handshake.HandshakeDeframer
import io.github.kotlinmania.rustls.msgs.handshake.Random
import io.github.kotlinmania.rustls.msgs.message.Message
import io.github.kotlinmania.rustls.msgs.message.MessagePayload
import io.github.kotlinmania.rustls.msgs.message.inbound.InboundPlainMessage
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundChunks
import io.github.kotlinmania.rustls.suites.ExtractedSecrets
import io.github.kotlinmania.rustls.suites.TrafficSecretsWithSequence
import io.github.kotlinmania.rustls.vecbuf.ChunkVecBuffer
import io.github.kotlinmania.rustls.vecbuf.InvalidVectoredWrite
import io.github.kotlinmania.rustls.vecbuf.ReadBuffer

/**
 * Reads plaintext received from the peer.
 */
public class Reader internal constructor(
    private val receivedPlaintext: ChunkVecBuffer,
    private val hasReceivedCloseNotify: Boolean,
    private val hasSeenEof: Boolean,
    private val ensureOwnerActive: (() -> Unit)? = null,
) {
    private var consumed = false
    private fun ensureActive() {
        check(!consumed) { "plaintext reader has been consumed" }
        ensureOwnerActive?.invoke()
    }

    /**
     * Check the connection's state if no bytes are available for reading.
     */

    private fun checkNoBytesState(): Result<Unit> =
        when {
            hasReceivedCloseNotify -> Result.success(Unit)
            hasSeenEof -> Result.failure(PlaintextReadError.UnexpectedEof)
            else -> Result.failure(PlaintextReadError.WouldBlock)
        }

    /**
     * Obtain a chunk of plaintext data received from the peer over this TLS connection.
     *
     * This method consumes this reader so that it can return a slice whose scope is bounded by
     * the [ConnectionCommon] that created this `Reader`.
     */

    public fun intoFirstChunk(): Result<ByteSlice> {
        ensureActive()
        consumed = true
        val chunk = receivedPlaintext.chunk()
        if (chunk != null) return Result.success(chunk)
        checkNoBytesState().getOrElse { return Result.failure(it) }
        return Result.success(ByteSlice.from(byteArrayOf()))
    }

    /**
     * Obtain plaintext data received from the peer over this TLS connection.
     *
     * If the peer closes the TLS session cleanly, this returns `Result.success(0)` once all
     * the pending data has been read. No further data can be received on that
     * connection, so the underlying TCP connection should be half-closed too.
     *
     * If the peer closes the TLS session uncleanly (a TCP EOF without sending a
     * `closeNotify` alert) this function returns a [PlaintextReadError.UnexpectedEof] once any pending data has been read.
     *
     * Note that support for `closeNotify` varies in peer TLS libraries: many do not
     * support it and uncleanly close the TCP connection (this might be
     * vulnerable to truncation attacks depending on the application protocol).
     * This means applications using rustls must both handle EOF
     * from this function, *and* unexpected EOF of the underlying TCP connection.
     *
     * If there are no bytes to read, this returns [PlaintextReadError.WouldBlock].
     *
     * You may learn the number of bytes available at any time by inspecting
     * the return of [Connection.processNewPackets].
     */

    public fun read(buf: MutableByteSlice): Result<Int> {
        ensureActive()
        val len = receivedPlaintext.read(buf).getOrElse { return Result.failure(it) }
        if (len > 0 || buf.isEmpty()) return Result.success(len)
        return checkNoBytesState().map { len }
    }

    /**
     * Obtain a chunk of plaintext data received from the peer over this TLS connection.
     * This reads the same data as [Reader.read], but returns a reference instead of
     * copying the data.
     *
     * The caller should call [Reader.consume] afterward to advance the buffer.
     *
     * See [Reader.intoFirstChunk] for a version of this function that returns a
     * buffer with a longer scope.
     */

    public fun fillBuf(): Result<ByteSlice> {
        ensureActive()
        return Reader(receivedPlaintext, hasReceivedCloseNotify, hasSeenEof).intoFirstChunk()
    }

    public fun consume(amt: Int) {
        ensureActive()
        receivedPlaintext.consumeFirstChunk(amt)
    }

    /**
     * Obtain plaintext data received from the peer over this TLS connection.
     *
     * If the peer closes the TLS session, this succeeds without filling any more of
     * the cursor once all pending bytes have been read. No further data can be received
     * on that connection, so the underlying TCP connection should be half-closed too.
     *
     * If the peer closes the TLS session uncleanly, with a TCP EOF without sending
     * `closeNotify`, this returns [PlaintextReadError.UnexpectedEof] after any pending
     * data has been read.
     *
     * Support for `closeNotify` varies in peer TLS libraries: many do not support it
     * and close TCP uncleanly. Depending on the application protocol, that can be
     * vulnerable to truncation attacks. Applications must handle both successful EOF
     * here and unexpected EOF from the underlying connection.
     *
     * The result of [Connection.processNewPackets] reports the available byte count.
     */
    internal fun readBuf(cursor: ReadBuffer): Result<Unit> {
        ensureActive()
        val before = cursor.filled().size
        receivedPlaintext.readBuf(cursor).getOrElse { return Result.failure(it) }
        val len = cursor.filled().size - before
        if (len > 0 || cursor.capacity == 0) return Result.success(Unit)
        return checkNoBytesState()
    }
}

/** Errors reported when no buffered plaintext is available. */
public sealed class PlaintextReadError private constructor(
    message: String,
) : Exception(message) {
    public object WouldBlock : PlaintextReadError("operation would block")
    public object UnexpectedEof : PlaintextReadError(UNEXPECTED_EOF_MESSAGE)
    public final override fun toString(): String = checkNotNull(message)
}
private const val UNEXPECTED_EOF_MESSAGE = "peer closed connection without sending TLS close_notify: https://docs.rs/rustls/latest/rustls/manual/_03_howto/index.html#unexpected-eof"

/**
 * Writes plaintext to the peer.
 */
public class Writer private constructor(
    private val sink: PlaintextSink,
) {
    /**
     * Send the plaintext `buf` to the peer, encrypting
     * and authenticating it.  Once this function succeeds
     * you should call [Connection.writeTls] which will output the
     * corresponding TLS records.
     *
     * This function buffers plaintext sent before the
     * TLS handshake completes, and sends it as soon
     * as it can.  See [ConnectionCommon.setBufferLimit] to control
     * the size of this buffer.
     */
    public fun write(buf: List<UByte>): Result<Int> = this.sink.write(buf)

    public fun writeVectored(bufs: List<ByteSlice>): Result<Int> = this.sink.writeVectored(bufs)

    public fun flush(): Result<Unit> = this.sink.flush()

    public companion object {
        /**
         * Create a new Writer.
         *
         * This is not an external interface.  Get one of these objects
         * from [Connection.writer].
         */
        internal fun new(sink: PlaintextSink): Writer = Writer(sink = sink)
    }
}

/**
 * Internal trait implemented by the [ServerConnection]/[ClientConnection]
 * allowing them to be the subject of a [Writer].
 */
internal interface PlaintextSink {
    public fun write(buf: List<UByte>): Result<Int>

    public fun writeVectored(bufs: List<ByteSlice>): Result<Int>

    public fun flush(): Result<Unit>
}

internal class ConnectionRandoms(
    client: UByteArray,
    server: UByteArray,
) {
    internal var client: UByteArray = client.copyOf()
        set(value) {
            require(value.size == 32)
            field = value.copyOf()
        }
    internal var server: UByteArray = server.copyOf()
        set(value) {
            require(value.size == 32)
            field = value.copyOf()
        }
    init {
        require(client.size == 32 && server.size == 32)
    }
    internal companion object {
        internal fun new(client: Random, server: Random): ConnectionRandoms = ConnectionRandoms(client.value, server.value)
    }
}

internal class ConnectionCore<Data> internal constructor(
    initialState: Result<State<Data>>,
    internal val data: Data,
    commonState: CommonState,
) : AutoCloseable {
    private var storedState: Result<State<Data>>? = initialState
    private var ownedCommon: CommonState? = commonState
    internal val commonState: CommonState get() {
        ensureOpen()
        return checkNotNull(ownedCommon) { "common state has been transferred" }
    }
    internal val hsDeframer = HandshakeDeframer()

    /** We limit consecutive empty fragments so the peer cannot send significant but fruitless traffic. */
    private var seenConsecutiveEmptyFragments: UByte = 0u
    private var closed = false
    private fun ensureOpen() {
        check(!closed) { "connection core has been closed" }
    }
    private fun takeState(): Result<State<Data>> {
        ensureOpen()
        val result = checkNotNull(storedState)
        storedState = Result.failure(Error.HandshakeNotComplete)
        return result
    }
    private fun takeCommon(): CommonState {
        val result = commonState
        ownedCommon = null
        return result
    }
    internal fun replaceState(next: State<Data>) {
        ensureOpen()
        val previous = storedState
        storedState = Result.success(next)
        previous?.getOrNull()?.let { if (it !== next) it.close() }
    }
    override fun close() {
        if (!closed) {
            closed = true
            val state = storedState
            val common = ownedCommon
            storedState = null
            ownedCommon = null
            try {
                state?.getOrNull()?.close()
            } finally {
                common?.close()
            }
        }
    }

    internal fun processNewPackets(deframerBuffer: DeframerVecBuffer, sendablePlaintext: ChunkVecBuffer): Result<IoState> {
        ensureOpen()
        var active: State<Data>? =
            takeState().getOrElse { failure ->
                storedState = Result.failure(failure)
                return Result.failure(failure)
            }
        val progress = hsDeframer.progress()
        try {
            while (true) {
                val msg =
                    deframe(active, deframerBuffer.filledMut(), progress).getOrElse { failure ->
                        storedState = Result.failure(failure)
                        deframerBuffer.discard(progress.takeDiscard())
                        return Result.failure(failure)
                    } ?: break
                val current = checkNotNull(active)
                active = null
                active =
                    processMsg(msg, current, sendablePlaintext).getOrElse { failure ->
                        storedState = Result.failure(failure)
                        deframerBuffer.discard(progress.takeDiscard())
                        return Result.failure(failure)
                    }
                if (commonState.hasReceivedCloseNotify) {
                    // Any data received after a closure alert has been received must be ignored (RFC8446 section6.1).
                    progress.addDiscard(deframerBuffer.filled().size)
                    break
                }
                deframerBuffer.discard(progress.takeDiscard())
            }
            deframerBuffer.discard(progress.takeDiscard())
            storedState = Result.success(checkNotNull(active))
            active = null
            return Result.success(commonState.currentIoState())
        } finally {
            active?.close()
        }
    }

    /**
     * Pull a message out of the deframer and send any messages that need to be sent as a result.
     */

    internal fun deframe(state: State<Data>?, buffer: MutableByteSlice, bufferProgress: BufferProgress): Result<InboundPlainMessage?> {
        ensureOpen()
        // Return extant handshake messages before processing more input bytes.
        return if (hsDeframer.hasMessageReady()) Result.success(takeHandshakeMessage(buffer, bufferProgress)) else processMoreInput(state, buffer, bufferProgress)
    }

    private fun takeHandshakeMessage(buffer: ByteSlice, bufferProgress: BufferProgress): InboundPlainMessage? =
        hsDeframer.iter(buffer).use { iter ->
            iter.next()?.let { (message, discard) ->
                bufferProgress.addDiscard(discard)
                message
            }
        }

    private fun processMoreInput(state: State<Data>?, buffer: MutableByteSlice, bufferProgress: BufferProgress): Result<InboundPlainMessage?> {
        val versionIsTls13 = commonState.negotiatedVersion == ProtocolVersion.Tlsv13
        val locator = Locator.new(buffer)
        while (true) {
            val iter = DeframerIter.new(buffer.slice(bufferProgress.processed(), buffer.size))
            var message: InboundPlainMessage? = null
            while (message == null) {
                val opaque = iter.next()?.getOrElse { return Result.failure(handleDeframeError(coreError(it), state)) } ?: return Result.success(null)
                // CCS messages are always plaintext.
                // Alerts may be plaintext only with TLS1.3, before any peer message has decrypted,
                // and with a payload size indicative of a plaintext alert. TLS1.2 key changes are
                // unambiguous because they are driven by CCS; only TLS1.3 needs this heuristic.
                // In other circumstances messages are expected to be encrypted.
                val allowedPlaintext =
                    opaque.typ == ContentType.ChangeCipherSpec ||
                        (opaque.typ == ContentType.Alert && versionIsTls13 && !commonState.recordLayer.hasDecrypted() && opaque.payload.size <= 2)
                if (allowedPlaintext && !hsDeframer.isActive()) {
                    message = opaque.intoPlainMessage()
                    break
                }
                val decrypted = commonState.recordLayer.decryptIncoming(opaque).getOrElse { return Result.failure(handleDeframeError(coreError(it), state)) }
                if (decrypted == null) {
                    // Rejected early data must not be interleaved with partial handshake data.
                    if (!hsDeframer.isAligned()) return Result.failure(Error.PeerMisbehaved(PeerMisbehaved.RejectedEarlyDataInterleavedWithHandshakeMessage))
                    continue
                }
                if (decrypted.wantCloseBeforeDecrypt) commonState.sendCloseNotify()
                message = decrypted.plaintext
            }
            val plaintext = checkNotNull(message)
            val processed = iter.bytesConsumed()
            // Fragmented handshakes cannot be interleaved with any other record type (RFC8446 section5.1).
            if (!hsDeframer.isAligned() && plaintext.typ != ContentType.Handshake) return Result.failure(Error.PeerMisbehaved(PeerMisbehaved.MessageInterleavedWithHandshakeMessage))
            if (plaintext.payload.isEmpty()) {
                if (seenConsecutiveEmptyFragments == allowedConsecutiveEmptyFragmentsMax) return Result.failure(Error.PeerMisbehaved(PeerMisbehaved.TooManyEmptyFragments))
                seenConsecutiveEmptyFragments++
            } else {
                seenConsecutiveEmptyFragments = 0u
            }
            bufferProgress.addProcessed(processed)
            // Retain a range into the same buffer, then reborrow after choosing the return path.
            val unborrowed = InboundUnborrowedMessage.unborrow(locator, plaintext)
            if (unborrowed.typ != ContentType.Handshake) {
                val result = unborrowed.reborrow(Delocator.new(buffer))
                bufferProgress.addDiscard(processed)
                return Result.success(result)
            }
            val result = unborrowed.reborrow(Delocator.new(buffer))
            hsDeframer.inputMessage(result, locator, bufferProgress.processed())
            hsDeframer.coalesce(buffer).getOrElse { return Result.failure(coreError(it)) }
            commonState.alignedHandshake = hsDeframer.isAligned()
            if (hsDeframer.hasMessageReady()) {
                // Trial decryption finishes with its first handshake message.
                commonState.recordLayer.finishTrialDecryption()
                return Result.success(takeHandshakeMessage(buffer, bufferProgress))
            }
        }
    }

    private fun handleDeframeError(error: Error, state: State<Data>?): Error =
        when (error) {
            is Error.InvalidMessage ->
                if (commonState.isQuic()) {
                    commonState.quic.alert = AlertDescription.DecodeError
                    error
                } else {
                    commonState.sendFatalAlert(AlertDescription.DecodeError, error)
                }
            Error.PeerSentOversizedRecord -> commonState.sendFatalAlert(AlertDescription.RecordOverflow, error)
            Error.DecryptError -> {
                state?.handleDecryptError()
                commonState.sendFatalAlert(AlertDescription.BadRecordMac, error)
            }
            else -> error
        }

    private fun processMsg(msg: InboundPlainMessage, state: State<Data>, sendablePlaintext: ChunkVecBuffer?): Result<State<Data>> {
        var unconsumed: State<Data>? = state
        try {
            // Ignore valid middlebox CCS records during the TLS1.3 handshake.
            if (msg.typ == ContentType.ChangeCipherSpec && !commonState.mayReceiveApplicationData && commonState.isTls13()) {
                // A different CCS value or a protected CCS must abort the handshake with an unexpected-message alert.
                if (!msg.isValidCcs()) return Result.failure(commonState.sendFatalAlert(AlertDescription.UnexpectedMessage, Error.PeerMisbehaved(PeerMisbehaved.IllegalMiddleboxChangeCipherSpec)))
                commonState.receivedTls13ChangeCipherSpec().getOrElse { return Result.failure(it) }
                trace(Arguments("Dropping CCS", emptyList()))
                unconsumed = null
                return Result.success(state)
            }
            val parsed =
                Message.tryFrom(msg).getOrElse { error ->
                    val why = coreError(error)
                    val alert = if (why is Error.InvalidMessage) why.error.toAlertDescription() else AlertDescription.DecodeError
                    return Result.failure(commonState.sendFatalAlert(alert, why))
                }
            val payload = parsed.payload
            if (payload is MessagePayload.Alert) {
                commonState.processAlert(payload.value).getOrElse { return Result.failure(it) }
                unconsumed = null
                return Result.success(state)
            }
            unconsumed = null
            return commonState.processMainProtocol(parsed, state, data, sendablePlaintext)
        } finally {
            unconsumed?.close()
        }
    }

    internal fun processUnbufferedMessage(message: InboundPlainMessage): Result<Unit> {
        val current =
            takeState().getOrElse { failure ->
                storedState = Result.failure(failure)
                return Result.failure(failure)
            }
        val next =
            processMsg(message, current, null).getOrElse { failure ->
                storedState = Result.failure(failure)
                return Result.failure(failure)
            }
        storedState = Result.success(next)
        return Result.success(Unit)
    }

    internal fun dangerousExtractSecrets(): Result<ExtractedSecrets> = dangerousIntoKernelConnection().map { handoff -> handoff.use { it.takeSecrets() } }

    internal fun dangerousIntoKernelConnection(): Result<KernelHandoff> =
        use {
            ensureOpen()
            if (!commonState.enableSecretExtraction) return Result.failure(Error.General("Secret extraction is disabled"))
            if (commonState.isHandshaking()) return Result.failure(Error.HandshakeNotComplete)
            if (!commonState.sendableTls.isEmpty()) return Result.failure(Error.General("cannot convert into an KernelConnection while there are still buffered TLS records to send"))
            var state: State<Data>? = takeState().getOrElse { return Result.failure(it) }
            var secrets: ExtractedSecrets? = null
            var external: KernelState? = null
            var kernel: KernelConnection? = null
            try {
                val current = checkNotNull(state)
                val layer = commonState.recordLayer
                secrets =
                    current.extractSecrets().getOrElse { return Result.failure(it) }.use { partial ->
                        val tx = TrafficSecretsWithSequence(layer.writeSeq(), partial.takeTx())
                        try {
                            ExtractedSecrets(tx, TrafficSecretsWithSequence(layer.readSeq(), partial.takeRx()))
                        } catch (error: Throwable) {
                            tx.close()
                            throw error
                        }
                    }
                state = null
                external = current.intoExternalState().getOrElse { return Result.failure(it) }
                val movedState = checkNotNull(external)
                external = null
                kernel = KernelConnection.new(movedState, takeCommon()).getOrElse { return Result.failure(it) }
                val result = KernelHandoff(checkNotNull(secrets), checkNotNull(kernel))
                secrets = null
                kernel = null
                Result.success(result)
            } finally {
                try {
                    state?.close()
                } finally {
                    try {
                        secrets?.close()
                    } finally {
                        try {
                            external?.close()
                        } finally {
                            kernel?.close()
                        }
                    }
                }
            }
        }

    internal fun exportKeyingMaterial(output: ByteArray, label: List<UByte>, context: List<UByte>?): Result<ByteArray> {
        ensureOpen()
        if (output.isEmpty()) return Result.failure(Error.General("export_keying_material with zero-length output"))
        return checkNotNull(storedState).fold({ it.exportKeyingMaterial(output, label, context).map { output } }, { Result.failure(it) })
    }

    /**
     * Trigger a `refreshTrafficKeys` if required by `CommonState`.
     */

    internal fun maybeRefreshTrafficKeys() {
        ensureOpen()
        if (commonState.refreshTrafficKeysPending) {
            commonState.refreshTrafficKeysPending = false
            refreshTrafficKeys()
        }
    }

    internal fun refreshTrafficKeys(): Result<Unit> {
        ensureOpen()
        return checkNotNull(storedState).fold({ it.sendKeyUpdateRequest(commonState) }, { Result.failure(it) })
    }

    public companion object {
        internal fun <Data> new(state: State<Data>, data: Data, commonState: CommonState): ConnectionCore<Data> = ConnectionCore(Result.success(state), data, commonState)
    }
}

/**
 * An InboundPlainMessage which does not borrow its payload, but
 * references a range that can later be borrowed.
 */
private class InboundUnborrowedMessage(
    private val typValue: ContentType,
    private val version: ProtocolVersion,
    private val bounds: ByteRange,
) {
    val typ: ContentType get() = typValue

    fun reborrow(delocator: Delocator): InboundPlainMessage = InboundPlainMessage(typValue, version, delocator.sliceFromRange(bounds))

    public companion object {
        fun unborrow(locator: Locator, msg: InboundPlainMessage): InboundUnborrowedMessage = InboundUnborrowedMessage(msg.typ, msg.version, locator.locate(msg.payload))
    }
}

/** Data specific to the peer's side, client or server. */
public interface SideData

internal class KernelHandoff(
    secrets: ExtractedSecrets,
    connection: KernelConnection,
) : AutoCloseable {
    private var secrets: ExtractedSecrets? = secrets
    private var connection: KernelConnection? = connection
    private var closed = false
    internal fun takeSecrets(): ExtractedSecrets {
        check(!closed)
        val result = checkNotNull(secrets)
        secrets = null
        return result
    }
    internal fun takeConnection(): KernelConnection {
        check(!closed)
        val result = checkNotNull(connection)
        connection = null
        return result
    }
    override fun close() {
        if (!closed) {
            closed = true
            val s = secrets
            val c = connection
            secrets = null
            connection = null
            try {
                s?.close()
            } finally {
                c?.close()
            }
        }
    }
}
private fun coreError(error: Throwable): Error =
    when (error) {
        is Error -> error
        is InvalidMessage -> Error.InvalidMessage(error)
        else -> throw IllegalArgumentException("non-TLS error from protocol implementation", error)
    }
private const val allowedConsecutiveEmptyFragmentsMax: UByte = 32u

/**
 * Interface shared by client and server connections.
 */
public class ConnectionCommon<Data> internal constructor(
    internal val core: ConnectionCore<Data>,
) : PlaintextSink,
    AutoCloseable {
    private val deframerBuffer = DeframerVecBuffer()
    internal val sendablePlaintext = ChunkVecBuffer.new(DEFAULT_BUFFER_LIMIT)
    private var closed = false
    private fun ensureOpen() {
        check(!closed) { "buffered connection has been consumed or closed" }
        core.commonState
    }
    public fun commonState(): CommonState {
        ensureOpen()
        return core.commonState
    }
    override fun close() {
        if (!closed) {
            closed = true
            core.close()
        }
    }

    /**
     * Processes any new packets read by a previous call to
     * [Connection.readTls].
     *
     * Errors from this function relate to TLS protocol errors, and
     * are fatal to the connection.  Future calls after an error will do
     * no new work and will return the same error. After an error is
     * received from [processNewPackets], you should not call [readTls]
     * any more (it will fill up buffers to no purpose). However, you
     * may call the other methods on the connection, including `write`,
     * `sendCloseNotify`, and `writeTls`. Most likely you will want to
     * call `writeTls` to send any alerts queued by the error and then
     * close the underlying connection.
     *
     * Success from this function comes with some sundry state data
     * about the connection.
     *
     * [readTls]: Connection.readTls
     * [processNewPackets]: Connection.processNewPackets
     */

    public fun processNewPackets(): Result<IoState> {
        ensureOpen()
        return core.processNewPackets(deframerBuffer, sendablePlaintext)
    }

    /**
     * Derives key material from the agreed connection secrets.
     *
     * This function fills in `output` with `output.size` bytes of key
     * material derived from the master session secret using `label`
     * and `context` for diversification. Ownership of the buffer is taken
     * by the function and returned via the successful result to ensure no key
     * material leaks if the function fails.
     *
     * See RFC5705 for more details on what this does and is for.
     *
     * For TLS1.3 connections, this function does not use the
     * "early" exporter at any point.
     *
     * This function fails if called prior to the handshake completing;
     * check with [CommonState.isHandshaking] first.
     *
     * This function fails if `output.size` is zero.
     */

    public fun exportKeyingMaterial(output: ByteArray, label: List<UByte>, context: List<UByte>?): Result<ByteArray> {
        ensureOpen()
        return core.exportKeyingMaterial(output, label, context)
    }

    /**
     * Extract secrets, so they can be used when configuring kTLS, for example.
     * Should be used with care as it exposes secret key material.
     */

    public fun dangerousExtractSecrets(): Result<ExtractedSecrets> {
        ensureOpen()
        return try {
            core.dangerousExtractSecrets()
        } finally {
            close()
        }
    }

    /**
     * Sets a limit on the internal buffers used to buffer
     * unsent plaintext (prior to completing the TLS handshake)
     * and unsent TLS records.  This limit acts only on application
     * data written through [Connection.writer].
     *
     * By default the limit is 64KB.  The limit can be set
     * at any time, even if the current buffer use is higher.
     *
     * `null` means no limit applies, and will mean that written
     * data is buffered without bound -- it is up to the application
     * to appropriately schedule its plaintext and TLS writes to bound
     * memory usage.
     *
     * For illustration: `1` means a limit of one byte applies:
     * [Connection.writer] will accept only one byte, encrypt it and
     * add a TLS header.  Once this is sent via [Connection.writeTls],
     * another byte may be sent.
     *
     * # Internal write-direction buffering
     * rustls has two buffers whose size are bounded by this setting:
     *
     * ## Buffering of unsent plaintext data prior to handshake completion
     *
     * Calls to [Connection.writer] before or during the handshake
     * are buffered (up to the limit specified here).  Once the
     * handshake completes this data is encrypted and the resulting
     * TLS records are added to the outgoing buffer.
     *
     * ## Buffering of outgoing TLS records
     *
     * This buffer is used to store TLS records that rustls needs to
     * send to the peer.  It is used in these two circumstances:
     *
     * - by [Connection.processNewPackets] when a handshake or alert
     *   TLS record needs to be sent.
     * - by [Connection.writer] post-handshake: the plaintext is
     *   encrypted and the resulting TLS record is buffered.
     *
     * This buffer is emptied by [Connection.writeTls].
     */

    public fun setBufferLimit(limit: Int?) {
        ensureOpen()
        require(limit == null || limit >= 0)
        sendablePlaintext.setLimit(limit)
        core.commonState.sendableTls.setLimit(limit)
    }

    /**
     * Sends a TLS1.3 `keyUpdate` message to refresh a connection's keys.
     *
     * This call refreshes our encryption keys. Once the peer receives the message,
     * it refreshes _its_ encryption and decryption keys and sends a response.
     * Once we receive that response, we refresh our decryption keys to match.
     * At the end of this process, keys in both directions have been refreshed.
     *
     * Note that this process does not happen synchronously: this call just
     * arranges that the `keyUpdate` message will be included in the next
     * `writeTls` output.
     *
     * This fails with `Error.HandshakeNotComplete` if called before the initial
     * handshake is complete, or if a version prior to TLS1.3 is negotiated.
     *
     * # Usage advice
     * Note that other implementations (including rustls) may enforce limits on
     * the number of `keyUpdate` messages allowed on a given connection to prevent
     * denial of service.  Therefore, this should be called sparingly.
     *
     * rustls implicitly and automatically refreshes traffic keys when needed
     * according to the selected cipher suite's cryptographic constraints.  There
     * is therefore no need to call this manually to avoid cryptographic keys
     * "wearing out".
     *
     * The main reason to call this manually is to roll keys when it is known
     * a connection will be idle for a long period.
     */

    public fun refreshTrafficKeys(): Result<Unit> {
        ensureOpen()
        return core.refreshTrafficKeys()
    }

    /**
     * Returns an object that allows reading plaintext.
     */

    public fun reader(): Reader {
        ensureOpen()
        val common = core.commonState
        return Reader(common.receivedPlaintext, common.hasReceivedCloseNotify, common.hasSeenEof) { ensureOpen() }
    }

    /**
     * Returns an object that allows writing plaintext.
     */

    public fun writer(): Writer {
        ensureOpen()
        return Writer.new(this)
    }

    /**
     * This function uses `io` to complete any outstanding IO for
     * this connection.
     *
     * This is a convenience function which solely uses other parts
     * of the public API.
     *
     * What this means depends on the connection  state:
     *
     * - If the connection [isHandshaking], then IO is performed until
     *   the handshake is complete.
     * - Otherwise, if [wantsWrite] is true, [writeTls] is invoked
     *   until it is all written.
     * - Otherwise, if [wantsRead] is true, [readTls] is invoked
     *   once.
     *
     * The return value is the number of bytes read from and written
     * to `io`, respectively. Once both `read()` and `write()` yield `WouldBlock`,
     * this function will propagate the error.
     *
     * Errors from TLS record handling (i.e., from [processNewPackets])
     * are wrapped in a `TlsIoErrorKind.InvalidData`-kind error.
     *
     * [isHandshaking]: CommonState.isHandshaking
     * [wantsRead]: CommonState.wantsRead
     * [wantsWrite]: CommonState.wantsWrite
     * [writeTls]: ConnectionCommon.writeTls
     * [readTls]: ConnectionCommon.readTls
     * [processNewPackets]: ConnectionCommon.processNewPackets
     */

    public fun completeIo(io: TlsIo): Result<Pair<Int, Int>> {
        ensureOpen()
        var eof = false
        var wrlen = 0
        var rdlen = 0
        while (true) {
            var blockedWrite: Throwable? = null
            var blockedRead: Throwable? = null
            val untilHandshaked = core.commonState.isHandshaking()
            if (!core.commonState.wantsWrite() && !core.commonState.wantsRead()) return Result.success(rdlen to wrlen)
            while (core.commonState.wantsWrite()) {
                val result = writeTls(io)
                val failure = result.exceptionOrNull()
                if (failure != null) {
                    if (failure is TlsIoError && failure.kind == TlsIoErrorKind.WouldBlock) {
                        blockedWrite = failure
                        break
                    }
                    return Result.failure(failure)
                }
                val n = result.getOrThrow()
                if (n == 0) {
                    io.flush().getOrElse { return Result.failure(it) }
                    return Result.success(rdlen to wrlen)
                }
                wrlen += n
            }
            if (wrlen > 0) io.flush().getOrElse { return Result.failure(it) }
            if (!untilHandshaked && wrlen > 0) return Result.success(rdlen to wrlen)
            // A blocked writer with no desire to read cannot make further progress.
            if (blockedWrite != null && !core.commonState.wantsRead()) return if (wrlen == 0) Result.failure(blockedWrite) else Result.success(rdlen to wrlen)
            while (!eof && core.commonState.wantsRead()) {
                val result = readTls(io)
                val failure = result.exceptionOrNull()
                if (failure != null) {
                    if (failure is TlsIoError && failure.kind == TlsIoErrorKind.WouldBlock) {
                        blockedRead = failure
                        break
                    }
                    if (failure is TlsIoError && failure.kind == TlsIoErrorKind.Interrupted) continue
                    return Result.failure(failure)
                }
                val n = result.getOrThrow()
                if (n == 0) eof = true else rdlen += n
                break
            }
            processNewPackets().exceptionOrNull()?.let { failure ->
                // Try a last-gasp alert write without replacing the primary protocol error.
                writeTls(io)
                io.flush()
                return Result.failure(TlsIoError(TlsIoErrorKind.InvalidData, failure.message ?: failure.toString(), failure))
            }
            if (blockedRead != null && !core.commonState.wantsWrite()) return if (rdlen == 0) Result.failure(blockedRead) else Result.success(rdlen to wrlen)
            // A completed handshake can have queued a final flight that still needs writing.
            if (untilHandshaked && !core.commonState.isHandshaking() && core.commonState.wantsWrite()) continue
            when {
                untilHandshaked && !core.commonState.isHandshaking() -> return Result.success(rdlen to wrlen)
                blockedWrite != null && blockedRead != null && rdlen == 0 && wrlen == 0 -> return Result.failure(blockedWrite)
                !untilHandshaked -> return Result.success(rdlen to wrlen)
                eof && untilHandshaked && core.commonState.isHandshaking() -> return Result.failure(TlsIoError(TlsIoErrorKind.UnexpectedEof, "unexpected end of stream"))
            }
        }
    }

    /**
     * Extract the first handshake message.
     *
     * This is a shortcut to the `processNewPackets()` -> `processMsg()` ->
     * `processHandshakeMessages()` path, specialized for the first handshake message.
     */

    internal fun firstHandshakeMessage(): Result<Message?> {
        ensureOpen()
        val progress = core.hsDeframer.progress()
        val plain = core.deframe(null, deframerBuffer.filledMut(), progress).getOrElse { return Result.failure(it) } ?: return Result.success(null)
        val message = Message.tryFrom(plain).getOrElse { return Result.failure(core.commonState.sendFatalAlert(AlertDescription.DecodeError, coreError(it))) }
        val owned = message.intoOwned()
        deframerBuffer.discard(progress.takeDiscard())
        return Result.success(owned)
    }

    internal fun replaceState(new: State<Data>) {
        ensureOpen()
        core.replaceState(new)
    }

    /**
     * Read TLS content from `rd` into the internal buffer.
     *
     * Due to the internal buffering, `rd` can supply TLS messages in arbitrary-sized chunks (like
     * a socket or pipe might).
     *
     * You should call [processNewPackets] each time a call to this function succeeds in order
     * to empty the incoming TLS data buffer.
     *
     * This function returns `Result.success(0)` when the underlying `rd` does so. This typically happens when
     * a socket is cleanly closed, or a file is at EOF. Errors may result from the IO done through
     * `rd`; additionally, errors of `TlsIoErrorKind.Other` are emitted to signal backpressure:
     *
     * * In order to empty the incoming TLS data buffer, you should call [processNewPackets]
     *   each time a call to this function succeeds.
     * * In order to empty the incoming plaintext data buffer, you should empty it through
     *   the [reader] after the call to [processNewPackets].
     *
     * This function also returns `Result.success(0)` once a `closeNotify` alert has been successfully
     * received.  No additional data is ever read in this state.
     *
     * [processNewPackets]: ConnectionCommon.processNewPackets
     * [reader]: ConnectionCommon.reader
     */

    public fun readTls(rd: TlsReader): Result<Int> {
        ensureOpen()
        val common = core.commonState
        if (common.receivedPlaintext.isFull()) return Result.failure(TlsIoError(TlsIoErrorKind.Other, "received plaintext buffer full"))
        if (common.hasReceivedCloseNotify) return Result.success(0)
        val res = deframerBuffer.read(BufferReader { rd.read(it) }, core.hsDeframer.isActive())
        val failure = res.exceptionOrNull()
        if (failure is InvalidBufferedData) return Result.failure(TlsIoError(TlsIoErrorKind.InvalidData, checkNotNull(failure.message), failure))
        if (res.getOrNull() == 0) common.hasSeenEof = true
        return res
    }

    /**
     * Writes TLS messages to `wr`.
     *
     * On success, this function returns `Result.success(n)` where `n` is a number of bytes written to `wr`
     * (after encoding and encryption).
     *
     * After this function returns, the connection buffer may not yet be fully flushed. The
     * [CommonState.wantsWrite] function can be used to check if the output buffer is empty.
     */

    public fun writeTls(wr: TlsWriter): Result<Int> {
        ensureOpen()
        val result = core.commonState.sendableTls.writeTo { wr.writeVectored(it) }
        val failure = result.exceptionOrNull()
        return if (failure is InvalidVectoredWrite) Result.failure(TlsIoError(TlsIoErrorKind.Other, checkNotNull(failure.message), failure)) else result
    }

    public fun deref(): CommonState = commonState()

    public fun derefMut(): CommonState = commonState()

    public companion object {
        internal fun <Data> from(core: ConnectionCore<Data>): ConnectionCommon<Data> = ConnectionCommon(core)
    }

    override fun write(buf: List<UByte>): Result<Int> {
        ensureOpen()
        val len = core.commonState.bufferPlaintext(OutboundChunks.from(buf), sendablePlaintext)
        core.maybeRefreshTrafficKeys()
        return Result.success(len)
    }
    override fun writeVectored(bufs: List<ByteSlice>): Result<Int> {
        ensureOpen()
        if (bufs.isEmpty()) return Result.success(0)
        val payload = if (bufs.size == 1) OutboundChunks.from(bufs[0]) else OutboundChunks.new(bufs)
        val len = core.commonState.bufferPlaintext(payload, sendablePlaintext)
        core.maybeRefreshTrafficKeys()
        return Result.success(len)
    }
    override fun flush(): Result<Unit> {
        ensureOpen()
        return Result.success(Unit)
    }
    internal fun context(): Context<Data> {
        ensureOpen()
        return Context(core.commonState, core.data, sendablePlaintext)
    }
}

/** A byte-oriented TLS transport reader; a successful zero-byte read indicates EOF. */
public interface TlsReader {
    public fun read(destination: MutableByteSlice): Result<Int>
}

/** A TLS transport writer. Successful writes report the exact consumed prefix. */
public interface TlsWriter {
    public fun writeVectored(buffers: List<ByteSlice>): Result<Int>
    public fun flush(): Result<Unit>
}

/** A duplex transport used by [ConnectionCommon.completeIo]. */
public interface TlsIo :
    TlsReader,
    TlsWriter

/** Transport error kinds needed by the connection I/O loop. */
public enum class TlsIoErrorKind { WouldBlock, Interrupted, UnexpectedEof, InvalidData, Other, BrokenPipe, InvalidInput }

/** A transport error, retaining the underlying protocol error when applicable. */
public class TlsIoError(
    public val kind: TlsIoErrorKind,
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause)

/**
 * Interface shared by unbuffered client and server connections.
 */
public class UnbufferedConnectionCommon<Data> internal constructor(
    core: ConnectionCore<Data>,
) : AutoCloseable {
    private var ownedCore: ConnectionCore<Data>? = core
    private var activeLease: UnbufferedLease? = null
    internal var wantsWrite: Boolean = false
    internal var emittedPeerClosedState: Boolean = false
    internal val core: ConnectionCore<Data> get() = checkNotNull(ownedCore) { "unbuffered connection has been closed or consumed" }
    private fun ensureIdle() {
        checkNotNull(ownedCore) { "unbuffered connection has been closed or consumed" }
        check(activeLease == null) { "close the previous UnbufferedStatus before using the connection again" }
    }
    public val commonState: CommonState get() {
        ensureIdle()
        return core.commonState
    }

    /** Processes records until a new status is reached. Close that status before calling again. */
    public fun processTlsRecords(incomingTls: ByteArray): UnbufferedStatus<Data> = processTlsRecordsCommon(incomingTls)

    /**
     * Extract secrets, so they can be used when configuring kTLS, for example.
     * Should be used with care as it exposes secret key material.
     *
     * This consumes the Kotlin connection on success and failure.
     */
    public fun dangerousExtractSecrets(): Result<ExtractedSecrets> {
        ensureIdle()
        return try {
            core.dangerousExtractSecrets()
        } finally {
            close()
        }
    }
    internal fun beginRecordProcessing(): UnbufferedLease {
        ensureIdle()
        return UnbufferedLease(this).also { activeLease = it }
    }
    internal fun ownsLease(lease: UnbufferedLease): Boolean = ownedCore != null && activeLease === lease
    internal fun releaseLease(lease: UnbufferedLease) {
        if (activeLease === lease) activeLease = null
    }
    public override fun close() {
        val current = ownedCore ?: return
        ownedCore = null
        activeLease?.close()
        activeLease = null
        current.close()
    }
}
