// port-lint: source conn/unbuffered.rs
package io.github.kotlinmania.rustls.conn.unbuffered

import io.github.kotlinmania.rustls.client.clientconn.ClientConnectionData
import io.github.kotlinmania.rustls.client.clientconn.MayEncryptEarlyData
import io.github.kotlinmania.rustls.conn.UnbufferedConnectionCommon
import io.github.kotlinmania.rustls.msgs.codec.ByteSlice
import io.github.kotlinmania.rustls.msgs.codec.MutableByteSlice
import io.github.kotlinmania.rustls.msgs.deframer.buffers.DeframerSliceBuffer
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundChunks
import io.github.kotlinmania.rustls.server.serverconn.ServerConnectionData

/**
 * Errors that may arise when encoding a handshake record
 */
public sealed class EncodeError(
    message: String,
) : Exception(message) {
    /** Provided buffer was too small. */
    public class InsufficientSize(
        public val value: InsufficientSizeError,
    ) : EncodeError("cannot encode due to insufficient size, ${value.requiredSize} bytes are required")

    /** The handshake record has already been encoded; do not call encode again. */
    public data object AlreadyEncoded : EncodeError("cannot encode, data has already been encoded")
    public final override fun toString(): String = checkNotNull(message)
    public companion object {
        public fun from(value: InsufficientSizeError): EncodeError = InsufficientSize(value)
    }
}

/**
 * Errors that may arise when encrypting application data
 */
public sealed class EncryptError(
    message: String,
) : Exception(message) {
    /** Provided buffer was too small. */
    public class InsufficientSize(
        public val value: InsufficientSizeError,
    ) : EncryptError("cannot encrypt due to insufficient size, ${value.requiredSize} bytes are required")

    /** Encrypter has been exhausted. */
    public data object EncryptExhausted : EncryptError("encrypter has been exhausted")
    public final override fun toString(): String = checkNotNull(message)
    public companion object {
        public fun from(value: InsufficientSizeError): EncryptError = InsufficientSize(value)
    }
}

/**
 * Provided buffer was too small
 */
public class InsufficientSizeError(
    requiredSize: Int,
) {
    /** Buffer must be at least this size. */
    public var requiredSize: Int = requiredSize
        set(value) {
            require(value >= 0)
            field = value
        }
    init {
        require(requiredSize >= 0)
    }
    public fun clone(): InsufficientSizeError = InsufficientSizeError(requiredSize)
    public fun copy(requiredSize: Int = this.requiredSize): InsufficientSizeError = InsufficientSizeError(requiredSize)
    public override fun toString(): String = "InsufficientSizeError { requiredSize: $requiredSize }"
}

// Kotlin runtime counterpart of the source's exclusive mutable connection borrow.
internal class UnbufferedLease(
    private val owner: UnbufferedConnectionCommon<*>,
) : AutoCloseable {
    private var released = false
    internal fun ensureActive() {
        check(!released && owner.ownsLease(this)) { "unbuffered status has expired" }
    }
    override fun close() {
        if (!released) {
            released = true
            owner.releaseLease(this)
        }
    }
}

internal fun <Data> UnbufferedConnectionCommon<Data>.processTlsRecordsCommon(incomingTls: ByteArray): UnbufferedStatus<Data> {
    val lease = beginRecordProcessing()
    try {
        val buffer = DeframerSliceBuffer.new(MutableByteSlice.from(incomingTls))
        val progress = core.hsDeframer.progress()
        while (true) {
            val server = core.data as? ServerConnectionData
            if (server?.earlyData?.peek() != null) {
                return UnbufferedStatus(buffer.pendingDiscard(), Result.success(ConnectionState.ReadEarlyData(ReadEarlyData(this, lease, incomingTls))), lease)
            }
            if (!core.commonState.receivedPlaintext.isEmpty()) {
                return UnbufferedStatus(buffer.pendingDiscard(), Result.success(ConnectionState.ReadTraffic(ReadTraffic(this, lease, incomingTls))), lease)
            }
            core.commonState.sendableTls.pop()?.let { chunk ->
                return UnbufferedStatus(buffer.pendingDiscard(), Result.success(ConnectionState.EncodeTlsData(EncodeTlsData(this, lease, chunk))), lease)
            }
            val message =
                if (core.commonState.hasReceivedCloseNotify) {
                    null
                } else {
                    core.deframe(null, buffer.filledMut(), progress).getOrElse { failure ->
                        buffer.queueDiscard(progress.takeDiscard())
                        return UnbufferedStatus(buffer.pendingDiscard(), Result.failure(failure), lease)
                    }
                }
            if (message != null) {
                core.processUnbufferedMessage(message).getOrElse { failure ->
                    buffer.queueDiscard(progress.takeDiscard())
                    return UnbufferedStatus(buffer.pendingDiscard(), Result.failure(failure), lease)
                }
                buffer.queueDiscard(progress.takeDiscard())
                continue
            }
            val state: ConnectionState<Data> =
                when {
                    wantsWrite -> ConnectionState.TransmitTlsData(TransmitTlsData(this, lease))
                    core.commonState.hasReceivedCloseNotify && !emittedPeerClosedState -> {
                        emittedPeerClosedState = true
                        ConnectionState.PeerClosed
                    }
                    core.commonState.hasReceivedCloseNotify && core.commonState.hasSentCloseNotify -> ConnectionState.Closed
                    core.commonState.maySendApplicationData -> ConnectionState.WriteTraffic(WriteTraffic(this, lease))
                    else -> ConnectionState.BlockedHandshake
                }
            return UnbufferedStatus(buffer.pendingDiscard(), Result.success(state), lease)
        }
    } catch (failure: Throwable) {
        lease.close()
        throw failure
    }
}

/**
 * The state of the [UnbufferedConnectionCommon] object
 */
public sealed class ConnectionState<out Data> {
    /**
     * One, or more, application data records are available
     *
     * See [ReadTraffic] for more details on how to use the enclosed object to access
     * the received data.
     */
    public class ReadTraffic<Data>(
        public val value: io.github.kotlinmania.rustls.conn.unbuffered.ReadTraffic<Data>,
    ) : ConnectionState<Data>()

    /**
     * Connection has been cleanly closed by the peer.
     *
     * This state is encountered at most once by each connection -- it is
     * "edge" triggered, rather than "level" triggered.
     *
     * It delimits the data received from the peer, meaning you can be sure you
     * have received all the data the peer sent.
     *
     * No further application data will be received from the peer, so no further
     * `ReadTraffic` states will be produced.
     *
     * However, it is possible to _send_ further application data via `WriteTraffic`
     * states, or close the connection cleanly by calling
     * [WriteTraffic.queueCloseNotify].
     */
    public data object PeerClosed : ConnectionState<Nothing>()

    /**
     * Connection has been cleanly closed by both us and the peer.
     *
     * This is a terminal state.  No other states will be produced for this
     * connection.
     */
    public data object Closed : ConnectionState<Nothing>()

    /**
     * One, or more, early (RTT-0) data records are available
     */
    public class ReadEarlyData<Data>(
        public val value: io.github.kotlinmania.rustls.conn.unbuffered.ReadEarlyData<Data>,
    ) : ConnectionState<Data>()

    /**
     * A Handshake record is ready for encoding
     *
     * Call [EncodeTlsData.encode] on the enclosed object, providing an `outgoingTls`
     * buffer to store the encoding
     */
    public class EncodeTlsData<Data>(
        public val value: io.github.kotlinmania.rustls.conn.unbuffered.EncodeTlsData<Data>,
    ) : ConnectionState<Data>()

    /**
     * Previously encoded handshake records need to be transmitted
     *
     * Transmit the contents of the `outgoingTls` buffer that was passed to previous
     * [EncodeTlsData.encode] calls to the peer.
     *
     * After transmitting the contents, call [TransmitTlsData.done] on the enclosed object.
     * The transmitted contents MUST not be sent to the peer more than once so they SHOULD be
     * discarded at this point.
     *
     * At some stages of the handshake process, it's possible to send application-data alongside
     * handshake records. Call [TransmitTlsData.mayEncryptAppData] on the enclosed
     * object to probe if that's allowed.
     */
    public class TransmitTlsData<Data>(
        public val value: io.github.kotlinmania.rustls.conn.unbuffered.TransmitTlsData<Data>,
    ) : ConnectionState<Data>()

    /**
     * More TLS data is needed to continue with the handshake
     *
     * Request more data from the peer and append the contents to the `incomingTls` buffer that
     * was passed to [UnbufferedConnectionCommon.processTlsRecords].
     */
    public data object BlockedHandshake : ConnectionState<Nothing>()

    /**
     * The handshake process has been completed.
     *
     * [WriteTraffic.encrypt] can be called on the enclosed object to encrypt application
     * data into an `outgoingTls` buffer. Similarly, [WriteTraffic.queueCloseNotify] can
     * be used to encrypt a closeNotify alert message into a buffer to signal the peer that the
     * connection is being closed. Data written into `outgoingBuffer` by either method MAY be
     * transmitted to the peer during this state.
     *
     * Once this state has been reached, data MAY be requested from the peer and appended to an
     * `incomingTls` buffer that will be passed to a future
     * [UnbufferedConnectionCommon.processTlsRecords] invocation. When enough data has been
     * appended to `incomingTls`, [UnbufferedConnectionCommon.processTlsRecords] will yield
     * the [ConnectionState.ReadTraffic] state.
     */
    public class WriteTraffic<Data>(
        public val value: io.github.kotlinmania.rustls.conn.unbuffered.WriteTraffic<Data>,
    ) : ConnectionState<Data>()

    public fun fmt(f: StringBuilder) {
        f.append(
            when (this) {
                is ReadTraffic -> "ReadTraffic"
                PeerClosed -> "PeerClosed"
                Closed -> "Closed"
                is ReadEarlyData -> "ReadEarlyData"
                is EncodeTlsData -> "EncodeTlsData"
                is TransmitTlsData -> "TransmitTlsData"
                BlockedHandshake -> "BlockedHandshake"
                is WriteTraffic -> "WriteTraffic"
            },
        )
    }
    public final override fun toString(): String = StringBuilder().also { fmt(it) }.toString()
}

/**
 * The current status of the [UnbufferedConnectionCommon].
 */
public class UnbufferedStatus<Data> internal constructor(
    /**
     * Number of bytes to discard
     *
     * After the `state` field of this object has been handled, `discard` bytes must be
     * removed from the *front* of the `incomingTls` buffer that was passed to
     * the [UnbufferedConnectionCommon.processTlsRecords] call that returned this object.
     *
     * This discard operation MUST happen *before*
     * [UnbufferedConnectionCommon.processTlsRecords] is called again.
     */
    public val discard: Int,
    /**
     * The current state of the handshake process
     *
     * This value MUST be handled prior to calling
     * [UnbufferedConnectionCommon.processTlsRecords] again. See the documentation on the
     * variants of [ConnectionState] for more details.
     */
    public val state: Result<ConnectionState<Data>>,
    private val lease: UnbufferedLease,
) : AutoCloseable {
    /** Releases the source's mutable connection borrow. Adapter handles expire with this status. */
    public override fun close() {
        lease.close()
    }
    public override fun toString(): String = "UnbufferedStatus { discard: $discard, state: $state }"
}

/**
 * A decrypted application-data record
 */
public class AppDataRecord(
    /**
     * Number of additional bytes to discard
     *
     * This number MUST be added to the value of [UnbufferedStatus.discard] *prior* to the
     * discard operation. See [UnbufferedStatus.discard] for more details
     */
    public val discard: Int,
    /**
     * The payload of the app-data record
     */
    public val payload: ByteSlice,
) {
    init {
        require(discard >= 0)
    }
}

/**
 * Application data is available
 */
public class ReadTraffic<Data> internal constructor(
    private val conn: UnbufferedConnectionCommon<Data>,
    private val lease: UnbufferedLease,
    // Retains the caller buffer for the source's forward-compatible in-place-decryption lifetime.
    private val incomingTls: ByteArray,
) {
    // Owner of the latest chunk obtained in nextRecord, as borrowed by AppDataRecord.
    private var chunk: ByteArray? = null

    // Note deprecate in favor of `Iterator` implementation, which requires in-place decryption

    /**
     * Decrypts and returns the next available app-data record
     */

    public fun nextRecord(): Result<AppDataRecord>? {
        lease.ensureActive()
        chunk =
            conn.core.commonState.receivedPlaintext
                .pop()
        return chunk?.let { Result.success(AppDataRecord(0, ByteSlice.from(it))) }
    }

    /**
     * Returns the payload size of the next app-data record *without* decrypting it
     *
     * Returns `None` if there are no more app-data records
     */

    public fun peekLen(): Int? {
        lease.ensureActive()
        return conn.core.commonState.receivedPlaintext
            .peek()
            ?.size
            ?.takeIf { it != 0 }
    }
}

/**
 * Early application-data is available.
 */
public class ReadEarlyData<Data> internal constructor(
    private val conn: UnbufferedConnectionCommon<Data>,
    private val lease: UnbufferedLease,
    // Retains the caller buffer for the source's forward-compatible in-place-decryption lifetime.
    private val incomingTls: ByteArray,
) {
    // Owner of the latest chunk obtained in nextRecord, as borrowed by AppDataRecord.
    private var chunk: ByteArray? = null

    // Note deprecate in favor of `Iterator` implementation, which requires in-place decryption

    /**
     * decrypts and returns the next available app-data record
     */

    public fun nextRecord(): Result<AppDataRecord>? {
        lease.ensureActive()
        chunk = (conn.core.data as ServerConnectionData).earlyData.pop()
        return chunk?.let { Result.success(AppDataRecord(0, ByteSlice.from(it))) }
    }

    /**
     * returns the payload size of the next app-data record *without* decrypting it
     *
     * returns `None` if there are no more app-data records
     */

    public fun peekLen(): Int? {
        lease.ensureActive()
        return (conn.core.data as ServerConnectionData)
            .earlyData
            .peek()
            ?.size
            ?.takeIf { it != 0 }
    }
}

/**
 * Allows encrypting app-data
 */
public class WriteTraffic<Data> internal constructor(
    private val conn: UnbufferedConnectionCommon<Data>,
    private val lease: UnbufferedLease,
    private val parentAlive: () -> Boolean = { true },
) {
    private var consumed = false
    private fun ensureActive() {
        lease.ensureActive()
        check(!consumed && parentAlive()) { "write-traffic adapter has been consumed" }
    }

    /**
     * Encrypts `applicationData` into the `outgoingTls` buffer
     *
     * Returns the number of bytes that were written into `outgoingTls`, or an error if
     * the provided buffer is too small. In the error case, `outgoingTls` is not modified
     */

    public fun encrypt(applicationData: ByteArray, outgoingTls: ByteArray): Result<Int> {
        ensureActive()
        conn.core.maybeRefreshTrafficKeys()
        return conn.core.commonState.writePlaintext(OutboundChunks.Single(ByteSlice.from(applicationData)), MutableByteSlice.from(outgoingTls))
    }

    /**
     * Encrypts a closeNotify warning alert in `outgoingTls`
     *
     * Returns the number of bytes that were written into `outgoingTls`, or an error if
     * the provided buffer is too small. In the error case, `outgoingTls` is not modified
     */

    public fun queueCloseNotify(outgoingTls: ByteArray): Result<Int> {
        ensureActive()
        return conn.core.commonState.eagerSendCloseNotify(MutableByteSlice.from(outgoingTls))
    }

    /**
     * Arranges for a TLS1.3 `keyUpdate` to be sent.
     *
     * This consumes the `WriteTraffic` state:  to actually send the message,
     * call [UnbufferedConnectionCommon.processTlsRecords] again which will
     * return a `ConnectionState.EncodeTlsData` that emits the `keyUpdate`
     * message.
     *
     * See [ConnectionCommon.refreshTrafficKeys] for full documentation,
     * including why you might call this and in what circumstances it will fail.
     */

    public fun refreshTrafficKeys(): Result<Unit> {
        ensureActive()
        consumed = true
        return conn.core.refreshTrafficKeys()
    }
}

/**
 * A handshake record must be encoded
 */
public class EncodeTlsData<Data> internal constructor(
    private val conn: UnbufferedConnectionCommon<Data>,
    private val lease: UnbufferedLease,
    private var chunk: ByteArray?,
) {
    /**
     * Encodes a handshake record into the `outgoingTls` buffer
     *
     * Returns the number of bytes that were written into `outgoingTls`, or an error if
     * the provided buffer is too small. In the error case, `outgoingTls` is not modified
     */

    public fun encode(outgoingTls: ByteArray): Result<Int> {
        lease.ensureActive()
        val pending = chunk ?: return Result.failure(EncodeError.AlreadyEncoded)
        chunk = null
        val requiredSize = pending.size
        return if (requiredSize > outgoingTls.size) {
            chunk = pending
            Result.failure(EncodeError.InsufficientSize(InsufficientSizeError(requiredSize)))
        } else {
            pending.copyInto(outgoingTls)
            conn.wantsWrite = true
            Result.success(requiredSize)
        }
    }
}

/**
 * Previously encoded TLS data must be transmitted
 */
public class TransmitTlsData<Data> internal constructor(
    private val conn: UnbufferedConnectionCommon<Data>,
    private val lease: UnbufferedLease,
) {
    private var consumed = false
    private fun ensureActive() {
        lease.ensureActive()
        check(!consumed) { "transmit adapter has been consumed" }
    }

    /**
     * Signals that the previously encoded TLS data has been transmitted
     */

    public fun done() {
        ensureActive()
        consumed = true
        conn.wantsWrite = false
    }

    /**
     * Returns an adapter that allows encrypting application data
     *
     * If allowed at this stage of the handshake process
     */

    public fun mayEncryptAppData(): WriteTraffic<Data>? {
        ensureActive()
        return if (conn.core.commonState.maySendApplicationData) WriteTraffic(conn, lease) { !consumed } else null
    }

    /**
     * returns an adapter that allows encrypting early (RTT-0) data before transmitting the
     * already encoded TLS data
     *
     * IF allowed by the protocol
     */
    public fun mayEncryptEarlyData(): MayEncryptEarlyData? {
        ensureActive()
        val client = conn.core.data as? ClientConnectionData ?: return null
        return if (client.earlyData.isEnabled()) MayEncryptEarlyData(conn, client, lease) { !consumed } else null
    }
}
