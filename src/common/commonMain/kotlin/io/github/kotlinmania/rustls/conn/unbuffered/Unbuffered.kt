// port-lint: source conn/unbuffered.rs
package io.github.kotlinmania.rustls.conn.unbuffered

import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.fmt.DebugTuple
import io.github.kotlinmania.rustlang.core.mem.replace
import io.github.kotlinmania.rustlang.core.num.nonzero.NonZeroUsize
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustls.client.clientconn.ClientConnectionData
import io.github.kotlinmania.rustls.conn.UnbufferedConnectionCommon
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.msgs.deframer.buffers.DeframerSliceBuffer
import io.github.kotlinmania.rustls.server.serverconn.ServerConnectionData
import io.github.kotlinmania.rustlang.core.error.Error as StdError

// Unbuffered connection API

/**
 * Processes the TLS records in `incomingTls` buffer until a new [UnbufferedStatus] is
 * reached.
 */
public fun UnbufferedConnectionCommon<ClientConnectionData>.processTlsRecords(incomingTls: MutableList<UByte>): UnbufferedStatus<ClientConnectionData> = this.processTlsRecordsCommon(incomingTls, { false }, { error("unreachable") })

public fun <Data> UnbufferedConnectionCommon<Data>.processTlsRecordsCommon(incomingTls: MutableList<UByte>, earlyDataAvailable: (UnbufferedConnectionCommon<Data>) -> Boolean, earlyDataState: (UnbufferedConnectionCommon<Data>, MutableList<UByte>) -> ConnectionState<Data>): UnbufferedStatus<Data> {
    val buffer = DeframerSliceBuffer.new(incomingTls)
    val bufferProgress = this.core.hsDeframer.progress()
    val (discard, state2) =
        while (true) {
            if (earlyDataAvailable(this)) {
                break
            }
            if (!this.core.commonState.receivedPlaintext.isEmpty()) {
                break
            }
            when (val matchVal = this.core.commonState.sendableTls.pop()) {
                null -> {}
                else -> {
                    break
                }
            }
            val deframerOutput =
                if (this.core.commonState.hasReceivedCloseNotify) {
                    null
                } else {
                    run {
                        val matchVal1 = this.core.deframe(null, buffer.filledMut(), bufferProgress)
                        when (matchVal1) { is Result.Ok<*, *> -> {
                            val r = matchVal1.okValue()
                            r
                        }; is Result.Err<*, *> -> {
                            val err = matchVal1.errValue()
                            buffer.queueDiscard(bufferProgress.takeDiscard())
                            return UnbufferedStatus(discard = buffer.pendingDiscard(), state = Result.Err<ConnectionState<Data>, Error>(err))
                        } }
                    }
                }
            if (deframerOutput != null) {
                val msg = deframerOutput
                var state1 =
                    run {
                        val matchVal2 = replace(this.core.state, Result.Err(Error.HandshakeNotComplete))
                        when (matchVal2) { is Result.Ok<*, *> -> {
                            val state = matchVal2.okValue()
                            state
                        }; is Result.Err<*, *> -> {
                            val e = matchVal2.errValue()
                            buffer.queueDiscard(bufferProgress.takeDiscard())
                            this.core.state = Result.Err(e.clone())
                            return UnbufferedStatus(discard = buffer.pendingDiscard(), state = Result.Err<ConnectionState<Data>, Error>(e))
                        } }
                    }
                run {
                    val matchVal3 = this.core.processMsg(msg, state1, null)
                    when (matchVal3) { is Result.Ok<*, *> -> {
                        val new = matchVal3.okValue()
                        state1 = new
                    }; is Result.Err<*, *> -> {
                        val e1 = matchVal3.errValue()
                        buffer.queueDiscard(bufferProgress.takeDiscard())
                        this.core.state = Result.Err(e1.clone())
                        return UnbufferedStatus(discard = buffer.pendingDiscard(), state = Result.Err<ConnectionState<Data>, Error>(e1))
                    } }
                }
                buffer.queueDiscard(bufferProgress.takeDiscard())
                this.core.state = Result.Ok(state1)
            } else if (this.wantsWrite) {
                break
            } else if (this.core.commonState.hasReceivedCloseNotify && !this.emittedPeerClosedState) {
                this.emittedPeerClosedState = true
                break
            } else if (this.core.commonState.hasReceivedCloseNotify && this.core.commonState.hasSentCloseNotify) {
                break
            } else if (this.core.commonState.maySendApplicationData) {
                break
            } else {
                break
            }
        }
    return UnbufferedStatus(discard = discard, state = Result.Ok<ConnectionState<Data>, Error>(state2))
}

/**
 * The current status of the `UnbufferedConnection *`
 */
public open class UnbufferedStatus<Data> internal constructor(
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
    public var discard: Int,
    stateCtorArg: Result<ConnectionState<Data>, Error>,
) {
    /**
     * The current state of the handshake process
     *
     * This value MUST be handled prior to calling
     * [UnbufferedConnectionCommon.processTlsRecords] again. See the documentation on the
     * variants of [ConnectionState] for more details.
     */
    public var state: Result<ConnectionState<Data>, Error> = stateCtorArg
        internal set

    public companion object {
        public operator fun <Data> invoke(
            discard: Int,
            state: Result<ConnectionState<Data>, Error>,
        ): UnbufferedStatus<Data> = UnbufferedStatus<Data>(
            discard = discard,
            stateCtorArg = state,
        )
    }
}

// for forwards compatibility; to support caller-side certificate verification

/**
 * The state of the [UnbufferedConnectionCommon] object
 */
public sealed class ConnectionState<Data> {
    /**
     * One, or more, application data records are available
     *
     * See [ReadTraffic] for more details on how to use the enclosed object to access
     * the received data.
     */
    public data class ReadTraffic<Data>(public var value: io.github.kotlinmania.rustls.conn.unbuffered.ReadTraffic<Data>) : ConnectionState<Data>()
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
    public class PeerClosed<Data>() : ConnectionState<Data>()
    /**
     * Connection has been cleanly closed by both us and the peer.
     *
     * This is a terminal state.  No other states will be produced for this
     * connection.
     */
    public class Closed<Data>() : ConnectionState<Data>()
    /**
     * One, or more, early (RTT-0) data records are available
     */
    public data class ReadEarlyData<Data>(public var value: io.github.kotlinmania.rustls.conn.unbuffered.ReadEarlyData<Data>) : ConnectionState<Data>()
    /**
     * A Handshake record is ready for encoding
     *
     * Call [EncodeTlsData.encode] on the enclosed object, providing an `outgoingTls`
     * buffer to store the encoding
     */
    public data class EncodeTlsData<Data>(public var value: io.github.kotlinmania.rustls.conn.unbuffered.EncodeTlsData<Data>) : ConnectionState<Data>()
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
    public data class TransmitTlsData<Data>(public var value: io.github.kotlinmania.rustls.conn.unbuffered.TransmitTlsData<Data>) : ConnectionState<Data>()
    /**
     * More TLS data is needed to continue with the handshake
     *
     * Request more data from the peer and append the contents to the `incomingTls` buffer that
     * was passed to [UnbufferedConnectionCommon.processTlsRecords].
     */
    public class BlockedHandshake<Data>() : ConnectionState<Data>()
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
    public data class WriteTraffic<Data>(public var value: io.github.kotlinmania.rustls.conn.unbuffered.WriteTraffic<Data>) : ConnectionState<Data>()

    public open fun fmt(f: StringBuilder) {
        when (this) {
            is ReadTraffic<*> -> DebugTuple(f, "ReadTraffic").finish()
            is PeerClosed<*> -> f.append("PeerClosed")
            is Closed<*> -> f.append("Closed")
            is ReadEarlyData<*> -> DebugTuple(f, "ReadEarlyData").finish()
            is EncodeTlsData<*> -> DebugTuple(f, "EncodeTlsData").finish()
            is TransmitTlsData<*> -> DebugTuple(f, "TransmitTlsData").finish()
            is BlockedHandshake<*> -> DebugTuple(f, "BlockedHandshake").finish()
            is WriteTraffic<*> -> DebugTuple(f, "WriteTraffic").finish()
        }
    }

    public companion object {
        public fun <Data> from(v: io.github.kotlinmania.rustls.conn.unbuffered.ReadTraffic<Data>): ConnectionState<Data> = ConnectionState.ReadTraffic(v)

        public fun <Data> from(v: io.github.kotlinmania.rustls.conn.unbuffered.ReadEarlyData<Data>): ConnectionState<Data> = ConnectionState.ReadEarlyData(v)

        public fun <Data> from(v: io.github.kotlinmania.rustls.conn.unbuffered.EncodeTlsData<Data>): ConnectionState<Data> = ConnectionState.EncodeTlsData(v)

        public fun <Data> from(v: io.github.kotlinmania.rustls.conn.unbuffered.TransmitTlsData<Data>): ConnectionState<Data> = ConnectionState.TransmitTlsData(v)
    }
}

/**
 * Application data is available
 */
public open class ReadTraffic<Data>(
    public var conn: UnbufferedConnectionCommon<Data>,
    // for forwards compatibility; to support in-place decryption in the future
    public var incomingTls: MutableList<UByte>,
    // owner of the latest chunk obtained in `nextRecord`, as borrowed by
    // `AppDataRecord`
    public var chunk: List<UByte>?,
) {
    // Note deprecate in favor of `Iterator` implementation, which requires in-place decryption

    /**
     * Decrypts and returns the next available app-data record
     */
    public open fun nextRecord(): Result<AppDataRecord, Error>? {
        this.chunk = this.conn.core.commonState.receivedPlaintext.pop()
        return this.chunk?.let({ chunk ->
            Result.Ok(AppDataRecord(discard = 0, payload = chunk))
        })
    }

    /**
     * Returns the payload size of the next app-data record *without* decrypting it
     *
     * Returns `None` if there are no more app-data records
     */
    public open fun peekLen(): NonZeroUsize? = this.conn.core.commonState.receivedPlaintext.peek().andThen({ ch -> NonZeroUsize.new(ch.len()) })

    public companion object {
        public fun <Data> new(conn: UnbufferedConnectionCommon<Data>, incomingTls: MutableList<UByte>): ReadTraffic<Data> = ReadTraffic(conn = conn, incomingTls = incomingTls, chunk = null)
    }
}

/**
 * Early application-data is available.
 */
public open class ReadEarlyData<Data>(
    public var conn: UnbufferedConnectionCommon<Data>,
    // for forwards compatibility; to support in-place decryption in the future
    public var incomingTls: MutableList<UByte>,
    // owner of the latest chunk obtained in `nextRecord`, as borrowed by
    // `AppDataRecord`
    public var chunk: List<UByte>?,
) {
    public companion object
}

public fun ReadEarlyData.Companion.new(conn: UnbufferedConnectionCommon<ServerConnectionData>, incomingTls: MutableList<UByte>): ReadEarlyData<ServerConnectionData> = ReadEarlyData(conn = conn, incomingTls = incomingTls, chunk = null)

// Note deprecate in favor of `Iterator` implementation, which requires in-place decryption

/**
 * decrypts and returns the next available app-data record
 */
public fun ReadEarlyData<ServerConnectionData>.nextRecord(): Result<AppDataRecord, Error>? {
    this.chunk = this.conn.popEarlyData()
    return this.chunk?.let({ chunk ->
        Result.Ok(AppDataRecord(discard = 0, payload = chunk))
    })
}

/**
 * returns the payload size of the next app-data record *without* decrypting it
 *
 * returns `None` if there are no more app-data records
 */
public fun ReadEarlyData<ServerConnectionData>.peekLen(): NonZeroUsize? = this.conn.peekEarlyData().andThen({ ch -> NonZeroUsize.new(ch.len()) })

/**
 * A decrypted application-data record
 */
public open class AppDataRecord(
    /**
     * Number of additional bytes to discard
     *
     * This number MUST be added to the value of [UnbufferedStatus.discard] *prior* to the
     * discard operation. See [UnbufferedStatus.discard] for more details
     */
    public var discard: Int,
    /**
     * The payload of the app-data record
     */
    public var payload: List<UByte>,
) {
    public companion object
}

/**
 * Allows encrypting app-data
 */
public open class WriteTraffic<Data>(
    public var conn: UnbufferedConnectionCommon<Data>,
) {
    /**
     * Encrypts `applicationData` into the `outgoingTls` buffer
     *
     * Returns the number of bytes that were written into `outgoingTls`, or an error if
     * the provided buffer is too small. In the error case, `outgoingTls` is not modified
     */
    public open fun encrypt(applicationData: List<UByte>, outgoingTls: MutableList<UByte>): Result<Int, EncryptError> {
        this.conn.core.maybeRefreshTrafficKeys()
        return this.conn.core.commonState.writePlaintext(applicationData.into(), outgoingTls)
    }

    /**
     * Encrypts a closeNotify warning alert in `outgoingTls`
     *
     * Returns the number of bytes that were written into `outgoingTls`, or an error if
     * the provided buffer is too small. In the error case, `outgoingTls` is not modified
     */
    public open fun queueCloseNotify(outgoingTls: MutableList<UByte>): Result<Int, EncryptError> = this.conn.core.commonState.eagerSendCloseNotify(outgoingTls)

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
    public open fun refreshTrafficKeys(): Result<Unit, Error> = this.conn.core.refreshTrafficKeys()

    public companion object
}

/**
 * A handshake record must be encoded
 */
public open class EncodeTlsData<Data>(
    public var conn: UnbufferedConnectionCommon<Data>,
    public var chunk: List<UByte>?,
) {
    /**
     * Encodes a handshake record into the `outgoingTls` buffer
     *
     * Returns the number of bytes that were written into `outgoingTls`, or an error if
     * the provided buffer is too small. In the error case, `outgoingTls` is not modified
     */
    public open fun encode(outgoingTls: MutableList<UByte>): Result<Int, EncodeError> {
        val chunk = this.chunk.also { this.chunk = null } ?: return Result.Err<Int, EncodeError>(EncodeError.AlreadyEncoded)
        val requiredSize = chunk.len()
        return if (requiredSize > outgoingTls.size) {
            this.chunk = chunk
            Result.Err<Int, EncodeError>(InsufficientSizeError(requiredSize = requiredSize).into())
        } else {
            val written = chunk.len()
            run { val dstTmp0 = outgoingTls; val srcTmp0 = chunk; for (idxTmp0 in srcTmp0.indices) dstTmp0[idxTmp0] = srcTmp0[idxTmp0] }
            this.conn.wantsWrite = true
            Result.Ok<Int, EncodeError>(written)
        }
    }

    public companion object {
        public fun <Data> new(conn: UnbufferedConnectionCommon<Data>, chunk: List<UByte>): EncodeTlsData<Data> = EncodeTlsData(conn = conn, chunk = chunk)
    }
}

/**
 * Previously encoded TLS data must be transmitted
 */
public open class TransmitTlsData<Data>(
    public var conn: UnbufferedConnectionCommon<Data>,
) {
    /**
     * Signals that the previously encoded TLS data has been transmitted
     */
    public open fun done() {
        this.conn.wantsWrite = false
    }

    /**
     * Returns an adapter that allows encrypting application data
     *
     * If allowed at this stage of the handshake process
     */
    public open fun mayEncryptAppData(): WriteTraffic<Data>? =
        if (this.conn.core.commonState.maySendApplicationData) {
            WriteTraffic(conn = this.conn)
        } else {
            null
        }

    public companion object
}

/**
 * Errors that may arise when encoding a handshake record
 */
public sealed class EncodeError : StdError {
    /**
     * Provided buffer was too small
     */
    public data class InsufficientSize(public var value: InsufficientSizeError) : EncodeError()
    /**
     * The handshake record has already been encoded; do not call `encode` again
     */
    public data object AlreadyEncoded : EncodeError()

    public open fun fmt(f: StringBuilder) {
        when {
            this is InsufficientSize -> {
                val requiredSize = this.value.requiredSize
                f.append("cannot encode due to insufficient size, $requiredSize bytes are required")
            }
            else -> f.append("cannot encode, data has already been encoded")
        }
    }

    public companion object {
        public fun from(v: InsufficientSizeError): EncodeError = EncodeError.InsufficientSize(v)
    }
}

/**
 * Errors that may arise when encrypting application data
 */
public sealed class EncryptError : StdError {
    /**
     * Provided buffer was too small
     */
    public data class InsufficientSize(public var value: InsufficientSizeError) : EncryptError()
    /**
     * Encrypter has been exhausted
     */
    public data object EncryptExhausted : EncryptError()

    public open fun fmt(f: StringBuilder) {
        when {
            this is InsufficientSize -> {
                val requiredSize = this.value.requiredSize
                f.append("cannot encrypt due to insufficient size, $requiredSize bytes are required")
            }
            else -> f.append("encrypter has been exhausted")
        }
    }

    public companion object {
        public fun from(v: InsufficientSizeError): EncryptError = EncryptError.InsufficientSize(v)
    }
}

/**
 * Provided buffer was too small
 */
public open class InsufficientSizeError(
    /**
     * buffer must be at least this size
     */
    public var requiredSize: Int,
) {
    public open fun clone(): InsufficientSizeError = InsufficientSizeError(requiredSize)

    public companion object
}
