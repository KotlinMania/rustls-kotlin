// port-lint: source client/client_conn.rs
package io.github.kotlinmania.rustls.client.clientconn

import io.github.kotlinmania.log.Arguments
import io.github.kotlinmania.log.trace
import io.github.kotlinmania.rustls.client.ech.EchStatus
import io.github.kotlinmania.rustls.conn.ConnectionCore
import io.github.kotlinmania.rustls.conn.SideData
import io.github.kotlinmania.rustls.conn.TlsIoError
import io.github.kotlinmania.rustls.conn.TlsIoErrorKind
import io.github.kotlinmania.rustls.conn.UnbufferedConnectionCommon
import io.github.kotlinmania.rustls.conn.unbuffered.EncryptError
import io.github.kotlinmania.rustls.conn.unbuffered.UnbufferedLease
import io.github.kotlinmania.rustls.msgs.codec.ByteSlice
import io.github.kotlinmania.rustls.msgs.codec.MutableByteSlice
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundChunks

private enum class EarlyDataState {
    Disabled,
    Ready,
    Accepted,
    AcceptedFinished,
    Rejected,
}

internal class EarlyData private constructor(
    private var state: EarlyDataState = EarlyDataState.Disabled,
    private var left: Int = 0,
) {
    internal fun isEnabled(): Boolean =
        when (this.state) {
            EarlyDataState.Ready, EarlyDataState.Accepted -> true
            else -> false
        }

    public fun isAccepted(): Boolean =
        when (this.state) {
            EarlyDataState.Accepted, EarlyDataState.AcceptedFinished -> true
            else -> false
        }

    internal fun enable(maxData: Int) {
        require(maxData >= 0)
        check(state == EarlyDataState.Disabled)
        state = EarlyDataState.Ready
        left = maxData
    }

    internal fun rejected() {
        trace("rustls::client::client_conn", Arguments("EarlyData rejected", emptyList()))
        state = EarlyDataState.Rejected
    }

    internal fun accepted() {
        trace("rustls::client::client_conn", Arguments("EarlyData accepted", emptyList()))
        check(state == EarlyDataState.Ready)
        state = EarlyDataState.Accepted
    }

    internal fun finished() {
        trace("rustls::client::client_conn", Arguments("EarlyData finished", emptyList()))
        state =
            when (state) {
                EarlyDataState.Accepted -> EarlyDataState.AcceptedFinished
                else -> error("bad EarlyData state")
            }
    }

    internal fun checkWriteOpt(sz: Int): Int? {
        require(sz >= 0)
        return when (state) {
            EarlyDataState.Disabled -> error("unreachable")
            EarlyDataState.Ready, EarlyDataState.Accepted ->
                if (left < sz) {
                    val take = left
                    left = 0
                    take
                } else {
                    left -= sz
                    sz
                }
            EarlyDataState.Rejected, EarlyDataState.AcceptedFinished -> null
        }
    }

    public companion object {
        internal fun new(): EarlyData = EarlyData()
    }

    internal fun checkWrite(sz: Int): Result<Int> = checkWriteOpt(sz)?.let { Result.success(it) } ?: Result.failure(TlsIoError(TlsIoErrorKind.InvalidInput, "invalid input parameter"))
    internal fun bytesLeft(): Int = left
    override fun toString(): String = "EarlyData { state: $state, left: $left }"
}

/**
 * State associated with a client connection.
 */
public class ClientConnectionData private constructor(
    internal val earlyData: EarlyData,
    internal var echStatus: EchStatus,
) : SideData {
    public companion object {
        internal fun new(): ClientConnectionData = ClientConnectionData(earlyData = EarlyData.new(), echStatus = EchStatus.NotOffered)
    }
    override fun toString(): String = "ClientConnectionData { early_data: $earlyData, ech_status: $echStatus }"
}

internal fun ConnectionCore<ClientConnectionData>.isEarlyDataAccepted(): Boolean {
    commonState
    return data.earlyData.isAccepted()
}

/**
 * Allows encrypting early (RTT-0) data
 */
public class MayEncryptEarlyData internal constructor(
    private val conn: UnbufferedConnectionCommon<*>,
    private val data: ClientConnectionData,
    private val lease: UnbufferedLease,
    private val parentAlive: () -> Boolean,
) {
    init {
        check(conn.core.data === data)
    }

    /**
     * Encrypts `applicationData` into the `outgoingTls` buffer
     *
     * returns the number of bytes that were written into `outgoingTls`, or an error if
     * the provided buffer was too small. In the error case, `outgoingTls` is not modified
     *
     * Input and output must be distinct arrays, matching the source's disjoint borrows.
     */

    public fun encrypt(earlyData: ByteArray, outgoingTls: ByteArray): Result<Int> {
        lease.ensureActive()
        check(parentAlive()) { "transmit adapter has been consumed" }
        require(earlyData !== outgoingTls) { "early data and outgoing TLS buffers must not alias" }
        val allowed = data.earlyData.checkWriteOpt(earlyData.size) ?: return Result.failure(EarlyDataError.ExceededAllowedEarlyData)
        val written =
            conn.core.commonState.writePlaintext(OutboundChunks.Single(ByteSlice.from(earlyData).slice(0, allowed)), MutableByteSlice.from(outgoingTls)).getOrElse { failure ->
                val encryption = failure as? EncryptError ?: throw failure
                return Result.failure(EarlyDataError.from(encryption))
            }
        return Result.success(written)
    }
}

/**
 * Errors that may arise when encrypting early (RTT-0) data
 */
public sealed class EarlyDataError(
    message: String,
) : Exception(message) {
    /** Cannot encrypt more early data due to imposed limits. */
    public data object ExceededAllowedEarlyData : EarlyDataError("cannot send any more early data")

    /** Encryption error. */
    public class Encrypt(
        public val value: EncryptError,
    ) : EarlyDataError(value.toString())
    public fun fmt(f: StringBuilder) {
        when (this) {
            ExceededAllowedEarlyData -> f.append("cannot send any more early data")
            is Encrypt -> f.append(value.toString())
        }
    }
    public final override fun toString(): String = StringBuilder().also { fmt(it) }.toString()
    public companion object {
        public fun from(value: EncryptError): EarlyDataError = Encrypt(value)
    }
}
