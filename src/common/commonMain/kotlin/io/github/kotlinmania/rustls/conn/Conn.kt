// port-lint: source conn.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.conn

import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.mem.replace
import io.github.kotlinmania.rustlang.core.mem.take
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustls.client.clientconn.ClientConnection
import io.github.kotlinmania.rustls.commonstate.CommonState
import io.github.kotlinmania.rustls.commonstate.Context
import io.github.kotlinmania.rustls.commonstate.DEFAULT_BUFFER_LIMIT
import io.github.kotlinmania.rustls.commonstate.IoState
import io.github.kotlinmania.rustls.commonstate.State
import io.github.kotlinmania.rustls.conn.kernel.KernelConnection
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.error.PeerMisbehaved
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
import io.github.kotlinmania.rustls.server.serverconn.ServerConnection
import io.github.kotlinmania.rustls.suites.ExtractedSecrets
import io.github.kotlinmania.rustls.vecbuf.ChunkVecBuffer

/**
 * A client or server connection.
 */
public sealed class Connection {
    /**
     * A client connection
     */
    public data class Client(public var value: ClientConnection) : Connection()
    /**
     * A server connection
     */
    public data class Server(public var value: ServerConnection) : Connection()

    /**
     * Read TLS content from `rd`.
     *
     * See [ConnectionCommon.readTls] for more information.
     */
    public open fun readTls(rd: Read<*>): Result<Int, Error> =
        when (this) {
            is Client -> {
                val (conn) = this as Client
                conn.readTls(rd)
            }
            is Server -> {
                val (conn1) = this as Server
                conn1.readTls(rd)
            }
        }

    /**
     * Writes TLS messages to `wr`.
     *
     * See [ConnectionCommon.writeTls] for more information.
     */
    public open fun writeTls(wr: Write<*>): Result<Int, Error> = this.sendableTls.writeTo(wr)

    /**
     * Returns an object that allows reading plaintext.
     */
    public open fun reader(): Reader =
        when (this) {
            is Client -> {
                val (conn) = this as Client
                conn.reader()
            }
            is Server -> {
                val (conn1) = this as Server
                conn1.reader()
            }
        }

    /**
     * Returns an object that allows writing plaintext.
     */
    public open fun writer(): Writer =
        when (this) {
            is Client -> {
                val (conn) = this as Client
                Writer.new(conn)
            }
            is Server -> {
                val (conn1) = this as Server
                Writer.new(conn1)
            }
        }

    /**
     * Processes any new packets read by a previous call to [Connection.readTls].
     *
     * See [ConnectionCommon.processNewPackets] for more information.
     */
    public open fun processNewPackets(): Result<IoState, io.github.kotlinmania.rustls.error.Error> =
        when (this) {
            is Client -> {
                val (conn) = this as Client
                conn.processNewPackets()
            }
            is Server -> {
                val (conn1) = this as Server
                conn1.processNewPackets()
            }
        }

    /**
     * Derives key material from the agreed connection secrets.
     *
     * See [ConnectionCommon.exportKeyingMaterial] for more information.
     */
    public open fun <T : AsMut<List<UByte>>> exportKeyingMaterial(output: T, label: List<UByte>, context: List<UByte>?): Result<T, io.github.kotlinmania.rustls.error.Error> =
        when (this) {
            is Client -> {
                val (conn) = this as Client
                conn.exportKeyingMaterial(output, label, context)
            }
            is Server -> {
                val (conn1) = this as Server
                conn1.exportKeyingMaterial(output, label, context)
            }
        }

    /**
     * This function uses `io` to complete any outstanding IO for this connection.
     *
     * See [ConnectionCommon.completeIo] for more information.
     */
    public open fun <T> completeIo(io: T): Result<Pair<Int, Int>, Error> where T : Read<T>, T : Write<T> =
        when (this) {
            is Client -> {
                val (conn) = this as Client
                conn.completeIo(io)
            }
            is Server -> {
                val (conn1) = this as Server
                conn1.completeIo(io)
            }
        }

    /**
     * Extract secrets, so they can be used when configuring kTLS, for example.
     * Should be used with care as it exposes secret key material.
     */
    public open fun dangerousExtractSecrets(): Result<ExtractedSecrets, io.github.kotlinmania.rustls.error.Error> =
        when (this) {
            is Client -> {
                val (client) = this as Client
                client.dangerousExtractSecrets()
            }
            is Server -> {
                val (server) = this as Server
                server.dangerousExtractSecrets()
            }
        }

    /**
     * Sets a limit on the internal buffers
     *
     * See [ConnectionCommon.setBufferLimit] for more information.
     */
    public open fun setBufferLimit(limit: Int?) {
        when (this) {
            is Client -> {
                val (client) = this as Client
                client.setBufferLimit(limit)
            }
            is Server -> {
                val (server) = this as Server
                server.setBufferLimit(limit)
            }
        }
    }

    /**
     * Sends a TLS1.3 `keyUpdate` message to refresh a connection's keys
     *
     * See [ConnectionCommon.refreshTrafficKeys] for more information.
     */
    public open fun refreshTrafficKeys(): Result<Unit, io.github.kotlinmania.rustls.error.Error> =
        when (this) {
            is Client -> {
                val (client) = this as Client
                client.refreshTrafficKeys()
            }
            is Server -> {
                val (server) = this as Server
                server.refreshTrafficKeys()
            }
        }

    public open fun deref(): CommonState =
        when (this) {
            is Client -> {
                val (conn) = this as Client
                conn.core.commonState
            }
            is Server -> {
                val (conn1) = this as Server
                conn1.core.commonState
            }
        }

    public open fun derefMut(): CommonState =
        when (this) {
            is Client -> {
                val (conn) = this as Client
                conn.core.commonState
            }
            is Server -> {
                val (conn1) = this as Server
                conn1.core.commonState
            }
        }
}

/**
 * A structure that implements [std.io.Read] for reading plaintext.
 */
public open class Reader(
    public var receivedPlaintext: ChunkVecBuffer,
    public var hasReceivedCloseNotify: Boolean,
    public var hasSeenEof: Boolean,
) : Read<Reader>, BufRead {
    /**
     * Check the connection's state if no bytes are available for reading.
     */
    public open fun checkNoBytesState(): Result<Unit, Error> =
        run {
            val matchVal = Pair(this.hasReceivedCloseNotify, this.hasSeenEof)
            when {
                // cleanly closed; don't care about TCP EOF: express this as Ok(0)
                matchVal.first == true -> Result.Ok<Unit, Error>(Unit)
                // unclean closure
                matchVal.first == false && matchVal.second == true -> Result.Err<Unit, Error>(Error.new(ErrorKind.UnexpectedEof, UNEXPECTED_EOF_MESSAGE))
                // connection still going, but needs more data: signal `WouldBlock` so that
                // the caller knows this
                else -> Result.Err<Unit, Error>(ErrorKind.WouldBlock.into())
            }
        }

    /**
     * Obtain a chunk of plaintext data received from the peer over this TLS connection.
     *
     * This method consumes `self` so that it can return a slice whose scope is bounded by
     * the [ConnectionCommon] that created this `Reader`.
     */
    public open fun intoFirstChunk(): Result<List<UByte>, Error> {
        return when (val matchVal = this.receivedPlaintext.chunk()) {
            null -> {
                when (val tryResult = this.checkNoBytesState()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<List<UByte>, Error>(tryResult.errValue()) }
                Result.Ok<List<UByte>, Error>(listOf())
            }
            else -> {
                val chunk = matchVal
                Result.Ok<List<UByte>, Error>(chunk)
            }
        }
    }

    /**
     * Obtain plaintext data received from the peer over this TLS connection.
     *
     * If the peer closes the TLS session cleanly, this returns `Ok(0)`  once all
     * the pending data has been read. No further data can be received on that
     * connection, so the underlying TCP connection should be half-closed too.
     *
     * If the peer closes the TLS session uncleanly (a TCP EOF without sending a
     * `closeNotify` alert) this function returns a `std.io.Error` of type
     * `ErrorKind.UnexpectedEof` once any pending data has been read.
     *
     * Note that support for `closeNotify` varies in peer TLS libraries: many do not
     * support it and uncleanly close the TCP connection (this might be
     * vulnerable to truncation attacks depending on the application protocol).
     * This means applications using rustls must both handle EOF
     * from this function, *and* unexpected EOF of the underlying TCP connection.
     *
     * If there are no bytes to read, this returns `Err(ErrorKind.WouldBlock.into())`.
     *
     * You may learn the number of bytes available at any time by inspecting
     * the return of [Connection.processNewPackets].
     */
    public override fun read(buf: MutableList<UByte>): Result<Int, Error> {
        val len = when (val tryResult = this.receivedPlaintext.read(buf)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Int, Error>(tryResult.errValue()) }
        if (len > 0 || buf.isEmpty()) {
            return Result.Ok<Int, Error>(len)
        }
        return this.checkNoBytesState().map({ len })
    }

    /**
     * Obtain plaintext data received from the peer over this TLS connection.
     *
     * If the peer closes the TLS session, this returns `Ok(())` without filling
     * any more of the buffer once all the pending data has been read. No further
     * data can be received on that connection, so the underlying TCP connection
     * should be half-closed too.
     *
     * If the peer closes the TLS session uncleanly (a TCP EOF without sending a
     * `closeNotify` alert) this function returns a `std.io.Error` of type
     * `ErrorKind.UnexpectedEof` once any pending data has been read.
     *
     * Note that support for `closeNotify` varies in peer TLS libraries: many do not
     * support it and uncleanly close the TCP connection (this might be
     * vulnerable to truncation attacks depending on the application protocol).
     * This means applications using rustls must both handle EOF
     * from this function, *and* unexpected EOF of the underlying TCP connection.
     *
     * If there are no bytes to read, this returns `Err(ErrorKind.WouldBlock.into())`.
     *
     * You may learn the number of bytes available at any time by inspecting
     * the return of [Connection.processNewPackets].
     */
    public override fun readBuf(cursor: BorrowedCursor): Result<Unit, Error> {
        val before = cursor.written()
        when (val tryResult = this.receivedPlaintext.readBuf(cursor.reborrow())) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
        val len = cursor.written() - before
        if (len > 0 || cursor.capacity() == 0) {
            return Result.Ok<Unit, Error>(Unit)
        }
        return this.checkNoBytesState()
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
    public override fun fillBuf(): Result<List<UByte>, Error> = this.copy(receivedPlaintext = this.receivedPlaintext).intoFirstChunk()

    public override fun consume(amt: Int) {
        this.receivedPlaintext.consumeFirstChunk(amt)
    }

    public companion object
}

public val UNEXPECTED_EOF_MESSAGE: String = "peer closed connection without sending TLS close_notify: https://docs.rs/rustls/latest/rustls/manual/_03_howto/index.html#unexpected-eof"

/**
 * A structure that implements [std.io.Write] for writing plaintext.
 */
public open class Writer(
    public var sink: PlaintextSink,
) : Write<Writer> {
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
    public override fun write(buf: List<UByte>): Result<Int, Error> = this.sink.write(buf)

    public override fun writeVectored(bufs: List<IoSlice>): Result<Int, Error> = this.sink.writeVectored(bufs)

    public override fun flush(): Result<Unit, Error> = this.sink.flush()

    public companion object {
        /**
         * Create a new Writer.
         *
         * This is not an external interface.  Get one of these objects
         * from [Connection.writer].
         */
        public fun new(sink: PlaintextSink): Writer = Writer(sink = sink)
    }
}

/**
 * Internal trait implemented by the [ServerConnection]/[ClientConnection]
 * allowing them to be the subject of a [Writer].
 */
public interface PlaintextSink {
    public fun write(buf: List<UByte>): Result<Int, Error>

    public fun writeVectored(bufs: List<IoSlice>): Result<Int, Error>

    public fun flush(): Result<Unit, Error>
}

public fun <T> ConnectionCommon<T>.write(buf: List<UByte>): Result<Int, Error> {
    val len = this.core.commonState.bufferPlaintext(buf.into(), this.sendablePlaintext)
    this.core.maybeRefreshTrafficKeys()
    return Result.Ok<Int, Error>(len)
}

public fun <T> ConnectionCommon<T>.writeVectored(bufs: List<IoSlice>): Result<Int, Error> {
    val payloadOwner: List<List<UByte>>
    val payload =
        when (bufs.size) {
            0 -> { return Result.Ok<Int, Error>(0) }
            1 -> OutboundChunks.Single(bufs[0].deref())
            else -> {
                payloadOwner = bufs.map({ ioSlice -> ioSlice.deref() }).toMutableList()
                OutboundChunks.new(payloadOwner)
            }
        }
    val len = this.core.commonState.bufferPlaintext(payload, this.sendablePlaintext)
    this.core.maybeRefreshTrafficKeys()
    return Result.Ok<Int, Error>(len)
}

public fun <T> ConnectionCommon<T>.flush(): Result<Unit, Error> = Result.Ok<Unit, Error>(Unit)

public open class ConnectionRandoms(
    public var client: UByteArray,
    public var server: UByteArray,
) {
    public companion object {
        public fun new(client: Random, server: Random): ConnectionRandoms = ConnectionRandoms(client = client.value, server = server.value)
    }
}

/**
 * Interface shared by client and server connections.
 */
public open class ConnectionCommon<Data>(
    public var core: ConnectionCore<Data>,
    public var deframerBuffer: DeframerVecBuffer,
    public var sendablePlaintext: ChunkVecBuffer,
) {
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
    public open fun processNewPackets(): Result<IoState, io.github.kotlinmania.rustls.error.Error> = this.core.processNewPackets(this.deframerBuffer, this.sendablePlaintext)

    /**
     * Derives key material from the agreed connection secrets.
     *
     * This function fills in `output` with `output.len()` bytes of key
     * material derived from the master session secret using `label`
     * and `context` for diversification. Ownership of the buffer is taken
     * by the function and returned via the Ok result to ensure no key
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
     * This function fails if `output.len()` is zero.
     */
    public open fun <T : AsMut<List<UByte>>> exportKeyingMaterial(output: T, label: List<UByte>, context: List<UByte>?): Result<T, io.github.kotlinmania.rustls.error.Error> = this.core.exportKeyingMaterial(output, label, context)

    /**
     * Extract secrets, so they can be used when configuring kTLS, for example.
     * Should be used with care as it exposes secret key material.
     */
    public open fun dangerousExtractSecrets(): Result<ExtractedSecrets, io.github.kotlinmania.rustls.error.Error> = this.core.dangerousExtractSecrets()

    /**
     * Sets a limit on the internal buffers used to buffer
     * unsent plaintext (prior to completing the TLS handshake)
     * and unsent TLS records.  This limit acts only on application
     * data written through [Connection.writer].
     *
     * By default the limit is 64KB.  The limit can be set
     * at any time, even if the current buffer use is higher.
     *
     * [None] means no limit applies, and will mean that written
     * data is buffered without bound -- it is up to the application
     * to appropriately schedule its plaintext and TLS writes to bound
     * memory usage.
     *
     * For illustration: `Some(1)` means a limit of one byte applies:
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
    public open fun setBufferLimit(limit: Int?) {
        this.sendablePlaintext.setLimit(limit)
        this.sendableTls.setLimit(limit)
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
    public open fun refreshTrafficKeys(): Result<Unit, io.github.kotlinmania.rustls.error.Error> = this.core.refreshTrafficKeys()

    /**
     * Returns an object that allows reading plaintext.
     */
    public open fun reader(): Reader {
        val common = this.core.commonState
        return Reader(receivedPlaintext = common.receivedPlaintext, hasReceivedCloseNotify = common.hasReceivedCloseNotify, hasSeenEof = common.hasSeenEof)
    }

    /**
     * Returns an object that allows writing plaintext.
     */
    public open fun writer(): Writer = Writer.new(this)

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
     * are wrapped in an `io.ErrorKind.InvalidData`-kind error.
     *
     * [isHandshaking]: CommonState.isHandshaking
     * [wantsRead]: CommonState.wantsRead
     * [wantsWrite]: CommonState.wantsWrite
     * [writeTls]: ConnectionCommon.writeTls
     * [readTls]: ConnectionCommon.readTls
     * [processNewPackets]: ConnectionCommon.processNewPackets
     */
    public open fun <T> completeIo(io: T): Result<Pair<Int, Int>, Error> where T : Read<T>, T : Write<T> {
        var eof = false
        var wrlen = 0
        var rdlen = 0
        while (true) {
            var (blockedWrite, blockedRead) = Pair(null, null)
            val untilHandshaked = this.isHandshaking()
            if (!this.wantsWrite() && !this.wantsRead()) {
                // We will make no further progress.
                return Result.Ok<Pair<Int, Int>, Error>(Pair(rdlen, wrlen))
            }
            while (this.wantsWrite()) {
                run {
                    val matchVal = this.writeTls(io)
                    when {
                        matchVal is Result.Ok<*, *> && matchVal.okValue() == 0 -> {
                            val okValueVal = matchVal.okValue()
                            when (val tryResult = io.flush()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<Int, Int>, Error>(tryResult.errValue()) }
                            return Result.Ok<Pair<Int, Int>, Error>(Pair(rdlen, wrlen))
                        }
                        matchVal is Result.Ok<*, *> -> {
                            val n = matchVal.okValue()
                            wrlen += n
                        }
                        matchVal is Result.Err<*, *> && matchVal.errValue().kind() == ErrorKind.WouldBlock -> {
                            val err = matchVal.errValue()
                            blockedWrite = err
                            break
                        }
                        else -> {
                            val err1 = matchVal.errValue()
                            return Result.Err<Pair<Int, Int>, Error>(err1)
                        }
                    }
                }
            }
            if (wrlen > 0) {
                when (val tryResult = io.flush()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<Int, Int>, Error>(tryResult.errValue()) }
            }
            if (!untilHandshaked && wrlen > 0) {
                return Result.Ok<Pair<Int, Int>, Error>(Pair(rdlen, wrlen))
            }
            // If we want to write, but are WouldBlocked by the underlying IO, *and*
            // have no desire to read; that is everything.
            if (Pair(blockedWrite, this.wantsRead()) != null) {
                return when (wrlen) {
                    0 -> Result.Err<Pair<Int, Int>, Error>(blockedWrite.unwrap())
                    else -> Result.Ok<Pair<Int, Int>, Error>(Pair(rdlen, wrlen))
                }
            }
            while (!eof && this.wantsRead()) {
                val readSize =
                    run {
                        val matchVal1 = this.readTls(io)
                        when {
                            matchVal1 is Result.Ok<*, *> && matchVal1.okValue() == 0 -> {
                                val okValueVal1 = matchVal1.okValue()
                                eof = true
                                0
                            }
                            matchVal1 is Result.Ok<*, *> -> {
                                val n1 = matchVal1.okValue()
                                rdlen += n1
                                n1
                            }
                            matchVal1 is Result.Err<*, *> && matchVal1.errValue().kind() == ErrorKind.WouldBlock -> {
                                val err2 = matchVal1.errValue()
                                blockedRead = err2
                                break
                            }
                            matchVal1 is Result.Err<*, *> && matchVal1.errValue().kind() == ErrorKind.Interrupted -> {
                                val err3 = matchVal1.errValue()
                                null
                            }
                            // nothing to do
                            else -> {
                                val err4 = matchVal1.errValue()
                                return Result.Err<Pair<Int, Int>, Error>(err4)
                            }
                        }
                    }
                if (readSize != null) {
                    break
                }
            }
            when (val matchVal2 = this.processNewPackets()) {
                is Result.Err<*, *> -> {
                    val e = matchVal2.errValue()
                    // In case we have an alert to send describing this error, try a last-gasp
                    // write -- but don't predate the primary error.
                    return Result.Err<Pair<Int, Int>, Error>(Error.new(ErrorKind.InvalidData, e))
                }
                else -> {}
            }
            // If we want to read, but are WouldBlocked by the underlying IO, *and*
            // have no desire to write; that is everything.
            if (Pair(blockedRead, this.wantsWrite()) != null) {
                return when (rdlen) {
                    0 -> Result.Err<Pair<Int, Int>, Error>(blockedRead.unwrap())
                    else -> Result.Ok<Pair<Int, Int>, Error>(Pair(rdlen, wrlen))
                }
            }
            // if we're doing IO until handshaked, and we believe we've finished handshaking,
            // but processNewPackets() has queued TLS data to send, loop around again to write
            // the queued messages.
            if (untilHandshaked && !this.isHandshaking() && this.wantsWrite()) {
                continue
            }
            val blocked = (blockedWrite.zip(blockedRead))
            run {
                val matchVal3 = listOf(eof, untilHandshaked, this.isHandshaking(), blocked)
                when {
                    matchVal3[1] == true && matchVal3[2] == false -> { return Result.Ok<Pair<Int, Int>, Error>(Pair(rdlen, wrlen)) }
                    matchVal3[3] != null && rdlen == 0 && wrlen == 0 -> {
                        val e1 = matchVal3[3].first
                        return Result.Err<Pair<Int, Int>, Error>(e1)
                    }
                    matchVal3[1] == false -> { return Result.Ok<Pair<Int, Int>, Error>(Pair(rdlen, wrlen)) }
                    matchVal3[0] == true && matchVal3[1] == true && matchVal3[2] == true -> { return Result.Err<Pair<Int, Int>, Error>(Error.from(ErrorKind.UnexpectedEof)) }
                    else -> {}
                }
            }
        }
    }

    /**
     * Extract the first handshake message.
     *
     * This is a shortcut to the `processNewPackets()` -> `processMsg()` ->
     * `processHandshakeMessages()` path, specialized for the first handshake message.
     */
    public open fun firstHandshakeMessage(): Result<Message?, io.github.kotlinmania.rustls.error.Error> {
        val bufferProgress = this.core.hsDeframer.progress()
        val res = this.core.deframe(null, this.deframerBuffer.filledMut(), bufferProgress).map({ opt -> opt.map({ pm -> Message.tryFrom(pm).map({ m -> m.intoOwned() }) }) })
        return when (val matchVal = when (val tryResult = res) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Message?, io.github.kotlinmania.rustls.error.Error>(tryResult.errValue()) }) {
            is Result.Ok<*, *> -> {
                val msg = matchVal.okValue()
                this.deframerBuffer.discard(bufferProgress.takeDiscard())
                Result.Ok<Message?, io.github.kotlinmania.rustls.error.Error>(msg)
            }
            is Result.Err<*, *> -> {
                val err = matchVal.errValue()
                Result.Err<Message?, io.github.kotlinmania.rustls.error.Error>(this.sendFatalAlert(AlertDescription.DecodeError, err))
            }
            null -> Result.Ok<Message?, io.github.kotlinmania.rustls.error.Error>(null)
        }
    }

    public open fun replaceState(new: State<Data>) {
        this.core.state = Result.Ok<State<Data>, io.github.kotlinmania.rustls.error.Error>(new)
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
     * This function returns `Ok(0)` when the underlying `rd` does so. This typically happens when
     * a socket is cleanly closed, or a file is at EOF. Errors may result from the IO done through
     * `rd`; additionally, errors of `ErrorKind.Other` are emitted to signal backpressure:
     *
     * * In order to empty the incoming TLS data buffer, you should call [processNewPackets]
     *   each time a call to this function succeeds.
     * * In order to empty the incoming plaintext data buffer, you should empty it through
     *   the [reader] after the call to [processNewPackets].
     *
     * This function also returns `Ok(0)` once a `closeNotify` alert has been successfully
     * received.  No additional data is ever read in this state.
     *
     * [processNewPackets]: ConnectionCommon.processNewPackets
     * [reader]: ConnectionCommon.reader
     */
    public open fun readTls(rd: Read<*>): Result<Int, Error> {
        if (this.receivedPlaintext.isFull()) {
            return Result.Err<Int, Error>(Error.new(ErrorKind.Other, "received plaintext buffer full"))
        }
        if (this.hasReceivedCloseNotify) {
            return Result.Ok<Int, Error>(0)
        }
        val res = this.deframerBuffer.read(rd, this.core.hsDeframer.isActive())
        if (res is Result.Ok<*, *> && res.okValue() == 0) {
            this.hasSeenEof = true
        }
        return res
    }

    /**
     * Writes TLS messages to `wr`.
     *
     * On success, this function returns `Ok(n)` where `n` is a number of bytes written to `wr`
     * (after encoding and encryption).
     *
     * After this function returns, the connection buffer may not yet be fully flushed. The
     * [CommonState.wantsWrite] function can be used to check if the output buffer is empty.
     */
    public open fun writeTls(wr: Write<*>): Result<Int, Error> = this.sendableTls.writeTo(wr)

    public companion object {
        public fun <Data> from(core: ConnectionCore<Data>): ConnectionCommon<Data> = ConnectionCommon(core = core, deframerBuffer = DeframerVecBuffer.default(), sendablePlaintext = ChunkVecBuffer.new(DEFAULT_BUFFER_LIMIT))
    }
}

public fun <Data> fromContextData(conn: ConnectionCommon<Data>): Context<Data> = Context(common = conn.core.commonState, data = conn.core.data, sendablePlaintext = conn.sendablePlaintext)

public fun <T> ConnectionCommon<T>.deref(): CommonState = this.core.commonState

public fun <T> ConnectionCommon<T>.derefMut(): CommonState = this.core.commonState

/**
 * Interface shared by unbuffered client and server connections.
 */
public open class UnbufferedConnectionCommon<Data>(
    public var core: ConnectionCore<Data>,
    public var wantsWrite: Boolean,
    public var emittedPeerClosedState: Boolean,
) {
    /**
     * Extract secrets, so they can be used when configuring kTLS, for example.
     * Should be used with care as it exposes secret key material.
     */
    public open fun dangerousExtractSecrets(): Result<ExtractedSecrets, io.github.kotlinmania.rustls.error.Error> = this.core.dangerousExtractSecrets()

    public companion object {
        public fun <Data> from(core: ConnectionCore<Data>): UnbufferedConnectionCommon<Data> = UnbufferedConnectionCommon(core = core, wantsWrite = false, emittedPeerClosedState = false)
    }
}

public fun <T> UnbufferedConnectionCommon<T>.deref(): CommonState = this.core.commonState

public open class ConnectionCore<Data> internal constructor(
    stateCtorArg: Result<State<Data>, io.github.kotlinmania.rustls.error.Error>,
    public var data: Data,
    public var commonState: CommonState,
    public var hsDeframer: HandshakeDeframer,
    /**
     * We limit consecutive empty fragments to avoid a route for the peer to send
     * us significant but fruitless traffic.
     */
    public var seenConsecutiveEmptyFragments: UByte,
) {
    public var state: Result<State<Data>, io.github.kotlinmania.rustls.error.Error> = stateCtorArg
        internal set

    public open fun processNewPackets(deframerBuffer: DeframerVecBuffer, sendablePlaintext: ChunkVecBuffer): Result<IoState, io.github.kotlinmania.rustls.error.Error> {
        var state1 =
            run {
                val matchVal = replace(this.state, Result.Err<IoState, io.github.kotlinmania.rustls.error.Error>(Error.HandshakeNotComplete))
                when (matchVal) { is Result.Ok<*, *> -> {
                    val state = matchVal.okValue()
                    state
                }; is Result.Err<*, *> -> {
                    val e = matchVal.errValue()
                    this.state = Result.Err<State<Data>, io.github.kotlinmania.rustls.error.Error>(e.clone())
                    return Result.Err<IoState, io.github.kotlinmania.rustls.error.Error>(e)
                } }
            }
        val bufferProgress = this.hsDeframer.progress()
        while (true) {
            val res = this.deframe(state1, deframerBuffer.filledMut(), bufferProgress)
            val optMsg1 =
                when (res) { is Result.Ok<*, *> -> {
                    val optMsg = res.okValue()
                    optMsg
                }; is Result.Err<*, *> -> {
                    val e1 = res.errValue()
                    this.state = Result.Err<State<Data>, io.github.kotlinmania.rustls.error.Error>(e1.clone())
                    deframerBuffer.discard(bufferProgress.takeDiscard())
                    return Result.Err<IoState, io.github.kotlinmania.rustls.error.Error>(e1)
                } }
            val msg = optMsg1 ?: break
            run {
                val matchVal1 = this.processMsg(msg, state1, sendablePlaintext)
                when (matchVal1) { is Result.Ok<*, *> -> {
                    val new = matchVal1.okValue()
                    state1 = new
                }; is Result.Err<*, *> -> {
                    val e2 = matchVal1.errValue()
                    this.state = Result.Err<State<Data>, io.github.kotlinmania.rustls.error.Error>(e2.clone())
                    deframerBuffer.discard(bufferProgress.takeDiscard())
                    return Result.Err<IoState, io.github.kotlinmania.rustls.error.Error>(e2)
                } }
            }
            if (this.commonState.hasReceivedCloseNotify) {
                // "Any data received after a closure alert has been received MUST be ignored."
                // -- <https://datatracker.ietf.org/doc/html/rfc8446#section-6.1>
                // This is data that has already been accepted in `readTls`.
                bufferProgress.addDiscard(deframerBuffer.filled().len())
                break
            }
            deframerBuffer.discard(bufferProgress.takeDiscard())
        }
        deframerBuffer.discard(bufferProgress.takeDiscard())
        this.state = Result.Ok<State<Data>, io.github.kotlinmania.rustls.error.Error>(state1)
        return Result.Ok<IoState, io.github.kotlinmania.rustls.error.Error>(this.commonState.currentIoState())
    }

    /**
     * Pull a message out of the deframer and send any messages that need to be sent as a result.
     */
    public open fun deframe(state: State<Data>?, buffer: MutableList<UByte>, bufferProgress: BufferProgress): Result<InboundPlainMessage?, io.github.kotlinmania.rustls.error.Error> {
        // before processing any more of `buffer`, return any extant messages from `hsDeframer`
        return if (this.hsDeframer.hasMessageReady()) {
            Result.Ok<InboundPlainMessage?, io.github.kotlinmania.rustls.error.Error>(this.takeHandshakeMessage(buffer, bufferProgress))
        } else {
            this.processMoreInput(state, buffer, bufferProgress)
        }
    }

    public open fun takeHandshakeMessage(buffer: MutableList<UByte>, bufferProgress: BufferProgress): InboundPlainMessage? =
        this.hsDeframer.iter(buffer).next()?.let({ (message, discard) ->
            bufferProgress.addDiscard(discard)
            message
        })

    public open fun processMoreInput(state: State<Data>?, buffer: MutableList<UByte>, bufferProgress: BufferProgress): Result<InboundPlainMessage?, io.github.kotlinmania.rustls.error.Error> {
        val versionIsTls13 =
            when (val matchVal = this.commonState.negotiatedVersion) {
                ProtocolVersion.Tlsv13 -> true
                else -> false
            }
        val locator = Locator.new(buffer)
        while (true) {
            val iter = DeframerIter.new(buffer.subList(bufferProgress.processed(), buffer.size))
            val (message4, processed) =
                while (true) {
                    val message1 =
                        run {
                            val matchVal1 = iter.next().transpose()
                            when {
                                matchVal1 is Result.Ok<*, *> && matchVal1.okValue() != null -> {
                                    val okValueVal = matchVal1.okValue()
                                    val message = okValueVal
                                    message
                                }
                                matchVal1 is Result.Ok<*, *> && matchVal1.okValue() == null -> {
                                    val None = matchVal1.okValue()
                                    return Result.Ok<InboundPlainMessage?, io.github.kotlinmania.rustls.error.Error>(null)
                                }
                                else -> {
                                    val err = matchVal1.errValue()
                                    return Result.Err<InboundPlainMessage?, io.github.kotlinmania.rustls.error.Error>(this.handleDeframeError(err, state))
                                }
                            }
                        }
                    val allowedPlaintext =
                        run {
                            val matchVal2 = message1.typ
                            when {
                                // CCS messages are always plaintext.
                                matchVal2 == ContentType.ChangeCipherSpec -> true
                                // Alerts are allowed to be plaintext if-and-only-if:
                                // * The negotiated protocol version is TLS 1.3. - In TLS 1.2 it is unambiguous when
                                // keying changes based on the CCS message. Only TLS 1.3 requires these heuristics.
                                // * We have not yet decrypted any messages from the peer - if we have we don't
                                // expect any plaintext.
                                // * The payload size is indicative of a plaintext alert message.
                                matchVal2 == ContentType.Alert && versionIsTls13 && !this.commonState.recordLayer.hasDecrypted() && message1.payload.len() <= 2 -> {
                                    true
                                }
                                // In other circumstances, we expect all messages to be encrypted.
                                else -> false
                            }
                        }
                    if (allowedPlaintext && !this.hsDeframer.isActive()) {
                        break
                    }
                    val message3 =
                        run {
                            val matchVal3 = this.commonState.recordLayer.decryptIncoming(message1)
                            when {
                                // failed decryption during trial decryption is not allowed to be
                                // interleaved with partial handshake data.
                                matchVal3 is Result.Ok<*, *> && matchVal3.okValue() == null && !this.hsDeframer.isAligned() -> {
                                    val None = matchVal3.okValue()
                                    return Result.Err<InboundPlainMessage?, io.github.kotlinmania.rustls.error.Error>(PeerMisbehaved.RejectedEarlyDataInterleavedWithHandshakeMessage.into())
                                }
                                // failed decryption during trial decryption.
                                matchVal3 is Result.Ok<*, *> && matchVal3.okValue() == null -> {
                                    val None = matchVal3.okValue()
                                    continue
                                }
                                matchVal3 is Result.Ok<*, *> && matchVal3.okValue() != null -> {
                                    val okValueVal1 = matchVal3.okValue()
                                    val message2 = okValueVal1
                                    message2
                                }
                                else -> {
                                    val err1 = matchVal3.errValue()
                                    return Result.Err<InboundPlainMessage?, io.github.kotlinmania.rustls.error.Error>(this.handleDeframeError(err1, state))
                                }
                            }
                        }
                    val wantCloseBeforeDecrypt = message3.wantCloseBeforeDecrypt
                    val plaintext = message3.plaintext
                    if (wantCloseBeforeDecrypt) {
                        this.commonState.sendCloseNotify()
                    }
                    break
                }
            if (!this.hsDeframer.isAligned() && message4.typ != ContentType.Handshake) {
                // "Handshake messages MUST NOT be interleaved with other record
                // types.  That is, if a handshake message is split over two or more
                // records, there MUST NOT be any other records between them."
                // https://www.rfc-editor.org/rfc/rfc8446#section-5.1
                return Result.Err<InboundPlainMessage?, io.github.kotlinmania.rustls.error.Error>(PeerMisbehaved.MessageInterleavedWithHandshakeMessage.into())
            }
            when (message4.payload.len()) {
                0 -> {
                    if (this.seenConsecutiveEmptyFragments == ALLOWED_CONSECUTIVE_EMPTY_FRAGMENTS_MAX) {
                        return Result.Err<InboundPlainMessage?, io.github.kotlinmania.rustls.error.Error>(PeerMisbehaved.TooManyEmptyFragments.into())
                    }
                    this.seenConsecutiveEmptyFragments += 1u.toUByte()
                }
                else -> {
                    this.seenConsecutiveEmptyFragments = 0u.toUByte()
                }
            }
            bufferProgress.addProcessed(processed)
            // do an end-run around the borrow checker, converting `message` (containing
            // a borrowed slice) to an unborrowed one (containing a `Range` into the
            // same buffer).  the reborrow happens inside the branch that returns the
            // message.
            //
            // is fixed by -Zpolonius
            // https://github.com/rust-lang/rfcs/blob/master/text/2094-nll.md#problem-case-3-conditional-control-flow-across-functions
            val unborrowed = InboundUnborrowedMessage.unborrow(locator, message4)
            if (unborrowed.typ != ContentType.Handshake) {
                val message5 = unborrowed.reborrow(Delocator.new(buffer))
                bufferProgress.addDiscard(processed)
                return Result.Ok<InboundPlainMessage?, io.github.kotlinmania.rustls.error.Error>(message5)
            }
            val message6 = unborrowed.reborrow(Delocator.new(buffer))
            this.hsDeframer.inputMessage(message6, locator, bufferProgress.processed())
            when (val tryResult = this.hsDeframer.coalesce(buffer)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<InboundPlainMessage?, io.github.kotlinmania.rustls.error.Error>(tryResult.errValue()) }
            this.commonState.alignedHandshake = this.hsDeframer.isAligned()
            if (this.hsDeframer.hasMessageReady()) {
                // trial decryption finishes with the first handshake message after it started.
                this.commonState.recordLayer.finishTrialDecryption()
                return Result.Ok<InboundPlainMessage?, io.github.kotlinmania.rustls.error.Error>(this.takeHandshakeMessage(buffer, bufferProgress))
            }
        }
    }

    public open fun handleDeframeError(error: io.github.kotlinmania.rustls.error.Error, state: State<Data>?): io.github.kotlinmania.rustls.error.Error =
        when (error) {
            is Error.InvalidMessage -> {
                val error1 = error
                if (this.commonState.isQuic()) {
                    this.commonState.quic.alert = AlertDescription.DecodeError
                    error1
                } else {
                    this.commonState.sendFatalAlert(AlertDescription.DecodeError, error1)
                }
            }
            Error.PeerSentOversizedRecord -> this.commonState.sendFatalAlert(AlertDescription.RecordOverflow, error)
            Error.DecryptError -> {
                if (state != null) {
                    val state1 = state
                    state1.handleDecryptError()
                }
                this.commonState.sendFatalAlert(AlertDescription.BadRecordMac, error)
            }
            else -> {
                val error2 = error
                error2
            }
        }

    public open fun processMsg(msg: InboundPlainMessage, state: State<Data>, sendablePlaintext: ChunkVecBuffer?): Result<State<Data>, io.github.kotlinmania.rustls.error.Error> {
        // Drop CCS messages during handshake in TLS1.3
        if (msg.typ == ContentType.ChangeCipherSpec && !this.commonState.mayReceiveApplicationData && this.commonState.isTls13()) {
            if (!msg.isValidCcs()) {
                // "An implementation which receives any other changeCipherSpec value or
                // which receives a protected changeCipherSpec record MUST abort the
                // handshake with an "unexpectedMessage" alert."
                return Result.Err<State<Data>, io.github.kotlinmania.rustls.error.Error>(this.commonState.sendFatalAlert(AlertDescription.UnexpectedMessage, PeerMisbehaved.IllegalMiddleboxChangeCipherSpec))
            }
            when (val tryResult = this.commonState.receivedTls13ChangeCipherSpec()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<State<Data>, io.github.kotlinmania.rustls.error.Error>(tryResult.errValue()) }
            return Result.Ok<State<Data>, io.github.kotlinmania.rustls.error.Error>(state)
        }
        // Now we can fully parse the message payload.
        val msg2 =
            run {
                val matchVal = Message.tryFrom(msg)
                when (matchVal) { is Result.Ok<*, *> -> {
                    val msg1 = matchVal.okValue()
                    msg1
                }; is Result.Err<*, *> -> {
                    val err = matchVal.errValue()
                    return Result.Err<State<Data>, io.github.kotlinmania.rustls.error.Error>(this.commonState.sendFatalAlert(AlertDescription.from(err), err))
                } }
            }
        // For alerts, we have separate logic.
        when (val matchVal1 = msg2.payload) {
            is MessagePayload.Alert -> {
                val (alert) = matchVal1
                when (val tryResult = this.commonState.processAlert(alert)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<State<Data>, io.github.kotlinmania.rustls.error.Error>(tryResult.errValue()) }
                return Result.Ok<State<Data>, io.github.kotlinmania.rustls.error.Error>(state)
            }
            else -> {}
        }
        return this.commonState.processMainProtocol(msg2, state, this.data, sendablePlaintext)
    }

    public open fun dangerousExtractSecrets(): Result<ExtractedSecrets, io.github.kotlinmania.rustls.error.Error> {
        return Result.Ok<ExtractedSecrets, io.github.kotlinmania.rustls.error.Error>(when (val tryResult = this.dangerousIntoKernelConnection()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtractedSecrets, io.github.kotlinmania.rustls.error.Error>(tryResult.errValue()) }.first)
    }

    public open fun dangerousIntoKernelConnection(): Result<Pair<ExtractedSecrets, KernelConnection<Data>>, io.github.kotlinmania.rustls.error.Error> {
        if (!this.commonState.enableSecretExtraction) {
            return Result.Err<Pair<ExtractedSecrets, KernelConnection<Data>>, io.github.kotlinmania.rustls.error.Error>(Error.General("Secret extraction is disabled".into()))
        }
        if (this.commonState.isHandshaking()) {
            return Result.Err<Pair<ExtractedSecrets, KernelConnection<Data>>, io.github.kotlinmania.rustls.error.Error>(Error.HandshakeNotComplete)
        }
        if (!this.commonState.sendableTls.isEmpty()) {
            return Result.Err<Pair<ExtractedSecrets, KernelConnection<Data>>, io.github.kotlinmania.rustls.error.Error>(Error.General("cannot convert into an KernelConnection while there are still buffered TLS records to send".into()))
        }
        val state = when (val tryResult = this.state) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<ExtractedSecrets, KernelConnection<Data>>, io.github.kotlinmania.rustls.error.Error>(tryResult.errValue()) }
        val recordLayer = this.commonState.recordLayer
        val secrets = when (val tryResult = state.extractSecrets()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<ExtractedSecrets, KernelConnection<Data>>, io.github.kotlinmania.rustls.error.Error>(tryResult.errValue()) }
        val secrets1 = ExtractedSecrets(tx = Pair(recordLayer.writeSeq(), secrets.tx), rx = Pair(recordLayer.readSeq(), secrets.rx))
        val state1 = when (val tryResult = state.intoExternalState()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<ExtractedSecrets, KernelConnection<Data>>, io.github.kotlinmania.rustls.error.Error>(tryResult.errValue()) }
        val external = when (val tryResult = KernelConnection.new(state1, this.commonState)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<ExtractedSecrets, KernelConnection<Data>>, io.github.kotlinmania.rustls.error.Error>(tryResult.errValue()) }
        return Result.Ok<Pair<ExtractedSecrets, KernelConnection<Data>>, io.github.kotlinmania.rustls.error.Error>(Pair(secrets1, external))
    }

    public open fun <T : AsMut<List<UByte>>> exportKeyingMaterial(output: T, label: List<UByte>, context: List<UByte>?): Result<T, io.github.kotlinmania.rustls.error.Error> {
        if (output.asMut().isEmpty()) {
            return Result.Err<T, io.github.kotlinmania.rustls.error.Error>(Error.General("export_keying_material with zero-length output".into()))
        }
        return run {
            val matchVal = this.state.asRef()
            when (matchVal) { is Result.Ok<*, *> -> {
                val st = matchVal.okValue()
                st.exportKeyingMaterial(output.asMut(), label, context).map({ output })
            }; is Result.Err<*, *> -> {
                val e = matchVal.errValue()
                Result.Err<T, io.github.kotlinmania.rustls.error.Error>(e.clone())
            } }
        }
    }

    /**
     * Trigger a `refreshTrafficKeys` if required by `CommonState`.
     */
    public open fun maybeRefreshTrafficKeys() {
        if (take(this.commonState.refreshTrafficKeysPending)) {
            this.refreshTrafficKeys()
        }
    }

    public open fun refreshTrafficKeys(): Result<Unit, io.github.kotlinmania.rustls.error.Error> =
        run {
            val matchVal = this.state
            when (matchVal) { is Result.Ok<*, *> -> {
                val st = matchVal.okValue()
                st.sendKeyUpdateRequest(this.commonState)
            }; is Result.Err<*, *> -> {
                val e = matchVal.errValue()
                Result.Err<Unit, io.github.kotlinmania.rustls.error.Error>(e.clone())
            } }
        }

    public companion object {
        public operator fun <Data> invoke(
            state: Result<State<Data>, io.github.kotlinmania.rustls.error.Error>,
            data: Data,
            commonState: CommonState,
            hsDeframer: HandshakeDeframer,
            seenConsecutiveEmptyFragments: UByte,
        ): ConnectionCore<Data> = ConnectionCore<Data>(
            stateCtorArg = state,
            data = data,
            commonState = commonState,
            hsDeframer = hsDeframer,
            seenConsecutiveEmptyFragments = seenConsecutiveEmptyFragments,
        )

        public fun <Data> new(state: State<Data>, data: Data, commonState: CommonState): ConnectionCore<Data> = ConnectionCore(state = Result.Ok<State<Data>, io.github.kotlinmania.rustls.error.Error>(state), data = data, commonState = commonState, hsDeframer = HandshakeDeframer.default(), seenConsecutiveEmptyFragments = 0u.toUByte())
    }
}

/**
 * Data specific to the peer's side (client or server).
 */
public interface SideData

/**
 * An InboundPlainMessage which does not borrow its payload, but
 * references a range that can later be borrowed.
 */
public open class InboundUnborrowedMessage(
    public var typ: ContentType,
    public var version: ProtocolVersion,
    public var bounds: IntRange,
) {
    public open fun reborrow(delocator: Delocator): InboundPlainMessage = InboundPlainMessage(typ = this.typ, version = this.version, payload = delocator.sliceFromRange(this.bounds))

    public companion object {
        public fun unborrow(locator: Locator, msg: InboundPlainMessage): InboundUnborrowedMessage = InboundUnborrowedMessage(typ = msg.typ, version = msg.version, bounds = locator.locate(msg.payload))
    }
}

/**
 * cf. BoringSSL's `kMaxEmptyRecords`
 * <https://github.com/google/boringssl/blob/dec5989b793c56ad4dd32173bd2d8595ca78b398/ssl/tlsRecord.cc#L124-L128>
 */
public val ALLOWED_CONSECUTIVE_EMPTY_FRAGMENTS_MAX: UByte = 32u.toUByte()
