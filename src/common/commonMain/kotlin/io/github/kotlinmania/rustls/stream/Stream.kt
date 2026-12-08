// port-lint: source stream.rs
package io.github.kotlinmania.rustls.stream

import io.github.kotlinmania.rustlang.core.error.Error
import io.github.kotlinmania.rustls.conn.SideData
import io.github.kotlinmania.rustlang.core.result.Result as RustResult

/**
 * This type implements `io.Read` and `io.Write`, encapsulating
 * a Connection `C` and an underlying transport `T`, such as a socket.
 *
 * Relies on [ConnectionCommon.completeIo] to perform the necessary I/O.
 *
 * This allows you to use a rustls Connection like a normal stream.
 */
public open class Stream<C, T>(
    /**
     * Our TLS connection
     */
    public var conn: C,
    /**
     * The underlying transport, like a socket
     */
    public var sock: T,
) where T : Read<T>, T : Write<T> {
    public companion object
}

/**
 * Make a new Stream using the Connection `conn` and socket-like object
 * `sock`.  This does not fail and does no IO.
 */
public fun <C, T, S> Stream.Companion.new(conn: C, sock: T): Stream<C, T> where T : Read<T>, T : Write<T>, S : SideData = Stream(conn = conn, sock = sock)

/**
 * If we're handshaking, complete all the IO for that.
 * If we have data to write, write it all.
 */
public fun <C, T, S> Stream<C, T>.completePriorIo(): Result<Unit> where T : Read<T>, T : Write<T>, S : SideData {
    if (this.conn.isHandshaking()) {
        when (val tryResult = this.conn.completeIo(this.sock)) { is RustResult.Ok<*, *> -> tryResult.okValue(); is RustResult.Err<*, *> -> return RustResult.Err<Unit, io.github.kotlinmania.rustlang.core.error.Error>(tryResult.errValue()) }
    }
    if (this.conn.wantsWrite()) {
        when (val tryResult = this.conn.completeIo(this.sock)) { is RustResult.Ok<*, *> -> tryResult.okValue(); is RustResult.Err<*, *> -> return RustResult.Err<Unit, io.github.kotlinmania.rustlang.core.error.Error>(tryResult.errValue()) }
    }
    return RustResult.Ok<Unit, io.github.kotlinmania.rustlang.core.error.Error>(Unit)
}

public fun <C, T, S> Stream<C, T>.prepareRead(): Result<Unit> where T : Read<T>, T : Write<T>, S : SideData {
    when (val tryResult = this.completePriorIo()) { is RustResult.Ok<*, *> -> tryResult.okValue(); is RustResult.Err<*, *> -> return RustResult.Err<Unit, io.github.kotlinmania.rustlang.core.error.Error>(tryResult.errValue()) }
    // We call completeIo() in a loop since a single call may read only
    // a partial packet from the underlying transport. A full packet is
    // needed to get more plaintext, which we must do if EOF has not been
    // hit.
    while (this.conn.wantsRead()) {
        if (when (val tryResult = this.conn.completeIo(this.sock)) { is RustResult.Ok<*, *> -> tryResult.okValue(); is RustResult.Err<*, *> -> return RustResult.Err<Unit, io.github.kotlinmania.rustlang.core.error.Error>(tryResult.errValue()) }.first == 0) {
            break
        }
    }
    return RustResult.Ok<Unit, io.github.kotlinmania.rustlang.core.error.Error>(Unit)
}

// Implements `BufRead.fillBuf` but with more flexible scopes, so StreamOwned can reuse it
public fun <C, T, S> Stream<C, T>.fillBuf(): Result<List<UByte>> where T : Read<T>, T : Write<T>, S : SideData {
    when (val tryResult = this.prepareRead()) { is RustResult.Ok<*, *> -> tryResult.okValue(); is RustResult.Err<*, *> -> return RustResult.Err<List<UByte>, io.github.kotlinmania.rustlang.core.error.Error>(tryResult.errValue()) }
    return this.conn.reader().intoFirstChunk()
}

public fun <C, T, S> Stream<C, T>.read(buf: MutableList<UByte>): Result<Int> where T : Read<T>, T : Write<T>, S : SideData {
    when (val tryResult = this.prepareRead()) { is RustResult.Ok<*, *> -> tryResult.okValue(); is RustResult.Err<*, *> -> return RustResult.Err<Int, io.github.kotlinmania.rustlang.core.error.Error>(tryResult.errValue()) }
    return this.conn.reader().read(buf)
}

public fun <C, T, S> Stream<C, T>.readBuf(cursor: BorrowedCursor): Result<Unit> where T : Read<T>, T : Write<T>, S : SideData {
    when (val tryResult = this.prepareRead()) { is RustResult.Ok<*, *> -> tryResult.okValue(); is RustResult.Err<*, *> -> return RustResult.Err<Unit, io.github.kotlinmania.rustlang.core.error.Error>(tryResult.errValue()) }
    return this.conn.reader().readBuf(cursor)
}

public fun <C, T, S> Stream<C, T>.consume(amt: Int) where T : Read<T>, T : Write<T>, S : SideData {
    this.conn.reader().consume(amt)
}

public fun <C, T, S> Stream<C, T>.write(buf: List<UByte>): Result<Int> where T : Read<T>, T : Write<T>, S : SideData {
    when (val tryResult = this.completePriorIo()) { is RustResult.Ok<*, *> -> tryResult.okValue(); is RustResult.Err<*, *> -> return RustResult.Err<Int, io.github.kotlinmania.rustlang.core.error.Error>(tryResult.errValue()) }
    val len = when (val tryResult = this.conn.writer().write(buf)) { is RustResult.Ok<*, *> -> tryResult.okValue(); is RustResult.Err<*, *> -> return RustResult.Err<Int, io.github.kotlinmania.rustlang.core.error.Error>(tryResult.errValue()) }
    // Try to write the underlying transport here, but don't let
    // any errors mask the fact we've consumed `len` bytes.
    // Callers will learn of permanent errors on the next call.
    this.conn.completeIo(this.sock)
    return RustResult.Ok<Int, io.github.kotlinmania.rustlang.core.error.Error>(len)
}

public fun <C, T, S> Stream<C, T>.writeVectored(bufs: List<IoSlice>): Result<Int> where T : Read<T>, T : Write<T>, S : SideData {
    when (val tryResult = this.completePriorIo()) { is RustResult.Ok<*, *> -> tryResult.okValue(); is RustResult.Err<*, *> -> return RustResult.Err<Int, io.github.kotlinmania.rustlang.core.error.Error>(tryResult.errValue()) }
    val len = when (val tryResult = this.conn.writer().writeVectored(bufs)) { is RustResult.Ok<*, *> -> tryResult.okValue(); is RustResult.Err<*, *> -> return RustResult.Err<Int, io.github.kotlinmania.rustlang.core.error.Error>(tryResult.errValue()) }
    // Try to write the underlying transport here, but don't let
    // any errors mask the fact we've consumed `len` bytes.
    // Callers will learn of permanent errors on the next call.
    this.conn.completeIo(this.sock)
    return RustResult.Ok<Int, io.github.kotlinmania.rustlang.core.error.Error>(len)
}

public fun <C, T, S> Stream<C, T>.flush(): Result<Unit> where T : Read<T>, T : Write<T>, S : SideData {
    when (val tryResult = this.completePriorIo()) { is RustResult.Ok<*, *> -> tryResult.okValue(); is RustResult.Err<*, *> -> return RustResult.Err<Unit, io.github.kotlinmania.rustlang.core.error.Error>(tryResult.errValue()) }
    when (val tryResult = this.conn.writer().flush()) { is RustResult.Ok<*, *> -> tryResult.okValue(); is RustResult.Err<*, *> -> return RustResult.Err<Unit, io.github.kotlinmania.rustlang.core.error.Error>(tryResult.errValue()) }
    if (this.conn.wantsWrite()) {
        when (val tryResult = this.conn.completeIo(this.sock)) { is RustResult.Ok<*, *> -> tryResult.okValue(); is RustResult.Err<*, *> -> return RustResult.Err<Unit, io.github.kotlinmania.rustlang.core.error.Error>(tryResult.errValue()) }
    }
    return RustResult.Ok<Unit, io.github.kotlinmania.rustlang.core.error.Error>(Unit)
}

/**
 * This type implements `io.Read` and `io.Write`, encapsulating
 * and owning a Connection `C` and an underlying transport `T`, such as a socket.
 *
 * Relies on [ConnectionCommon.completeIo] to perform the necessary I/O.
 *
 * This allows you to use a rustls Connection like a normal stream.
 */
public open class StreamOwned<C, T>(
    /**
     * Our connection
     */
    public var conn: C,
    /**
     * The underlying transport, like a socket
     */
    public var sock: T,
) where T : Read<T>, T : Write<T> {
    public companion object
}

/**
 * Make a new StreamOwned taking the Connection `conn` and socket-like
 * object `sock`.  This does not fail and does no IO.
 *
 * This is the same as `Stream.new` except `conn` and `sock` are
 * moved into the StreamOwned.
 */
public fun <C, T, S> StreamOwned.Companion.new(conn: C, sock: T): StreamOwned<C, T> where T : Read<T>, T : Write<T>, S : SideData = StreamOwned(conn = conn, sock = sock)

/**
 * Get a reference to the underlying socket
 */
public fun <C, T, S> StreamOwned<C, T>.getRef(): T where T : Read<T>, T : Write<T>, S : SideData = this.sock

/**
 * Get a mutable reference to the underlying socket
 */
public fun <C, T, S> StreamOwned<C, T>.getMut(): kotlin.reflect.KMutableProperty0<T> where T : Read<T>, T : Write<T>, S : SideData {
    return this::sock
}

/**
 * Extract the `conn` and `sock` parts from the `StreamOwned`
 */
public fun <C, T, S> StreamOwned<C, T>.intoParts(): Pair<C, T> where T : Read<T>, T : Write<T>, S : SideData = Pair(this.conn, this.sock)

public fun <C, T, S> StreamOwned<C, T>.asStream(): Stream<C, T> where T : Read<T>, T : Write<T>, S : SideData = Stream(conn = this.conn, sock = this.sock)

public fun <C, T, S> StreamOwned<C, T>.read(buf: MutableList<UByte>): Result<Int> where T : Read<T>, T : Write<T>, S : SideData = this.asStream().read(buf)

public fun <C, T, S> StreamOwned<C, T>.readBuf(cursor: BorrowedCursor): Result<Unit> where T : Read<T>, T : Write<T>, S : SideData = this.asStream().readBuf(cursor)

public fun <C, T, S> StreamOwned<C, T>.fillBuf(): Result<List<UByte>> where T : Read<T>, T : Write<T>, S : SideData = this.asStream().fillBuf()

public fun <C, T, S> StreamOwned<C, T>.consume(amt: Int) where T : Read<T>, T : Write<T>, S : SideData {
    this.asStream().consume(amt)
}

public fun <C, T, S> StreamOwned<C, T>.write(buf: List<UByte>): Result<Int> where T : Read<T>, T : Write<T>, S : SideData = this.asStream().write(buf)

public fun <C, T, S> StreamOwned<C, T>.flush(): Result<Unit> where T : Read<T>, T : Write<T>, S : SideData = this.asStream().flush()
