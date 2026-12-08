// port-lint: tests server/server_conn.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.server.serverconn

public class ServerConnInlineTests {
    // these branches not reachable externally, unless something else goes wrong.
    @kotlin.test.Test
    public fun testReadInNewState() {
        check("${EarlyDataState.default().read(UByteArray(5) { 0u.toUByte() })}" == "Err(Kind(BrokenPipe))")
    }

    @kotlin.test.Test
    public fun testReadBufInNewState() {
        val buf = UByteArray(5) { 0u.toUByte() }
        val buf1: BorrowedBuf = buf.asMutSlice().into()
        check("${EarlyDataState.default().readBuf(buf1.unfilled())}" == "Err(Kind(BrokenPipe))")
    }
}
