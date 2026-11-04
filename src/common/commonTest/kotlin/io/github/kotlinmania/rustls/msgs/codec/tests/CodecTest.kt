// port-lint: tests src/msgs/codec.rs
package io.github.kotlinmania.rustls.msgs.codec.tests

import io.github.kotlinmania.rustls.msgs.codec.LengthPrefixedBuffer
import io.github.kotlinmania.rustls.msgs.codec.ListLength
import kotlin.test.Test

class CodecTest {
    @Test
    public fun interruptedLengthPrefixedBufferLeavesMaximumLength() {
        val buf = mutableListOf<UByte>()
        val nested = LengthPrefixedBuffer.new(ListLength.U16, buf)
        nested.buf.add(0xaau)
        check(nested.buf == mutableListOf<UByte>(0xffu, 0xffu, 0xaau))
        // <- if the buffer is accidentally read here, there is no possibility
        // that the contents of the length-prefixed buffer are interpreted
        // as a subsequent encoding (perhaps allowing injection of a different
        // extension)
        nested.close()
        check(buf == mutableListOf<UByte>(0x00u, 0x01u, 0xaau))
    }
}
