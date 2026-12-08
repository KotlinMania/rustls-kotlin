// port-lint: tests msgs/codec.rs
package io.github.kotlinmania.rustls.msgs.codec

public class CodecInlineTests {
    @kotlin.test.Test
    public fun interruptedLengthPrefixedBufferLeavesMaximumLength() {
        val buf = mutableListOf()
        val nested = LengthPrefixedBuffer.new(ListLength.U16, buf)
        nested.buf.push(0xaa)
        check(nested.buf == mutableListOf(0xff, 0xff, 0xaa))
        // <- if the buffer is accidentally read here, there is no possibility
        // that the contents of the length-prefixed buffer are interpreted
        // as a subsequent encoding (perhaps allowing injection of a different
        // extension)
        (nested).let { }
        check(buf == mutableListOf(0x00, 0x01, 0xaa))
    }
}
