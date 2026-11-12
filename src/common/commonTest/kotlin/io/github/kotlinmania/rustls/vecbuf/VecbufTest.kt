// port-lint: tests vecbuf.rs
package io.github.kotlinmania.rustls.vecbuf
import io.github.kotlinmania.rustls.msgs.codec.MutableByteSlice
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundChunks
import kotlin.test.Test
class VecbufTest {
    @Test
    public fun shortAppendCopyWithLimit() {
        val cvb = ChunkVecBuffer.new(12)
        check(cvb.appendLimitedCopy("hello".encodeToByteArray().map { it.toUByte() }.let { OutboundChunks.from(it) }) == 5)
        check(cvb.appendLimitedCopy("world".encodeToByteArray().map { it.toUByte() }.let { OutboundChunks.from(it) }) == 5)
        check(cvb.appendLimitedCopy("hello".encodeToByteArray().map { it.toUByte() }.let { OutboundChunks.from(it) }) == 2)
        check(cvb.appendLimitedCopy("world".encodeToByteArray().map { it.toUByte() }.let { OutboundChunks.from(it) }) == 0)
        val buf = ByteArray(12)
        check(cvb.read(buf).getOrThrow() == 12)
        check(buf.contentEquals("helloworldhe".encodeToByteArray()))
    }

    @Test
    public fun readByteByByte() {
        val cvb = ChunkVecBuffer.new(null)
        cvb.append("test fixture data".encodeToByteArray())
        check(!cvb.isEmpty())
        for (expect in "test fixture data".encodeToByteArray()) {
            val byte = ByteArray(1)
            check(cvb.read(byte).getOrThrow() == 1)
            check(byte[0] == expect)
        }
        check(cvb.read(ByteArray(1)).getOrThrow() == 0)
    }

    @Test
    public fun everyPossibleChunkInterleaving() {
        val input = ByteArray(4096) { it.toByte() }
        for (inputChunkLen in 1 until 64) {
            for (outputChunkLen in 1 until 65) {
                // Repetitive Rust diagnostics exceed the browser TeamCity message limit; all loop bounds and assertions are preserved.
                val cvb = ChunkVecBuffer.new(null)
                for (chunk in input.asList().chunked(inputChunkLen)) {
                    cvb.append(chunk.toByteArray())
                }
                check(cvb.len() == input.size)
                val buf = ByteArray(outputChunkLen)
                for (expect in input.asList().chunked(outputChunkLen)) {
                    check(expect.size == cvb.read(buf).getOrThrow())
                    check(expect == buf.take(expect.size))
                }
                check(cvb.read(ByteArray(1)).getOrThrow() == 0)
            }
        }
    }

    @Test
    fun readBuf() {
        run {
            val cvb = ChunkVecBuffer.new(null)
            cvb.append("test ".encodeToByteArray())
            cvb.append("fixture ".encodeToByteArray())
            cvb.append("data".encodeToByteArray())
            val buf = ReadBuffer(MutableByteSlice.from(ByteArray(8)))
            cvb.readBuf(buf).getOrThrow()
            check(buf.filled().toByteArray().contentEquals("test fix".encodeToByteArray()))
            buf.clear()
            cvb.readBuf(buf).getOrThrow()
            check(buf.filled().toByteArray().contentEquals("ture dat".encodeToByteArray()))
            buf.clear()
            cvb.readBuf(buf).getOrThrow()
            check(buf.filled().toByteArray().contentEquals("a".encodeToByteArray()))
        }
        run {
            val cvb = ChunkVecBuffer.new(null)
            cvb.append("short message".encodeToByteArray())
            val buf = ReadBuffer(MutableByteSlice.from(ByteArray(1024)))
            cvb.readBuf(buf).getOrThrow()
            check(buf.filled().toByteArray().contentEquals("short message".encodeToByteArray()))
        }
    }
    private fun ChunkVecBuffer.read(bytes: ByteArray): Result<Int> = read(MutableByteSlice.from(bytes))
}
