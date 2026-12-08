// port-lint: tests vecbuf.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.vecbuf

import io.github.kotlinmania.rustlang.core.mem.PrimitiveLayouts
import io.github.kotlinmania.rustlang.core.mem.maybeuninit.MaybeUninit
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.chunks
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len

public class VecbufInlineTests {
    @kotlin.test.Test
    public fun shortAppendCopyWithLimit() {
        val cvb = ChunkVecBuffer.new(12)
        check(cvb.appendLimitedCopy("hello".encodeToByteArray().into()) == 5)
        check(cvb.appendLimitedCopy("world".encodeToByteArray().into()) == 5)
        check(cvb.appendLimitedCopy("hello".encodeToByteArray().into()) == 2)
        check(cvb.appendLimitedCopy("world".encodeToByteArray().into()) == 0)
        val buf = UByteArray(12) { 0u.toUByte() }
        check(cvb.read(buf).unwrap() == 12)
        check(buf.toVec() == "helloworldhe".encodeToByteArray().toVec())
    }

    @kotlin.test.Test
    public fun readByteByByte() {
        val cvb = ChunkVecBuffer.new(null)
        cvb.append("test fixture data".encodeToByteArray().toVec())
        check(!cvb.isEmpty())
        for (expect in "test fixture data".encodeToByteArray()) {
            val byte = mutableListOf(0)
            check(cvb.read(byte).unwrap() == 1)
            check(byte[0] == expect)
        }
        check(cvb.read(listOf(0)).unwrap() == 0)
    }

    @kotlin.test.Test
    public fun everyPossibleChunkInterleaving() {
        val input = (0..0xffu.toUByte()).cycle().take(4096).toMutableList()
        for (inputChunkLen in 1 until 64) {
            for (outputChunkLen in 1 until 65) {
                println("check input=$inputChunkLen output=$outputChunkLen")
                val cvb = ChunkVecBuffer.new(null)
                for (chunk in input.chunks(inputChunkLen)) {
                    cvb.append(chunk.toVec())
                }
                check(cvb.len() == input.size)
                val buf = MutableList((outputChunkLen).toInt()) { 0u.toUByte() }
                for (expect in input.chunks(outputChunkLen)) {
                    check(expect.len() == cvb.read(buf).unwrap())
                    check(expect == buf[0 until expect.len()])
                }
                check(cvb.read(listOf(0)).unwrap() == 0)
            }
        }
    }

    @kotlin.test.Test
    public fun readBuf() {
        run {
            val cvb = ChunkVecBuffer.new(null)
            cvb.append("test ".encodeToByteArray().toVec())
            cvb.append("fixture ".encodeToByteArray().toVec())
            cvb.append("data".encodeToByteArray().toVec())
            val buf = run { val repeatElem0 = MaybeUninit.uninit(PrimitiveLayouts.U8); MutableList(8) { repeatElem0 } }
            val buf1: BorrowedBuf = buf.asMutSlice().into()
            cvb.readBuf(buf1.unfilled()).unwrap()
            check(buf1.filled() == "test fix".encodeToByteArray())
            buf1.clear()
            cvb.readBuf(buf1.unfilled()).unwrap()
            check(buf1.filled() == "ture dat".encodeToByteArray())
            buf1.clear()
            cvb.readBuf(buf1.unfilled()).unwrap()
            check(buf1.filled() == "a".encodeToByteArray())
        }
        run {
            val cvb1 = ChunkVecBuffer.new(null)
            cvb1.append("short message".encodeToByteArray().toVec())
            val buf2 = run { val repeatElem1 = MaybeUninit.uninit(PrimitiveLayouts.U8); MutableList(1024) { repeatElem1 } }
            val buf3: BorrowedBuf = buf2.asMutSlice().into()
            cvb1.readBuf(buf3.unfilled()).unwrap()
            check(buf3.filled() == "short message".encodeToByteArray())
        }
    }
}
