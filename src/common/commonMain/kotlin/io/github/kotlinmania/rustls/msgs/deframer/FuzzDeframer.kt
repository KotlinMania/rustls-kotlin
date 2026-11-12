package io.github.kotlinmania.rustls.msgs.deframer

import io.github.kotlinmania.rustls.msgs.codec.MutableByteSlice

public fun fuzzDeframer(data: List<UByte>) {
    val buf = data.map { it.toByte() }.toByteArray()
    val iter = DeframerIter.new(MutableByteSlice.from(buf))
    for (message in iter) {
        if (message.isFailure) {
            break
        }
    }
    check(iter.bytesConsumed() <= buf.size)
}
