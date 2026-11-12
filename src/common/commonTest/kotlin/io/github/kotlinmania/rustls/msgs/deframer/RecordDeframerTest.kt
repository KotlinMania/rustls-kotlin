// port-lint: tests msgs/deframer/mod.rs
package io.github.kotlinmania.rustls.msgs.deframer

import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.msgs.codec.MutableByteSlice
import kotlin.test.Test

class RecordDeframerTest {
    @Test
    public fun iteratorEmptyBeforeHeaderReceived() {
        check(DeframerIter.new(buffer(listOf())).next() == null)
        check(DeframerIter.new(buffer(listOf<UByte>(0x16u))).next() == null)
        check(DeframerIter.new(buffer(listOf<UByte>(0x16u, 0x03u))).next() == null)
        check(DeframerIter.new(buffer(listOf<UByte>(0x16u, 0x03u, 0x03u))).next() == null)
        check(DeframerIter.new(buffer(listOf<UByte>(0x16u, 0x03u, 0x03u, 0x00u))).next() == null)
        check(DeframerIter.new(buffer(listOf<UByte>(0x16u, 0x03u, 0x03u, 0x00u, 0x01u))).next() == null)
    }

    @Test
    public fun iterateOneMessage() {
        val buffer = listOf<UByte>(0x17u, 0x03u, 0x03u, 0x00u, 0x01u, 0x00u)
        val iter = DeframerIter.new(buffer(buffer))
        check(iter.next()!!.getOrThrow().typ == ContentType.ApplicationData)
        check(iter.bytesConsumed() == 6)
        check(iter.next() == null)
    }

    @Test
    public fun iterateTwoMessages() {
        val buffer = listOf<UByte>(0x16u, 0x03u, 0x03u, 0x00u, 0x01u, 0x00u, 0x17u, 0x03u, 0x03u, 0x00u, 0x01u, 0x00u)
        val iter = DeframerIter.new(buffer(buffer))
        check(iter.next()!!.getOrThrow().typ == ContentType.Handshake)
        check(iter.bytesConsumed() == 6)
        check(iter.next()!!.getOrThrow().typ == ContentType.ApplicationData)
        check(iter.bytesConsumed() == 12)
        check(iter.next() == null)
    }

// Upstream iteratorInvalidProtocolVersionRejected awaits absent tmp/rustls/src/testdata/deframer-invalid-version.bin.

// Upstream iteratorInvalidContentTypeRejected awaits absent tmp/rustls/src/testdata/deframer-invalid-contenttype.bin.

// Upstream iteratorExcessMessageLengthRejected awaits absent tmp/rustls/src/testdata/deframer-invalid-length.bin.

// Upstream iteratorZeroMessageLengthRejected awaits absent tmp/rustls/src/testdata/deframer-invalid-empty.bin.

// Upstream iteratorOverManyMessages awaits absent tmp/rustls/src/testdata/deframer-test.1.bin.

    @Test
    public fun exerciseFuzzDeframer() {
        fuzzDeframer(listOf<UByte>(0xffu, 0xffu, 0xffu, 0xffu, 0xffu))
        for (prefix in 0 until 7) {
            fuzzDeframer(listOf<UByte>(0x16u, 0x03u, 0x03u, 0x00u, 0x01u, 0xffu).take(prefix))
        }
    }

    private fun buffer(bytes: List<UByte>): MutableByteSlice = MutableByteSlice.from(bytes.map { it.toByte() }.toByteArray())
}
