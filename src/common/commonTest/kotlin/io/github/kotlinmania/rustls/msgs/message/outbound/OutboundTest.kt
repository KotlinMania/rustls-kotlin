// port-lint: tests msgs/message/outbound.rs
package io.github.kotlinmania.rustls.msgs.message.outbound
import kotlin.test.Test
class OutboundTest {
    @Test
    public fun splitAtWithSingleSlice() {
        val owner: List<UByte> = listOf<UByte>(0u, 1u, 2u, 3u, 4u, 5u, 6u, 7u)
        val borrowedPayload = OutboundChunks.Single(owner)
        val (before, after) = borrowedPayload.splitAt(6)
        println("before:$before\nafter:$after")
        check(before.toVec() == listOf<UByte>(0u, 1u, 2u, 3u, 4u, 5u))
        check(after.toVec() == listOf<UByte>(6u, 7u))
    }

    @Test
    public fun splitAtWithMultipleSlices() {
        val owner: List<List<UByte>> = mutableListOf(listOf<UByte>(0u, 1u, 2u, 3u), listOf<UByte>(4u, 5u), listOf<UByte>(6u, 7u, 8u), listOf<UByte>(9u, 10u, 11u, 12u))
        val borrowedPayload = OutboundChunks.new(owner)
        val (before, after) = borrowedPayload.splitAt(3)
        println("before:$before\nafter:$after")
        check(before.toVec() == listOf<UByte>(0u, 1u, 2u))
        check(after.toVec() == listOf<UByte>(3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u, 11u, 12u))
        val (before1, after1) = borrowedPayload.splitAt(8)
        println("before:$before\nafter:$after")
        check(before1.toVec() == listOf<UByte>(0u, 1u, 2u, 3u, 4u, 5u, 6u, 7u))
        check(after1.toVec() == listOf<UByte>(8u, 9u, 10u, 11u, 12u))
        val (before2, after2) = borrowedPayload.splitAt(11)
        println("before:$before\nafter:$after")
        check(before2.toVec() == listOf<UByte>(0u, 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u))
        check(after2.toVec() == listOf<UByte>(11u, 12u))
    }

    @Test
    public fun splitOutOfBounds() {
        val owner: List<List<UByte>> = mutableListOf(listOf<UByte>(0u, 1u, 2u, 3u), listOf<UByte>(4u, 5u), listOf<UByte>(6u, 7u, 8u), listOf<UByte>(9u, 10u, 11u, 12u))
        val singlePayload = OutboundChunks.Single(owner[0])
        val (before, after) = singlePayload.splitAt(17)
        println("before:$before\nafter:$after")
        check(before.toVec() == listOf<UByte>(0u, 1u, 2u, 3u))
        check(after.isEmpty())
        val multiplePayload = OutboundChunks.new(owner)
        val (before1, after1) = multiplePayload.splitAt(17)
        println("before:$before\nafter:$after")
        check(before1.toVec() == listOf<UByte>(0u, 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u, 11u, 12u))
        check(after1.isEmpty())
        val emptyPayload = OutboundChunks.newEmpty()
        val (before2, after2) = emptyPayload.splitAt(17)
        println("before:$before\nafter:$after")
        check(before2.isEmpty())
        check(after2.isEmpty())
    }

    @Test
    public fun emptySlicesMixed() {
        val owner: List<List<UByte>> = mutableListOf(listOf(), listOf(), listOf<UByte>(0u), listOf(), listOf<UByte>(1u, 2u), listOf(), listOf<UByte>(3u), listOf<UByte>(4u), listOf(), listOf())
        var borrowedPayload = OutboundChunks.new(owner)
        var fragmentCount = 0
        val expectedFragments: List<List<UByte>> = listOf(listOf<UByte>(0u, 1u), listOf<UByte>(2u, 3u), listOf<UByte>(4u))
        while (!borrowedPayload.isEmpty()) {
            val split = borrowedPayload.splitAt(2)
            val fragment = split.before
            borrowedPayload = split.after
            println("$fragment")
            check(expectedFragments[fragmentCount] == fragment.toVec())
            fragmentCount += 1
        }
        check(fragmentCount == expectedFragments.size)
    }

    @Test
    public fun exhaustiveSplitting() {
        val owner: List<UByte> = (0 until 127).map { it.toUByte() }
        val slices = (0 until 7).map { i -> owner.subList((1 shl i) - 1, (1 shl (i + 1)) - 1) }
        val payload = OutboundChunks.new(slices)
        check(payload.toVec() == owner)
        println("$payload")
        for (start in 0 until 128) {
            for (end in start until 128) {
                for (mid in 0 until (end - start)) {
                    val witness = owner.subList(start, end)
                    val splitPayload =
                        payload
                            .splitAt(end)
                            .before
                            .splitAt(start)
                            .after
                            .splitAt(mid)
                    check(witness.take(mid) == splitPayload.before.toVec())
                    check(witness.drop(mid) == splitPayload.after.toVec())
                }
            }
        }
    }
}
