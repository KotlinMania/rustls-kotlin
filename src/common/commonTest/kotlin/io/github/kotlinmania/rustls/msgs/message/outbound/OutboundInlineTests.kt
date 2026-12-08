// port-lint: tests msgs/message/outbound.rs
package io.github.kotlinmania.rustls.msgs.message.outbound

import io.github.kotlinmania.rustlang.core.slice.splitAt
import io.github.kotlinmania.rustlang.core.str.splitAt

public class OutboundInlineTests {
    @kotlin.test.Test
    public fun splitAtWithSingleSlice() {
        val owner: List<UByte> = listOf(0u.toUByte(), 1u.toUByte(), 2u.toUByte(), 3u.toUByte(), 4u.toUByte(), 5u.toUByte(), 6u.toUByte(), 7u.toUByte())
        val borrowedPayload = OutboundChunks.Single(owner)
        val (before, after) = borrowedPayload.splitAt(6)
        println("before:$before\nafter:$after")
        check(before.toVec() == listOf(0, 1, 2, 3, 4, 5))
        check(after.toVec() == listOf(6, 7))
    }

    @kotlin.test.Test
    public fun splitAtWithMultipleSlices() {
        val owner: List<List<UByte>> = mutableListOf(listOf(0u.toUByte(), 1u.toUByte(), 2u.toUByte(), 3u.toUByte()), listOf(4u.toUByte(), 5u.toUByte()), listOf(6u.toUByte(), 7u.toUByte(), 8u.toUByte()), listOf(9u.toUByte(), 10u.toUByte(), 11u.toUByte(), 12u.toUByte()))
        val borrowedPayload = OutboundChunks.new(owner)
        val (before, after) = borrowedPayload.splitAt(3)
        println("before:$before\nafter:$after")
        check(before.toVec() == listOf(0, 1, 2))
        check(after.toVec() == listOf(3, 4, 5, 6, 7, 8, 9, 10, 11, 12))
        val (before1, after1) = borrowedPayload.splitAt(8)
        println("before:$before\nafter:$after")
        check(before1.toVec() == listOf(0, 1, 2, 3, 4, 5, 6, 7))
        check(after1.toVec() == listOf(8, 9, 10, 11, 12))
        val (before2, after2) = borrowedPayload.splitAt(11)
        println("before:$before\nafter:$after")
        check(before2.toVec() == listOf(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10))
        check(after2.toVec() == listOf(11, 12))
    }

    @kotlin.test.Test
    public fun splitOutOfBounds() {
        val owner: List<List<UByte>> = mutableListOf(listOf(0u.toUByte(), 1u.toUByte(), 2u.toUByte(), 3u.toUByte()), listOf(4u.toUByte(), 5u.toUByte()), listOf(6u.toUByte(), 7u.toUByte(), 8u.toUByte()), listOf(9u.toUByte(), 10u.toUByte(), 11u.toUByte(), 12u.toUByte()))
        val singlePayload = OutboundChunks.Single(owner[0])
        val (before, after) = singlePayload.splitAt(17)
        println("before:$before\nafter:$after")
        check(before.toVec() == listOf(0, 1, 2, 3))
        check(after.isEmpty())
        val multiplePayload = OutboundChunks.new(owner)
        val (before1, after1) = multiplePayload.splitAt(17)
        println("before:$before\nafter:$after")
        check(before1.toVec() == listOf(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12))
        check(after1.isEmpty())
        val emptyPayload = OutboundChunks.newEmpty()
        val (before2, after2) = emptyPayload.splitAt(17)
        println("before:$before\nafter:$after")
        check(before2.isEmpty())
        check(after2.isEmpty())
    }

    @kotlin.test.Test
    public fun emptySlicesMixed() {
        val owner: List<List<UByte>> = mutableListOf(listOf(), listOf(), listOf(0u.toUByte()), listOf(), listOf(1u.toUByte(), 2u.toUByte()), listOf(), listOf(3u.toUByte()), listOf(4u.toUByte()), listOf(), listOf())
        var borrowedPayload = OutboundChunks.new(owner)
        var fragmentCount = 0
        var fragment: Any?
        val expectedFragments: List<List<UByte>> = listOf(listOf(0u.toUByte(), 1u.toUByte()), listOf(2u.toUByte(), 3u.toUByte()), listOf(4u.toUByte()))
        while (!borrowedPayload.isEmpty()) {
            run { val (destructVal0, destructVal1) = borrowedPayload.splitAt(2); fragment = destructVal0; borrowedPayload = destructVal1 }
            println("$fragment")
            check(expectedFragments[fragmentCount] == fragment.toVec())
            fragmentCount += 1
        }
        check(fragmentCount == expectedFragments.size)
    }

    @kotlin.test.Test
    public fun exhaustiveSplitting() {
        val owner: List<UByte> = (0 until 127).toMutableList()
        val slices = (0 until 7).map({ i -> ((owner).subList(((1 shl i.toInt()) - 1), ((1 shl (i + 1).toInt()) - 1))) }).collect<Vec>()
        val payload = OutboundChunks.new(slices)
        check(payload.toVec() == owner)
        println("$payload")
        for (start in 0 until 128) {
            for (end in start until 128) {
                for (mid in 0 until (end - start)) {
                    val witness = ((owner).subList(start, end)).splitAt(mid)
                    val splitPayload = payload.splitAt(end).first.splitAt(start).second.splitAt(mid)
                    check(witness.first == splitPayload.first.toVec())
                    check(witness.second == splitPayload.second.toVec())
                }
            }
        }
    }
}
