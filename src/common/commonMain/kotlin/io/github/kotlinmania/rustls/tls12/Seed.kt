@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.tls12

import io.github.kotlinmania.rustls.crypto.hash.Output

internal sealed class Seed {
    internal class Ems(
        internal val value: Output,
    ) : Seed()
    internal class Randoms(
        bytes: UByteArray,
    ) : Seed() {
        init {
            require(bytes.size == 64)
        }
        internal val value: UByteArray = bytes.copyOf()
    }

/**
     * This is guaranteed to return a non-empty slice.
     */
    internal fun asRef(): List<UByte> =
        when (this) {
            // The seed is a fixed, non-zero-length hash output.
            is Ems -> value.asRef()
            // The randoms form a fixed, non-zero-length array.
            is Randoms -> value.asList()
        }
}

internal fun joinRandoms(first: UByteArray, second: UByteArray): UByteArray {
    require(first.size == 32 && second.size == 32)
    val randoms = UByteArray(64)
    first.copyInto(randoms, 0)
    second.copyInto(randoms, 32)
    return randoms
}

internal val downgradeSentinel: UByteArray
    get() = ubyteArrayOf(0x44u, 0x4fu, 0x57u, 0x4eu, 0x47u, 0x52u, 0x44u, 0x01u)
