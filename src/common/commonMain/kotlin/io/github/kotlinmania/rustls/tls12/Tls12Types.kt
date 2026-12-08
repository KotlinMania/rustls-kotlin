@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.tls12

import io.github.kotlinmania.rustls.crypto.cipher.MessageDecrypter
import io.github.kotlinmania.rustls.crypto.cipher.MessageEncrypter
import io.github.kotlinmania.rustls.crypto.hash.Output

public sealed class Seed : AsRef<List<UByte>> {
    public data class Ems(public var value: Output) : Seed()
    public data class Randoms(public var value: UByteArray) : Seed()

    /**
     * This is guaranteed to return a non-empty slice.
     */
    public open fun asRef(): List<UByte> =
        when (this) {
            // seed is a hash.Output, which is a fixed, non-zero length array.
            is Ems -> {
                val (seed) = this as Ems
                seed.asRef()
            }
            // randoms is a fixed, non-zero length array.
            is Randoms -> {
                val (randoms) = this as Randoms
                randoms.asRef()
            }
        }
}

public typealias MessageCipherPair = Pair<MessageDecrypter, MessageEncrypter>
