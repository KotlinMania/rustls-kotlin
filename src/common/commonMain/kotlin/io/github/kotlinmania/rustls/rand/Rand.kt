// port-lint: source rand.rs
package io.github.kotlinmania.rustls.rand

import io.github.kotlinmania.rustls.crypto.SecureRandom

// The single place where we generate random material for our own use.

/**
 * Make a byte array of the given size containing random material.
 */
internal fun randomVec(secureRandom: SecureRandom, len: Int): Result<ByteArray> {
    val v = ByteArray(len)
    secureRandom.fill(v).getOrElse { return Result.failure(it) }
    return Result.success(v)
}

/**
 * Return a uniformly random [UInt].
 */
internal fun randomU32(secureRandom: SecureRandom): Result<UInt> {
    val buf = ByteArray(4)
    secureRandom.fill(buf).getOrElse { return Result.failure(it) }
    return Result.success(buf.fold(0u) { value, byte -> (value shl 8) or byte.toUByte().toUInt() })
}

/**
 * Return a uniformly random [UShort].
 */
internal fun randomU16(secureRandom: SecureRandom): Result<UShort> {
    val buf = ByteArray(2)
    secureRandom.fill(buf).getOrElse { return Result.failure(it) }
    return Result.success((((buf[0].toInt() and 0xff) shl 8) or (buf[1].toInt() and 0xff)).toUShort())
}

/**
 * Random material generation failed.
 */
public class GetRandomFailed : Exception("random material generation failed") {
    public override fun toString(): String = "GetRandomFailed"
}
