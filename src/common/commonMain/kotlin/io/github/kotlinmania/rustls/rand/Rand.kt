// port-lint: source rand.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.rand

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.crypto.SecureRandom

// The single place where we generate random material for our own use.

/**
 * Make a [Vec.u8] of the given size containing random material.
 */
public fun randomVec(secureRandom: SecureRandom, len: Int): Result<List<UByte>, GetRandomFailed> {
    val v = MutableList(len) { 0 }
    when (val tryResult = secureRandom.fill(v)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<List<UByte>, GetRandomFailed>(tryResult.errValue()) }
    return Result.Ok<List<UByte>, GetRandomFailed>(v)
}

/**
 * Return a uniformly random [u32].
 */
public fun randomU32(secureRandom: SecureRandom): Result<UInt, GetRandomFailed> {
    val buf = UByteArray(4) { 0u.toUByte() }
    when (val tryResult = secureRandom.fill(buf)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<UInt, GetRandomFailed>(tryResult.errValue()) }
    return Result.Ok<UInt, GetRandomFailed>(run { val bytesTmp0 = buf; ((bytesTmp0[0].toUInt() shl 24) or (bytesTmp0[1].toUInt() shl 16) or (bytesTmp0[2].toUInt() shl 8) or bytesTmp0[3].toUInt()) })
}

/**
 * Return a uniformly random [u16].
 */
public fun randomU16(secureRandom: SecureRandom): Result<UShort, GetRandomFailed> {
    val buf = UByteArray(2) { 0u.toUByte() }
    when (val tryResult = secureRandom.fill(buf)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<UShort, GetRandomFailed>(tryResult.errValue()) }
    return Result.Ok<UShort, GetRandomFailed>(run { val bytesTmp1 = buf; ((bytesTmp1[0].toInt() shl 8) or bytesTmp1[1].toInt()).toUShort() })
}

/**
 * Random material generation failed.
 */
public open class GetRandomFailed {
    public companion object
}
