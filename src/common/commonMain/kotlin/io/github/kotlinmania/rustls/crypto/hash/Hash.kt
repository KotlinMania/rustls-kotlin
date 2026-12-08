// port-lint: source crypto/hash.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.crypto.hash

import io.github.kotlinmania.rustls.msgs.enums.HashAlgorithm

/**
 * Describes a single cryptographic hash function.
 *
 * This interface can do both one-shot and incremental hashing, using
 * [Hash.hash] and [Hash.start] respectively.
 */
public interface Hash {
    /**
     * Start an incremental hash computation.
     */
    public fun start(): Context

    /**
     * Return the output of this hash function with input `data`.
     */
    public fun hash(data: List<UByte>): Output

    /**
     * The length in bytes of this hash function's output.
     */
    public fun outputLen(): Int

    /**
     * Which hash function this is, eg, `HashAlgorithm.SHA256`.
     */
    public fun algorithm(): HashAlgorithm

    /**
     * Return `true` if this is backed by a FIPS-approved implementation.
     */
    public fun fips(): Boolean = false
}

/**
 * A hash output, stored as a value.
 */
public open class Output(
    public var buf: UByteArray,
    public var used: Int,
) : AsRef<List<UByte>> {
    public open fun asRef(): List<UByte> = ((this.buf).sliceArray(0 until this.used))

    public companion object {
        /**
         * Build a `hash.Output` from a slice of no more than `Output.MAX_LEN` bytes.
         */
        public fun new(bytes: List<UByte>): Output {
            val output = Output(buf = UByteArray((Output.MAX_LEN).toInt()) { 0u.toUByte() }, used = bytes.size)
            check(bytes.size <= Output.MAX_LEN)
            run { val dstTmp0 = output.buf; val srcTmp0 = bytes; for (idxTmp0 in srcTmp0.indices) dstTmp0[idxTmp0] = srcTmp0[idxTmp0] }
            return output
        }

        /**
         * Maximum supported hash output size: supports up to SHA512.
         */
        public val MAX_LEN: Int = 64
    }
}

/**
 * How to incrementally compute a hash.
 */
public interface Context {
    /**
     * Finish the computation, returning the resulting output.
     *
     * The computation remains valid, and more data can be added later with
     * [Context.update].
     *
     * Compare with [Context.finish] which consumes the computation
     * and prevents any further data being added.  This can be more efficient
     * because it avoids a hash context copy to apply Merkle-Damgård padding
     * (if required).
     */
    public fun forkFinish(): Output

    /**
     * Fork the computation, producing another context that has the
     * same prefix as this one.
     */
    public fun fork(): Context

    /**
     * Terminate and finish the computation, returning the resulting output.
     *
     * Further data cannot be added after this, because the context is consumed.
     * Compare [Context.forkFinish].
     */
    public fun finish(): Output

    /**
     * Add `data` to computation.
     */
    public fun update(data: List<UByte>)
}
