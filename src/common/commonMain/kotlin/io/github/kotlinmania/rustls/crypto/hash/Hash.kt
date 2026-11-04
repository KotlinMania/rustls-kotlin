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
     * Which hash function this is, eg, `HashAlgorithm.Sha256`.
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
public class Output private constructor(
    private val buf: UByteArray,
    private val used: Int,
) {
    public fun asRef(): List<UByte> = this.buf.asList().subList(0, this.used)

    public companion object {
        /**
         * Build a `hash.Output` from a slice of no more than `Output.MAX_LEN` bytes.
         */
        public fun new(bytes: List<UByte>): Output {
            require(bytes.size <= Output.MAX_LEN) { "hash output exceeds maximum supported length" }
            val output = Output(UByteArray(Output.MAX_LEN), bytes.size)
            bytes.toUByteArray().copyInto(output.buf)
            return output
        }

        /**
         * Maximum supported hash output size: supports up to SHA512.
         */
        public fun new(bytes: ByteArray): Output = new(bytes.map { it.toUByte() })

        public const val MAX_LEN: Int = 64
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
