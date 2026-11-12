// port-lint: source crypto/ring/hash.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.crypto.ring.hash

import io.github.kotlinmania.rustls.crypto.hash.Output
import io.github.kotlinmania.rustls.msgs.enums.HashAlgorithm
import io.github.kotlinmania.sha2.Sha256
import io.github.kotlinmania.sha2.Sha384
import io.github.kotlinmania.rustls.crypto.hash.Context as HashContext
import io.github.kotlinmania.rustls.crypto.hash.Hash as HashFunction

internal val SHA256: Hash = Hash(DigestAlgorithm.SHA256, HashAlgorithm.Sha256)
internal val SHA384: Hash = Hash(DigestAlgorithm.SHA384, HashAlgorithm.Sha384)

internal enum class DigestAlgorithm {
    SHA256,
    SHA384,
}

internal class Hash(
    private val digestAlgorithm: DigestAlgorithm,
    private val hashAlgorithm: HashAlgorithm,
) : HashFunction {
    override fun start(): HashContext = Context(newContext())

    override fun hash(data: List<UByte>): Output {
        val context = newContext()
        context.update(data.map { it.toByte() }.toByteArray())
        return convert(context.finish())
    }

    override fun outputLen(): Int =
        when (digestAlgorithm) {
            DigestAlgorithm.SHA256 -> 32
            DigestAlgorithm.SHA384 -> 48
        }

    override fun algorithm(): HashAlgorithm = hashAlgorithm

    override fun fips(): Boolean = false

    private fun newContext(): DigestState =
        when (digestAlgorithm) {
            DigestAlgorithm.SHA256 -> Sha256State(Sha256())
            DigestAlgorithm.SHA384 -> Sha384State(Sha384())
        }
}

private class Context(
    private var digest: DigestState?,
) : HashContext {
    override fun forkFinish(): Output = convert(active().copy().finish())

    override fun fork(): HashContext = Context(active().copy())

    override fun finish(): Output {
        val context = active()
        digest = null
        return convert(context.finish())
    }

    override fun update(data: List<UByte>) {
        active().update(data.map { it.toByte() }.toByteArray())
    }

    private fun active(): DigestState = checkNotNull(digest) { "hash context has been consumed" }
}

private fun convert(value: ByteArray): Output = Output.new(value.asUByteArray().asList())

private sealed interface DigestState {
    fun update(data: ByteArray)
    fun copy(): DigestState
    fun finish(): ByteArray
}

private class Sha256State(
    private val state: Sha256,
) : DigestState {
    override fun update(data: ByteArray) = state.update(data)
    override fun copy(): DigestState = Sha256State(state.copy())
    override fun finish(): ByteArray = state.finalize()
}

private class Sha384State(
    private val state: Sha384,
) : DigestState {
    override fun update(data: ByteArray) = state.update(data)
    override fun copy(): DigestState = Sha384State(state.copy())
    override fun finish(): ByteArray = state.finalize()
}
