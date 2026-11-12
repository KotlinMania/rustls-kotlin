// port-lint: source hash_hs.rs
package io.github.kotlinmania.rustls.hashhs

import io.github.kotlinmania.rustls.crypto.hash.Context
import io.github.kotlinmania.rustls.crypto.hash.Hash
import io.github.kotlinmania.rustls.crypto.hash.Output
import io.github.kotlinmania.rustls.msgs.enums.HashAlgorithm
import io.github.kotlinmania.rustls.msgs.handshake.HandshakeMessagePayload
import io.github.kotlinmania.rustls.msgs.message.Message
import io.github.kotlinmania.rustls.msgs.message.MessagePayload

/**
 * Early stage buffering of handshake payloads.
 *
 * Before we know the hash algorithm to use to verify the handshake, we just buffer the messages.
 * During the handshake, we may restart the transcript due to a HelloRetryRequest, reverting
 * from the `HandshakeHash` to a `HandshakeHashBuffer` again.
 */
internal class HandshakeHashBuffer(
    buffer: MutableList<UByte>,
    clientAuthEnabled: Boolean,
) {
    private class State(
        val buffer: MutableList<UByte>,
        var clientAuthEnabled: Boolean,
    )
    private var state: State? = State(buffer, clientAuthEnabled)
    private fun active(): State = checkNotNull(state) { "handshake hash buffer has been consumed" }
    internal val buffer: List<UByte> get() = active().buffer
    internal val clientAuthEnabled: Boolean get() = active().clientAuthEnabled

    /** We might be doing client auth, so need to keep a full log of the handshake. */
    internal fun setClientAuthEnabled() {
        active().clientAuthEnabled = true
    }

    /** Hash/buffer a handshake message. */
    internal fun addMessage(m: Message) {
        active()
        when (val payload = m.payload) {
            is MessagePayload.Handshake -> addRaw(payload.encoded.bytes())
            is MessagePayload.HandshakeFlight -> addRaw(payload.value.bytes())
            else -> Unit
        }
    }

    /** Hash or buffer a byte slice. */
    internal fun addRaw(buf: List<UByte>) {
        active().buffer.addAll(buf)
    }

    /** Get the hash value if we were to hash `extra` too. */
    internal fun hashGiven(provider: Hash, extra: List<UByte>): Output {
        val current = active()
        val ctx = provider.start()
        ctx.update(current.buffer)
        ctx.update(extra)
        return ctx.finish()
    }

    /** We now know what hash function the verifyData will use. Consumes this buffer. */
    internal fun startHash(provider: Hash): HandshakeHash {
        val owned = active()
        state = null
        val ctx = provider.start()
        ctx.update(owned.buffer)
        return HandshakeHash(provider, ctx, if (owned.clientAuthEnabled) owned.buffer else null)
    }

    internal fun clone(): HandshakeHashBuffer {
        val current = active()
        return HandshakeHashBuffer(current.buffer.toMutableList(), current.clientAuthEnabled)
    }

    internal companion object {
        internal fun new(): HandshakeHashBuffer = HandshakeHashBuffer(mutableListOf(), false)
    }
}

/**
 * This deals with keeping a running hash of the handshake
 * payloads.  This is computed by buffering initially.  Once
 * we know what hash function we need to use we switch to
 * incremental hashing.
 *
 * For client auth, we also need to buffer all the messages.
 * This is disabled in cases where client auth is not possible.
 */
internal class HandshakeHash(
    private val provider: Hash,
    ctx: Context,
    clientAuth: MutableList<UByte>?,
) {
    private class State(
        var ctx: Context,
        var clientAuth: MutableList<UByte>?,
    )
    private var state: State? = State(ctx, clientAuth)
    private fun active(): State = checkNotNull(state) { "handshake hash has been consumed" }

    /** Buffer for client-auth. */
    internal val clientAuth: List<UByte>? get() = active().clientAuth

    /** We decided not to do client auth after all, so discard the transcript. */
    internal fun abandonClientAuth() {
        active().clientAuth = null
    }

    /** Hash/buffer a handshake message. */
    internal fun addMessage(m: Message): HandshakeHash =
        when (val payload = m.payload) {
            is MessagePayload.Handshake -> addRaw(payload.encoded.bytes())
            is MessagePayload.HandshakeFlight -> addRaw(payload.value.bytes())
            else -> {
                active()
                this
            }
        }

    /** Hash/buffer an encoded handshake message. */
    internal fun add(bytes: List<UByte>) {
        addRaw(bytes)
    }

    /** Hash or buffer a byte slice. */
    internal fun addRaw(buf: List<UByte>): HandshakeHash {
        val current = active()
        current.ctx.update(buf)
        current.clientAuth?.addAll(buf)
        return this
    }

    /** Get the hash value if we were to hash `extra` too, using this hash function. */
    internal fun hashGiven(extra: List<UByte>): Output {
        val ctx = active().ctx.fork()
        ctx.update(extra)
        return ctx.finish()
    }

    internal fun intoHrrBuffer(): HandshakeHashBuffer {
        val owned = active()
        state = null
        val oldHash = owned.ctx.finish()
        val synthetic = HandshakeMessagePayload.buildHandshakeHash(oldHash.asRef())
        return HandshakeHashBuffer(synthetic.getEncoding().toMutableList(), owned.clientAuth != null)
    }

    /**
     * Take the current hash value, and encapsulate it in a handshake_hash handshake message.
     * Start this hash again, with that message at the front.
     */
    internal fun rollupForHrr() {
        val current = active()
        val oldCtx = current.ctx
        current.ctx = provider.start()
        val oldHash = oldCtx.finish()
        val synthetic = HandshakeMessagePayload.buildHandshakeHash(oldHash.asRef())
        addRaw(synthetic.getEncoding())
    }

    /** Get the current hash value. */
    internal fun currentHash(): Output = active().ctx.forkFinish()

    /**
     * Takes this object's buffer containing all handshake messages so far.
     * This method only works once; subsequent calls return null.
     */
    internal fun takeHandshakeBuf(): List<UByte>? {
        val current = active()
        val buffer = current.clientAuth
        current.clientAuth = null
        return buffer
    }

    /** The hashing algorithm. */
    internal fun algorithm(): HashAlgorithm {
        active()
        return provider.algorithm()
    }

    internal fun clone(): HandshakeHash {
        val current = active()
        return HandshakeHash(provider, current.ctx.fork(), current.clientAuth?.toMutableList())
    }
}
