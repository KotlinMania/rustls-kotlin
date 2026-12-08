// port-lint: source hash_hs.rs
package io.github.kotlinmania.rustls.hashhs

import io.github.kotlinmania.rustlang.core.mem.replace
import io.github.kotlinmania.rustls.crypto.hash.Context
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
public open class HandshakeHashBuffer(
    public var buffer: MutableList<UByte>,
    public var clientAuthEnabled: Boolean,
) {
    public open fun clone(): HandshakeHashBuffer = HandshakeHashBuffer(buffer, clientAuthEnabled)

    /**
     * We might be doing client auth, so need to keep a full
     * log of the handshake.
     */
    public open fun setClientAuthEnabled() {
        this.clientAuthEnabled = true
    }

    /**
     * Hash/buffer a handshake message.
     */
    public open fun addMessage(m: Message) {
        when (val matchVal = m.payload) {
            is MessagePayload.Handshake -> {
                val encoded = matchVal.encoded
                this.addRaw(encoded.bytes())
            }
            is MessagePayload.HandshakeFlight -> {
                val (payload) = matchVal
                this.addRaw(payload.bytes())
            }
            else -> {}
        }
    }

    /**
     * Hash or buffer a byte slice.
     */
    public open fun addRaw(buf: List<UByte>) {
        this.buffer.addAll(buf)
    }

    /**
     * Get the hash value if we were to hash `extra` too.
     */
    public open fun hashGiven(provider: Any, extra: List<UByte>): Output {
        val ctx = provider.start()
        ctx.update(this.buffer)
        ctx.update(extra)
        return ctx.finish()
    }

    /**
     * We now know what hash function the verifyData will use.
     */
    public open fun startHash(provider: Any): HandshakeHash {
        var ctx = provider.start()
        ctx.update(this.buffer)
        return HandshakeHash(provider = provider, ctx = ctx, clientAuth = when (this.clientAuthEnabled) {
            true -> this.buffer
            false -> null
        })
    }

    public companion object {
        public fun new(): HandshakeHashBuffer = HandshakeHashBuffer(buffer = mutableListOf(), clientAuthEnabled = false)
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
public open class HandshakeHash(
    public var provider: Any,
    public var ctx: Context,
    /**
     * buffer for client-auth.
     */
    public var clientAuth: List<UByte>?,
) {
    /**
     * We decided not to do client auth after all, so discard
     * the transcript.
     */
    public open fun abandonClientAuth() {
        this.clientAuth = null
    }

    /**
     * Hash/buffer a handshake message.
     */
    public open fun addMessage(m: Message): HandshakeHash =
        when (val matchVal = m.payload) {
            is MessagePayload.Handshake -> {
                val encoded = matchVal.encoded
                this.addRaw(encoded.bytes())
            }
            is MessagePayload.HandshakeFlight -> {
                val (payload) = matchVal
                this.addRaw(payload.bytes())
            }
            else -> this
        }

    /**
     * Hash/buffer an encoded handshake message.
     */
    public open fun add(bytes: List<UByte>) {
        this.addRaw(bytes)
    }

    /**
     * Hash or buffer a byte slice.
     */
    public open fun addRaw(buf: List<UByte>): HandshakeHash {
        this.ctx.update(buf)
        when (val matchVal = this.clientAuth) {
            null -> {}
            else -> {
                val buffer = matchVal
                buffer.extendFromSlice(buf)
            }
        }
        return this
    }

    /**
     * Get the hash value if we were to hash `extra` too,
     * using hash function `hash`.
     */
    public open fun hashGiven(extra: List<UByte>): Output {
        val ctx = this.ctx.fork()
        ctx.update(extra)
        return ctx.finish()
    }

    public open fun intoHrrBuffer(): HandshakeHashBuffer {
        val oldHash = this.ctx.finish()
        val oldHandshakeHashMsg = HandshakeMessagePayload.buildHandshakeHash(oldHash.asRef())
        return HandshakeHashBuffer(clientAuthEnabled = this.clientAuth != null, buffer = oldHandshakeHashMsg.getEncoding())
    }

    /**
     * Take the current hash value, and encapsulate it in a
     * `handshakeHash` handshake message.  Start this hash
     * again, with that message at the front.
     */
    public open fun rollupForHrr() {
        val ctx = this.ctx
        val oldCtx = replace(ctx, this.provider.start())
        val oldHash = oldCtx.finish()
        val oldHandshakeHashMsg = HandshakeMessagePayload.buildHandshakeHash(oldHash.asRef())
        this.addRaw(oldHandshakeHashMsg.getEncoding())
    }

    /**
     * Get the current hash value.
     */
    public open fun currentHash(): Output = this.ctx.forkFinish()

    /**
     * Takes this object's buffer containing all handshake messages
     * so far.  This method only works once; it resets the buffer
     * to empty.
     */
    public open fun takeHandshakeBuf(): List<UByte>? = this.clientAuth.also { this.clientAuth = null }

    /**
     * The hashing algorithm
     */
    public open fun algorithm(): HashAlgorithm = this.provider.algorithm()

    public open fun clone(): HandshakeHash = HandshakeHash(provider = this.provider, ctx = this.ctx.fork(), clientAuth = this.clientAuth)

    public companion object
}
