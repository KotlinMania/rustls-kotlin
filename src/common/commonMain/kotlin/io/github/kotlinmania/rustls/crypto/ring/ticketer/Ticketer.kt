// port-lint: source crypto/ring/ticketer.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.crypto.ring.ticketer

import io.github.kotlinmania.rustlang.core.fmt.DebugStruct
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustlang.core.sync.atomic.AtomicUsize
import io.github.kotlinmania.rustlang.core.sync.atomic.Ordering
import io.github.kotlinmania.rustlang.core.sync.atomic.fetchMax
import io.github.kotlinmania.rustlang.core.sync.atomic.load
import io.github.kotlinmania.rustls.crypto.ring.Aad
import io.github.kotlinmania.rustls.crypto.ring.Algorithm
import io.github.kotlinmania.rustls.crypto.ring.CHACHA20_POLY1305
import io.github.kotlinmania.rustls.crypto.ring.LessSafeKey
import io.github.kotlinmania.rustls.crypto.ring.Nonce
import io.github.kotlinmania.rustls.crypto.ring.UnboundKey
import io.github.kotlinmania.rustls.crypto.ring.ringlike.rand.SystemRandom
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.polyfill.trySplitAt
import io.github.kotlinmania.rustls.rand.GetRandomFailed
import io.github.kotlinmania.rustls.server.serverconn.ProducesTickets
import io.github.kotlinmania.rustls.ticketer.TicketRotator

/**
 * A concrete, safe ticket creation mechanism.
 */
public open class Ticketer {
    public companion object {
        /**
         * Make the recommended `Ticketer`.  This produces tickets
         * with a 12 hour life and randomly generated keys.
         *
         * The encryption mechanism used is Chacha20Poly1305.
         */
        public fun new(): Result<ProducesTickets, Error> {
            return Result.Ok<ProducesTickets, Error>(when (val tryResult = TicketRotator.new(6u * 60u * 60u, ::makeTicketGenerator)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ProducesTickets, Error>(tryResult.errValue()) })
        }
    }
}

public fun makeTicketGenerator(): Result<ProducesTickets, GetRandomFailed> {
    return Result.Ok<ProducesTickets, GetRandomFailed>(when (val tryResult = AeadTicketer.new()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ProducesTickets, GetRandomFailed>(tryResult.errValue()) })
}

/**
 * This is a `ProducesTickets` implementation which uses
 * any *ring* `aead.Algorithm` to encrypt and authentication
 * the ticket payload.  It does not enforce any scope
 * constraint.
 */
public open class AeadTicketer(
    public var alg: Algorithm,
    public var key: LessSafeKey,
    public var keyName: UByteArray,
    public var lifetime: UInt,
    /**
     * Tracks the largest ciphertext produced by `encrypt`, and
     * uses it to early-reject `decrypt` queries that are too long.
     *
     * Accepting excessively long ciphertexts means a "Partitioning
     * Oracle Attack" (see <https://eprint.iacr.org/2020/1491.pdf>)
     * can be more efficient, though also note that these are thought
     * to be cryptographically hard if the key is full-entropy (as it
     * is here).
     */
    public var maximumCiphertextLen: AtomicUsize,
) : ProducesTickets {
    public override fun enabled(): Boolean = true

    public override fun lifetime(): UInt = this.lifetime

    /**
     * Encrypt `message` and return the ciphertext.
     */
    public override fun encrypt(message: List<UByte>): List<UByte>? {
        // Random nonce, because a counter is a privacy leak.
        val nonceBuf = UByteArray(12) { 0u.toUByte() }
        (SystemRandom.new().fill(nonceBuf).ok() ?: return null)
        val nonce = Nonce.assumeUniqueForKey(nonceBuf)
        val aad = Aad.from(this.keyName)
        // ciphertext structure is:
        // keyName: [u8; 16]
        // nonce: [u8; 12]
        // message: [u8, _]
        // tag: [u8; 16]
        val ciphertext = ArrayList(this.keyName.size + nonceBuf.size + message.size + this.key.algorithm().tagLen())
        ciphertext.extend(this.keyName)
        ciphertext.extend(nonceBuf)
        ciphertext.extend(message)
        val ciphertext1 =
            (this.key.sealInPlaceSeparateTag(nonce, aad, ciphertext.subList(this.keyName.size + nonceBuf.size, ciphertext.size)).map({ tag ->
                ciphertext.extend(tag.asRef())
                ciphertext
            }).ok() ?: return null)
        this.maximumCiphertextLen.fetchMax(ciphertext1.len(), Ordering.SeqCst)
        return ciphertext1
    }

    /**
     * Decrypt `ciphertext` and recover the original message.
     */
    public override fun decrypt(ciphertext: List<UByte>): List<UByte>? {
        if (ciphertext.size > this.maximumCiphertextLen.load(Ordering.SeqCst)) {
            return null
        }
        val (allegedKeyName, ciphertext1) = (trySplitAt(ciphertext, this.keyName.size) ?: return null)
        val (nonce, ciphertext2) = (trySplitAt(ciphertext1, this.alg.nonceLen()) ?: return null)
        // checking the keyName is the expected one, *and* then putting it into the
        // additionally authenticated data is duplicative.  this check quickly rejects
        // tickets for a different ticketer (see `TicketSwitcher`), while including it
        // in the AAD ensures it is authenticated independent of that check and that
        // any attempted attack on the integrity such as [^1] must happen for each
        // `keyLabel`, not over a population of potential keys.  this approach
        // is overall similar to [^2].
        //
        // [^1]: https://eprint.iacr.org/2020/1491.pdf
        // [^2]: "Authenticated Encryption with Key Identification", fig 6
        // <https://eprint.iacr.org/2022/1680.pdf>
        if (ConstantTimeEq.ctNe(this.keyName, allegedKeyName).into()) {
            return null
        }
        // This won't fail since `nonce` has the required length.
        val nonce1 = (Nonce.tryAssumeUniqueForKey(nonce).ok() ?: return null)
        val out = ciphertext2.toMutableList()
        val plainLen = (this.key.openInPlace(nonce1, Aad.from(allegedKeyName), out).ok() ?: return null).len()
        out.truncate(plainLen)
        return out
    }

    public open fun fmt(f: Formatter) {
        // Note: we deliberately omit the key from the debug output.
        DebugStruct(f, "AeadTicketer").field("alg", this.alg).field("lifetime", this.lifetime).finish()
    }

    public companion object {
        public fun new(): Result<AeadTicketer, GetRandomFailed> {
            var key = UByteArray(32) { 0u.toUByte() }
            when (val tryResult = SystemRandom.new().fill(key).mapErr({ GetRandomFailed })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<AeadTicketer, GetRandomFailed>(tryResult.errValue()) }
            val key1 = UnboundKey.new(TICKETER_AEAD, key).unwrap()
            var keyName = UByteArray(16) { 0u.toUByte() }
            when (val tryResult = SystemRandom.new().fill(keyName).mapErr({ GetRandomFailed })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<AeadTicketer, GetRandomFailed>(tryResult.errValue()) }
            return Result.Ok<AeadTicketer, GetRandomFailed>(AeadTicketer(alg = TICKETER_AEAD, key = LessSafeKey.new(key1), keyName = keyName, lifetime = 60u * 60u * 12u, maximumCiphertextLen = AtomicUsize.new(0)))
        }
    }
}

public var TICKETER_AEAD: Algorithm = CHACHA20_POLY1305
