// port-lint: source crypto/aws_lc_rs/ticketer.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.crypto.awslcrs.ticketer

import io.github.kotlinmania.rustlang.core.convert.num.tryFrom
import io.github.kotlinmania.rustlang.core.fmt.DebugStruct
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustlang.core.sync.atomic.AtomicUsize
import io.github.kotlinmania.rustlang.core.sync.atomic.Ordering
import io.github.kotlinmania.rustlang.core.sync.atomic.fetchMax
import io.github.kotlinmania.rustlang.core.sync.atomic.load
import io.github.kotlinmania.rustls.awslcrs.cipher.AES_256
import io.github.kotlinmania.rustls.awslcrs.cipher.AES_256_KEY_LEN
import io.github.kotlinmania.rustls.awslcrs.cipher.AES_CBC_IV_LEN
import io.github.kotlinmania.rustls.awslcrs.cipher.DecryptionContext
import io.github.kotlinmania.rustls.awslcrs.cipher.PaddedBlockDecryptingKey
import io.github.kotlinmania.rustls.awslcrs.cipher.PaddedBlockEncryptingKey
import io.github.kotlinmania.rustls.awslcrs.cipher.UnboundCipherKey
import io.github.kotlinmania.rustls.crypto.awslcrs.ringlike.rand.SystemRandom
import io.github.kotlinmania.rustls.crypto.awslcrs.unspecifiedErr
import io.github.kotlinmania.rustls.crypto.cipher.Iv
import io.github.kotlinmania.rustls.crypto.hmac.Key
import io.github.kotlinmania.rustls.crypto.hmac.sign
import io.github.kotlinmania.rustls.crypto.ring.hmac.HMAC_SHA256
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.polyfill.trySplitAt
import io.github.kotlinmania.rustls.rand.GetRandomFailed
import io.github.kotlinmania.rustls.server.serverconn.ProducesTickets
import io.github.kotlinmania.rustls.ticketer.TicketRotator
import io.github.kotlinmania.rustls.verify

/**
 * A concrete, safe ticket creation mechanism.
 */
public open class Ticketer {
    public companion object {
        /**
         * Make the recommended `Ticketer`.  This produces tickets
         * with a 12 hour life and randomly generated keys.
         *
         * The `Ticketer` uses the [RFC 5077 §4] "Recommended Ticket Construction",
         * using AES 256 for encryption and HMAC-SHA256 for ciphertext authentication.
         *
         * [RFC 5077 §4]: https://www.rfc-editor.org/rfc/rfc5077#section-4
         */
        public fun new(): Result<ProducesTickets, Error> {
            return Result.Ok<ProducesTickets, Error>(when (val tryResult = TicketRotator.new(6u * 60u * 60u, ::makeTicketGenerator)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ProducesTickets, Error>(tryResult.errValue()) })
        }
    }
}

public fun makeTicketGenerator(): Result<ProducesTickets, GetRandomFailed> {
    // NOTE(Note): Unconditionally mapping errors to `GetRandomFailed` here is slightly
    // misleading in some cases (e.g. failure to construct a padded block cipher encrypting key).
    // However, we can't change the return type expected from a `TicketSwitcher` `generator`
    // without breaking semver.
    // Tracking in https://github.com/rustls/rustls/issues/2074
    return Result.Ok<ProducesTickets, GetRandomFailed>(when (val tryResult = Rfc5077Ticketer.new().mapErr({ GetRandomFailed })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ProducesTickets, GetRandomFailed>(tryResult.errValue()) })
}

/**
 * An RFC 5077 "Recommended Ticket Construction" implementation of a [Ticketer].
 */
public open class Rfc5077Ticketer(
    public var aesEncryptKey: PaddedBlockEncryptingKey,
    public var aesDecryptKey: PaddedBlockDecryptingKey,
    public var hmacKey: Key,
    public var keyName: UByteArray,
    public var lifetime: UInt,
    public var maximumCiphertextLen: AtomicUsize,
) : ProducesTickets {
    public override fun enabled(): Boolean = true

    public override fun lifetime(): UInt = this.lifetime

    /**
     * Encrypt `message` and return the ciphertext.
     */
    public override fun encrypt(message: List<UByte>): List<UByte>? {
        // Encrypt the ticket state - the cipher module handles generating a random IV of
        // appropriate size, returning it in the `DecryptionContext`.
        val encryptedState = message.toMutableList()
        val decCtx = (this.aesEncryptKey.encrypt(encryptedState).ok() ?: return null)
        val iv: List<UByte> = ((decCtx).tryInto().ok() ?: return null)
        // Produce the MAC tag over the relevant context & encrypted state.
        // Quoting RFC 5077:
        // "The Message Authentication Code (MAC) is calculated using HMAC-SHA-256 over
        // keyName (16 octets) and IV (16 octets), followed by the length of
        // the encryptedState field (2 octets) and its contents (variable
        // length)."
        val hmacData = ArrayList(this.keyName.size + iv.size + 2 + encryptedState.size)
        hmacData.extend(this.keyName)
        hmacData.extend(iv)
        hmacData.extend((UShort.tryFrom(encryptedState.size).ok() ?: return null).toBeBytes())
        hmacData.extend(encryptedState)
        val tag = sign(this.hmacKey, hmacData)
        val tag1 = tag.asRef()
        // Combine the context, the encrypted state, and the tag to produce the final ciphertext.
        // Ciphertext structure is:
        // keyName: [u8; 16]
        // iv: [u8; 16]
        // encryptedState: [u8, _]
        // mac tag: [u8; 32]
        val ciphertext = ArrayList(this.keyName.size + iv.size + encryptedState.size + tag1.len())
        ciphertext.extend(this.keyName)
        ciphertext.extend(iv)
        ciphertext.extend(encryptedState)
        ciphertext.extend(tag1)
        this.maximumCiphertextLen.fetchMax(ciphertext.size, Ordering.SeqCst)
        return ciphertext
    }

    public override fun decrypt(ciphertext: List<UByte>): List<UByte>? {
        if (ciphertext.size > this.maximumCiphertextLen.load(Ordering.SeqCst)) {
            return null
        }
        // Split off the key name from the remaining ciphertext.
        val (allegedKeyName, ciphertext1) = (trySplitAt(ciphertext, this.keyName.size) ?: return null)
        // Split off the IV from the remaining ciphertext.
        val (iv, ciphertext2) = (trySplitAt(ciphertext1, AES_CBC_IV_LEN) ?: return null)
        // And finally, split the encrypted state from the tag.
        val tagLen = this.hmacKey.algorithm().digestAlgorithm().outputLen()
        val (encState, mac) = (trySplitAt(ciphertext2, ciphertext2.len() - tagLen) ?: return null)
        // Reconstitute the HMAC data to verify the tag.
        val hmacData = ArrayList(allegedKeyName.len() + iv.len() + 2 + encState.len())
        hmacData.extend(allegedKeyName)
        hmacData.extend(iv)
        hmacData.extend((UShort.tryFrom(encState.len()).ok() ?: return null).toBeBytes())
        hmacData.extend(encState)
        (verify(this.hmacKey, hmacData, mac).ok() ?: return null)
        // Convert the raw IV back into an appropriate decryption context.
        val iv1 = (Iv.FixedLength.tryFrom(iv).ok() ?: return null)
        val decContext = DecryptionContext.Iv128(iv1)
        // And finally, decrypt the encrypted state.
        val out = encState.toMutableList()
        val plaintext = (this.aesDecryptKey.decrypt(out, decContext).ok() ?: return null)
        return plaintext.into()
    }

    public open fun fmt(f: Formatter) {
        // Note: we deliberately omit keys from the debug output.
        DebugStruct(f, "Rfc5077Ticketer").field("lifetime", this.lifetime).finish()
    }

    public companion object {
        public fun new(): Result<Rfc5077Ticketer, Error> {
            val rand = SystemRandom.new()
            // Generate a random AES 256 key to use for AES CBC encryption.
            val aesKey = UByteArray((AES_256_KEY_LEN).toInt()) { 0u.toUByte() }
            when (val tryResult = rand.fill(aesKey).mapErr({ GetRandomFailed })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Rfc5077Ticketer, Error>(tryResult.errValue()) }
            // Convert the raw AES 256 key bytes into encrypting and decrypting keys using CBC mode and
            // PKCS#7 padding. We don't want to store just the raw key bytes as constructing the
            // cipher keys has some setup overhead. We can't store just the `UnboundCipherKey` since
            // constructing the padded encrypt/decrypt specific types consume the `UnboundCipherKey`.
            val aesEncryptKey = when (val tryResult = UnboundCipherKey.new(AES_256, aesKey).mapErr(unspecifiedErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Rfc5077Ticketer, Error>(tryResult.errValue()) }
            val aesEncryptKey1 = when (val tryResult = PaddedBlockEncryptingKey.cbcPkcs7(aesEncryptKey).mapErr(unspecifiedErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Rfc5077Ticketer, Error>(tryResult.errValue()) }
            // Convert the raw AES 256 key bytes into a decrypting key using CBC PKCS#7 padding.
            val aesDecryptKey = when (val tryResult = UnboundCipherKey.new(AES_256, aesKey).mapErr(unspecifiedErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Rfc5077Ticketer, Error>(tryResult.errValue()) }
            val aesDecryptKey1 = when (val tryResult = PaddedBlockDecryptingKey.cbcPkcs7(aesDecryptKey).mapErr(unspecifiedErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Rfc5077Ticketer, Error>(tryResult.errValue()) }
            // Generate a random HMAC SHA256 key to use for HMAC authentication.
            val hmacKey = when (val tryResult = Key.generate(HMAC_SHA256, rand).mapErr(unspecifiedErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Rfc5077Ticketer, Error>(tryResult.errValue()) }
            // Generate a random key name.
            var keyName = UByteArray(16) { 0u.toUByte() }
            when (val tryResult = rand.fill(keyName).mapErr({ GetRandomFailed })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Rfc5077Ticketer, Error>(tryResult.errValue()) }
            return Result.Ok<Rfc5077Ticketer, Error>(Rfc5077Ticketer(aesEncryptKey = aesEncryptKey1, aesDecryptKey = aesDecryptKey1, hmacKey = hmacKey, keyName = keyName, lifetime = 60u * 60u * 12u, maximumCiphertextLen = AtomicUsize.new(0)))
        }
    }
}
