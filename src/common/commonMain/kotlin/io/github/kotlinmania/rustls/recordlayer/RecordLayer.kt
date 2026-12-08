// port-lint: source record_layer.rs
package io.github.kotlinmania.rustls.recordlayer

import io.github.kotlinmania.rustlang.core.num.checkedSub
import io.github.kotlinmania.rustlang.core.num.saturatingAdd
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustls.crypto.cipher.MessageDecrypter
import io.github.kotlinmania.rustls.crypto.cipher.MessageEncrypter
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.msgs.message.inbound.InboundOpaqueMessage
import io.github.kotlinmania.rustls.msgs.message.inbound.InboundPlainMessage
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundOpaqueMessage
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundPlainMessage

public sealed class DirectionState {
    /**
     * No keying material.
     */
    public data object Invalid : DirectionState()
    /**
     * Keying material present, but not yet in use.
     */
    public data object Prepared : DirectionState()
    /**
     * Keying material in use.
     */
    public data object Active : DirectionState()

    public fun rustEquals(other: DirectionState): Boolean = this == other

    private fun kmDiscriminant(): Int =
        when (this) {
        Invalid -> 0
        Prepared -> 1
        Active -> 2
        }

    public fun toByte(): Byte = kmDiscriminant().toByte()

    public fun toUByte(): UByte = kmDiscriminant().toUByte()

    public fun toShort(): Short = kmDiscriminant().toShort()

    public fun toUShort(): UShort = kmDiscriminant().toUShort()

    public fun toInt(): Int = kmDiscriminant()

    public fun toUInt(): UInt = kmDiscriminant().toUInt()

    public fun toLong(): Long = kmDiscriminant().toLong()

    public fun toULong(): ULong = kmDiscriminant().toULong()
}

/**
 * Record layer that tracks decryption and encryption keys.
 */
public open class RecordLayer(
    public var messageEncrypter: MessageEncrypter,
    public var messageDecrypter: MessageDecrypter,
    public var writeSeqMax: ULong,
    public var writeSeq: ULong,
    public var readSeq: ULong,
    public var hasDecrypted: Boolean,
    public var encryptState: DirectionState,
    public var decryptState: DirectionState,
    // Message encrypted with other keys may be encountered, so failures
    // should be swallowed by the caller.  This struct tracks the amount
    // of message size this is allowed for.
    public var trialDecryptionLen: Int?,
) {
    /**
     * Decrypt a TLS message.
     *
     * `encr` is a decoded message allegedly received from the peer.
     * If it can be decrypted, its decryption is returned.  Otherwise,
     * an error is returned.
     */
    public open fun decryptIncoming(encr: InboundOpaqueMessage): Result<Decrypted?, Error> {
        if (this.decryptState != DirectionState.Active) {
            return Result.Ok<Decrypted?, Error>(Decrypted(wantCloseBeforeDecrypt = false, plaintext = encr.intoPlainMessage()))
        }
        // Set to `true` if the peer appears to getting close to encrypting
        // too many messages with this key.
        //
        // Perhaps if we send an alert well before their counter wraps, a
        // buggy peer won't make a terrible mistake here?
        //
        // Note that there's no reason to refuse to decrypt: the security
        // failure has already happened.
        val wantCloseBeforeDecrypt = this.readSeq == SEQ_SOFT_LIMIT
        val encryptedLen = encr.payload.len()
        return run {
            val matchVal = this.messageDecrypter.decrypt(encr, this.readSeq)
            when {
                matchVal is Result.Ok<*, *> -> {
                    val plaintext = matchVal.okValue()
                    this.readSeq += 1uL
                    if (!this.hasDecrypted) {
                        this.hasDecrypted = true
                    }
                    Result.Ok<Decrypted?, Error>(Decrypted(wantCloseBeforeDecrypt = wantCloseBeforeDecrypt, plaintext = plaintext))
                }
                matchVal is Result.Err<*, *> && matchVal.errValue() == Error.DecryptError && this.doingTrialDecryption(encryptedLen) -> {
                    val errValueVal = matchVal.errValue()
                    Result.Ok<Decrypted?, Error>(null)
                }
                else -> {
                    val err = matchVal.errValue()
                    Result.Err<Decrypted?, Error>(err)
                }
            }
        }
    }

    /**
     * Encrypt a TLS message.
     *
     * `plain` is a TLS message we'd like to send.  This function
     * panics if the requisite keying material hasn't been established yet.
     */
    public open fun encryptOutgoing(plain: OutboundPlainMessage): OutboundOpaqueMessage {
        check(this.encryptState == DirectionState.Active)
        check(this.nextPreEncryptAction() != PreEncryptAction.Refuse)
        val seq = this.writeSeq
        this.writeSeq += 1uL
        return this.messageEncrypter.encrypt(plain, seq).unwrap()
    }

    /**
     * Prepare to use the given `MessageEncrypter` for future message encryption.
     * It is not used until you call `startEncrypting`.
     */
    public open fun prepareMessageEncrypter(cipher: MessageEncrypter, maxMessages: ULong) {
        this.messageEncrypter = cipher
        this.writeSeq = 0uL
        this.writeSeqMax = minOf(SEQ_SOFT_LIMIT, maxMessages)
        this.encryptState = DirectionState.Prepared
    }

    /**
     * Prepare to use the given `MessageDecrypter` for future message decryption.
     * It is not used until you call `startDecrypting`.
     */
    public open fun prepareMessageDecrypter(cipher: MessageDecrypter) {
        this.messageDecrypter = cipher
        this.readSeq = 0uL
        this.decryptState = DirectionState.Prepared
    }

    /**
     * Start using the `MessageEncrypter` previously provided to the previous
     * call to `prepareMessageEncrypter`.
     */
    public open fun startEncrypting() {
        check(this.encryptState == DirectionState.Prepared)
        this.encryptState = DirectionState.Active
    }

    /**
     * Start using the `MessageDecrypter` previously provided to the previous
     * call to `prepareMessageDecrypter`.
     */
    public open fun startDecrypting() {
        check(this.decryptState == DirectionState.Prepared)
        this.decryptState = DirectionState.Active
    }

    /**
     * Set and start using the given `MessageEncrypter` for future outgoing
     * message encryption.
     */
    public open fun setMessageEncrypter(cipher: MessageEncrypter, maxMessages: ULong) {
        this.prepareMessageEncrypter(cipher, maxMessages)
        this.startEncrypting()
    }

    /**
     * Set and start using the given `MessageDecrypter` for future incoming
     * message decryption.
     */
    public open fun setMessageDecrypter(cipher: MessageDecrypter) {
        this.prepareMessageDecrypter(cipher)
        this.startDecrypting()
        this.trialDecryptionLen = null
    }

    /**
     * Set and start using the given `MessageDecrypter` for future incoming
     * message decryption, and enable "trial decryption" mode for when TLS1.3
     * 0-RTT is attempted but rejected by the server.
     */
    public open fun setMessageDecrypterWithTrialDecryption(cipher: MessageDecrypter, maxLength: Int) {
        this.prepareMessageDecrypter(cipher)
        this.startDecrypting()
        this.trialDecryptionLen = maxLength
    }

    public open fun finishTrialDecryption() {
        this.trialDecryptionLen = null
    }

    public open fun nextPreEncryptAction(): PreEncryptAction = this.preEncryptAction(0)

    /**
     * Return a remedial action when we are near to encrypting too many messages.
     *
     * `add` is added to the current sequence number.  `add` as `0` means
     * "the next message processed by `encryptOutgoing`"
     */
    public open fun preEncryptAction(add: ULong): PreEncryptAction =
        run {
            val matchVal = this.writeSeq.saturatingAdd(add)
            when {
                matchVal == this.writeSeqMax -> {
                    val v = matchVal
                    PreEncryptAction.RefreshOrClose
                }
                matchVal >= SEQ_HARD_LIMIT -> PreEncryptAction.Refuse
                else -> PreEncryptAction.Nothing
            }
        }

    public open fun isEncrypting(): Boolean = this.encryptState == DirectionState.Active

    /**
     * Return true if we have ever decrypted a message. This is used in place
     * of checking the readSeq since that will be reset on key updates.
     */
    public open fun hasDecrypted(): Boolean = this.hasDecrypted

    public open fun writeSeq(): ULong = this.writeSeq

    public open fun readSeq(): ULong = this.readSeq

    public open fun encryptedLen(payloadLen: Int): Int = this.messageEncrypter.encryptedPayloadLen(payloadLen)

    public open fun doingTrialDecryption(requested: Int): Boolean =
        run {
            val matchVal = this.trialDecryptionLen?.let({ value -> value.checkedSub(requested) })
            when {
                matchVal != null -> {
                    val remaining = matchVal
                    this.trialDecryptionLen = remaining
                    true
                }
                else -> false
            }
        }

    public companion object {
        /**
         * Create new record layer with no keys.
         */
        public fun new(): RecordLayer = RecordLayer(messageEncrypter = MessageEncrypter.invalid(), messageDecrypter = MessageDecrypter.invalid(), writeSeqMax = 0uL, writeSeq = 0uL, readSeq = 0uL, hasDecrypted = false, encryptState = DirectionState.Invalid, decryptState = DirectionState.Invalid, trialDecryptionLen = null)
    }
}

/**
 * Result of decryption.
 */
public open class Decrypted(
    /**
     * Whether the peer appears to be getting close to encrypting too many messages with this key.
     */
    public var wantCloseBeforeDecrypt: Boolean,
    /**
     * The decrypted message.
     */
    public var plaintext: InboundPlainMessage,
) {
    public companion object
}

public sealed class PreEncryptAction {
    /**
     * No action is needed before calling `encryptOutgoing`
     */
    public data object Nothing : PreEncryptAction()
    /**
     * A `keyUpdate` request should be sent ASAP.
     *
     * If that is not possible (for example, the connection is TLS1.2), a `closeNotify`
     * alert should be sent instead.
     */
    public data object RefreshOrClose : PreEncryptAction()
    /**
     * Do not call `encryptOutgoing` further, it will panic rather than
     * over-use the key.
     */
    public data object Refuse : PreEncryptAction()

    public fun rustEquals(other: PreEncryptAction): Boolean = this == other

    private fun kmDiscriminant(): Int =
        when (this) {
        Nothing -> 0
        RefreshOrClose -> 1
        Refuse -> 2
        }

    public fun toByte(): Byte = kmDiscriminant().toByte()

    public fun toUByte(): UByte = kmDiscriminant().toUByte()

    public fun toShort(): Short = kmDiscriminant().toShort()

    public fun toUShort(): UShort = kmDiscriminant().toUShort()

    public fun toInt(): Int = kmDiscriminant()

    public fun toUInt(): UInt = kmDiscriminant().toUInt()

    public fun toLong(): Long = kmDiscriminant().toLong()

    public fun toULong(): ULong = kmDiscriminant().toULong()
}

public val SEQ_SOFT_LIMIT: ULong = 0xffffffffffff0000uL

public val SEQ_HARD_LIMIT: ULong = 0xfffffffffffffffeuL
