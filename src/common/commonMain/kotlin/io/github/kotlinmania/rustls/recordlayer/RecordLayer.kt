// port-lint: source record_layer.rs
package io.github.kotlinmania.rustls.recordlayer

import io.github.kotlinmania.log.Arguments
import io.github.kotlinmania.log.trace
import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.crypto.cipher.MessageDecrypter
import io.github.kotlinmania.rustls.crypto.cipher.MessageEncrypter
import io.github.kotlinmania.rustls.crypto.cipher.invalidMessageDecrypter
import io.github.kotlinmania.rustls.crypto.cipher.invalidMessageEncrypter
import io.github.kotlinmania.rustls.msgs.message.inbound.InboundOpaqueMessage
import io.github.kotlinmania.rustls.msgs.message.inbound.InboundPlainMessage
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundOpaqueMessage
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundPlainMessage

internal enum class DirectionState {
    /**
     * No keying material.
     */
    Invalid,

    /**
     * Keying material present, but not yet in use.
     */
    Prepared,

    /**
     * Keying material in use.
     */
    Active,
}

/**
 * Record layer that tracks decryption and encryption keys.
 */
internal class RecordLayer private constructor() : AutoCloseable {
    private var messageEncrypter: MessageEncrypter = invalidMessageEncrypter()
    private var messageDecrypter: MessageDecrypter = invalidMessageDecrypter()
    private var writeSeqMax: ULong = 0uL
    private var writeSeq: ULong = 0uL
    private var readSeq: ULong = 0uL
    private var hasDecrypted: Boolean = false
    private var encryptState: DirectionState = DirectionState.Invalid
    internal var decryptState: DirectionState = DirectionState.Invalid
        private set

    // Messages encrypted with other keys may be encountered; callers may swallow failures.
    // This tracks the maximum size allowed for those messages.
    private var trialDecryptionLen: Int? = null
    private var closed = false
    private fun ensureOpen() {
        check(!closed) { "record layer has been closed" }
    }
    public override fun close() {
        if (!closed) {
            closed = true
            try {
                messageEncrypter.close()
            } finally {
                messageDecrypter.close()
            }
        }
    }

    /**
     * Decrypt a TLS message.
     *
     * `encr` is a decoded message allegedly received from the peer.
     * If it can be decrypted, its decryption is returned.  Otherwise,
     * an error is returned.
     */
    internal fun decryptIncoming(encr: InboundOpaqueMessage): Result<Decrypted?> {
        ensureOpen()
        if (decryptState != DirectionState.Active) return Result.success(Decrypted(false, encr.intoPlainMessage()))
        // Set to true if the peer appears to be getting close to encrypting
        // too many messages with this key.
        //
        // Perhaps if we send an alert well before their counter wraps, a
        // buggy peer won't make a terrible mistake here?
        //
        // Note that there's no reason to refuse to decrypt: the security
        // failure has already happened.
        val wantCloseBeforeDecrypt = readSeq == SEQ_SOFT_LIMIT
        val encryptedLen = encr.payload.size
        val plaintext =
            messageDecrypter.decrypt(encr, readSeq).getOrElse { error ->
                if (error === Error.DecryptError && doingTrialDecryption(encryptedLen)) {
                    trace(Arguments("Dropping undecryptable message after aborted early_data", emptyList()))
                    return Result.success(null)
                }
                return Result.failure(error)
            }
        readSeq += 1uL
        hasDecrypted = true
        return Result.success(Decrypted(wantCloseBeforeDecrypt, plaintext))
    }

    /**
     * Encrypt a TLS message.
     *
     * `plain` is a TLS message we'd like to send.  This function
     * panics if the requisite keying material hasn't been established yet.
     */
    internal fun encryptOutgoing(plain: OutboundPlainMessage): OutboundOpaqueMessage {
        ensureOpen()
        check(encryptState == DirectionState.Active)
        check(nextPreEncryptAction() != PreEncryptAction.Refuse)
        val seq = writeSeq
        writeSeq += 1uL
        return messageEncrypter.encrypt(plain, seq).getOrThrow()
    }

    /**
     * Prepare to use the given `MessageEncrypter` for future message encryption.
     * It is not used until you call `startEncrypting`.
     */
    internal fun prepareMessageEncrypter(cipher: MessageEncrypter, maxMessages: ULong) {
        ensureOpen()
        require(cipher !== messageEncrypter) { "cipher ownership cannot be transferred twice" }
        val previous = messageEncrypter
        messageEncrypter = cipher
        writeSeq = 0uL
        writeSeqMax = minOf(SEQ_SOFT_LIMIT, maxMessages)
        encryptState = DirectionState.Prepared
        previous.close()
    }

    /**
     * Prepare to use the given `MessageDecrypter` for future message decryption.
     * It is not used until you call `startDecrypting`.
     */
    internal fun prepareMessageDecrypter(cipher: MessageDecrypter) {
        ensureOpen()
        require(cipher !== messageDecrypter) { "cipher ownership cannot be transferred twice" }
        val previous = messageDecrypter
        messageDecrypter = cipher
        readSeq = 0uL
        decryptState = DirectionState.Prepared
        previous.close()
    }

    /**
     * Start using the `MessageEncrypter` previously provided to the previous
     * call to `prepareMessageEncrypter`.
     */
    internal fun startEncrypting() {
        ensureOpen()
        check(this.encryptState == DirectionState.Prepared)
        this.encryptState = DirectionState.Active
    }

    /**
     * Start using the `MessageDecrypter` previously provided to the previous
     * call to `prepareMessageDecrypter`.
     */
    internal fun startDecrypting() {
        ensureOpen()
        check(this.decryptState == DirectionState.Prepared)
        this.decryptState = DirectionState.Active
    }

    /**
     * Set and start using the given `MessageEncrypter` for future outgoing
     * message encryption.
     */
    internal fun setMessageEncrypter(cipher: MessageEncrypter, maxMessages: ULong) {
        this.prepareMessageEncrypter(cipher, maxMessages)
        this.startEncrypting()
    }

    /**
     * Set and start using the given `MessageDecrypter` for future incoming
     * message decryption.
     */
    internal fun setMessageDecrypter(cipher: MessageDecrypter) {
        this.prepareMessageDecrypter(cipher)
        this.startDecrypting()
        this.trialDecryptionLen = null
    }

    /**
     * Set and start using the given `MessageDecrypter` for future incoming
     * message decryption, and enable "trial decryption" mode for when TLS1.3
     * 0-RTT is attempted but rejected by the server.
     */
    internal fun setMessageDecrypterWithTrialDecryption(cipher: MessageDecrypter, maxLength: Int) {
        require(maxLength >= 0)
        this.prepareMessageDecrypter(cipher)
        this.startDecrypting()
        this.trialDecryptionLen = maxLength
    }

    internal fun finishTrialDecryption() {
        ensureOpen()
        this.trialDecryptionLen = null
    }

    internal fun nextPreEncryptAction(): PreEncryptAction = this.preEncryptAction(0uL)

    /**
     * Return a remedial action when we are near to encrypting too many messages.
     *
     * `add` is added to the current sequence number.  `add` as `0` means
     * "the next message processed by `encryptOutgoing`"
     */
    internal fun preEncryptAction(add: ULong): PreEncryptAction {
        ensureOpen()
        val next = if (add > ULong.MAX_VALUE - writeSeq) ULong.MAX_VALUE else writeSeq + add
        return when {
            next == writeSeqMax -> PreEncryptAction.RefreshOrClose
            next >= SEQ_HARD_LIMIT -> PreEncryptAction.Refuse
            else -> PreEncryptAction.Nothing
        }
    }

    internal fun isEncrypting(): Boolean {
        ensureOpen()
        return this.encryptState == DirectionState.Active
    }

    /**
     * Return true if we have ever decrypted a message. This is used in place
     * of checking the readSeq since that will be reset on key updates.
     */
    internal fun hasDecrypted(): Boolean {
        ensureOpen()
        return this.hasDecrypted
    }

    internal fun writeSeq(): ULong {
        ensureOpen()
        return this.writeSeq
    }

    internal fun readSeq(): ULong {
        ensureOpen()
        return this.readSeq
    }

    internal fun encryptedLen(payloadLen: Int): Int {
        ensureOpen()
        require(payloadLen >= 0)
        return this.messageEncrypter.encryptedPayloadLen(payloadLen)
    }

    private fun doingTrialDecryption(requested: Int): Boolean {
        val budget = trialDecryptionLen ?: return false
        if (requested > budget) return false
        trialDecryptionLen = budget - requested
        return true
    }

    public companion object {
        /**
         * Create new record layer with no keys.
         */
        internal fun new(): RecordLayer = RecordLayer()
    }
}

/**
 * Result of decryption.
 */
internal data class Decrypted(
    /**
     * Whether the peer appears to be getting close to encrypting too many messages with this key.
     */
    internal val wantCloseBeforeDecrypt: Boolean,
    /**
     * The decrypted message.
     */
    internal val plaintext: InboundPlainMessage,
)

internal enum class PreEncryptAction {
    /**
     * No action is needed before calling `encryptOutgoing`
     */
    Nothing,

    /**
     * A `keyUpdate` request should be sent ASAP.
     *
     * If that is not possible (for example, the connection is TLS1.2), a `closeNotify`
     * alert should be sent instead.
     */
    RefreshOrClose,

    /**
     * Do not call `encryptOutgoing` further, it will panic rather than
     * over-use the key.
     */
    Refuse,
}

internal const val SEQ_SOFT_LIMIT: ULong = 0xffffffffffff0000uL

internal const val SEQ_HARD_LIMIT: ULong = 0xfffffffffffffffeuL
