// port-lint: tests record_layer.rs
package io.github.kotlinmania.rustls.recordlayer

import io.github.kotlinmania.rustls.crypto.cipher.MessageDecrypter
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.codec.MutableByteSlice
import io.github.kotlinmania.rustls.msgs.message.inbound.InboundOpaqueMessage
import io.github.kotlinmania.rustls.msgs.message.inbound.InboundPlainMessage
import kotlin.test.Test

class RecordLayerTest {
    @Test
    public fun testHasDecrypted() {
        class PassThroughDecrypter : MessageDecrypter {
            override fun close() = Unit

            public override fun decrypt(msg: InboundOpaqueMessage, seq: ULong): Result<InboundPlainMessage> = Result.success(msg.intoPlainMessage())
        }
        // A record layer starts out invalid, having never decrypted.
        RecordLayer.new().use { recordLayer ->
            check(
                when (recordLayer.decryptState) {
                    DirectionState.Invalid -> true
                    else -> false
                },
            )
            check(recordLayer.readSeq() == 0uL)
            check(!recordLayer.hasDecrypted())
            // Preparing the record layer should update the decrypt state, but shouldn't affect whether it
            // has decrypted.
            recordLayer.prepareMessageDecrypter(PassThroughDecrypter())
            check(
                when (recordLayer.decryptState) {
                    DirectionState.Prepared -> true
                    else -> false
                },
            )
            check(recordLayer.readSeq() == 0uL)
            check(!recordLayer.hasDecrypted())
            // Starting decryption should update the decrypt state, but not affect whether it has decrypted.
            recordLayer.startDecrypting()
            check(
                when (recordLayer.decryptState) {
                    DirectionState.Active -> true
                    else -> false
                },
            )
            check(recordLayer.readSeq() == 0uL)
            check(!recordLayer.hasDecrypted())
            // Decrypting a message should update the readSeq and track that we have now performed
            // a decryption.
            recordLayer.decryptIncoming(InboundOpaqueMessage.new(ContentType.Handshake, ProtocolVersion.Tlsv12, MutableByteSlice.from(byteArrayOf(0xC0.toByte(), 0xFF.toByte(), 0xEE.toByte())))).getOrThrow()
            check(
                when (recordLayer.decryptState) {
                    DirectionState.Active -> true
                    else -> false
                },
            )
            check(recordLayer.readSeq() == 1uL)
            check(recordLayer.hasDecrypted())
            // Resetting the record layer message decrypter (as if a key update occurred) should reset
            // the readSeq number, but not our knowledge of whether we have decrypted previously.
            recordLayer.setMessageDecrypter(PassThroughDecrypter())
            check(
                when (recordLayer.decryptState) {
                    DirectionState.Active -> true
                    else -> false
                },
            )
            check(recordLayer.readSeq() == 0uL)
            check(recordLayer.hasDecrypted())
        }
    }
}
