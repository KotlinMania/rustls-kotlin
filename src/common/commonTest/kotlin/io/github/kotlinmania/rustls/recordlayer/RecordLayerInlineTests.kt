// port-lint: tests record_layer.rs
package io.github.kotlinmania.rustls.recordlayer

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.crypto.cipher.MessageDecrypter
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.msgs.message.inbound.InboundOpaqueMessage
import io.github.kotlinmania.rustls.msgs.message.inbound.InboundPlainMessage

public class RecordLayerInlineTests {
    @kotlin.test.Test
    public fun testHasDecrypted() {
        open class PassThroughDecrypter : MessageDecrypter {
            public override fun decrypt(m: InboundOpaqueMessage, arg1: ULong): Result<InboundPlainMessage, Error> = Result.Ok<InboundPlainMessage, Error>(m.intoPlainMessage())
        }
        // A record layer starts out invalid, having never decrypted.
        val recordLayer = RecordLayer.new()
        check(when (recordLayer.decryptState) {
            DirectionState.Invalid -> true
            else -> false
        })
        check(recordLayer.readSeq == 0uL)
        check(!recordLayer.hasDecrypted())
        // Preparing the record layer should update the decrypt state, but shouldn't affect whether it
        // has decrypted.
        recordLayer.prepareMessageDecrypter(PassThroughDecrypter())
        check(when (recordLayer.decryptState) {
            DirectionState.Prepared -> true
            else -> false
        })
        check(recordLayer.readSeq == 0uL)
        check(!recordLayer.hasDecrypted())
        // Starting decryption should update the decrypt state, but not affect whether it has decrypted.
        recordLayer.startDecrypting()
        check(when (recordLayer.decryptState) {
            DirectionState.Active -> true
            else -> false
        })
        check(recordLayer.readSeq == 0uL)
        check(!recordLayer.hasDecrypted())
        // Decrypting a message should update the readSeq and track that we have now performed
        // a decryption.
        recordLayer.decryptIncoming(InboundOpaqueMessage.new(ContentType.Handshake, ProtocolVersion.Tlsv12, listOf(0xC0, 0xFF, 0xEE))).unwrap()
        check(when (recordLayer.decryptState) {
            DirectionState.Active -> true
            else -> false
        })
        check(recordLayer.readSeq == 1uL)
        check(recordLayer.hasDecrypted())
        // Resetting the record layer message decrypter (as if a key update occurred) should reset
        // the readSeq number, but not our knowledge of whether we have decrypted previously.
        recordLayer.setMessageDecrypter(PassThroughDecrypter())
        check(when (recordLayer.decryptState) {
            DirectionState.Active -> true
            else -> false
        })
        check(recordLayer.readSeq == 0uL)
        check(recordLayer.hasDecrypted())
    }
}
