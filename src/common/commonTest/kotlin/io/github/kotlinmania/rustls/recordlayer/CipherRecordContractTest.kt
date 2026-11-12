@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.recordlayer

import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.crypto.cipher.*
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.codec.MutableByteSlice
import io.github.kotlinmania.rustls.msgs.message.inbound.InboundOpaqueMessage
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundChunks
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundPlainMessage
import io.github.kotlinmania.rustls.suites.*
import kotlin.test.Test
import kotlin.test.assertFailsWith

class CipherRecordContractTest {
    private fun hex(value: String): List<UByte> = value.chunked(2).map { it.toInt(16).toUByte() }
    private fun key(seed: Int = 1): AeadKey = AeadKey.from(UByteArray(32) { (it + seed).toUByte() })
    private fun frame(vararg bytes: Int): InboundOpaqueMessage = InboundOpaqueMessage.new(ContentType.Handshake, ProtocolVersion.Tlsv12, MutableByteSlice.from(bytes.map { it.toByte() }.toByteArray()))
    private fun plain(): OutboundPlainMessage = OutboundPlainMessage(ContentType.ApplicationData, ProtocolVersion.Tlsv12, OutboundChunks.from(listOf<UByte>(1u, 2u)))
    private fun secret(key: AeadKey): ConnectionTrafficSecrets = ConnectionTrafficSecrets.Aes128Gcm(key, Iv.default())

    @Test fun sequenceNoncesUseFullUnsignedBigEndianValue() {
        val iv = Iv.default()
        check(Nonce.new(iv, 0x0123456789abcdefuL).value.toList() == hex("000000000123456789abcdef"))
        check(Nonce.new(iv, ULong.MAX_VALUE).value.toList() == hex("00000000ffffffffffffffff"))
        check(iv.asRef() == List<UByte>(12) { 0u })
    }

    @Test fun multipathNonceIncludesPathAndPacketNumber() {
        val iv = Iv.copy(List<UByte>(12) { 0xf0u })
        check(Nonce.forPath(0x01020304u, iv, 0x1122334455667788uL).value.toList() == hex("f1f2f3f4e1d2c3b4a5968778"))
        check(iv.asRef() == List<UByte>(12) { 0xf0u })
    }

    @Test fun fixedIvValuesCopyInputsAndEnforceArrayWidths() {
        val source = UByteArray(12) { it.toUByte() }
        val iv = Iv.new(source)
        source[0] = 99u
        check(iv.asRef() == (0 until 12).map { it.toUByte() })
        assertFailsWith<IllegalArgumentException> { Iv.new(UByteArray(11)) }
        assertFailsWith<IllegalArgumentException> { Iv.copy(List<UByte>(13) { 0u }) }
        assertFailsWith<IllegalArgumentException> { Nonce(UByteArray(11)) }
    }

    @Test fun aadEncodesSequenceTypeLegacyVersionAndLength() {
        check(makeTls13Aad(0x1234).toList() == hex("1703031234"))
        check(makeTls13Aad(0x12345).toList() == hex("1703032345"))
        check(makeTls12Aad(0x0102030405060708uL, ContentType.Handshake, ProtocolVersion.Tlsv12, 0x9abc).toList() == hex("01020304050607081603039abc"))
        check(makeTls12Aad(ULong.MAX_VALUE, ContentType.ApplicationData, ProtocolVersion.Tlsv13, 0x10000).toList() == hex("ffffffffffffffff1703040000"))
    }

    @Test fun unsupportedOperationHasExactDisplayAndConversion() {
        val error = UnsupportedOperationError()
        check(error.toString() == "operation not supported")
        val another = UnsupportedOperationError()
        check(error == another && error.hashCode() == another.hashCode())
        check(fromError(error) == Error.General("operation not supported"))
    }

    @Test fun aeadKeysCopyFixedArraysAndWipeBorrowedStorage() {
        val source = UByteArray(32) { (it + 1).toUByte() }
        val key = AeadKey.from(source)
        source[0] = 99u
        val borrowed = key.asRef()
        check(borrowed.first() == 1u.toUByte())
        key.close()
        key.close()
        check(borrowed.all { it == 0u.toUByte() })
        assertFailsWith<IllegalStateException> { key.asRef() }
        assertFailsWith<IllegalArgumentException> { AeadKey.from(UByteArray(31)) }
    }

    @Test fun shorteningMovesTheKeyAndWipesAllOldBacking() {
        val original = key()
        val originalView = original.asRef()
        val shortened = original.withLength(16)
        check(originalView.size == 32 && originalView.all { it == 0u.toUByte() })
        assertFailsWith<IllegalStateException> { original.asRef() }
        check(shortened.asRef() == (1..16).map { it.toUByte() })
        assertFailsWith<IllegalArgumentException> { shortened.withLength(17) }
        val view = shortened.asRef()
        shortened.close()
        check(view.all { it == 0u.toUByte() })
        AeadKey.new(emptyList()).use { check(it.asRef().isEmpty()) }
    }

    @Test fun trafficVariantsOwnTheirKeys() {
        val keys = listOf(key(), key(2), key(3))
        val views = keys.map { it.asRef() }
        val secrets = listOf(ConnectionTrafficSecrets.Aes128Gcm(keys[0], Iv.default()), ConnectionTrafficSecrets.Aes256Gcm(keys[1], Iv.default()), ConnectionTrafficSecrets.Chacha20Poly1305(keys[2], Iv.default()))
        for (secret in secrets) {
            secret.close()
            secret.close()
        }
        check(views.all { bytes -> bytes.all { it == 0u.toUByte() } })
    }

    @Test fun keyReplacementDropsOldAndTransferDetachesNew() {
        val old = key()
        val oldView = old.asRef()
        val replacement = key(3)
        val replacementView = replacement.asRef()
        val owner = secret(old)
        owner.key = replacement
        check(oldView.all { it == 0u.toUByte() })
        val taken = owner.takeKey()
        check(taken === replacement)
        owner.close()
        check(replacementView.any { it != 0u.toUByte() })
        assertFailsWith<IllegalStateException> { owner.key }
        taken.close()
        check(replacementView.all { it == 0u.toUByte() })
    }

    @Test fun extractedDirectionsPreserveSequencesAndSingleOwnership() {
        val a = key()
        val b = key(3)
        val c = key(5)
        val av = a.asRef()
        val bv = b.asRef()
        val cv = c.asRef()
        val tx = TrafficSecretsWithSequence(ULong.MAX_VALUE, secret(a))
        val rx = TrafficSecretsWithSequence(9uL, secret(b))
        val extracted = ExtractedSecrets(tx, rx)
        check(extracted.tx.component1() == ULong.MAX_VALUE && extracted.rx.sequence == 9uL)
        val transferred = extracted.tx.takeSecrets()
        extracted.close()
        check(av.any { it != 0u.toUByte() } && bv.all { it == 0u.toUByte() })
        val partial = PartiallyExtractedSecrets(transferred, secret(c))
        val movedTx = partial.takeTx()
        partial.close()
        check(av.any { it != 0u.toUByte() } && cv.all { it == 0u.toUByte() })
        movedTx.close()
        check(av.all { it == 0u.toUByte() })
    }

    @Test fun inactiveFramesBorrowPlaintextWithoutCountingDecryption() {
        RecordLayer.new().use { layer ->
            val input = frame(1, 2)
            val plain = layer.decryptIncoming(input).getOrThrow()!!
            check(!plain.wantCloseBeforeDecrypt && layer.readSeq() == 0uL && !layer.hasDecrypted())
            input.payload[0] = 9u
            check(plain.plaintext.payload[0] == 9u.toUByte())
            layer.prepareMessageDecrypter(invalidMessageDecrypter())
            check(
                layer
                    .decryptIncoming(frame(3))
                    .getOrThrow()!!
                    .plaintext.payload == listOf<UByte>(3u),
            )
            check(layer.readSeq() == 0uL && !layer.hasDecrypted())
            check(plain().encodedLen(layer) == 7)
        }
    }

    @Test fun preparedCiphersRequireActivationAndInvalidCipherErrorsStayErrors() {
        RecordLayer.new().use { layer ->
            assertFailsWith<IllegalStateException> { layer.startEncrypting() }
            assertFailsWith<IllegalStateException> { layer.startDecrypting() }
            layer.prepareMessageEncrypter(invalidMessageEncrypter(), 3uL)
            check(!layer.isEncrypting())
            assertFailsWith<IllegalStateException> { layer.encryptOutgoing(plain()) }
            check(layer.writeSeq() == 0uL)
            layer.startEncrypting()
            check(layer.isEncrypting())
            assertFailsWith<Error.EncryptError> { layer.encryptOutgoing(plain()) }
            check(layer.writeSeq() == 1uL)
        }
    }

    @Test fun unsignedLookaheadSaturatesAndSoftLimitUsesEquality() {
        RecordLayer.new().use { layer ->
            layer.setMessageEncrypter(invalidMessageEncrypter(), 1uL)
            check(layer.nextPreEncryptAction() == PreEncryptAction.Nothing)
            assertFailsWith<Error.EncryptError> { layer.encryptOutgoing(plain()) }
            check(layer.nextPreEncryptAction() == PreEncryptAction.RefreshOrClose)
            check(layer.preEncryptAction(1uL) == PreEncryptAction.Nothing)
            check(layer.preEncryptAction(SEQ_HARD_LIMIT - 1uL) == PreEncryptAction.Refuse)
            check(layer.preEncryptAction(ULong.MAX_VALUE) == PreEncryptAction.Refuse)
            layer.prepareMessageEncrypter(invalidMessageEncrypter(), ULong.MAX_VALUE)
            check(layer.writeSeq() == 0uL)
            check(layer.preEncryptAction(SEQ_SOFT_LIMIT) == PreEncryptAction.RefreshOrClose)
            check(layer.preEncryptAction(SEQ_SOFT_LIMIT + 1uL) == PreEncryptAction.Nothing)
            check(layer.preEncryptAction(SEQ_HARD_LIMIT) == PreEncryptAction.Refuse)
        }
    }

    @Test fun rejectedEarlyDataConsumesOnlyItsTrialBudget() {
        RecordLayer.new().use { layer ->
            layer.setMessageDecrypterWithTrialDecryption(invalidMessageDecrypter(), 5)
            check(layer.decryptIncoming(frame(1, 2)).getOrThrow() == null)
            check(layer.decryptIncoming(frame(3, 4, 5)).getOrThrow() == null)
            check(layer.decryptIncoming(frame(6)).exceptionOrNull() === Error.DecryptError)
            check(layer.readSeq() == 0uL && !layer.hasDecrypted())
            layer.setMessageDecrypterWithTrialDecryption(invalidMessageDecrypter(), 2)
            check(layer.decryptIncoming(frame(1, 2, 3)).exceptionOrNull() === Error.DecryptError)
            check(layer.decryptIncoming(frame(1, 2)).getOrThrow() == null)
            layer.setMessageDecrypterWithTrialDecryption(invalidMessageDecrypter(), 10)
            layer.finishTrialDecryption()
            check(layer.decryptIncoming(frame(1)).exceptionOrNull() === Error.DecryptError)
            layer.setMessageDecrypterWithTrialDecryption(invalidMessageDecrypter(), 10)
            layer.setMessageDecrypter(invalidMessageDecrypter())
            check(layer.decryptIncoming(frame(1)).exceptionOrNull() === Error.DecryptError)
        }
    }

    @Test fun closingTheRecordLayerRejectsFurtherUse() {
        val layer = RecordLayer.new()
        layer.close()
        layer.close()
        assertFailsWith<IllegalStateException> { layer.decryptIncoming(frame(1)) }
        assertFailsWith<IllegalStateException> { layer.nextPreEncryptAction() }
        assertFailsWith<IllegalStateException> { layer.encryptedLen(1) }
        assertFailsWith<IllegalStateException> { layer.readSeq() }
    }

    @Test fun movedFieldsCanBeReinitializedUntilTheirOwnerCloses() {
        val original = key()
        val owner = secret(original)
        val taken = owner.takeKey()
        val replacement = key(2)
        val replacementView = replacement.asRef()
        owner.key = replacement
        check(owner.key === replacement)
        owner.close()
        check(replacementView.all { it == 0u.toUByte() })
        check(taken.asRef().any { it != 0u.toUByte() })
        taken.close()
        key(3).use { spare -> assertFailsWith<IllegalStateException> { owner.key = spare } }

        val direction = TrafficSecretsWithSequence(4uL, secret(key(4)))
        val moved = direction.takeSecrets()
        val newSecret = secret(key(5))
        direction.secrets = newSecret
        check(direction.secrets === newSecret)
        direction.close()
        moved.close()

        val partial = PartiallyExtractedSecrets(secret(key(6)), secret(key(7)))
        val tx = partial.takeTx()
        val rx = partial.takeRx()
        val newTx = secret(key(8))
        val newRx = secret(key(9))
        partial.tx = newTx
        partial.rx = newRx
        check(partial.tx === newTx && partial.rx === newRx)
        partial.close()
        tx.close()
        rx.close()
    }

    @Test fun keyBlockSizesRemainNonnegativeAfterMutation() {
        val shape = KeyBlockShape(16, 4, 8)
        assertFailsWith<IllegalArgumentException> { shape.encKeyLen = -1 }
        assertFailsWith<IllegalArgumentException> { shape.fixedIvLen = -1 }
        assertFailsWith<IllegalArgumentException> { shape.explicitNonceLen = -1 }
        check(shape.encKeyLen == 16 && shape.fixedIvLen == 4 && shape.explicitNonceLen == 8)
        shape.encKeyLen = 32
        shape.fixedIvLen = 12
        shape.explicitNonceLen = 0
        check(shape.encKeyLen == 32 && shape.fixedIvLen == 12 && shape.explicitNonceLen == 0)
        assertFailsWith<IllegalArgumentException> { KeyBlockShape(-1, 4, 8) }
    }
}
