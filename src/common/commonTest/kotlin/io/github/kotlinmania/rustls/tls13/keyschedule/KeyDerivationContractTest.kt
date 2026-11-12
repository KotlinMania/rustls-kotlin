@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.tls13.keyschedule

import io.github.kotlinmania.rustls.crypto.ring.hash.SHA256
import io.github.kotlinmania.rustls.crypto.ring.hash.SHA384
import io.github.kotlinmania.rustls.crypto.ring.hmac.HMAC_SHA256
import io.github.kotlinmania.rustls.crypto.ring.hmac.HMAC_SHA384
import io.github.kotlinmania.rustls.crypto.tls13.HkdfUsingHmac
import io.github.kotlinmania.rustls.crypto.tls13.OkmBlock
import io.github.kotlinmania.rustls.crypto.tls13.OutputLengthError
import kotlin.test.Test
import kotlin.test.assertFailsWith

class KeyDerivationContractTest {
    private val hkdf = HkdfUsingHmac(HMAC_SHA256)
    private fun hex(value: String): List<UByte> = value.chunked(2).map { it.toInt(16).toUByte() }
    private fun ascii(value: String): List<UByte> = value.map { it.code.toUByte() }
    private data class TrafficVector(
        val secret: String,
        val key: String,
        val iv: String,
    )
    private data class LabelVector(
        val length: Int,
        val context: String,
        val expected: String,
    )

    @Test fun upstreamTrafficKeyAndIvGoldens() {
        val vectors =
            listOf(
                TrafficVector("617b35076b9d0e08cf731d94a86614784109ef255551921dd46e040135cf46ab", "62d0dd00f69619d3b8193ab4a09585a7", "fff75df5ad35d5cb3c53f3a9"),
                TrafficVector("fcf7dfe64fa2c04f6235387f434e01422336d9c039de6847a0b9ddcf29a88759", "0467f316a805b8c497ee67047bbcbc54", "de83a73e9d814b04c48b7809"),
                TrafficVector("c14a6d7976d8102b5a0c9951493fee87dcaff82c24cab214e8be71a8206dbda5", "cc9f5f980b5f10306cbad7be98d7572e", "b80929e8d02c70f61162ed6b"),
                TrafficVector("2c907738d3f83702d1e4598f4848531d9f9365491b9f7f52c822290d4c232192", "0cb29562d8d88f48b02cbfbed7e62bb3", "0db28f988586a1b7e4d5c69c"),
            )
        for (vector in vectors) {
            OkmBlock.new(hex(vector.secret)).use { block ->
                val expander = hkdf.expanderForOkm(block)
                hkdfExpandLabelAeadKey(expander, 16, ascii("key"), emptyList()).use { key -> check(key.asRef() == hex(vector.key)) }
                check(deriveTrafficIv(expander).asRef() == hex(vector.iv))
            }
        }
    }

    @Test fun outputLengthAndContextAreAuthenticatedByTheLabelEncoding() {
        val vectors =
            listOf(
                LabelVector(32, "00010203", "8d52815fb6ef90a5952e26c6832ab7bf0d75daae14c1ca66df7ad6b5ee38fa84"),
                LabelVector(48, "00010203", "2d834b7048e5748128cc8518d8d8a17640eab2b5ac3022882833f1d432029bf0418fa382072e011582e7a662e823f093"),
                LabelVector(32, "0001020304", "4013ce1721d125871bdfd78973b7a55e045f843b2b92f6124b8e59667141f86f"),
            )
        OkmBlock.new((0 until 32).map { it.toUByte() }).use { block ->
            val expander = hkdf.expanderForOkm(block)
            for (vector in vectors) check(hkdfExpandLabel(expander, ascii("test label"), hex(vector.context), vector.length).map { it.toUByte() } == hex(vector.expected))
        }
    }

    @Test fun blockExpansionUsesTheActualSha384HashLength() {
        val provider = HkdfUsingHmac(HMAC_SHA384)
        OkmBlock.new((0 until 48).map { it.toUByte() }).use { block ->
            val expander = provider.expanderForOkm(block)
            hkdfExpandLabelBlock(expander, ascii("derived"), SHA384.hash(emptyList()).asRef()).use { result ->
                check(result.asRef().size == 48)
                check(result.asRef() == hex("85672c80162b3076b4a14618cbbf66e53d55d61cdb683aba9f7c48d5b65a6a3b1c9d6c2638eed961d9f80878eca9fb56"))
            }
        }
    }

    @Test fun sliceExpansionHonorsTheHkdfCounterLimitWithoutPartialWrites() {
        OkmBlock.new((0 until 32).map { it.toUByte() }).use { block ->
            val expander = hkdf.expanderForOkm(block)
            val tooLong = ByteArray(8161) { 85 }
            check(hkdfExpandLabelSlice(expander, ascii("test"), emptyList(), tooLong).exceptionOrNull() is OutputLengthError)
            check(tooLong.all { it == 85.toByte() })
            val maximum = ByteArray(8160)
            hkdfExpandLabelSlice(expander, ascii("test"), emptyList(), maximum).getOrThrow()
            check(SHA256.hash(maximum.map { it.toUByte() }).asRef() == hex("d49a543c32681ff0ce9d0f750d62414723ce2fa8900fe55622fe948e30ff01ca"))
        }
    }

    @Test fun aeadWidthsPreserveRequestedLengthAndCloseDerivedStorage() {
        OkmBlock.new((0 until 32).map { it.toUByte() }).use { block ->
            val expander = hkdf.expanderForOkm(block)
            val key = hkdfExpandLabelAeadKey(expander, 32, ascii("key"), emptyList())
            val borrowed = key.asRef()
            check(borrowed == hex("2ffbc449e87844051c7768f61ffd8ad070830f01ec2c520ef65f08e8296dffa0"))
            key.close()
            check(borrowed.all { it == 0u.toUByte() })
            hkdfExpandLabelAeadKey(expander, 0, ascii("key"), emptyList()).use { check(it.asRef().isEmpty()) }
            assertFailsWith<IllegalArgumentException> { hkdfExpandLabelAeadKey(expander, 33, ascii("key"), emptyList()) }
            assertFailsWith<IllegalArgumentException> { hkdfExpandLabelAeadKey(expander, -1, ascii("key"), emptyList()) }
        }
    }

    @Test fun echHrrConfirmationMatchesIndependentHmacHkdfGoldens() {
        val random = (0 until 32).map { it.toUByte() }
        val transcript = ascii("ech transcript")
        check(serverEchHrrConfirmationSecret(hkdf, random, SHA256.hash(transcript)).toList() == hex("ade939ad6d4b2e5b"))
        check(serverEchHrrConfirmationSecret(HkdfUsingHmac(HMAC_SHA384), random, SHA384.hash(transcript)).toList() == hex("be52913ce94ded62"))
    }
}
