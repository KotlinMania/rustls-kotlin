// port-lint: tests crypto/ring/quic.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.crypto.ring.quic

import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.slice.splitAtMut
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustls.commonstate.Side
import io.github.kotlinmania.rustls.crypto.ring.provider.tls13.TLS13_AES_128_GCM_SHA256_INTERNAL
import io.github.kotlinmania.rustls.crypto.ring.provider.tls13.TLS13_CHACHA20_POLY1305_SHA256_INTERNAL
import io.github.kotlinmania.rustls.crypto.tls13.OkmBlock
import io.github.kotlinmania.rustls.quic.Keys
import io.github.kotlinmania.rustls.quic.Secrets
import io.github.kotlinmania.rustls.quic.Version

public fun testShortPacket(version: Version, expected: List<UByte>) {
    val PN: ULong = 654360564uL
    val SECRET: List<UByte> = listOf(0x9au.toUByte(), 0xc3u.toUByte(), 0x12u.toUByte(), 0xa7u.toUByte(), 0xf8u.toUByte(), 0x77u.toUByte(), 0x46u.toUByte(), 0x8eu.toUByte(), 0xbeu.toUByte(), 0x69u.toUByte(), 0x42u.toUByte(), 0x27u.toUByte(), 0x48u.toUByte(), 0xadu.toUByte(), 0x00u.toUByte(), 0xa1u.toUByte(), 0x54u.toUByte(), 0x43u.toUByte(), 0xf1u.toUByte(), 0x82u.toUByte(), 0x03u.toUByte(), 0xa0u.toUByte(), 0x7du.toUByte(), 0x60u.toUByte(), 0x60u.toUByte(), 0xf6u.toUByte(), 0x88u.toUByte(), 0xf3u.toUByte(), 0x0fu.toUByte(), 0x21u.toUByte(), 0x63u.toUByte(), 0x2bu.toUByte())
    val PLAIN: List<UByte> = listOf(0x42u.toUByte(), 0x00u.toUByte(), 0xbfu.toUByte(), 0xf4u.toUByte(), 0x01u.toUByte())
    val secret = OkmBlock.new(SECRET)
    val builder = KeyBuilder.new(secret, version, TLS13_CHACHA20_POLY1305_SHA256_INTERNAL.quic.unwrap(), TLS13_CHACHA20_POLY1305_SHA256_INTERNAL.hkdfProvider)
    val packet = builder.packetKey()
    val hpk = builder.headerProtectionKey()
    val buf = PLAIN.toVec()
    val (header, payload) = buf.splitAtMut(4)
    val tag = packet.encryptInPlace(PN, header, payload).unwrap()
    buf.extend(tag.asRef())
    val pnOffset = 1
    val (header1, sample) = buf.splitAtMut(pnOffset + 4)
    val (first, rest) = header1.splitAtMut(1)
    val sample1 = sample[0 until hpk.sampleLen()]
    hpk.encryptInPlace(sample1, first[0], dbg(rest)).unwrap()
    check(buf == expected)
    val (header2, sample2) = buf.splitAtMut(pnOffset + 4)
    val (first1, rest1) = header2.splitAtMut(1)
    val sample3 = sample2[0 until hpk.sampleLen()]
    hpk.decryptInPlace(sample3, first1[0], rest1).unwrap()
    val (header3, payloadTag) = buf.splitAtMut(4)
    val plain = packet.decryptInPlace(PN, header3, payloadTag).unwrap()
    check(plain == PLAIN[4 until PLAIN.size])
}

public class QuicInlineTests {
    @kotlin.test.Test
    public fun shortPacketHeaderProtection() {
        // https://www.rfc-editor.org/rfc/rfc9001.html#name-chacha20-poly1305-short-hea
        testShortPacket(Version.V1, listOf(0x4c, 0xfe, 0x41, 0x89, 0x65, 0x5e, 0x5c, 0xd5, 0x5c, 0x41, 0xf6, 0x90, 0x80, 0x57, 0x5d, 0x79, 0x99, 0xc2, 0x5a, 0x5b, 0xfb))
    }

    @kotlin.test.Test
    public fun keyUpdateTestVector() {
        fun equalOkm(x: OkmBlock, y: OkmBlock): Boolean = x.asRef() == y.asRef()
        val secrets = Secrets.new(OkmBlock.new(listOf(0xb8, 0x76, 0x77, 0x08, 0xf8, 0x77, 0x23, 0x58, 0xa6, 0xea, 0x9f, 0xc4, 0x3e, 0x4a, 0xdd, 0x2c, 0x96, 0x1b, 0x3f, 0x52, 0x87, 0xa6, 0xd1, 0x46, 0x7e, 0xe0, 0xae, 0xab, 0x33, 0x72, 0x4d, 0xbf)), OkmBlock.new(listOf(0x42, 0xdc, 0x97, 0x21, 0x40, 0xe0, 0xf2, 0xe3, 0x98, 0x45, 0xb7, 0x67, 0x61, 0x34, 0x39, 0xdc, 0x67, 0x58, 0xca, 0x43, 0x25, 0x9b, 0x87, 0x85, 0x06, 0x82, 0x4e, 0xb1, 0xe4, 0x38, 0xd8, 0x55)), TLS13_AES_128_GCM_SHA256_INTERNAL, TLS13_AES_128_GCM_SHA256_INTERNAL.quic.unwrap(), Side.Client, Version.V1)
        secrets.update()
        check(equalOkm(secrets.client, OkmBlock.new(listOf(0x42, 0xca, 0xc8, 0xc9, 0x1c, 0xd5, 0xeb, 0x40, 0x68, 0x2e, 0x43, 0x2e, 0xdf, 0x2d, 0x2b, 0xe9, 0xf4, 0x1a, 0x52, 0xca, 0x6b, 0x22, 0xd8, 0xe6, 0xcd, 0xb1, 0xe8, 0xac, 0xa9, 0x6, 0x1f, 0xce))))
        check(equalOkm(secrets.server, OkmBlock.new(listOf(0xeb, 0x7f, 0x5e, 0x2a, 0x12, 0x3f, 0x40, 0x7d, 0xb4, 0x99, 0xe3, 0x61, 0xca, 0xe5, 0x90, 0xd4, 0xd9, 0x92, 0xe1, 0x4b, 0x7a, 0xce, 0x3, 0xc2, 0x44, 0xe0, 0x42, 0x21, 0x15, 0xb6, 0xd3, 0x8a))))
    }

    @kotlin.test.Test
    public fun shortPacketHeaderProtectionV2() {
        // https://www.ietf.org/archive/id/draft-ietf-quic-v2-10.html#name-chacha20-poly1305-short-head
        testShortPacket(Version.V2, listOf(0x55, 0x58, 0xb1, 0xc6, 0x0a, 0xe7, 0xb6, 0xb9, 0x32, 0xbc, 0x27, 0xd7, 0x86, 0xf4, 0xbc, 0x2b, 0xb2, 0x0f, 0x21, 0x62, 0xba))
    }

    @kotlin.test.Test
    public fun initialTestVectorV2() {
        // https://www.ietf.org/archive/id/draft-ietf-quic-v2-10.html#name-sample-packet-protection-2
        val icid = listOf(0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08)
        val server = Keys.initial(Version.V2, TLS13_AES_128_GCM_SHA256_INTERNAL, TLS13_AES_128_GCM_SHA256_INTERNAL.quic.unwrap(), icid, Side.Server)
        val serverPayload = mutableListOf(0x02, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x40, 0x5a, 0x02, 0x00, 0x00, 0x56, 0x03, 0x03, 0xee, 0xfc, 0xe7, 0xf7, 0xb3, 0x7b, 0xa1, 0xd1, 0x63, 0x2e, 0x96, 0x67, 0x78, 0x25, 0xdd, 0xf7, 0x39, 0x88, 0xcf, 0xc7, 0x98, 0x25, 0xdf, 0x56, 0x6d, 0xc5, 0x43, 0x0b, 0x9a, 0x04, 0x5a, 0x12, 0x00, 0x13, 0x01, 0x00, 0x00, 0x2e, 0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20, 0x9d, 0x3c, 0x94, 0x0d, 0x89, 0x69, 0x0b, 0x84, 0xd0, 0x8a, 0x60, 0x99, 0x3c, 0x14, 0x4e, 0xca, 0x68, 0x4d, 0x10, 0x81, 0x28, 0x7c, 0x83, 0x4d, 0x53, 0x11, 0xbc, 0xf3, 0x2b, 0xb9, 0xda, 0x1a, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04)
        val serverHeader = mutableListOf(0xd1, 0x6b, 0x33, 0x43, 0xcf, 0x00, 0x08, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5, 0x00, 0x40, 0x75, 0x00, 0x01)
        val tag = server.local.packet.encryptInPlace(1, serverHeader, serverPayload).unwrap()
        val (first, rest) = serverHeader.splitAtMut(1)
        val restLen = rest.len()
        server.local.header.encryptInPlace(serverPayload[2 until 18], first[0], rest[restLen - 2 until rest.size]).unwrap()
        val serverPacket = serverHeader.toVec()
        serverPacket.extend(serverPayload)
        serverPacket.extend(tag.asRef())
        val expectedServerPacket = listOf(0xdc, 0x6b, 0x33, 0x43, 0xcf, 0x00, 0x08, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5, 0x00, 0x40, 0x75, 0xd9, 0x2f, 0xaa, 0xf1, 0x6f, 0x05, 0xd8, 0xa4, 0x39, 0x8c, 0x47, 0x08, 0x96, 0x98, 0xba, 0xee, 0xa2, 0x6b, 0x91, 0xeb, 0x76, 0x1d, 0x9b, 0x89, 0x23, 0x7b, 0xbf, 0x87, 0x26, 0x30, 0x17, 0x91, 0x53, 0x58, 0x23, 0x00, 0x35, 0xf7, 0xfd, 0x39, 0x45, 0xd8, 0x89, 0x65, 0xcf, 0x17, 0xf9, 0xaf, 0x6e, 0x16, 0x88, 0x6c, 0x61, 0xbf, 0xc7, 0x03, 0x10, 0x6f, 0xba, 0xf3, 0xcb, 0x4c, 0xfa, 0x52, 0x38, 0x2d, 0xd1, 0x6a, 0x39, 0x3e, 0x42, 0x75, 0x75, 0x07, 0x69, 0x80, 0x75, 0xb2, 0xc9, 0x84, 0xc7, 0x07, 0xf0, 0xa0, 0x81, 0x2d, 0x8c, 0xd5, 0xa6, 0x88, 0x1e, 0xaf, 0x21, 0xce, 0xda, 0x98, 0xf4, 0xbd, 0x23, 0xf6, 0xfe, 0x1a, 0x3e, 0x2c, 0x43, 0xed, 0xd9, 0xce, 0x7c, 0xa8, 0x4b, 0xed, 0x85, 0x21, 0xe2, 0xe1, 0x40)
        check(serverPacket == expectedServerPacket)
    }

    // This test is based on picoquic's output for `multipathAeadTest` in
    // `picoquictest / multipathTest.c`.
    //
    // See <https://github.com/private-octopus/picoquic/blob/be0d99e6d4f8759cb7920425351c06a1c6f4a958/picoquictest/multipathTest.c#L1537-L1606>
    @kotlin.test.Test
    public fun testMultipathAeadBasic() {
        val SECRET: UByteArray = ubyteArrayOf(0u.toUByte(), 1u.toUByte(), 2u.toUByte(), 3u.toUByte(), 4u.toUByte(), 5u.toUByte(), 6u.toUByte(), 7u.toUByte(), 8u.toUByte(), 9u.toUByte(), 10u.toUByte(), 11u.toUByte(), 12u.toUByte(), 13u.toUByte(), 14u.toUByte(), 15u.toUByte(), 16u.toUByte(), 17u.toUByte(), 18u.toUByte(), 19u.toUByte(), 20u.toUByte(), 21u.toUByte(), 22u.toUByte(), 23u.toUByte(), 24u.toUByte(), 35u.toUByte(), 26u.toUByte(), 27u.toUByte(), 28u.toUByte(), 29u.toUByte(), 30u.toUByte(), 31u.toUByte())
        val PN: ULong = 12345uL
        val PATH_ID: UInt = 2u
        val PAYLOAD: List<UByte> = "The quick brown fox jumps over the lazy dog".encodeToByteArray().map { it.toUByte() }
        val HEADER: List<UByte> = "This is a test".encodeToByteArray().map { it.toUByte() }
        val EXPECTED: List<UByte> = listOf(123u.toUByte(), 139u.toUByte(), 232u.toUByte(), 52u.toUByte(), 136u.toUByte(), 25u.toUByte(), 201u.toUByte(), 143u.toUByte(), 250u.toUByte(), 89u.toUByte(), 87u.toUByte(), 39u.toUByte(), 37u.toUByte(), 63u.toUByte(), 0u.toUByte(), 210u.toUByte(), 220u.toUByte(), 227u.toUByte(), 186u.toUByte(), 140u.toUByte(), 183u.toUByte(), 251u.toUByte(), 13u.toUByte(), 203u.toUByte(), 6u.toUByte(), 116u.toUByte(), 204u.toUByte(), 100u.toUByte(), 166u.toUByte(), 64u.toUByte(), 43u.toUByte(), 185u.toUByte(), 174u.toUByte(), 85u.toUByte(), 212u.toUByte(), 163u.toUByte(), 242u.toUByte(), 141u.toUByte(), 24u.toUByte(), 166u.toUByte(), 62u.toUByte(), 228u.toUByte(), 187u.toUByte(), 137u.toUByte(), 248u.toUByte(), 31u.toUByte(), 152u.toUByte(), 126u.toUByte(), 240u.toUByte(), 151u.toUByte(), 79u.toUByte(), 51u.toUByte(), 253u.toUByte(), 130u.toUByte(), 43u.toUByte(), 114u.toUByte(), 173u.toUByte(), 234u.toUByte(), 254u.toUByte())
        val secret = OkmBlock.new(SECRET)
        val builder = KeyBuilder.new(secret, Version.V1, TLS13_AES_128_GCM_SHA256_INTERNAL.quic.unwrap(), TLS13_AES_128_GCM_SHA256_INTERNAL.hkdfProvider)
        val packet = builder.packetKey()
        val buf = PAYLOAD.toVec()
        val tag = packet.encryptInPlaceForPath(PATH_ID, PN, HEADER, buf).unwrap()
        buf.extendFromSlice(tag.asRef())
        check(buf.asSlice() == EXPECTED)
    }

    // This test is based on `multipathAeadTest` in `picoquictest / multipathTest.c`
    //
    // See <https://github.com/private-octopus/picoquic/blob/be0d99e6d4f8759cb7920425351c06a1c6f4a958/picoquictest/multipathTest.c#L1537-L1606>
    @kotlin.test.Test
    public fun testMultipathAeadRoundtrip() {
        val SECRET: UByteArray = ubyteArrayOf(0u.toUByte(), 1u.toUByte(), 2u.toUByte(), 3u.toUByte(), 4u.toUByte(), 5u.toUByte(), 6u.toUByte(), 7u.toUByte(), 8u.toUByte(), 9u.toUByte(), 10u.toUByte(), 11u.toUByte(), 12u.toUByte(), 13u.toUByte(), 14u.toUByte(), 15u.toUByte(), 16u.toUByte(), 17u.toUByte(), 18u.toUByte(), 19u.toUByte(), 20u.toUByte(), 21u.toUByte(), 22u.toUByte(), 23u.toUByte(), 24u.toUByte(), 35u.toUByte(), 26u.toUByte(), 27u.toUByte(), 28u.toUByte(), 29u.toUByte(), 30u.toUByte(), 31u.toUByte())
        val PAYLOAD: List<UByte> = "The quick brown fox jumps over the lazy dog".encodeToByteArray().map { it.toUByte() }
        val HEADER: List<UByte> = "This is a test".encodeToByteArray().map { it.toUByte() }
        val PN: ULong = 12345uL
        val TEST_PATH_IDS: List<UInt> = listOf(0u, 1u, 2u, 0xaeadu)
        val secret = OkmBlock.new(SECRET)
        val builder = KeyBuilder.new(secret, Version.V1, TLS13_AES_128_GCM_SHA256_INTERNAL.quic.unwrap(), TLS13_AES_128_GCM_SHA256_INTERNAL.hkdfProvider)
        val packet = builder.packetKey()
        for (pathId in TEST_PATH_IDS) {
            val buf = PAYLOAD.toVec()
            val tag = packet.encryptInPlaceForPath(pathId, PN, HEADER, buf).unwrap()
            buf.extendFromSlice(tag.asRef())
            val decrypted = packet.decryptInPlaceForPath(pathId, PN, HEADER, buf).unwrap()
            check(decrypted == PAYLOAD)
        }
    }
}
