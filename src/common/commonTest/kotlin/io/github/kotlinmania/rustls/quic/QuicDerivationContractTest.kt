package io.github.kotlinmania.rustls.quic

import io.github.kotlinmania.rustls.commonstate.Side
import io.github.kotlinmania.rustls.crypto.ring.hmac.HMAC_SHA256
import io.github.kotlinmania.rustls.crypto.tls13.HkdfUsingHmac
import io.github.kotlinmania.rustls.tls13.keyschedule.hkdfExpandLabel
import io.github.kotlinmania.rustls.tls13.keyschedule.hkdfExpandLabelAeadKey
import io.github.kotlinmania.rustls.tls13.keyschedule.hkdfExpandLabelBlock
import kotlin.test.Test
import kotlin.test.assertFailsWith

class QuicDerivationContractTest {
    // Upstream auto_traits checks Rust Send/Sync bounds, which have no corresponding KMP trait.
    private fun hex(value: String): List<UByte> = value.chunked(2).map { it.toInt(16).toUByte() }
    private fun ascii(value: String): List<UByte> = value.map { it.code.toUByte() }
    private data class Direction(
        val label: String,
        val secret: String,
        val key: String,
        val iv: String,
        val header: String,
        val update: String,
    )
    private data class Vector(
        val version: Version,
        val salt: String,
        val directions: List<Direction>,
    )

    @Test fun initialAndUpdateKeyMaterialMatchesIndependentGoldens() {
        check(Version.default() == Version.V1)
        check(Side.Client.peer() == Side.Server && Side.Server.peer() == Side.Client)
        val vectors =
            listOf(
                Vector(
                    Version.V1Draft,
                    "afbfec289993d24c9e9786f19c6111e04390a899",
                    listOf(
                        Direction("client in", "0088119288f1d866733ceeed15ff9d50902cf82952eee27e9d4d4918ea371d87", "175257a31eb09dea9366d8bb79ad80ba", "6b26114b9cba2b63a9e8dd4f", "9ddd12c994c0698b89374a9c077a3077", "9a6bab99a4d6d2a227d2779b13755393a89156ed0b7435f6a616175904d8c298"),
                        Direction("server in", "006f881359244dd9ad1acf85f595bad67c13f9f5586f5e64e1acae1d9ea8f616", "149d0b1662ab871fbe63c49b5e655a5d", "bab2b12a4c76016ace47856d", "c0c499a65a60024a18a250974ea01dfa", "335da59cebded0f3c1c11d8e4276d6712df1d8cca2d8bc176f4bd33efd06bb7c"),
                    ),
                ),
                Vector(
                    Version.V1,
                    "38762cf7f55934b34d179ae6a4c80cadccbb7f0a",
                    listOf(
                        Direction("client in", "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea", "1f369613dd76d5467730efcbe3b1a22d", "fa044b2f42a3fd3b46fb255c", "9f50449e04a0e810283a1e9933adedd2", "4428ffa195ad665b9ebf9456945b99e8ff848512cab93d0426436409047d666c"),
                        Direction("server in", "3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b", "cf3a5331653c364c88f0f379b6067e37", "0ac1493ca1905853b0bba03e", "c206b8d9b9f0f37644430b490eeaa314", "ae372bd4e82a5284eac04299b656bf1a0f8aafb43fe9dc4937fa071c81379756"),
                    ),
                ),
                Vector(
                    Version.V2,
                    "0dede3def700a6db819381be6e269dcbf9bd2ed9",
                    listOf(
                        Direction("client in", "14ec9d6eb9fd7af83bf5a668bc17a7e283766aade7ecd0891f70f9ff7f4bf47b", "8b1a0bc121284290a29e0971b5cd045d", "91f73e2351d8fa91660e909f", "45b95e15235d6f45a6b19cbcb0294ba9", "164364fad7ac392dbeecd964e1e3def646b6fbe3bd2b8141ed2da4524fba3de0"),
                        Direction("server in", "0263db1782731bf4588e7e4d93b7463907cb8cd8200b5da55a8bd488eafc37c1", "82db637861d55e1d011f19ea71d5d2a7", "dd13c276499c0249d3310652", "edf6d05c83121201b436e16877593c3a", "9e6c71d7ea3a454fe9b079743ccb3a588a687d189d356a5475c4ccb1ac9b326f"),
                    ),
                ),
            )
        val hkdf = HkdfUsingHmac(HMAC_SHA256)
        val dcid = hex("8394c8f03e515708")
        for (vector in vectors) {
            val version = vector.version
            check(version.initialSalt() == hex(vector.salt))
            val root = hkdf.extractFromSecret(version.initialSalt(), dcid)
            for (direction in vector.directions) {
                hkdfExpandLabelBlock(root, ascii(direction.label), emptyList()).use { secret ->
                    check(secret.asRef() == hex(direction.secret))
                    val expander = hkdf.expanderForOkm(secret)
                    hkdfExpandLabelAeadKey(expander, 16, version.packetKeyLabel(), emptyList()).use { check(it.asRef() == hex(direction.key)) }
                    check(hkdfExpandLabel(expander, version.packetIvLabel(), emptyList(), 12).map { it.toUByte() } == hex(direction.iv))
                    hkdfExpandLabelAeadKey(expander, 16, version.headerKeyLabel(), emptyList()).use { check(it.asRef() == hex(direction.header)) }
                    hkdfExpandLabelBlock(expander, version.keyUpdateLabel(), emptyList()).use { check(it.asRef() == hex(direction.update)) }
                }
            }
        }
    }

    @Test fun authenticationTagsCopyFixedWidthInputs() {
        val bytes = (0 until 16).map { it.toUByte() }.toMutableList()
        val tag = Tag.from(bytes)
        bytes[0] = 99u
        check(tag.asRef() == (0 until 16).map { it.toUByte() })
        for (length in listOf(0, 15, 17)) assertFailsWith<IllegalArgumentException> { Tag.from(List<UByte>(length) { 0u }) }
    }
}
