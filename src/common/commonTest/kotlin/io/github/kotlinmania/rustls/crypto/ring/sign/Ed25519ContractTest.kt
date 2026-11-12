package io.github.kotlinmania.rustls.crypto.ring.sign

import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.enums.SignatureScheme
import io.github.kotlinmania.rustlspkitypes.PrivatePkcs8KeyDer
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull

// Expected signatures and malformed DER outcomes were executed against cached upstream Ring0.17.14.
class Ed25519ContractTest {
    @Test fun deterministicSignaturesMatchRingAndRfc8032() {
        for (v in vectors) {
            anyEddsaType(PrivatePkcs8KeyDer.from(pkcs8(hex(v.seed)))).getOrThrow().use { key ->
                assertContentEquals(hex("302a300506032b6570032100" + v.publicKey), assertNotNull(key.publicKey()).asRef())
                assertNotNull(key.chooseScheme(listOf(SignatureScheme.Ed25519))).use { signer ->
                    assertEquals(hex(v.signature).map { it.toUByte() }, signer.sign(hex(v.message).map { it.toUByte() }).getOrThrow())
                }
            }
        }
    }

    @Test fun acceptedPkcs8EncodingsMatchRingIncludingLegacyAndAttributes() {
        for (v in accepted) {
            anyEddsaType(PrivatePkcs8KeyDer.from(hex(v.der))).getOrThrow().use { key ->
                val expected = v.expected.split(':')
                assertContentEquals(hex("302a300506032b6570032100" + expected[1]), assertNotNull(key.publicKey()).asRef(), v.name)
                assertNotNull(key.chooseScheme(listOf(SignatureScheme.Ed25519))).use { signer -> assertEquals(hex(expected[2]).map { it.toUByte() }, signer.sign("hello".map { it.code.toUByte() }).getOrThrow(), v.name) }
            }
        }
    }

    @Test fun malformedPkcs8RejectionAndErrorPrecedenceMatchRing() {
        for (v in rejected) {
            val error = assertIs<Error.General>(anyEddsaType(PrivatePkcs8KeyDer.from(hex(v.der))).exceptionOrNull(), v.name)
            assertEquals("failed to parse Ed25519 private key: " + v.expected.removePrefix("err:"), error.error, v.name)
        }
    }

    @Test fun signerRetainsItsKeyAfterSigningKeyIsClosed() {
        val v = vectors.first()
        val key = anyEddsaType(PrivatePkcs8KeyDer.from(pkcs8(hex(v.seed)))).getOrThrow()
        val signer = assertNotNull(key.chooseScheme(listOf(SignatureScheme.Ed25519)))
        key.close()
        key.close()
        signer.use { assertEquals(hex(v.signature).map { it.toUByte() }, it.sign(emptyList()).getOrThrow()) }
    }

    @Test fun closedKeyAndSignerRejectFurtherUse() {
        val key = anyEddsaType(PrivatePkcs8KeyDer.from(pkcs8(hex(vectors.first().seed)))).getOrThrow()
        val signer = assertNotNull(key.chooseScheme(listOf(SignatureScheme.Ed25519)))
        key.close()
        signer.close()
        signer.close()
        assertFailsWith<IllegalStateException> { key.chooseScheme(emptyList()) }
        assertFailsWith<IllegalStateException> { key.publicKey() }
        assertFailsWith<IllegalStateException> { key.algorithm() }
        assertFailsWith<IllegalStateException> { signer.sign(emptyList()) }
        assertFailsWith<IllegalStateException> { signer.scheme() }
    }

    @Test fun privateDerInputIsCopiedBeforeCallerZeroization() {
        val v = vectors.first()
        val der = pkcs8(hex(v.seed))
        anyEddsaType(PrivatePkcs8KeyDer.from(der)).getOrThrow().use { key ->
            der.fill(0)
            assertNotNull(key.chooseScheme(listOf(SignatureScheme.Ed25519))).use { signer -> assertEquals(hex(v.signature).map { it.toUByte() }, signer.sign(emptyList()).getOrThrow()) }
        }
    }

    @Test fun repeatedSigningAndIndependentSignersProduceIdenticalSignatures() {
        val v = vectors[2]
        anyEddsaType(PrivatePkcs8KeyDer.from(pkcs8(hex(v.seed)))).getOrThrow().use { key ->
            assertNotNull(key.chooseScheme(listOf(SignatureScheme.Ed25519))).use { first ->
                assertNotNull(key.chooseScheme(listOf(SignatureScheme.Ed25519))).use { second ->
                    val message = hex(v.message).map { it.toUByte() }
                    val expected = hex(v.signature).map { it.toUByte() }
                    repeat(3) {
                        assertEquals(expected, first.sign(message).getOrThrow())
                        assertEquals(expected, second.sign(message).getOrThrow())
                    }
                }
            }
        }
    }
    private fun hex(value: String): ByteArray = value.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    private fun pkcs8(seed: ByteArray): ByteArray = hex("302e020100300506032b657004220420") + seed
    private data class Vector(
        val seed: String,
        val message: String,
        val publicKey: String,
        val signature: String,
    )
    private data class KeyCase(
        val name: String,
        val der: String,
        val expected: String,
    )
    private val vectors =
        listOf(
            Vector("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "", "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
            Vector("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", "72", "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
            Vector("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7", "af82", "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
            Vector("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "000d1a2734414e5b6875828f9ca9b6c3d0ddeaf704111e2b3845525f6c7986", "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8", "4afe9bbfe8dde7e8ec898f3c94f85cb176dbbca051f7b40d45ceb3c2224e634be119a8e73fbca00507e409d3d76f0eb91e0f3df97d407919e286f9e9f2891f0e"),
            Vector("1112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30", "000d1a2734414e5b6875828f9ca9b6c3d0ddeaf704111e2b3845525f6c798693a0adbac7d4e1eefb0815222f3c495663707d8a97a4b1becbd8e5f2ff0c192633", "ed54a59fb1ac3a51239351362941b868e85a60e3d7b2485d828821dc7a69c279", "bcf50635663ab4b80b2e83973c9ece6875825ceb877b8be976b1eade6cd767f0160b02fcb0997a88b389a8cd77c674a7b8753106282595667227d58edb53da05"),
            Vector("22232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f4041", "000d1a2734414e5b6875828f9ca9b6c3d0ddeaf704111e2b3845525f6c798693a0adbac7d4e1eefb0815222f3c495663707d8a97a4b1becbd8e5f2ff0c192633404d5a6774818e9ba8b5c2cfdce9f603101d2a3744515e6b7885929facb9c6d3e0edfa0714212e3b4855626f7c8996a3b0bdcad7e4f1fe0b1825323f4c5966", "af4927db60a3b8ab01a0d15ad475699935982c49a3d19c13779574fa94bec985", "2c0d93917180daa100df8981605cfc39dcefd9e0095a3967e79cff6df420177610717d8859d85a5d514a9151d326ebe36de36c07a862f0efd64fc68a6a53d705"),
            Vector("333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152", "000d1a2734414e5b6875828f9ca9b6c3d0ddeaf704111e2b3845525f6c798693a0adbac7d4e1eefb0815222f3c495663707d8a97a4b1becbd8e5f2ff0c192633404d5a6774818e9ba8b5c2cfdce9f603101d2a3744515e6b7885929facb9c6d3e0edfa0714212e3b4855626f7c8996a3b0bdcad7e4f1fe0b1825323f4c596673", "4e30e537da0d74adc0642b2c330da7732994c460585e39a70a1dd511a608c47b", "7615eba2e730439fbd570160bb96f0e63caf7ee184fd4e930812fdd0dd2186cbe26ac1c4048fc702c7c154ea2797bf6f11373147d58f112425f8fef403100b0a"),
            Vector("4445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60616263", "000d1a2734414e5b6875828f9ca9b6c3d0ddeaf704111e2b3845525f6c798693a0adbac7d4e1eefb0815222f3c495663707d8a97a4b1becbd8e5f2ff0c192633404d5a6774818e9ba8b5c2cfdce9f603101d2a3744515e6b7885929facb9c6d3e0edfa0714212e3b4855626f7c8996a3b0bdcad7e4f1fe0b1825323f4c596673808d9aa7b4c1cedbe8f5020f1c293643505d6a7784919eabb8c5d2dfecf90613202d3a4754616e7b8895a2afbcc9d6e3f0fd0a1724313e4b5865727f8c99a6b3c0cddae7f4010e1b2835424f5c697683909daab7c4d1deebf805121f2c394653606d7a8794a1aebbc8d5e2effc091623303d4a5764717e8b98a5b2bfccd9e6f3000d1a2734414e5b6875828f9ca9b6c3d0ddeaf704111e2b3845525f6c798693a0adbac7d4e1eefb0815222f3c495663707d8a97a4b1becbd8e5f2ff0c192633404d5a6774818e9ba8b5c2cfdce9f603101d2a3744515e6b7885929facb9c6d3e0edfa0714212e3b4855626f7c8996a3b0bdcad7e4f1fe0b1825323f4c596673808d9aa7b4c1cedbe8f5020f1c293643505d6a7784919eabb8c5d2dfecf90613202d3a4754616e7b8895a2afbcc9d6e3f0fd0a1724313e4b5865727f8c99a6b3c0cddae7f4010e1b2835424f5c697683909daab7c4d1deebf805121f2c394653606d7a8794a1aebbc8d5e2effc091623303d4a5764717e8b98a5b2bfccd9e6f3000d1a2734414e5b6875828f9ca9b6c3d0ddeaf704111e2b3845525f6c798693a0adbac7d4e1eefb0815222f3c495663707d8a97a4b1becbd8e5f2ff0c192633404d5a6774818e9ba8b5c2cfdce9f603101d2a3744515e6b7885929facb9c6d3e0edfa0714212e3b4855626f7c8996a3b0bdcad7e4f1fe0b1825323f4c596673808d9aa7b4c1cedbe8f5020f1c293643505d6a7784919eabb8c5d2dfecf90613202d3a4754616e7b8895a2afbcc9d6e3f0fd0a1724313e4b5865727f8c99a6b3c0cddae7f4010e1b2835424f5c697683909daab7c4d1deebf805121f2c394653606d7a8794a1aebbc8d5e2effc091623303d4a5764717e8b98a5b2bfccd9e6f3000d1a2734414e5b6875828f9ca9b6c3d0ddeaf704111e2b3845525f6c798693a0adbac7d4e1eefb0815222f3c495663707d8a97a4b1becbd8e5f2ff0c192633404d5a6774818e9ba8b5c2cfdce9f603101d2a3744515e6b7885929facb9c6d3e0edfa0714212e3b4855626f7c8996a3b0bdcad7e4f1fe0b1825323f4c596673808d9aa7b4c1cedbe8f5020f1c293643505d6a7784919eabb8c5d2dfecf90613202d3a4754616e7b8895a2afbcc9d6e3f0fd0a1724313e4b5865727f8c99a6b3c0cddae7f4010e1b2835424f5c697683909daab7c4d1deebf805121f2c394653606d7a8794a1aebbc8d5e2effc091623303d4a5764717e8b98a5b2bfccd9e6f3", "bde675014625ab5ef98e6c244e1ac17f9219277c277b17ed1cd85a5ec23e944e", "163b83f16ec2571d47ae8a9f55af58662b104e0b2286676ca87c3b435ded007ae98ac830c9dfbbb4c10a938437f2fec8b98e2193afde33290c2c793d0c9d2901"),
        )
    private val accepted =
        listOf(
            KeyCase("v1", "302e020100300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "ok:d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a:511ca497c4d4270b098b1afd5ae4e3b951a5da2c9da6e9c0528f5761883676e7df6e4c0f0e1b5a0a4444f4298b1882dd822fb1133cbd49abfb996c87cd5b8506"),
            KeyCase("v2_standard", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "ok:d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a:511ca497c4d4270b098b1afd5ae4e3b951a5da2c9da6e9c0528f5761883676e7df6e4c0f0e1b5a0a4444f4298b1882dd822fb1133cbd49abfb996c87cd5b8506"),
            KeyCase("v2_legacy", "3053020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60a123032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "ok:d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a:511ca497c4d4270b098b1afd5ae4e3b951a5da2c9da6e9c0528f5761883676e7df6e4c0f0e1b5a0a4444f4298b1882dd822fb1133cbd49abfb996c87cd5b8506"),
            KeyCase("v1_attributes_0", "3030020100300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60a000", "ok:d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a:511ca497c4d4270b098b1afd5ae4e3b951a5da2c9da6e9c0528f5761883676e7df6e4c0f0e1b5a0a4444f4298b1882dd822fb1133cbd49abfb996c87cd5b8506"),
            KeyCase("v2_attributes_0", "3053020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60a000812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "ok:d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a:511ca497c4d4270b098b1afd5ae4e3b951a5da2c9da6e9c0528f5761883676e7df6e4c0f0e1b5a0a4444f4298b1882dd822fb1133cbd49abfb996c87cd5b8506"),
            KeyCase("v1_attributes_1", "3031020100300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60a001ff", "ok:d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a:511ca497c4d4270b098b1afd5ae4e3b951a5da2c9da6e9c0528f5761883676e7df6e4c0f0e1b5a0a4444f4298b1882dd822fb1133cbd49abfb996c87cd5b8506"),
            KeyCase("v2_attributes_1", "3054020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60a001ff812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "ok:d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a:511ca497c4d4270b098b1afd5ae4e3b951a5da2c9da6e9c0528f5761883676e7df6e4c0f0e1b5a0a4444f4298b1882dd822fb1133cbd49abfb996c87cd5b8506"),
            KeyCase("v1_attributes_120", "3081a8020100300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60a078ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "ok:d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a:511ca497c4d4270b098b1afd5ae4e3b951a5da2c9da6e9c0528f5761883676e7df6e4c0f0e1b5a0a4444f4298b1882dd822fb1133cbd49abfb996c87cd5b8506"),
            KeyCase("v2_attributes_120", "3081cb020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60a078ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "ok:d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a:511ca497c4d4270b098b1afd5ae4e3b951a5da2c9da6e9c0528f5761883676e7df6e4c0f0e1b5a0a4444f4298b1882dd822fb1133cbd49abfb996c87cd5b8506"),
            KeyCase("v1_attributes_128", "3081b1020100300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60a08180ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "ok:d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a:511ca497c4d4270b098b1afd5ae4e3b951a5da2c9da6e9c0528f5761883676e7df6e4c0f0e1b5a0a4444f4298b1882dd822fb1133cbd49abfb996c87cd5b8506"),
            KeyCase("v2_attributes_128", "3081d4020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60a08180ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "ok:d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a:511ca497c4d4270b098b1afd5ae4e3b951a5da2c9da6e9c0528f5761883676e7df6e4c0f0e1b5a0a4444f4298b1882dd822fb1133cbd49abfb996c87cd5b8506"),
            KeyCase("v1_attributes_256", "30820132020100300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60a0820100ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "ok:d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a:511ca497c4d4270b098b1afd5ae4e3b951a5da2c9da6e9c0528f5761883676e7df6e4c0f0e1b5a0a4444f4298b1882dd822fb1133cbd49abfb996c87cd5b8506"),
            KeyCase("v2_attributes_256", "30820155020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60a0820100ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "ok:d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a:511ca497c4d4270b098b1afd5ae4e3b951a5da2c9da6e9c0528f5761883676e7df6e4c0f0e1b5a0a4444f4298b1882dd822fb1133cbd49abfb996c87cd5b8506"),
        )
    private val rejected =
        listOf(
            KeyCase("truncated_0", "", "err:InvalidEncoding"),
            KeyCase("truncated_1", "30", "err:InvalidEncoding"),
            KeyCase("truncated_2", "3051", "err:InvalidEncoding"),
            KeyCase("truncated_3", "305102", "err:InvalidEncoding"),
            KeyCase("truncated_4", "30510201", "err:InvalidEncoding"),
            KeyCase("truncated_5", "3051020101", "err:InvalidEncoding"),
            KeyCase("truncated_6", "305102010130", "err:InvalidEncoding"),
            KeyCase("truncated_7", "30510201013005", "err:InvalidEncoding"),
            KeyCase("truncated_8", "3051020101300506", "err:InvalidEncoding"),
            KeyCase("truncated_9", "305102010130050603", "err:InvalidEncoding"),
            KeyCase("truncated_10", "3051020101300506032b", "err:InvalidEncoding"),
            KeyCase("truncated_11", "3051020101300506032b65", "err:InvalidEncoding"),
            KeyCase("truncated_12", "3051020101300506032b6570", "err:InvalidEncoding"),
            KeyCase("truncated_13", "3051020101300506032b657004", "err:InvalidEncoding"),
            KeyCase("truncated_14", "3051020101300506032b65700422", "err:InvalidEncoding"),
            KeyCase("truncated_15", "3051020101300506032b6570042204", "err:InvalidEncoding"),
            KeyCase("truncated_16", "3051020101300506032b657004220420", "err:InvalidEncoding"),
            KeyCase("truncated_17", "3051020101300506032b6570042204209d", "err:InvalidEncoding"),
            KeyCase("truncated_18", "3051020101300506032b6570042204209d61", "err:InvalidEncoding"),
            KeyCase("truncated_19", "3051020101300506032b6570042204209d61b1", "err:InvalidEncoding"),
            KeyCase("truncated_20", "3051020101300506032b6570042204209d61b19d", "err:InvalidEncoding"),
            KeyCase("truncated_21", "3051020101300506032b6570042204209d61b19def", "err:InvalidEncoding"),
            KeyCase("truncated_22", "3051020101300506032b6570042204209d61b19deffd", "err:InvalidEncoding"),
            KeyCase("truncated_23", "3051020101300506032b6570042204209d61b19deffd5a", "err:InvalidEncoding"),
            KeyCase("truncated_24", "3051020101300506032b6570042204209d61b19deffd5a60", "err:InvalidEncoding"),
            KeyCase("truncated_25", "3051020101300506032b6570042204209d61b19deffd5a60ba", "err:InvalidEncoding"),
            KeyCase("truncated_26", "3051020101300506032b6570042204209d61b19deffd5a60ba84", "err:InvalidEncoding"),
            KeyCase("truncated_27", "3051020101300506032b6570042204209d61b19deffd5a60ba844a", "err:InvalidEncoding"),
            KeyCase("truncated_28", "3051020101300506032b6570042204209d61b19deffd5a60ba844af4", "err:InvalidEncoding"),
            KeyCase("truncated_29", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492", "err:InvalidEncoding"),
            KeyCase("truncated_30", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec", "err:InvalidEncoding"),
            KeyCase("truncated_31", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2c", "err:InvalidEncoding"),
            KeyCase("truncated_32", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc4", "err:InvalidEncoding"),
            KeyCase("truncated_33", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc444", "err:InvalidEncoding"),
            KeyCase("truncated_34", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449", "err:InvalidEncoding"),
            KeyCase("truncated_35", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5", "err:InvalidEncoding"),
            KeyCase("truncated_36", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c569", "err:InvalidEncoding"),
            KeyCase("truncated_37", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b", "err:InvalidEncoding"),
            KeyCase("truncated_38", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b32", "err:InvalidEncoding"),
            KeyCase("truncated_39", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b3269", "err:InvalidEncoding"),
            KeyCase("truncated_40", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919", "err:InvalidEncoding"),
            KeyCase("truncated_41", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b32691970", "err:InvalidEncoding"),
            KeyCase("truncated_42", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703b", "err:InvalidEncoding"),
            KeyCase("truncated_43", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac", "err:InvalidEncoding"),
            KeyCase("truncated_44", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac03", "err:InvalidEncoding"),
            KeyCase("truncated_45", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031c", "err:InvalidEncoding"),
            KeyCase("truncated_46", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae", "err:InvalidEncoding"),
            KeyCase("truncated_47", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f", "err:InvalidEncoding"),
            KeyCase("truncated_48", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "err:InvalidEncoding"),
            KeyCase("truncated_49", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f6081", "err:InvalidEncoding"),
            KeyCase("truncated_50", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f608121", "err:InvalidEncoding"),
            KeyCase("truncated_51", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100", "err:InvalidEncoding"),
            KeyCase("truncated_52", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d7", "err:InvalidEncoding"),
            KeyCase("truncated_53", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a", "err:InvalidEncoding"),
            KeyCase("truncated_54", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a98", "err:InvalidEncoding"),
            KeyCase("truncated_55", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a9801", "err:InvalidEncoding"),
            KeyCase("truncated_56", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182", "err:InvalidEncoding"),
            KeyCase("truncated_57", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b1", "err:InvalidEncoding"),
            KeyCase("truncated_58", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10a", "err:InvalidEncoding"),
            KeyCase("truncated_59", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7", "err:InvalidEncoding"),
            KeyCase("truncated_60", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d5", "err:InvalidEncoding"),
            KeyCase("truncated_61", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54b", "err:InvalidEncoding"),
            KeyCase("truncated_62", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfe", "err:InvalidEncoding"),
            KeyCase("truncated_63", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3", "err:InvalidEncoding"),
            KeyCase("truncated_64", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c9", "err:InvalidEncoding"),
            KeyCase("truncated_65", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964", "err:InvalidEncoding"),
            KeyCase("truncated_66", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c96407", "err:InvalidEncoding"),
            KeyCase("truncated_67", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a", "err:InvalidEncoding"),
            KeyCase("truncated_68", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0e", "err:InvalidEncoding"),
            KeyCase("truncated_69", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee1", "err:InvalidEncoding"),
            KeyCase("truncated_70", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172", "err:InvalidEncoding"),
            KeyCase("truncated_71", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3", "err:InvalidEncoding"),
            KeyCase("truncated_72", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3da", "err:InvalidEncoding"),
            KeyCase("truncated_73", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa6", "err:InvalidEncoding"),
            KeyCase("truncated_74", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa623", "err:InvalidEncoding"),
            KeyCase("truncated_75", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325", "err:InvalidEncoding"),
            KeyCase("truncated_76", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af", "err:InvalidEncoding"),
            KeyCase("truncated_77", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af02", "err:InvalidEncoding"),
            KeyCase("truncated_78", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a", "err:InvalidEncoding"),
            KeyCase("truncated_79", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68", "err:InvalidEncoding"),
            KeyCase("truncated_80", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f7", "err:InvalidEncoding"),
            KeyCase("truncated_81", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707", "err:InvalidEncoding"),
            KeyCase("truncated_82", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f70751", "err:InvalidEncoding"),
            KeyCase("outer_trailing", "302e020100300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f6000", "err:InvalidEncoding"),
            KeyCase("inner_trailing", "302f020100300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f6000", "err:InvalidEncoding"),
            KeyCase("unsupported_version", "302e020102300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "err:VersionNotSupported"),
            KeyCase("unsupported_version_wrong_algorithm", "302e020102300506032b6571042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "err:VersionNotSupported"),
            KeyCase("version_negative", "302e0201ff300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "err:InvalidEncoding"),
            KeyCase("version_long", "302f02020100300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "err:InvalidEncoding"),
            KeyCase("version_255", "302f020200ff300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "err:VersionNotSupported"),
            KeyCase("version_nonminimal", "302f02020000300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "err:InvalidEncoding"),
            KeyCase("wrong_algorithm", "302e020100300506032b6571042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "err:WrongAlgorithm"),
            KeyCase("algorithm_null_parameters", "3030020100300706032b65700500042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "err:WrongAlgorithm"),
            KeyCase("missing_public", "302e020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "err:PublicKeyIsMissing"),
            KeyCase("missing_public_invalid_private", "3013020101300506032b65700407696e76616c6964", "err:PublicKeyIsMissing"),
            KeyCase("mismatched_public", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f608121000000000000000000000000000000000000000000000000000000000000000000", "err:InconsistentComponents"),
            KeyCase("public_short", "3050020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812000d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f70751", "err:InvalidEncoding"),
            KeyCase("public_long", "3052020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812200d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a00", "err:InvalidEncoding"),
            KeyCase("public_wrong_tag", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60822100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InvalidEncoding"),
            KeyCase("public_unused_bits", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812101d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InvalidEncoding"),
            KeyCase("public_empty", "3030020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f608100", "err:InvalidEncoding"),
            KeyCase("public_on_v1", "3051020100300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InvalidEncoding"),
            KeyCase("public_repeated", "3074020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InvalidEncoding"),
            KeyCase("legacy_unused_bits", "3053020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60a123032101d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InvalidEncoding"),
            KeyCase("legacy_inner_trailing", "3054020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60a124032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a00", "err:InvalidEncoding"),
            KeyCase("seed_length_0", "300e020100300506032b657004020400", "err:InvalidEncoding"),
            KeyCase("seed_length_1", "300f020100300506032b65700403040100", "err:InvalidEncoding"),
            KeyCase("seed_length_31", "302d020100300506032b65700421041f00000000000000000000000000000000000000000000000000000000000000", "err:InvalidEncoding"),
            KeyCase("seed_length_33", "302f020100300506032b657004230421000000000000000000000000000000000000000000000000000000000000000000", "err:InvalidEncoding"),
            KeyCase("seed_length_64", "304e020100300506032b65700442044000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "err:InvalidEncoding"),
            KeyCase("private_wrong_tag", "302e020100300506032b6570042205209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "err:InvalidEncoding"),
            KeyCase("private_trailing", "302f020100300506032b6570042304209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f6000", "err:InvalidEncoding"),
            KeyCase("attributes_repeated", "3032020100300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60a000a000", "err:InvalidEncoding"),
            KeyCase("nonminimal_length_81", "30812e020100300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "err:InvalidEncoding"),
            KeyCase("nonminimal_length_82", "3082002e020100300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "err:InvalidEncoding"),
            KeyCase("indefinite", "3080020100300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f600000", "err:InvalidEncoding"),
            KeyCase("unsupported_length_83", "308300002e020100300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "err:InvalidEncoding"),
            KeyCase("high_tag", "3f2e020100300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "err:InvalidEncoding"),
            KeyCase("empty_input", "", "err:InvalidEncoding"),
            KeyCase("mutation_0", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f70f511a", "err:InconsistentComponents"),
            KeyCase("mutation_1", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919701bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_2", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c864073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_3", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ac2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_4", "3251020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InvalidEncoding"),
            KeyCase("mutation_5", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10af7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_6", "3051028101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InvalidEncoding"),
            KeyCase("mutation_7", "3051020101300506032b6570042204209d61b19d6ffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_8", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2ec44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_9", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5696b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_10", "3051020101300506032b6570042204209d61b19deffd5a60ba844af692ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_11", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919f03bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_12", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a8ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_13", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f6081a100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InvalidEncoding"),
            KeyCase("mutation_14", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919743bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_15", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a900182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_16", "3051020101300506032b6570042204209d61b195effd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_17", "3051020121300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:VersionNotSupported"),
            KeyCase("mutation_18", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c864073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_19", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964273a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_20", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed38964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_21", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a98018ab10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_22", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc54449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_23", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a8ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_24", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee972f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_25", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172e3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_26", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980183b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_27", "3051020101300506032b6570042004209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InvalidEncoding"),
            KeyCase("mutation_28", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac431cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_29", "3051020101300506032b6570042204209d60b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_30", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44469c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_31", "3051020101300506072b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:WrongAlgorithm"),
            KeyCase("mutation_32", "3051020101300506032b4570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:WrongAlgorithm"),
            KeyCase("mutation_33", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326959703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_34", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ecacc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_35", "3051020101300506032b6570042204209d61b19deffd5a60ba844af496ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_36", "3051020101300506032b6570043204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InvalidEncoding"),
            KeyCase("mutation_37", "3051020101300506032b6570042204209d61b19deffd5a60ba844af4d2ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_38", "3051020101300506032b6572042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:WrongAlgorithm"),
            KeyCase("mutation_39", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a28f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_40", "3051020101300506032b6570142204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InvalidEncoding"),
            KeyCase("mutation_41", "3051020101300506032b6570046204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InvalidEncoding"),
            KeyCase("mutation_42", "3051020101300506032b6570042204209d61b19deffd5a60ba944af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_43", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021268f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_44", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326119703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_45", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919f03bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_46", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3dba62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_47", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707531a", "err:InconsistentComponents"),
            KeyCase("mutation_48", "3051020101300506032b6570042204209d61b19deffc5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_49", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a78f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_50", "3051820101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InvalidEncoding"),
            KeyCase("mutation_51", "3051020101300506032b6570042204209d61b19deffd5860ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_52", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812110d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InvalidEncoding"),
            KeyCase("mutation_53", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b32691d703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_54", "3055020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InvalidEncoding"),
            KeyCase("mutation_55", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44448c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_56", "3051020101300516032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:WrongAlgorithm"),
            KeyCase("mutation_57", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee17273daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_58", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7c54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_59", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54ffed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_60", "3051020101300506032b6570842204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InvalidEncoding"),
            KeyCase("mutation_61", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812110d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InvalidEncoding"),
            KeyCase("mutation_62", "3051020101300506032b6570042204209d61b19deffd4a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_63", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a9a0182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_64", "3051021101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InvalidEncoding"),
            KeyCase("mutation_65", "3051020101300506032b6570042204209d61b19deffd5a60baa44af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_66", "3051020101300506032b6570042204209d61b19deffd5a60aa844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_67", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10a97d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_68", "3051020101300506032b6570042204209d61b19deffd5a60ba8c4af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_69", "3050020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InvalidEncoding"),
            KeyCase("mutation_70", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919503bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_71", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703aac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_72", "3051020101300506032b6570042204209d61b19deffd5a60b2844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_73", "3051020101300506032b65700c2204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InvalidEncoding"),
            KeyCase("mutation_74", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac131cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_75", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10eb7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_76", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af0a1a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_77", "305102010130050603ab6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:WrongAlgorithm"),
            KeyCase("mutation_78", "3051020101300506032b6570042204209d61b19defdd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_79", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182f10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_80", "3051020101300506032b6550042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:WrongAlgorithm"),
            KeyCase("mutation_81", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec6cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_82", "3051020101300506032b6570042204209d61b19deffd5a60b8844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_83", "3051020101300506032b6570042204209d61b19deffd5a60ba804af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_84", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa6232daf021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_85", "3051020101300586032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:WrongAlgorithm"),
            KeyCase("mutation_86", "3451020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InvalidEncoding"),
            KeyCase("mutation_87", "3051020501300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InvalidEncoding"),
            KeyCase("mutation_88", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc46449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_89", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707411a", "err:InconsistentComponents"),
            KeyCase("mutation_90", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812000d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InvalidEncoding"),
            KeyCase("mutation_91", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac0318ae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_92", "3051020501300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InvalidEncoding"),
            KeyCase("mutation_93", "3051060101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InvalidEncoding"),
            KeyCase("mutation_94", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f70812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_95", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10bb7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_96", "3051020101300502032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:WrongAlgorithm"),
            KeyCase("mutation_97", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc04449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_98", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d44bfed3c964073a0ee172f3daa62325af021a68f707511a", "err:InconsistentComponents"),
            KeyCase("mutation_99", "3051020101300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60812100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a48f707511a", "err:InconsistentComponents"),
        )
}
