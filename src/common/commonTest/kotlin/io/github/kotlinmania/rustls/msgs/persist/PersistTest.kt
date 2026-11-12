package io.github.kotlinmania.rustls.msgs.persist

import io.github.kotlinmania.rustls.InvalidMessage
import io.github.kotlinmania.rustls.enums.CipherSuite
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.base.PayloadU8
import io.github.kotlinmania.rustls.msgs.codec.Reader
import io.github.kotlinmania.rustls.msgs.handshake.CertificateChain
import io.github.kotlinmania.rustls.msgs.handshake.ProtocolName
import io.github.kotlinmania.rustls.server.hs.canResumeForSuite
import io.github.kotlinmania.rustls.timeprovider.DefaultTimeProvider
import io.github.kotlinmania.rustlspkitypes.CertificateDer
import io.github.kotlinmania.rustlspkitypes.DnsName
import io.github.kotlinmania.rustlspkitypes.UnixTime
import io.github.kotlinmania.zeroize.Zeroizing
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock

class PersistTest {
    private fun golden(): List<UByte> = listOf(0x00, 0x03, 0x03, 0xc0, 0x23, 0x03, 0x01, 0x02, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89, 0xfe, 0xed, 0xf0, 0x0d).map { it.toUByte() }
    private fun session(creation: ULong = 100uL, offset: UInt = 0u, sni: DnsName? = null): ServerSessionValue = ServerSessionValue.new(sni, ProtocolVersion.Tlsv13, CipherSuite.Tls13Aes128GcmSha256, listOf(1u, 2u, 3u), null, null, listOf(4u, 5u, 6u), UnixTime.sinceUnixEpoch(creation), offset)

    // Ported whole generated test from msgs/persist.rs, with deterministic close for Rust drop.
    @Test fun serversessionvalueIsDebug() {
        ServerSessionValue.new(null, ProtocolVersion.Tlsv13, CipherSuite.Tls13Aes128GcmSha256, listOf(1u, 2u, 3u), null, null, listOf(4u, 5u, 6u), checkNotNull(DefaultTimeProvider().currentTime()), 0x12345678u).use { println(it.toString()) }
    }

    // Ported upstream golden bytes unchanged.
    @Test fun serversessionvalueNoSni() {
        val bytes = golden()
        val reader = Reader.init(bytes)
        ServerSessionValue.read(reader).getOrThrow().use { assertEquals(bytes, it.getEncoding()) }
    }

    // Upstream intentionally uses the same bytes here; retain that fixture, adding real optional-field coverage below.
    @Test fun serversessionvalueWithCert() {
        val bytes = golden()
        val reader = Reader.init(bytes)
        ServerSessionValue.read(reader).getOrThrow().use { assertEquals(bytes, it.getEncoding()) }
    }

    @Test fun optionalFieldsAndBorrowedInputsAreOwnedAndRoundTrip() {
        val ms = mutableListOf(1u.toUByte(), 2u.toUByte(), 3u.toUByte())
        val application = mutableListOf(4u.toUByte(), 5u.toUByte())
        // The certificate container remains opaque: these bytes are not asserted to authenticate a certificate.
        val chain = CertificateChain(listOf(CertificateDer.fromSlice(byteArrayOf(0x30, 0))))
        val name = DnsName.tryFromString("EXAMPLE.test").getOrThrow()
        ServerSessionValue.new(name, ProtocolVersion.Tlsv13, CipherSuite.Tls13Aes128GcmSha256, ms, chain, ProtocolName.from(listOf(104u, 50u)), application, UnixTime.sinceUnixEpoch(ULong.MAX_VALUE), UInt.MAX_VALUE).use { value ->
            ms[0] = 9u
            application[0] = 9u
            value.setExtendedMsUsed()
            assertEquals(listOf(1u.toUByte(), 2u.toUByte(), 3u.toUByte()), value.masterSecret.value.value)
            assertEquals(listOf(4u.toUByte(), 5u.toUByte()), value.applicationData.value)
            val wire = value.getEncoding().map { it.toByte() }.toByteArray()
            ServerSessionValue.readBytes(wire).getOrThrow().use { decoded ->
                wire.fill(0)
                assertEquals("EXAMPLE.test", decoded.sni?.asRef())
                assertTrue(decoded.extendedMs)
                assertEquals(ULong.MAX_VALUE, decoded.creationTimeSec)
                assertEquals(UInt.MAX_VALUE, decoded.ageObfuscationOffset)
                assertContentEquals(byteArrayOf(0x30, 0), checkNotNull(decoded.clientCertChain).value.single().asRef())
                assertEquals(listOf(104u.toUByte(), 50u.toUByte()), decoded.alpn?.value)
                assertEquals(value.getEncoding(), decoded.getEncoding())
                assertFalse(decoded.isFresh())
            }
        }
    }

    @Test fun onlyOneFlagValueMeansPresentOrTrue() {
        val modified = golden().toMutableList()
        for (index in listOf(0, 9, 10, 11)) modified[index] = 255u
        ServerSessionValue.readBytes(modified).getOrThrow().use { value ->
            assertNull(value.sni)
            assertFalse(value.extendedMs)
            assertNull(value.clientCertChain)
            assertNull(value.alpn)
            assertEquals(golden(), value.getEncoding())
        }
    }

    @Test fun invalidSniFailsBeforeDecodingTheSecret() {
        // SNI-present with a syntactically invalid ASCII hostname, followed by the rest of the golden value.
        val invalid = listOf(1u, 2u, 97u, 32u).map { it.toUByte() } + golden().drop(1)
        assertEquals(InvalidMessage.InvalidServerName, ServerSessionValue.readBytes(invalid).exceptionOrNull())
    }

    @Test fun truncatedPrefixesFailAndReadBytesRejectsTrailingData() {
        val bytes = golden()
        for (size in 0 until bytes.size) assertIs<InvalidMessage>(ServerSessionValue.readBytes(bytes.take(size)).exceptionOrNull())
        val trailing = bytes + listOf(7u.toUByte(), 8u.toUByte())
        val reader = Reader.init(trailing)
        ServerSessionValue.read(reader).getOrThrow().use { assertEquals(bytes, it.getEncoding()) }
        assertEquals(listOf(7u.toUByte(), 8u.toUByte()), reader.rest())
        assertIs<InvalidMessage.TrailingData>(ServerSessionValue.readBytes(trailing).exceptionOrNull())
    }

    @Test fun freshnessUsesWrappingOffsetAndInclusiveSkewAndTransfersOwnership() {
        val offset = UInt.MAX_VALUE - 7u
        for ((age, expected) in listOf(40_000u to true, 39_999u to false, 160_000u to true, 160_001u to false)) {
            val original = session(offset = offset)
            val secretView = original.masterSecret.value.value
            assertFalse(original.isFresh())
            val fresh = original.setFreshness(age + offset, UnixTime.sinceUnixEpoch(200uL))
            original.close()
            assertEquals(listOf(1u.toUByte(), 2u.toUByte(), 3u.toUByte()), secretView)
            assertFailsWith<IllegalStateException> { original.isFresh() }
            fresh.use { assertEquals(expected, it.isFresh()) }
            assertTrue(secretView.all { it == 0u.toUByte() })
        }
        session().setFreshness(0u, UnixTime.sinceUnixEpoch(99uL)).use { assertTrue(it.isFresh()) }
        // Source multiplies a narrowed u32 age with saturation; do not replace this with overflowing multiplication.
        val saturatedAge = UInt.MAX_VALUE / 1000u + 1u
        session(creation = 0uL).setFreshness(UInt.MAX_VALUE, UnixTime.sinceUnixEpoch(saturatedAge.toULong())).use { assertTrue(it.isFresh()) }
    }

    @Test fun freshnessIsNotSerializedAndCloseZeroizesRetainedSecretViews() {
        val fresh = session().setFreshness(10_000u, UnixTime.sinceUnixEpoch(110uL))
        val replacedView = fresh.masterSecret.value.value
        fresh.masterSecret = Zeroizing.new(PayloadU8.new(listOf(7u, 8u, 9u)))
        assertTrue(replacedView.all { it == 0u.toUByte() })
        val view = fresh.masterSecret.value.value
        assertEquals(listOf(7u.toUByte(), 8u.toUByte(), 9u.toUByte()), view)
        assertTrue(fresh.isFresh())
        fresh.setExtendedMsUsed()
        ServerSessionValue.readBytes(fresh.getEncoding()).getOrThrow().use {
            assertFalse(it.isFresh())
            assertTrue(it.extendedMs)
        }
        fresh.close()
        fresh.close()
        assertTrue(view.all { it == 0u.toUByte() })
        assertFailsWith<IllegalStateException> { fresh.getEncoding() }
        assertFailsWith<IllegalStateException> { fresh.creationTimeSec }
    }

    @Test fun resumptionPredicateRequiresSameSuiteAndNameAndPreservesEmsAsymmetry() {
        val name = DnsName.tryFromString("example.test").getOrThrow()
        val other = DnsName.tryFromString("other.test").getOrThrow()
        for (suiteMatches in listOf(false, true)) {
            for (nameMatches in listOf(false, true)) {
                for (savedEms in listOf(false, true)) {
                    for (usingEms in listOf(false, true)) {
                        session(sni = name).use { value ->
                            value.extendedMs = savedEms
                            val suite = if (suiteMatches) value.cipherSuite else CipherSuite.Tls13Aes256GcmSha384
                            assertEquals(suiteMatches && nameMatches && (!usingEms || savedEms), canResumeForSuite(suite, if (nameMatches) name else other, usingEms, value))
                            // Freshness is a separate early-data policy signal, not part of this source predicate.
                            assertFalse(value.isFresh())
                        }
                    }
                }
            }
        }
        session().use { assertTrue(canResumeForSuite(it.cipherSuite, null, false, it)) }
    }

    @Test fun defaultTimeProviderReturnsTheCurrentRealWallTime() {
        val before = Clock.System.now().epochSeconds
        val reported = checkNotNull(DefaultTimeProvider().currentTime()).asSecs().toLong()
        val after = Clock.System.now().epochSeconds
        assertTrue(reported in minOf(before, after)..maxOf(before, after))
    }
}
