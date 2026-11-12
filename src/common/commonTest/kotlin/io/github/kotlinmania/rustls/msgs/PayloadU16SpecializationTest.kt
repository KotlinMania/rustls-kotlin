package io.github.kotlinmania.rustls.msgs

import io.github.kotlinmania.rustls.InvalidMessage
import io.github.kotlinmania.rustls.msgs.base.MaybeEmptyPayloadU16
import io.github.kotlinmania.rustls.msgs.base.NonEmptyPayloadU16
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotSame
import kotlin.test.assertTrue

// KMP checks of the ownership and cardinality contracts in msgs/base.rs.
class PayloadU16SpecializationTest {
    @Test
    fun nonemptyPayloadPreservesOctetsAndOwnership() {
        val input = mutableListOf<UByte>(1u, 128u, 255u)
        val payload = NonEmptyPayloadU16.new(input)
        val clone = payload.clone()
        input[0] = 42u
        val encoding = listOf<UByte>(0u, 3u, 1u, 128u, 255u)
        assertEquals(encoding, payload.getEncoding())
        assertEquals(payload, clone)
        assertEquals(payload.hashCode(), clone.hashCode())
        assertNotSame(payload, clone)
        assertEquals("0180ff", clone.toString())
        assertEquals(payload, NonEmptyPayloadU16.readBytes(encoding).getOrThrow())
        assertEquals(InvalidMessage.IllegalEmptyValue, NonEmptyPayloadU16.readBytes(listOf<UByte>(0u, 0u)).exceptionOrNull())
        assertTrue(NonEmptyPayloadU16.readBytes(listOf<UByte>(0u, 3u, 1u, 128u)).isFailure)
        assertFailsWith<IllegalStateException> { NonEmptyPayloadU16.new(emptyList()) }
    }

    @Test
    fun possiblyEmptyPayloadPreservesEmptyAndOpaqueContents() {
        val empty = MaybeEmptyPayloadU16.new(emptyList())
        assertEquals(listOf<UByte>(0u, 0u), empty.getEncoding())
        assertEquals(empty, MaybeEmptyPayloadU16.readBytes(empty.getEncoding()).getOrThrow())
        val input = mutableListOf<UByte>(255u, 0u)
        val payload = MaybeEmptyPayloadU16.new(input)
        val clone = payload.clone()
        input.clear()
        assertEquals(listOf<UByte>(0u, 2u, 255u, 0u), payload.getEncoding())
        assertEquals(payload, clone)
        assertEquals(payload.hashCode(), clone.hashCode())
        assertNotSame(payload, clone)
        assertEquals("ff00", clone.toString())
        assertEquals(payload, MaybeEmptyPayloadU16.readBytes(payload.getEncoding()).getOrThrow())
        assertTrue(MaybeEmptyPayloadU16.readBytes(listOf<UByte>(0u, 2u, 255u)).isFailure)
    }
}
