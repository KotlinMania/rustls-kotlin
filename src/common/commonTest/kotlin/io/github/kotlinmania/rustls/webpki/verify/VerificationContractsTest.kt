package io.github.kotlinmania.rustls.webpki.verify

import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.PeerMisbehaved
import io.github.kotlinmania.rustls.enums.SignatureScheme
import io.github.kotlinmania.rustlspkitypes.CertificateDer
import io.github.kotlinmania.rustlspkitypes.SignatureVerificationAlgorithm
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

// No signature implementation, certificate verifier, signer or provider is simulated.
// The metadata tests deliberately use empty candidate sets and make no cryptographic claim.
// Upstream webpki_supported_algorithms_is_debug still requires the actual Ring default provider;
// the metadata-only Debug case below is not counted as a port of that provider-dependent test.
class VerificationContractsTest {
    @Test fun advertisedOrderDuplicatesAndUnknownSchemesSurviveInputMutation() {
        val all = mutableListOf<SignatureVerificationAlgorithm>()
        val candidates = mutableListOf<SignatureVerificationAlgorithm>()
        val rows = mutableListOf(SignatureSchemeMapping(SignatureScheme.Ed25519, candidates), SignatureSchemeMapping(SignatureScheme.RsaPssSha256, candidates), SignatureSchemeMapping(SignatureScheme.Ed25519, candidates), SignatureSchemeMapping(SignatureScheme.Unknown(0xfe01u), candidates))
        val algorithms = WebPkiSupportedAlgorithms(all, rows)
        rows.clear()
        assertEquals(listOf(SignatureScheme.Ed25519, SignatureScheme.RsaPssSha256, SignatureScheme.Ed25519, SignatureScheme.Unknown(0xfe01u)), algorithms.supportedSchemes())
        assertEquals(4, algorithms.mapping.size)
        assertTrue(algorithms.all.isEmpty())
        assertTrue(algorithms.mapping.all { it.algorithms.isEmpty() })
    }

    @Test fun advertisedEmptyCandidatesAreDistinctFromUnadvertisedSchemeErrors() {
        val algorithms = WebPkiSupportedAlgorithms(emptyList(), listOf(SignatureSchemeMapping(SignatureScheme.Ed25519, emptyList()), SignatureSchemeMapping(SignatureScheme.Unknown(0xfe01u), emptyList())))
        assertEquals(emptyList(), algorithms.convertScheme(SignatureScheme.Ed25519).getOrThrow())
        assertEquals(emptyList(), algorithms.convertScheme(SignatureScheme.Unknown(0xfe01u)).getOrThrow())
        val failure = assertIs<Error.PeerMisbehaved>(algorithms.convertScheme(SignatureScheme.RsaPssSha256).exceptionOrNull())
        assertEquals(PeerMisbehaved.SignedHandshakeWithUnadvertisedSigScheme, failure.error)
    }

    @Test fun metadataDebugRetainsSchemeOrderAndAppendsToTheFormatter() {
        val algorithms = WebPkiSupportedAlgorithms(emptyList(), listOf(SignatureSchemeMapping(SignatureScheme.Ed25519, emptyList()), SignatureSchemeMapping(SignatureScheme.RsaPssSha256, emptyList())))
        val expected = "WebPkiSupportedAlgorithms { all: [ .. ], mapping: [ED25519, RSA_PSS_SHA256] }"
        assertEquals(expected, algorithms.toString())
        val output = StringBuilder("prefix:")
        algorithms.fmt(output)
        assertEquals("prefix:" + expected, output.toString())
    }

    @Test fun emptyMetadataClonePreservesSourceVacuousFipsResultWithoutClaimingAProvider() {
        val original = WebPkiSupportedAlgorithms(emptyList(), emptyList())
        val cloned = original.clone()
        assertTrue(cloned.all.isEmpty())
        assertTrue(cloned.mapping.isEmpty())
        assertTrue(cloned.supportedSchemes().isEmpty())
        assertTrue(cloned.fips()) // Source all() is vacuously true; this is not provider approval.
        assertEquals(original.toString(), cloned.toString())
        assertEquals("WebPkiSupportedAlgorithms { all: [ .. ], mapping: [] }", cloned.toString())
    }

    // Actual upstream webpki/verify.rs::certificate_debug, with its expected text unchanged.
    // Public opaque DER fixture only: no certificate validity or trust is asserted.
    @Test fun certificateDebug() {
        assertEquals("CertificateDer(0x6162)", CertificateDer.from("ab".encodeToByteArray()).toString())
    }
}
