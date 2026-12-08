// port-lint: source error.rs
package io.github.kotlinmania.rustls.error

import io.github.kotlinmania.rustlang.core.mem.get
import io.github.kotlinmania.rustlang.core.num.saturatingSub
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustlang.std.time.SystemTimeError
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.HandshakeType
import io.github.kotlinmania.rustls.error.CertRevocationListError.*
import io.github.kotlinmania.rustls.error.CertificateError.*
import io.github.kotlinmania.rustls.msgs.handshake.EchConfigPayload
import io.github.kotlinmania.rustls.msgs.handshake.KeyExchangeAlgorithm
import io.github.kotlinmania.rustls.webpki.KeyUsage
import io.github.kotlinmania.rustlang.core.error.Error as StdError

/**
 * rustls reports protocol errors using this type.
 */
public sealed class Error {
    /**
     * We received a TLS message that isn't valid right now.
     * `expectTypes` lists the message types we can expect right now.
     * `gotType` is the type we found.  This error is typically
     * caused by a buggy TLS stack (the peer or this one), a broken
     * network, or an attack.
     */
    public data class InappropriateMessage(public var expectTypes: List<ContentType>, public var gotType: ContentType) : Error()
    /**
     * We received a TLS handshake message that isn't valid right now.
     * `expectTypes` lists the handshake message types we can expect
     * right now.  `gotType` is the type we found.
     */
    public data class InappropriateHandshakeMessage(public var expectTypes: List<HandshakeType>, public var gotType: HandshakeType) : Error()
    /**
     * An error occurred while handling Encrypted Client Hello (ECH).
     */
    public data class InvalidEncryptedClientHello(public var value: EncryptedClientHelloError) : Error()
    /**
     * The peer sent us a TLS message with invalid contents.
     */
    public data class InvalidMessage(public var value: io.github.kotlinmania.rustls.error.InvalidMessage) : Error()
    /**
     * The peer didn't give us any certificates.
     */
    public data object NoCertificatesPresented : Error()
    /**
     * The certificate verifier doesn't support the given type of name.
     */
    public data object UnsupportedNameType : Error()
    /**
     * We couldn't decrypt a message.  This is invariably fatal.
     */
    public data object DecryptError : Error()
    /**
     * We couldn't encrypt a message because it was larger than the allowed message size.
     * This should never happen if the application is using valid record sizes.
     */
    public data object EncryptError : Error()
    /**
     * The peer doesn't support a protocol version/feature we require.
     * The parameter gives a hint as to what version/feature it is.
     */
    public data class PeerIncompatible(public var value: io.github.kotlinmania.rustls.error.PeerIncompatible) : Error()
    /**
     * The peer deviated from the standard TLS protocol.
     * The parameter gives a hint where.
     */
    public data class PeerMisbehaved(public var value: io.github.kotlinmania.rustls.error.PeerMisbehaved) : Error()
    /**
     * We received a fatal alert.  This means the peer is unhappy.
     */
    public data class AlertReceived(public var value: AlertDescription) : Error()
    /**
     * We saw an invalid certificate.
     *
     * The contained error is from the certificate validation trait
     * implementation.
     */
    public data class InvalidCertificate(public var value: CertificateError) : Error()
    /**
     * A provided certificate revocation list (CRL) was invalid.
     */
    public data class InvalidCertRevocationList(public var value: CertRevocationListError) : Error()
    /**
     * A catch-all error for unlikely errors.
     */
    public data class General(public var value: String) : Error()
    /**
     * We failed to figure out what time it currently is.
     */
    public data object FailedToGetCurrentTime : Error()
    /**
     * We failed to acquire random bytes from the system.
     */
    public data object FailedToGetRandomBytes : Error()
    /**
     * This function doesn't work until the TLS handshake
     * is complete.
     */
    public data object HandshakeNotComplete : Error()
    /**
     * The peer sent an oversized record/fragment.
     */
    public data object PeerSentOversizedRecord : Error()
    /**
     * An incoming connection did not support any known application protocol.
     */
    public data object NoApplicationProtocol : Error()
    /**
     * The `maxFragmentSize` value supplied in configuration was too small,
     * or too large.
     */
    public data object BadMaxFragmentSize : Error()
    /**
     * Specific failure cases from [keysMatch] or a [crypto.signer.SigningKey] that cannot produce a corresponding public key.
     */
    public data class InconsistentKeys(public var value: io.github.kotlinmania.rustls.error.InconsistentKeys) : Error()
    /**
     * Any other error.
     *
     * This variant should only be used when the error is not better described by a more
     * specific variant. For example, if a custom crypto provider returns a
     * provider specific error.
     *
     * Enums holding this variant will never compare equal to each other.
     */
    public data class Other(public var value: OtherError) : Error()

    public fun rustEquals(other: Error): Boolean = this == other

    public open fun fmt(f: StringBuilder) {
        when (this) {
            is InappropriateMessage -> {
                val expectTypes = (this as InappropriateMessage).expectTypes
                val gotType = (this as InappropriateMessage).gotType
                f.append("received unexpected message: got $gotType when expecting ${join<ContentType>(expectTypes)}")
            }
            is InappropriateHandshakeMessage -> {
                val expectTypes1 = (this as InappropriateHandshakeMessage).expectTypes
                val gotType1 = (this as InappropriateHandshakeMessage).gotType
                f.append("received unexpected handshake message: got $gotType1 when expecting ${join<HandshakeType>(expectTypes1)}")
            }
            is InvalidMessage -> {
                val (typ) = this as InvalidMessage
                f.append("received corrupt message of type $typ")
            }
            is PeerIncompatible -> {
                val (why) = this as PeerIncompatible
                f.append("peer is incompatible: $why")
            }
            is PeerMisbehaved -> {
                val (why1) = this as PeerMisbehaved
                f.append("peer misbehaved: $why")
            }
            is AlertReceived -> {
                val (alert) = this as AlertReceived
                f.append("received fatal alert: $alert")
            }
            is InvalidCertificate -> {
                val (err) = this as InvalidCertificate
                f.append("invalid peer certificate: $err")
            }
            is InvalidCertRevocationList -> {
                val (err1) = this as InvalidCertRevocationList
                f.append("invalid certificate revocation list: $err")
            }
            Error.NoCertificatesPresented -> f.append("peer sent no certificates")
            Error.UnsupportedNameType -> f.append("presented server name type wasn't supported")
            Error.DecryptError -> f.append("cannot decrypt peer's message")
            is InvalidEncryptedClientHello -> {
                val (err2) = this as InvalidEncryptedClientHello
                f.append("encrypted client hello failure: $err")
            }
            Error.EncryptError -> f.append("cannot encrypt message")
            Error.PeerSentOversizedRecord -> f.append("peer sent excess record size")
            Error.HandshakeNotComplete -> f.append("handshake not complete")
            Error.NoApplicationProtocol -> f.append("peer doesn't support any known protocol")
            Error.FailedToGetCurrentTime -> f.append("failed to get current time")
            Error.FailedToGetRandomBytes -> f.append("failed to get random bytes")
            Error.BadMaxFragmentSize -> {
                f.append("the supplied max_fragment_size was too small or large")
            }
            is InconsistentKeys -> {
                val (why2) = this as InconsistentKeys
                f.append("keys may not be consistent: $why")
            }
            is General -> {
                val (err3) = this as General
                f.append("unexpected error: $err")
            }
            is Other -> {
                val (err4) = this as Other
                f.append("other error: $err")
            }
        }
    }

    public companion object {
        public fun from(e: io.github.kotlinmania.rustls.error.InconsistentKeys): Error = Error.InconsistentKeys(e)

        public fun from(e: io.github.kotlinmania.rustls.error.InvalidMessage): Error = Error.InvalidMessage(e)

        public fun from(e: io.github.kotlinmania.rustls.error.PeerMisbehaved): Error = Error.PeerMisbehaved(e)

        public fun from(e: io.github.kotlinmania.rustls.error.PeerIncompatible): Error = Error.PeerIncompatible(e)

        public fun from(e: CertificateError): Error = Error.InvalidCertificate(e)

        public fun from(e: CertRevocationListError): Error = Error.InvalidCertRevocationList(e)

        public fun from(e: EncryptedClientHelloError): Error = Error.InvalidEncryptedClientHello(e)

        public fun from(arg0: SystemTimeError): Error = Error.FailedToGetCurrentTime
    }
}

/**
 * Specific failure cases from [keysMatch] or a [crypto.signer.SigningKey] that cannot produce a corresponding public key.
 */
public sealed class InconsistentKeys {
    /**
     * The public key returned by the [SigningKey] does not match the public key information in the certificate.
     */
    public data object KeyMismatch : InconsistentKeys()
    /**
     * The [SigningKey] cannot produce its corresponding public key.
     */
    public data object Unknown : InconsistentKeys()

    public fun rustEquals(other: InconsistentKeys): Boolean = this == other

    private fun kmDiscriminant(): Int =
        when (this) {
        KeyMismatch -> 0
        Unknown -> 1
        }

    public fun toByte(): Byte = kmDiscriminant().toByte()

    public fun toUByte(): UByte = kmDiscriminant().toUByte()

    public fun toShort(): Short = kmDiscriminant().toShort()

    public fun toUShort(): UShort = kmDiscriminant().toUShort()

    public fun toInt(): Int = kmDiscriminant()

    public fun toUInt(): UInt = kmDiscriminant().toUInt()

    public fun toLong(): Long = kmDiscriminant().toLong()

    public fun toULong(): ULong = kmDiscriminant().toULong()
}

/**
 * A corrupt TLS message payload that resulted in an error.
 */
public sealed class InvalidMessage {
    /**
     * A certificate payload exceeded rustls's 64KB limit
     */
    public data object CertificatePayloadTooLarge : InvalidMessage()
    /**
     * An advertised message was larger then expected.
     */
    public data object HandshakePayloadTooLarge : InvalidMessage()
    /**
     * The peer sent us a syntactically incorrect ChangeCipherSpec payload.
     */
    public data object InvalidCcs : InvalidMessage()
    /**
     * An unknown content type was encountered during message decoding.
     */
    public data object InvalidContentType : InvalidMessage()
    /**
     * A peer sent an invalid certificate status type
     */
    public data object InvalidCertificateStatusType : InvalidMessage()
    /**
     * Context was incorrectly attached to a certificate request during a handshake.
     */
    public data object InvalidCertRequest : InvalidMessage()
    /**
     * A peer's DH params could not be decoded
     */
    public data object InvalidDhParams : InvalidMessage()
    /**
     * A message was zero-length when its record kind forbids it.
     */
    public data object InvalidEmptyPayload : InvalidMessage()
    /**
     * A peer sent an unexpected key update request.
     */
    public data object InvalidKeyUpdate : InvalidMessage()
    /**
     * A peer's server name could not be decoded
     */
    public data object InvalidServerName : InvalidMessage()
    /**
     * A TLS message payload was larger then allowed by the specification.
     */
    public data object MessageTooLarge : InvalidMessage()
    /**
     * Message is shorter than the expected length
     */
    public data object MessageTooShort : InvalidMessage()
    /**
     * Missing data for the named handshake payload value
     */
    public data class MissingData(public var value: String) : InvalidMessage()
    /**
     * A peer did not advertise its supported key exchange groups.
     */
    public data object MissingKeyExchange : InvalidMessage()
    /**
     * A peer sent an empty list of signature schemes
     */
    public data object NoSignatureSchemes : InvalidMessage()
    /**
     * Trailing data found for the named handshake payload value
     */
    public data class TrailingData(public var value: String) : InvalidMessage()
    /**
     * A peer sent an unexpected message type.
     */
    public data class UnexpectedMessage(public var value: String) : InvalidMessage()
    /**
     * An unknown TLS protocol was encountered during message decoding.
     */
    public data object UnknownProtocolVersion : InvalidMessage()
    /**
     * A peer sent a non-null compression method.
     */
    public data object UnsupportedCompression : InvalidMessage()
    /**
     * A peer sent an unknown elliptic curve type.
     */
    public data object UnsupportedCurveType : InvalidMessage()
    /**
     * A peer sent an unsupported key exchange algorithm.
     */
    public data class UnsupportedKeyExchangeAlgorithm(public var value: KeyExchangeAlgorithm) : InvalidMessage()
    /**
     * A server sent an empty ticket
     */
    public data object EmptyTicketValue : InvalidMessage()
    /**
     * A peer sent an empty list of items, but a non-empty list is required.
     *
     * The argument names the context.
     */
    public data class IllegalEmptyList(public var value: String) : InvalidMessage()
    /**
     * A peer sent an empty value, but a non-empty value is required.
     */
    public data object IllegalEmptyValue : InvalidMessage()
    /**
     * A peer sent a message where a given extension type was repeated
     */
    public data class DuplicateExtension(public var value: UShort) : InvalidMessage()
    /**
     * A peer sent a message with a PSK offer extension in wrong position
     */
    public data object PreSharedKeyIsNotFinalExtension : InvalidMessage()
    /**
     * A server sent a HelloRetryRequest with an unknown extension
     */
    public data object UnknownHelloRetryRequestExtension : InvalidMessage()
    /**
     * The peer sent a TLS1.3 Certificate with an unknown extension
     */
    public data object UnknownCertificateExtension : InvalidMessage()

    public fun rustEquals(other: InvalidMessage): Boolean = this == other
}

public fun fromAlertDescription(e: InvalidMessage): AlertDescription =
    when (e) {
        InvalidMessage.PreSharedKeyIsNotFinalExtension -> AlertDescription.IllegalParameter
        is InvalidMessage.DuplicateExtension -> AlertDescription.IllegalParameter
        InvalidMessage.UnknownHelloRetryRequestExtension -> AlertDescription.UnsupportedExtension
        else -> AlertDescription.DecodeError
    }

/**
 * The set of cases where we failed to make a connection because we thought
 * the peer was misbehaving.
 *
 * This is `nonExhaustive`: we might add or stop using items here in minor
 * versions.  We also don't document what they mean.  Generally a user of
 * rustls shouldn't vary its behaviour on these error codes, and there is
 * nothing it can do to improve matters.
 *
 * Please file a bug against rustls if you see `Error.PeerMisbehaved` in
 * the wild.
 */
public sealed class PeerMisbehaved {
    public data object AttemptedDowngradeToTls12WhenTls13IsSupported : PeerMisbehaved()
    public data object BadCertChainExtensions : PeerMisbehaved()
    public data object DisallowedEncryptedExtension : PeerMisbehaved()
    public data object DuplicateClientHelloExtensions : PeerMisbehaved()
    public data object DuplicateEncryptedExtensions : PeerMisbehaved()
    public data object DuplicateHelloRetryRequestExtensions : PeerMisbehaved()
    public data object DuplicateNewSessionTicketExtensions : PeerMisbehaved()
    public data object DuplicateServerHelloExtensions : PeerMisbehaved()
    public data object DuplicateServerNameTypes : PeerMisbehaved()
    public data object EarlyDataAttemptedInSecondClientHello : PeerMisbehaved()
    public data object EarlyDataExtensionWithoutResumption : PeerMisbehaved()
    public data object EarlyDataOfferedWithVariedCipherSuite : PeerMisbehaved()
    public data object HandshakeHashVariedAfterRetry : PeerMisbehaved()
    public data object IllegalHelloRetryRequestWithEmptyCookie : PeerMisbehaved()
    public data object IllegalHelloRetryRequestWithNoChanges : PeerMisbehaved()
    public data object IllegalHelloRetryRequestWithOfferedGroup : PeerMisbehaved()
    public data object IllegalHelloRetryRequestWithUnofferedCipherSuite : PeerMisbehaved()
    public data object IllegalHelloRetryRequestWithUnofferedNamedGroup : PeerMisbehaved()
    public data object IllegalHelloRetryRequestWithUnsupportedVersion : PeerMisbehaved()
    public data object IllegalHelloRetryRequestWithWrongSessionId : PeerMisbehaved()
    public data object IllegalHelloRetryRequestWithInvalidEch : PeerMisbehaved()
    public data object IllegalMiddleboxChangeCipherSpec : PeerMisbehaved()
    public data object IllegalTlsInnerPlaintext : PeerMisbehaved()
    public data object IncorrectBinder : PeerMisbehaved()
    public data object InvalidCertCompression : PeerMisbehaved()
    public data object InvalidMaxEarlyDataSize : PeerMisbehaved()
    public data object InvalidKeyShare : PeerMisbehaved()
    public data object KeyEpochWithPendingFragment : PeerMisbehaved()
    public data object KeyUpdateReceivedInQuicConnection : PeerMisbehaved()
    public data object MessageInterleavedWithHandshakeMessage : PeerMisbehaved()
    public data object MissingBinderInPskExtension : PeerMisbehaved()
    public data object MissingKeyShare : PeerMisbehaved()
    public data object MissingPskModesExtension : PeerMisbehaved()
    public data object MissingQuicTransportParameters : PeerMisbehaved()
    public data object OfferedDuplicateCertificateCompressions : PeerMisbehaved()
    public data object OfferedDuplicateKeyShares : PeerMisbehaved()
    public data object OfferedEarlyDataWithOldProtocolVersion : PeerMisbehaved()
    public data object OfferedEmptyApplicationProtocol : PeerMisbehaved()
    public data object OfferedIncorrectCompressions : PeerMisbehaved()
    public data object PskExtensionMustBeLast : PeerMisbehaved()
    public data object PskExtensionWithMismatchedIdsAndBinders : PeerMisbehaved()
    public data object RefusedToFollowHelloRetryRequest : PeerMisbehaved()
    public data object RejectedEarlyDataInterleavedWithHandshakeMessage : PeerMisbehaved()
    public data object ResumptionAttemptedWithVariedEms : PeerMisbehaved()
    public data object ResumptionOfferedWithVariedCipherSuite : PeerMisbehaved()
    public data object ResumptionOfferedWithVariedEms : PeerMisbehaved()
    public data object ResumptionOfferedWithIncompatibleCipherSuite : PeerMisbehaved()
    public data object SelectedDifferentCipherSuiteAfterRetry : PeerMisbehaved()
    public data object SelectedInvalidPsk : PeerMisbehaved()
    public data object SelectedTls12UsingTls13VersionExtension : PeerMisbehaved()
    public data object SelectedUnofferedApplicationProtocol : PeerMisbehaved()
    public data object SelectedUnofferedCertCompression : PeerMisbehaved()
    public data object SelectedUnofferedCipherSuite : PeerMisbehaved()
    public data object SelectedUnofferedCompression : PeerMisbehaved()
    public data object SelectedUnofferedKxGroup : PeerMisbehaved()
    public data object SelectedUnofferedPsk : PeerMisbehaved()
    public data object SelectedUnusableCipherSuiteForVersion : PeerMisbehaved()
    public data object ServerEchoedCompatibilitySessionId : PeerMisbehaved()
    public data object ServerHelloMustOfferUncompressedEcPoints : PeerMisbehaved()
    public data object ServerNameDifferedOnRetry : PeerMisbehaved()
    public data object ServerNameMustContainOneHostName : PeerMisbehaved()
    public data object SignedKxWithWrongAlgorithm : PeerMisbehaved()
    public data object SignedHandshakeWithUnadvertisedSigScheme : PeerMisbehaved()
    public data object TooManyEmptyFragments : PeerMisbehaved()
    public data object TooManyKeyUpdateRequests : PeerMisbehaved()
    public data object TooManyRenegotiationRequests : PeerMisbehaved()
    public data object TooManyWarningAlertsReceived : PeerMisbehaved()
    public data object TooMuchEarlyDataReceived : PeerMisbehaved()
    public data object UnexpectedCleartextExtension : PeerMisbehaved()
    public data object UnsolicitedCertExtension : PeerMisbehaved()
    public data object UnsolicitedEncryptedExtension : PeerMisbehaved()
    public data object UnsolicitedSctList : PeerMisbehaved()
    public data object UnsolicitedServerHelloExtension : PeerMisbehaved()
    public data object WrongGroupForKeyShare : PeerMisbehaved()
    public data object UnsolicitedEchExtension : PeerMisbehaved()

    public fun rustEquals(other: PeerMisbehaved): Boolean = this == other

    private fun kmDiscriminant(): Int =
        when (this) {
        AttemptedDowngradeToTls12WhenTls13IsSupported -> 0
        BadCertChainExtensions -> 1
        DisallowedEncryptedExtension -> 2
        DuplicateClientHelloExtensions -> 3
        DuplicateEncryptedExtensions -> 4
        DuplicateHelloRetryRequestExtensions -> 5
        DuplicateNewSessionTicketExtensions -> 6
        DuplicateServerHelloExtensions -> 7
        DuplicateServerNameTypes -> 8
        EarlyDataAttemptedInSecondClientHello -> 9
        EarlyDataExtensionWithoutResumption -> 10
        EarlyDataOfferedWithVariedCipherSuite -> 11
        HandshakeHashVariedAfterRetry -> 12
        IllegalHelloRetryRequestWithEmptyCookie -> 13
        IllegalHelloRetryRequestWithNoChanges -> 14
        IllegalHelloRetryRequestWithOfferedGroup -> 15
        IllegalHelloRetryRequestWithUnofferedCipherSuite -> 16
        IllegalHelloRetryRequestWithUnofferedNamedGroup -> 17
        IllegalHelloRetryRequestWithUnsupportedVersion -> 18
        IllegalHelloRetryRequestWithWrongSessionId -> 19
        IllegalHelloRetryRequestWithInvalidEch -> 20
        IllegalMiddleboxChangeCipherSpec -> 21
        IllegalTlsInnerPlaintext -> 22
        IncorrectBinder -> 23
        InvalidCertCompression -> 24
        InvalidMaxEarlyDataSize -> 25
        InvalidKeyShare -> 26
        KeyEpochWithPendingFragment -> 27
        KeyUpdateReceivedInQuicConnection -> 28
        MessageInterleavedWithHandshakeMessage -> 29
        MissingBinderInPskExtension -> 30
        MissingKeyShare -> 31
        MissingPskModesExtension -> 32
        MissingQuicTransportParameters -> 33
        OfferedDuplicateCertificateCompressions -> 34
        OfferedDuplicateKeyShares -> 35
        OfferedEarlyDataWithOldProtocolVersion -> 36
        OfferedEmptyApplicationProtocol -> 37
        OfferedIncorrectCompressions -> 38
        PskExtensionMustBeLast -> 39
        PskExtensionWithMismatchedIdsAndBinders -> 40
        RefusedToFollowHelloRetryRequest -> 41
        RejectedEarlyDataInterleavedWithHandshakeMessage -> 42
        ResumptionAttemptedWithVariedEms -> 43
        ResumptionOfferedWithVariedCipherSuite -> 44
        ResumptionOfferedWithVariedEms -> 45
        ResumptionOfferedWithIncompatibleCipherSuite -> 46
        SelectedDifferentCipherSuiteAfterRetry -> 47
        SelectedInvalidPsk -> 48
        SelectedTls12UsingTls13VersionExtension -> 49
        SelectedUnofferedApplicationProtocol -> 50
        SelectedUnofferedCertCompression -> 51
        SelectedUnofferedCipherSuite -> 52
        SelectedUnofferedCompression -> 53
        SelectedUnofferedKxGroup -> 54
        SelectedUnofferedPsk -> 55
        SelectedUnusableCipherSuiteForVersion -> 56
        ServerEchoedCompatibilitySessionId -> 57
        ServerHelloMustOfferUncompressedEcPoints -> 58
        ServerNameDifferedOnRetry -> 59
        ServerNameMustContainOneHostName -> 60
        SignedKxWithWrongAlgorithm -> 61
        SignedHandshakeWithUnadvertisedSigScheme -> 62
        TooManyEmptyFragments -> 63
        TooManyKeyUpdateRequests -> 64
        TooManyRenegotiationRequests -> 65
        TooManyWarningAlertsReceived -> 66
        TooMuchEarlyDataReceived -> 67
        UnexpectedCleartextExtension -> 68
        UnsolicitedCertExtension -> 69
        UnsolicitedEncryptedExtension -> 70
        UnsolicitedSctList -> 71
        UnsolicitedServerHelloExtension -> 72
        WrongGroupForKeyShare -> 73
        UnsolicitedEchExtension -> 74
        }

    public fun toByte(): Byte = kmDiscriminant().toByte()

    public fun toUByte(): UByte = kmDiscriminant().toUByte()

    public fun toShort(): Short = kmDiscriminant().toShort()

    public fun toUShort(): UShort = kmDiscriminant().toUShort()

    public fun toInt(): Int = kmDiscriminant()

    public fun toUInt(): UInt = kmDiscriminant().toUInt()

    public fun toLong(): Long = kmDiscriminant().toLong()

    public fun toULong(): ULong = kmDiscriminant().toULong()
}

/**
 * The set of cases where we failed to make a connection because a peer
 * doesn't support a TLS version/feature we require.
 *
 * This is `nonExhaustive`: we might add or stop using items here in minor
 * versions.
 */
public sealed class PeerIncompatible {
    public data object EcPointsExtensionRequired : PeerIncompatible()
    public data object ExtendedMasterSecretExtensionRequired : PeerIncompatible()
    public data object IncorrectCertificateTypeExtension : PeerIncompatible()
    public data object KeyShareExtensionRequired : PeerIncompatible()
    public data object NamedGroupsExtensionRequired : PeerIncompatible()
    public data object NoCertificateRequestSignatureSchemesInCommon : PeerIncompatible()
    public data object NoCipherSuitesInCommon : PeerIncompatible()
    public data object NoEcPointFormatsInCommon : PeerIncompatible()
    public data object NoKxGroupsInCommon : PeerIncompatible()
    public data object NoSignatureSchemesInCommon : PeerIncompatible()
    public data object NullCompressionRequired : PeerIncompatible()
    public data object ServerDoesNotSupportTls12Or13 : PeerIncompatible()
    public data object ServerSentHelloRetryRequestWithUnknownExtension : PeerIncompatible()
    public data object ServerTlsVersionIsDisabledByOurConfig : PeerIncompatible()
    public data object SignatureAlgorithmsExtensionRequired : PeerIncompatible()
    public data object SupportedVersionsExtensionRequired : PeerIncompatible()
    public data object Tls12NotOffered : PeerIncompatible()
    public data object Tls12NotOfferedOrEnabled : PeerIncompatible()
    public data object Tls13RequiredForQuic : PeerIncompatible()
    public data object UncompressedEcPointsRequired : PeerIncompatible()
    public data object UnsolicitedCertificateTypeExtension : PeerIncompatible()
    public data class ServerRejectedEncryptedClientHello(public var value: List<EchConfigPayload>?) : PeerIncompatible()

    public fun rustEquals(other: PeerIncompatible): Boolean = this == other
}

/**
 * The ways in which certificate validators can express errors.
 *
 * Note that the rustls TLS protocol code interprets specifically these
 * error codes to send specific TLS alerts.  Therefore, if a
 * custom certificate validator uses incorrect errors the library as
 * a whole will send alerts that do not match the standard (this is usually
 * a minor issue, but could be misleading).
 */
public sealed class CertificateError {
    /**
     * The certificate is not correctly encoded.
     */
    public data object BadEncoding : CertificateError()
    /**
     * The current time is after the `notAfter` time in the certificate.
     */
    public data object Expired : CertificateError()
    /**
     * The current time is after the `notAfter` time in the certificate.
     *
     * This variant is semantically the same as `Expired`, but includes
     * extra data to improve error reports.
     */
    public data class ExpiredContext(public var time: UnixTime, public var notAfter: UnixTime) : CertificateError()
    /**
     * The current time is before the `notBefore` time in the certificate.
     */
    public data object NotValidYet : CertificateError()
    /**
     * The current time is before the `notBefore` time in the certificate.
     *
     * This variant is semantically the same as `NotValidYet`, but includes
     * extra data to improve error reports.
     */
    public data class NotValidYetContext(public var time: UnixTime, public var notBefore: UnixTime) : CertificateError()
    /**
     * The certificate has been revoked.
     */
    public data object Revoked : CertificateError()
    /**
     * The certificate contains an extension marked critical, but it was
     * not processed by the certificate validator.
     */
    public data object UnhandledCriticalExtension : CertificateError()
    /**
     * The certificate chain is not issued by a known root certificate.
     */
    public data object UnknownIssuer : CertificateError()
    /**
     * The certificate's revocation status could not be determined.
     */
    public data object UnknownRevocationStatus : CertificateError()
    /**
     * The certificate's revocation status could not be determined, because the CRL is expired.
     */
    public data object ExpiredRevocationList : CertificateError()
    /**
     * The certificate's revocation status could not be determined, because the CRL is expired.
     *
     * This variant is semantically the same as `ExpiredRevocationList`, but includes
     * extra data to improve error reports.
     */
    public data class ExpiredRevocationListContext(public var time: UnixTime, public var nextUpdate: UnixTime) : CertificateError()
    /**
     * A certificate is not correctly signed by the key of its alleged
     * issuer.
     */
    public data object BadSignature : CertificateError()
    /**
     * A signature inside a certificate or on a handshake was made with an unsupported algorithm.
     */
    public data object UnsupportedSignatureAlgorithm : CertificateError()
    /**
     * A signature inside a certificate or on a handshake was made with an unsupported algorithm.
     */
    public data class UnsupportedSignatureAlgorithmContext(public var signatureAlgorithmId: List<UByte>, public var supportedAlgorithms: List<AlgorithmIdentifier>) : CertificateError()
    /**
     * A signature was made with an algorithm that doesn't match the relevant public key.
     */
    public data class UnsupportedSignatureAlgorithmForPublicKeyContext(public var signatureAlgorithmId: List<UByte>, public var publicKeyAlgorithmId: List<UByte>) : CertificateError()
    /**
     * The subject names in an end-entity certificate do not include
     * the expected name.
     */
    public data object NotValidForName : CertificateError()
    /**
     * The subject names in an end-entity certificate do not include
     * the expected name.
     *
     * This variant is semantically the same as `NotValidForName`, but includes
     * extra data to improve error reports.
     */
    public data class NotValidForNameContext(public var expected: ServerName, public var presented: List<String>) : CertificateError()
    /**
     * The certificate is being used for a different purpose than allowed.
     */
    public data object InvalidPurpose : CertificateError()
    /**
     * The certificate is being used for a different purpose than allowed.
     *
     * This variant is semantically the same as `InvalidPurpose`, but includes
     * extra data to improve error reports.
     */
    public data class InvalidPurposeContext(public var required: ExtendedKeyPurpose, public var presented: List<ExtendedKeyPurpose>) : CertificateError()
    /**
     * The OCSP response provided to the verifier was invalid.
     *
     * This should be returned from [ServerCertVerifier.verifyServerCert]
     * when a verifier checks its `ocspResponse` parameter and finds it invalid.
     *
     * This maps to [AlertDescription.BadCertificateStatusResponse].
     */
    public data object InvalidOcspResponse : CertificateError()
    /**
     * The certificate is valid, but the handshake is rejected for other
     * reasons.
     */
    public data object ApplicationVerificationFailure : CertificateError()
    /**
     * Any other error.
     *
     * This can be used by custom verifiers to expose the underlying error
     * (where they are not better described by the more specific errors
     * above).
     *
     * It is also used by the default verifier in case its error is
     * not covered by the above common cases.
     *
     * Enums holding this variant will never compare equal to each other.
     */
    public data class Other(public var value: OtherError) : CertificateError()

    public open fun eq(other: CertificateError): Boolean =
        run {
            val matchVal = Pair(this, other)
            when {
                matchVal.first == BadEncoding && matchVal.second == BadEncoding -> true
                matchVal.first == Expired && matchVal.second == Expired -> true
                matchVal.first is ExpiredContext && matchVal.second is ExpiredContext -> {
                    val leftTime = (matchVal.first as ExpiredContext).time
                    val leftNotAfter = (matchVal.first as ExpiredContext).notAfter
                    val rightTime = (matchVal.second as ExpiredContext).time
                    val rightNotAfter = (matchVal.second as ExpiredContext).notAfter
                    Pair(leftTime, leftNotAfter) == Pair(rightTime, rightNotAfter)
                }
                matchVal.first == NotValidYet && matchVal.second == NotValidYet -> true
                matchVal.first is NotValidYetContext && matchVal.second is NotValidYetContext -> {
                    val leftTime1 = (matchVal.first as NotValidYetContext).time
                    val leftNotBefore = (matchVal.first as NotValidYetContext).notBefore
                    val rightTime1 = (matchVal.second as NotValidYetContext).time
                    val rightNotBefore = (matchVal.second as NotValidYetContext).notBefore
                    Pair(leftTime1, leftNotBefore) == Pair(rightTime1, rightNotBefore)
                }
                matchVal.first == Revoked && matchVal.second == Revoked -> true
                matchVal.first == UnhandledCriticalExtension && matchVal.second == UnhandledCriticalExtension -> true
                matchVal.first == UnknownIssuer && matchVal.second == UnknownIssuer -> true
                matchVal.first == BadSignature && matchVal.second == BadSignature -> true
                matchVal.first == UnsupportedSignatureAlgorithm && matchVal.second == UnsupportedSignatureAlgorithm -> true
                matchVal.first is UnsupportedSignatureAlgorithmContext && matchVal.second is UnsupportedSignatureAlgorithmContext -> {
                    val leftSignatureAlgorithmId = (matchVal.first as UnsupportedSignatureAlgorithmContext).signatureAlgorithmId
                    val leftSupportedAlgorithms = (matchVal.first as UnsupportedSignatureAlgorithmContext).supportedAlgorithms
                    val rightSignatureAlgorithmId = (matchVal.second as UnsupportedSignatureAlgorithmContext).signatureAlgorithmId
                    val rightSupportedAlgorithms = (matchVal.second as UnsupportedSignatureAlgorithmContext).supportedAlgorithms
                    Pair(leftSignatureAlgorithmId, leftSupportedAlgorithms) == Pair(rightSignatureAlgorithmId, rightSupportedAlgorithms)
                }
                matchVal.first is UnsupportedSignatureAlgorithmForPublicKeyContext && matchVal.second is UnsupportedSignatureAlgorithmForPublicKeyContext -> {
                    val leftSignatureAlgorithmId1 = (matchVal.first as UnsupportedSignatureAlgorithmForPublicKeyContext).signatureAlgorithmId
                    val leftPublicKeyAlgorithmId = (matchVal.first as UnsupportedSignatureAlgorithmForPublicKeyContext).publicKeyAlgorithmId
                    val rightSignatureAlgorithmId1 = (matchVal.second as UnsupportedSignatureAlgorithmForPublicKeyContext).signatureAlgorithmId
                    val rightPublicKeyAlgorithmId = (matchVal.second as UnsupportedSignatureAlgorithmForPublicKeyContext).publicKeyAlgorithmId
                    Pair(leftSignatureAlgorithmId1, leftPublicKeyAlgorithmId) == Pair(rightSignatureAlgorithmId1, rightPublicKeyAlgorithmId)
                }
                matchVal.first == NotValidForName && matchVal.second == NotValidForName -> true
                matchVal.first is NotValidForNameContext && matchVal.second is NotValidForNameContext -> {
                    val leftExpected = (matchVal.first as NotValidForNameContext).expected
                    val leftPresented = (matchVal.first as NotValidForNameContext).presented
                    val rightExpected = (matchVal.second as NotValidForNameContext).expected
                    val rightPresented = (matchVal.second as NotValidForNameContext).presented
                    Pair(leftExpected, leftPresented) == Pair(rightExpected, rightPresented)
                }
                matchVal.first == InvalidPurpose && matchVal.second == InvalidPurpose -> true
                matchVal.first is InvalidPurposeContext && matchVal.second is InvalidPurposeContext -> {
                    val leftRequired = (matchVal.first as InvalidPurposeContext).required
                    val leftPresented1 = (matchVal.first as InvalidPurposeContext).presented
                    val rightRequired = (matchVal.second as InvalidPurposeContext).required
                    val rightPresented1 = (matchVal.second as InvalidPurposeContext).presented
                    Pair(leftRequired, leftPresented1) == Pair(rightRequired, rightPresented1)
                }
                matchVal.first == InvalidOcspResponse && matchVal.second == InvalidOcspResponse -> true
                matchVal.first == ApplicationVerificationFailure && matchVal.second == ApplicationVerificationFailure -> true
                matchVal.first == UnknownRevocationStatus && matchVal.second == UnknownRevocationStatus -> true
                matchVal.first == ExpiredRevocationList && matchVal.second == ExpiredRevocationList -> true
                matchVal.first is ExpiredRevocationListContext && matchVal.second is ExpiredRevocationListContext -> {
                    val leftTime2 = (matchVal.first as ExpiredRevocationListContext).time
                    val leftNextUpdate = (matchVal.first as ExpiredRevocationListContext).nextUpdate
                    val rightTime2 = (matchVal.second as ExpiredRevocationListContext).time
                    val rightNextUpdate = (matchVal.second as ExpiredRevocationListContext).nextUpdate
                    Pair(leftTime2, leftNextUpdate) == Pair(rightTime2, rightNextUpdate)
                }
                else -> false
            }
        }

    public open fun fmt(f: StringBuilder) {
        when (this) {
            is NotValidForNameContext -> {
                val expected = (this as NotValidForNameContext).expected
                val presented = (this as NotValidForNameContext).presented
                f.append("certificate not valid for name ${expected.toStr()}; certificate ")
                run {
                    val matchVal = presented.asSlice()
                    when {
                        matchVal.isEmpty() -> f.append("is not valid for any names (according to its subjectAltName extension)")
                        matchVal.size == 1 -> {
                            val one = matchVal[0]
                            f.append("is only valid for $one")
                        }
                        else -> {
                            val many = matchVal
                            f.append("is only valid for ")
                            val n = many.len()
                            val allButLast = many[0 until n - 1]
                            val last = many[n - 1]
                            for ((i, name) in allButLast.iter().mapIndexed { index, item -> Pair(index, item) }) {
                                f.append("$name")
                                if (i < n - 2) {
                                    f.append(", ")
                                }
                            }
                            f.append(" or $last")
                        }
                    }
                }
            }
            is ExpiredContext -> {
                val time = (this as ExpiredContext).time
                val notAfter = (this as ExpiredContext).notAfter
                f.append("certificate expired: verification time ${time.asSecs()} (UNIX), but certificate is not valid after ${notAfter.asSecs()} (${time.asSecs().saturatingSub(notAfter.asSecs())} seconds ago)")
            }
            is NotValidYetContext -> {
                val time1 = (this as NotValidYetContext).time
                val notBefore = (this as NotValidYetContext).notBefore
                f.append("certificate not valid yet: verification time ${time1.asSecs()} (UNIX), but certificate is not valid before ${notBefore.asSecs()} (${notBefore.asSecs().saturatingSub(time1.asSecs())} seconds in future)")
            }
            is ExpiredRevocationListContext -> {
                val time2 = (this as ExpiredRevocationListContext).time
                val nextUpdate = (this as ExpiredRevocationListContext).nextUpdate
                f.append("certificate revocation list expired: verification time ${time2.asSecs()} (UNIX), but CRL is not valid after ${nextUpdate.asSecs()} (${time2.asSecs().saturatingSub(nextUpdate.asSecs())} seconds ago)")
            }
            is InvalidPurposeContext -> {
                val required = (this as InvalidPurposeContext).required
                val presented1 = (this as InvalidPurposeContext).presented
                f.append("certificate does not allow extended key usage for $required, allows ")
                for ((i1, eku) in presented1.iter().mapIndexed { index, item -> Pair(index, item) }) {
                    if (i1 > 0) {
                        f.append(", ")
                    }
                    f.append("$eku")
                }
            }
            else -> {
                val other = this
                f.append("$other")
            }
        }
    }
}

// The following mapping are heavily referenced in:
// * [OpenSSL Implementation](https://github.com/openssl/openssl/blob/45bb98bfa223efd3258f445ad443f878011450f0/ssl/statem/statemLib.c#L1434)
// * [BoringSSL Implementation](https://github.com/google/boringssl/blob/583c60bd4bf76d61b2634a58bcda99a92de106cb/ssl/sslX509.cc#L1323)
public fun fromAlertDescription(e: CertificateError): AlertDescription =
    when (e) {
        BadEncoding, UnhandledCriticalExtension, NotValidForName, is NotValidForNameContext -> AlertDescription.BadCertificate
        // RFC 5246/RFC 8446
        // certificateExpired
        // A certificate has expired or **is not currently valid**.
        Expired, is ExpiredContext, NotValidYet, is NotValidYetContext -> {
            AlertDescription.CertificateExpired
        }
        Revoked -> AlertDescription.CertificateRevoked
        // OpenSSL, BoringSSL and AWS-LC all generate an Unknown CA alert for
        // the case where revocation status can not be determined, so we do the same here.
        UnknownIssuer, UnknownRevocationStatus, ExpiredRevocationList, is ExpiredRevocationListContext -> AlertDescription.UnknownCA
        InvalidOcspResponse -> AlertDescription.BadCertificateStatusResponse
        BadSignature, UnsupportedSignatureAlgorithm, is UnsupportedSignatureAlgorithmContext, is UnsupportedSignatureAlgorithmForPublicKeyContext -> AlertDescription.DecryptError
        InvalidPurpose, is InvalidPurposeContext -> AlertDescription.UnsupportedCertificate
        ApplicationVerificationFailure -> AlertDescription.AccessDenied
        // RFC 5246/RFC 8446
        // certificateUnknown
        // Some other (unspecified) issue arose in processing the
        // certificate, rendering it unacceptable.
        is Other -> AlertDescription.CertificateUnknown
    }

/**
 * Extended Key Usage (EKU) purpose values.
 *
 * These are usually represented as OID values in the certificate's extension (if present), but
 * we represent the values that are most relevant to rustls as named enum variants.
 */
public sealed class ExtendedKeyPurpose {
    /**
     * Client authentication
     */
    public data object ClientAuth : ExtendedKeyPurpose()
    /**
     * Server authentication
     */
    public data object ServerAuth : ExtendedKeyPurpose()
    /**
     * Other EKU values
     *
     * Represented here as a `List<Int>` for human readability.
     */
    public data class Other(public var value: List<Int>) : ExtendedKeyPurpose()

    public fun rustEquals(other: ExtendedKeyPurpose): Boolean = this == other

    public open fun fmt(f: StringBuilder) {
        when (this) {
            ExtendedKeyPurpose.ClientAuth -> f.append("client authentication")
            ExtendedKeyPurpose.ServerAuth -> f.append("server authentication")
            is Other -> {
                val (values) = this as Other
                for ((i, value) in values.iter().mapIndexed { index, item -> Pair(index, item) }) {
                    if (i > 0) {
                        f.append(", ")
                    }
                    f.append("$value")
                }
            }
        }
    }

    public companion object {
        public fun forValues(values: Any): ExtendedKeyPurpose {
            val values1 = values.collect<Vec>()
            return when (values1) {
                KeyUsage.clientAuthRepr -> ExtendedKeyPurpose.ClientAuth
                KeyUsage.serverAuthRepr -> ExtendedKeyPurpose.ServerAuth
                else -> ExtendedKeyPurpose.Other(values1)
            }
        }
    }
}

/**
 * The ways in which a certificate revocation list (CRL) can be invalid.
 */
public sealed class CertRevocationListError {
    /**
     * The CRL had a bad signature from its issuer.
     */
    public data object BadSignature : CertRevocationListError()
    /**
     * The CRL had an unsupported signature from its issuer.
     */
    public data object UnsupportedSignatureAlgorithm : CertRevocationListError()
    /**
     * A signature inside a certificate or on a handshake was made with an unsupported algorithm.
     */
    public data class UnsupportedSignatureAlgorithmContext(public var signatureAlgorithmId: List<UByte>, public var supportedAlgorithms: List<AlgorithmIdentifier>) : CertRevocationListError()
    /**
     * A signature was made with an algorithm that doesn't match the relevant public key.
     */
    public data class UnsupportedSignatureAlgorithmForPublicKeyContext(public var signatureAlgorithmId: List<UByte>, public var publicKeyAlgorithmId: List<UByte>) : CertRevocationListError()
    /**
     * The CRL contained an invalid CRL number.
     */
    public data object InvalidCrlNumber : CertRevocationListError()
    /**
     * The CRL contained a revoked certificate with an invalid serial number.
     */
    public data object InvalidRevokedCertSerialNumber : CertRevocationListError()
    /**
     * The CRL issuer does not specify the cRLSign key usage.
     */
    public data object IssuerInvalidForCrl : CertRevocationListError()
    /**
     * The CRL is invalid for some other reason.
     *
     * Enums holding this variant will never compare equal to each other.
     */
    public data class Other(public var value: OtherError) : CertRevocationListError()
    /**
     * The CRL is not correctly encoded.
     */
    public data object ParseError : CertRevocationListError()
    /**
     * The CRL is not a v2 X.509 CRL.
     */
    public data object UnsupportedCrlVersion : CertRevocationListError()
    /**
     * The CRL, or a revoked certificate in the CRL, contained an unsupported critical extension.
     */
    public data object UnsupportedCriticalExtension : CertRevocationListError()
    /**
     * The CRL is an unsupported delta CRL, containing only changes relative to another CRL.
     */
    public data object UnsupportedDeltaCrl : CertRevocationListError()
    /**
     * The CRL is an unsupported indirect CRL, containing revoked certificates issued by a CA
     * other than the issuer of the CRL.
     */
    public data object UnsupportedIndirectCrl : CertRevocationListError()
    /**
     * The CRL contained a revoked certificate with an unsupported revocation reason.
     * See RFC 5280 Section 5.3.1[^1] for a list of supported revocation reasons.
     *
     * [^1]: <https://www.rfc-editor.org/rfc/rfc5280#section-5.3.1>
     */
    public data object UnsupportedRevocationReason : CertRevocationListError()

    public open fun eq(other: CertRevocationListError): Boolean =
        run {
            val matchVal = Pair(this, other)
            when {
                matchVal.first == BadSignature && matchVal.second == BadSignature -> true
                matchVal.first == UnsupportedSignatureAlgorithm && matchVal.second == UnsupportedSignatureAlgorithm -> true
                matchVal.first is UnsupportedSignatureAlgorithmContext && matchVal.second is UnsupportedSignatureAlgorithmContext -> {
                    val leftSignatureAlgorithmId = (matchVal.first as UnsupportedSignatureAlgorithmContext).signatureAlgorithmId
                    val leftSupportedAlgorithms = (matchVal.first as UnsupportedSignatureAlgorithmContext).supportedAlgorithms
                    val rightSignatureAlgorithmId = (matchVal.second as UnsupportedSignatureAlgorithmContext).signatureAlgorithmId
                    val rightSupportedAlgorithms = (matchVal.second as UnsupportedSignatureAlgorithmContext).supportedAlgorithms
                    Pair(leftSignatureAlgorithmId, leftSupportedAlgorithms) == Pair(rightSignatureAlgorithmId, rightSupportedAlgorithms)
                }
                matchVal.first is UnsupportedSignatureAlgorithmForPublicKeyContext && matchVal.second is UnsupportedSignatureAlgorithmForPublicKeyContext -> {
                    val leftSignatureAlgorithmId1 = (matchVal.first as UnsupportedSignatureAlgorithmForPublicKeyContext).signatureAlgorithmId
                    val leftPublicKeyAlgorithmId = (matchVal.first as UnsupportedSignatureAlgorithmForPublicKeyContext).publicKeyAlgorithmId
                    val rightSignatureAlgorithmId1 = (matchVal.second as UnsupportedSignatureAlgorithmForPublicKeyContext).signatureAlgorithmId
                    val rightPublicKeyAlgorithmId = (matchVal.second as UnsupportedSignatureAlgorithmForPublicKeyContext).publicKeyAlgorithmId
                    Pair(leftSignatureAlgorithmId1, leftPublicKeyAlgorithmId) == Pair(rightSignatureAlgorithmId1, rightPublicKeyAlgorithmId)
                }
                matchVal.first == InvalidCrlNumber && matchVal.second == InvalidCrlNumber -> true
                matchVal.first == InvalidRevokedCertSerialNumber && matchVal.second == InvalidRevokedCertSerialNumber -> true
                matchVal.first == IssuerInvalidForCrl && matchVal.second == IssuerInvalidForCrl -> true
                matchVal.first == ParseError && matchVal.second == ParseError -> true
                matchVal.first == UnsupportedCrlVersion && matchVal.second == UnsupportedCrlVersion -> true
                matchVal.first == UnsupportedCriticalExtension && matchVal.second == UnsupportedCriticalExtension -> true
                matchVal.first == UnsupportedDeltaCrl && matchVal.second == UnsupportedDeltaCrl -> true
                matchVal.first == UnsupportedIndirectCrl && matchVal.second == UnsupportedIndirectCrl -> true
                matchVal.first == UnsupportedRevocationReason && matchVal.second == UnsupportedRevocationReason -> true
                else -> false
            }
        }
}

/**
 * An error that occurred while handling Encrypted Client Hello (ECH).
 */
public sealed class EncryptedClientHelloError {
    /**
     * The provided ECH configuration list was invalid.
     */
    public data object InvalidConfigList : EncryptedClientHelloError()
    /**
     * No compatible ECH configuration.
     */
    public data object NoCompatibleConfig : EncryptedClientHelloError()
    /**
     * The client configuration has server name indication (SNI) disabled.
     */
    public data object SniRequired : EncryptedClientHelloError()

    public fun rustEquals(other: EncryptedClientHelloError): Boolean = this == other

    private fun kmDiscriminant(): Int =
        when (this) {
        InvalidConfigList -> 0
        NoCompatibleConfig -> 1
        SniRequired -> 2
        }

    public fun toByte(): Byte = kmDiscriminant().toByte()

    public fun toUByte(): UByte = kmDiscriminant().toUByte()

    public fun toShort(): Short = kmDiscriminant().toShort()

    public fun toUShort(): UShort = kmDiscriminant().toUShort()

    public fun toInt(): Int = kmDiscriminant()

    public fun toUInt(): UInt = kmDiscriminant().toUInt()

    public fun toLong(): Long = kmDiscriminant().toLong()

    public fun toULong(): ULong = kmDiscriminant().toULong()
}

public fun <T> join(items: List<T>): String = items.map({ x -> "$x" }).toMutableList().join(" or ")

// Omitted quickcheck/rand property test items pending quickcheck-kotlin / rand-kotlin port (Hermes Kanban card 19971811).

/**
 * Any other error that cannot be expressed by a more specific [Error] variant.
 *
 * For example, an `OtherError` could be produced by a custom crypto provider
 * exposing a provider specific error.
 *
 * Enums holding this type will never compare equal to each other.
 */
public open class OtherError(
    public var value: StdError,
) : StdError {
    public var field0: StdError
        get() = value
        set(v) {
            value = v
        }

    public open fun clone(): OtherError = OtherError(value)

    public open fun eq(other: OtherError): Boolean = false

    public open fun fmt(f: StringBuilder) {
        f.append("${this.value}")
    }

    public open fun source(): StdError? = this.value.asRef()

    public companion object
}

public fun fromError(value: OtherError): Error = Error.Other(value)
