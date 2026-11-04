// port-lint: source enums.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.enums

import io.github.kotlinmania.rustls.InvalidMessage
import io.github.kotlinmania.rustls.msgs.codec.Codec
import io.github.kotlinmania.rustls.msgs.codec.CodecReader
import io.github.kotlinmania.rustls.msgs.codec.Reader
import io.github.kotlinmania.rustls.msgs.codec.codecUByte
import io.github.kotlinmania.rustls.msgs.codec.codecUShort
import io.github.kotlinmania.rustls.msgs.codec.encode
import io.github.kotlinmania.rustls.msgs.codec.toBeBytes
import io.github.kotlinmania.rustls.msgs.enums.HashAlgorithm

/**
 * The `AlertDescription` TLS protocol enum.  Values in this enum are taken
 * from the various RFCs covering TLS, and are listed by IANA.
 * The `Unknown` item is used when processing unrecognised ordinals.
 */
public sealed class AlertDescription : Codec {
    public data object CloseNotify : AlertDescription()
    public data object UnexpectedMessage : AlertDescription()
    public data object BadRecordMac : AlertDescription()
    public data object DecryptionFailed : AlertDescription()
    public data object RecordOverflow : AlertDescription()
    public data object DecompressionFailure : AlertDescription()
    public data object HandshakeFailure : AlertDescription()
    public data object NoCertificate : AlertDescription()
    public data object BadCertificate : AlertDescription()
    public data object UnsupportedCertificate : AlertDescription()
    public data object CertificateRevoked : AlertDescription()
    public data object CertificateExpired : AlertDescription()
    public data object CertificateUnknown : AlertDescription()
    public data object IllegalParameter : AlertDescription()
    public data object UnknownCA : AlertDescription()
    public data object AccessDenied : AlertDescription()
    public data object DecodeError : AlertDescription()
    public data object DecryptError : AlertDescription()
    public data object ExportRestriction : AlertDescription()
    public data object ProtocolVersion : AlertDescription()
    public data object InsufficientSecurity : AlertDescription()
    public data object InternalError : AlertDescription()
    public data object InappropriateFallback : AlertDescription()
    public data object UserCanceled : AlertDescription()
    public data object NoRenegotiation : AlertDescription()
    public data object MissingExtension : AlertDescription()
    public data object UnsupportedExtension : AlertDescription()
    public data object CertificateUnobtainable : AlertDescription()
    public data object UnrecognisedName : AlertDescription()
    public data object BadCertificateStatusResponse : AlertDescription()
    public data object BadCertificateHashValue : AlertDescription()
    public data object UnknownPSKIdentity : AlertDescription()
    public data object CertificateRequired : AlertDescription()
    public data object NoApplicationProtocol : AlertDescription()
    public data object EncryptedClientHelloRequired : AlertDescription()
    public data class Unknown(
        public val value: UByte,
    ) : AlertDescription()

    public fun eq(other: AlertDescription): Boolean = this == other

    public fun clone(): AlertDescription = this

    public fun toArray(): UByteArray = fromUByte(this).toBeBytes()

    public fun asStr(): String? =
        when (this) {
            AlertDescription.CloseNotify -> "CloseNotify"
            AlertDescription.UnexpectedMessage -> "UnexpectedMessage"
            AlertDescription.BadRecordMac -> "BadRecordMac"
            AlertDescription.DecryptionFailed -> "DecryptionFailed"
            AlertDescription.RecordOverflow -> "RecordOverflow"
            AlertDescription.DecompressionFailure -> "DecompressionFailure"
            AlertDescription.HandshakeFailure -> "HandshakeFailure"
            AlertDescription.NoCertificate -> "NoCertificate"
            AlertDescription.BadCertificate -> "BadCertificate"
            AlertDescription.UnsupportedCertificate -> "UnsupportedCertificate"
            AlertDescription.CertificateRevoked -> "CertificateRevoked"
            AlertDescription.CertificateExpired -> "CertificateExpired"
            AlertDescription.CertificateUnknown -> "CertificateUnknown"
            AlertDescription.IllegalParameter -> "IllegalParameter"
            AlertDescription.UnknownCA -> "UnknownCA"
            AlertDescription.AccessDenied -> "AccessDenied"
            AlertDescription.DecodeError -> "DecodeError"
            AlertDescription.DecryptError -> "DecryptError"
            AlertDescription.ExportRestriction -> "ExportRestriction"
            AlertDescription.ProtocolVersion -> "ProtocolVersion"
            AlertDescription.InsufficientSecurity -> "InsufficientSecurity"
            AlertDescription.InternalError -> "InternalError"
            AlertDescription.InappropriateFallback -> "InappropriateFallback"
            AlertDescription.UserCanceled -> "UserCanceled"
            AlertDescription.NoRenegotiation -> "NoRenegotiation"
            AlertDescription.MissingExtension -> "MissingExtension"
            AlertDescription.UnsupportedExtension -> "UnsupportedExtension"
            AlertDescription.CertificateUnobtainable -> "CertificateUnobtainable"
            AlertDescription.UnrecognisedName -> "UnrecognisedName"
            AlertDescription.BadCertificateStatusResponse -> "BadCertificateStatusResponse"
            AlertDescription.BadCertificateHashValue -> "BadCertificateHashValue"
            AlertDescription.UnknownPSKIdentity -> "UnknownPSKIdentity"
            AlertDescription.CertificateRequired -> "CertificateRequired"
            AlertDescription.NoApplicationProtocol -> "NoApplicationProtocol"
            AlertDescription.EncryptedClientHelloRequired -> "EncryptedClientHelloRequired"
            is AlertDescription.Unknown -> null
        }

    public override fun encode(bytes: MutableList<UByte>) {
        fromUByte(this).encode(bytes)
    }

    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public fun fmt(f: StringBuilder) {
        when (this) {
            AlertDescription.CloseNotify -> f.append("CloseNotify")
            AlertDescription.UnexpectedMessage -> f.append("UnexpectedMessage")
            AlertDescription.BadRecordMac -> f.append("BadRecordMac")
            AlertDescription.DecryptionFailed -> f.append("DecryptionFailed")
            AlertDescription.RecordOverflow -> f.append("RecordOverflow")
            AlertDescription.DecompressionFailure -> f.append("DecompressionFailure")
            AlertDescription.HandshakeFailure -> f.append("HandshakeFailure")
            AlertDescription.NoCertificate -> f.append("NoCertificate")
            AlertDescription.BadCertificate -> f.append("BadCertificate")
            AlertDescription.UnsupportedCertificate -> f.append("UnsupportedCertificate")
            AlertDescription.CertificateRevoked -> f.append("CertificateRevoked")
            AlertDescription.CertificateExpired -> f.append("CertificateExpired")
            AlertDescription.CertificateUnknown -> f.append("CertificateUnknown")
            AlertDescription.IllegalParameter -> f.append("IllegalParameter")
            AlertDescription.UnknownCA -> f.append("UnknownCA")
            AlertDescription.AccessDenied -> f.append("AccessDenied")
            AlertDescription.DecodeError -> f.append("DecodeError")
            AlertDescription.DecryptError -> f.append("DecryptError")
            AlertDescription.ExportRestriction -> f.append("ExportRestriction")
            AlertDescription.ProtocolVersion -> f.append("ProtocolVersion")
            AlertDescription.InsufficientSecurity -> f.append("InsufficientSecurity")
            AlertDescription.InternalError -> f.append("InternalError")
            AlertDescription.InappropriateFallback -> f.append("InappropriateFallback")
            AlertDescription.UserCanceled -> f.append("UserCanceled")
            AlertDescription.NoRenegotiation -> f.append("NoRenegotiation")
            AlertDescription.MissingExtension -> f.append("MissingExtension")
            AlertDescription.UnsupportedExtension -> f.append("UnsupportedExtension")
            AlertDescription.CertificateUnobtainable -> f.append("CertificateUnobtainable")
            AlertDescription.UnrecognisedName -> f.append("UnrecognisedName")
            AlertDescription.BadCertificateStatusResponse -> f.append("BadCertificateStatusResponse")
            AlertDescription.BadCertificateHashValue -> f.append("BadCertificateHashValue")
            AlertDescription.UnknownPSKIdentity -> f.append("UnknownPSKIdentity")
            AlertDescription.CertificateRequired -> f.append("CertificateRequired")
            AlertDescription.NoApplicationProtocol -> f.append("NoApplicationProtocol")
            AlertDescription.EncryptedClientHelloRequired -> f.append("EncryptedClientHelloRequired")
            else -> f.append("AlertDescription(0x").append(fromUByte(this).toString(16)).append(")")
        }
    }

    public companion object : CodecReader<AlertDescription> {
        public override fun read(r: Reader): Result<AlertDescription> =
            run {
                val matchVal = codecUByte(r)
                if (matchVal.isSuccess) {
                    val x = matchVal.getOrThrow()
                    Result.success(AlertDescription.from(x))
                } else {
                    Result.failure(InvalidMessage.MissingData("AlertDescription"))
                }
            }

        public fun from(x: UByte): AlertDescription =
            when (x.toUInt()) {
                0x00u -> AlertDescription.CloseNotify
                0x0au -> AlertDescription.UnexpectedMessage
                0x14u -> AlertDescription.BadRecordMac
                0x15u -> AlertDescription.DecryptionFailed
                0x16u -> AlertDescription.RecordOverflow
                0x1eu -> AlertDescription.DecompressionFailure
                0x28u -> AlertDescription.HandshakeFailure
                0x29u -> AlertDescription.NoCertificate
                0x2au -> AlertDescription.BadCertificate
                0x2bu -> AlertDescription.UnsupportedCertificate
                0x2cu -> AlertDescription.CertificateRevoked
                0x2du -> AlertDescription.CertificateExpired
                0x2eu -> AlertDescription.CertificateUnknown
                0x2fu -> AlertDescription.IllegalParameter
                0x30u -> AlertDescription.UnknownCA
                0x31u -> AlertDescription.AccessDenied
                0x32u -> AlertDescription.DecodeError
                0x33u -> AlertDescription.DecryptError
                0x3cu -> AlertDescription.ExportRestriction
                0x46u -> AlertDescription.ProtocolVersion
                0x47u -> AlertDescription.InsufficientSecurity
                0x50u -> AlertDescription.InternalError
                0x56u -> AlertDescription.InappropriateFallback
                0x5au -> AlertDescription.UserCanceled
                0x64u -> AlertDescription.NoRenegotiation
                0x6du -> AlertDescription.MissingExtension
                0x6eu -> AlertDescription.UnsupportedExtension
                0x6fu -> AlertDescription.CertificateUnobtainable
                0x70u -> AlertDescription.UnrecognisedName
                0x71u -> AlertDescription.BadCertificateStatusResponse
                0x72u -> AlertDescription.BadCertificateHashValue
                0x73u -> AlertDescription.UnknownPSKIdentity
                0x74u -> AlertDescription.CertificateRequired
                0x78u -> AlertDescription.NoApplicationProtocol
                0x79u -> AlertDescription.EncryptedClientHelloRequired
                else -> {
                    val x1 = x
                    AlertDescription.Unknown(x1)
                }
            }
    }
}

public fun fromUByte(value: AlertDescription): UByte =
    when (value) {
        AlertDescription.CloseNotify -> 0x00u
        AlertDescription.UnexpectedMessage -> 0x0au
        AlertDescription.BadRecordMac -> 0x14u
        AlertDescription.DecryptionFailed -> 0x15u
        AlertDescription.RecordOverflow -> 0x16u
        AlertDescription.DecompressionFailure -> 0x1eu
        AlertDescription.HandshakeFailure -> 0x28u
        AlertDescription.NoCertificate -> 0x29u
        AlertDescription.BadCertificate -> 0x2au
        AlertDescription.UnsupportedCertificate -> 0x2bu
        AlertDescription.CertificateRevoked -> 0x2cu
        AlertDescription.CertificateExpired -> 0x2du
        AlertDescription.CertificateUnknown -> 0x2eu
        AlertDescription.IllegalParameter -> 0x2fu
        AlertDescription.UnknownCA -> 0x30u
        AlertDescription.AccessDenied -> 0x31u
        AlertDescription.DecodeError -> 0x32u
        AlertDescription.DecryptError -> 0x33u
        AlertDescription.ExportRestriction -> 0x3cu
        AlertDescription.ProtocolVersion -> 0x46u
        AlertDescription.InsufficientSecurity -> 0x47u
        AlertDescription.InternalError -> 0x50u
        AlertDescription.InappropriateFallback -> 0x56u
        AlertDescription.UserCanceled -> 0x5au
        AlertDescription.NoRenegotiation -> 0x64u
        AlertDescription.MissingExtension -> 0x6du
        AlertDescription.UnsupportedExtension -> 0x6eu
        AlertDescription.CertificateUnobtainable -> 0x6fu
        AlertDescription.UnrecognisedName -> 0x70u
        AlertDescription.BadCertificateStatusResponse -> 0x71u
        AlertDescription.BadCertificateHashValue -> 0x72u
        AlertDescription.UnknownPSKIdentity -> 0x73u
        AlertDescription.CertificateRequired -> 0x74u
        AlertDescription.NoApplicationProtocol -> 0x78u
        AlertDescription.EncryptedClientHelloRequired -> 0x79u
        is AlertDescription.Unknown -> {
            val (x) = value
            x
        }
    }

/**
 * The `HandshakeType` TLS protocol enum.  Values in this enum are taken
 * from the various RFCs covering TLS, and are listed by IANA.
 * The `Unknown` item is used when processing unrecognised ordinals.
 */
public sealed class HandshakeType : Codec {
    public data object HelloRequest : HandshakeType()
    public data object ClientHello : HandshakeType()
    public data object ServerHello : HandshakeType()
    public data object HelloVerifyRequest : HandshakeType()
    public data object NewSessionTicket : HandshakeType()
    public data object EndOfEarlyData : HandshakeType()
    public data object HelloRetryRequest : HandshakeType()
    public data object EncryptedExtensions : HandshakeType()
    public data object Certificate : HandshakeType()
    public data object ServerKeyExchange : HandshakeType()
    public data object CertificateRequest : HandshakeType()
    public data object ServerHelloDone : HandshakeType()
    public data object CertificateVerify : HandshakeType()
    public data object ClientKeyExchange : HandshakeType()
    public data object Finished : HandshakeType()
    public data object CertificateURL : HandshakeType()
    public data object CertificateStatus : HandshakeType()
    public data object KeyUpdate : HandshakeType()
    public data object CompressedCertificate : HandshakeType()
    public data object MessageHash : HandshakeType()
    public data class Unknown(
        public val value: UByte,
    ) : HandshakeType()

    public fun eq(other: HandshakeType): Boolean = this == other

    public fun clone(): HandshakeType = this

    public fun toArray(): UByteArray = fromUByte(this).toBeBytes()

    public fun asStr(): String? =
        when (this) {
            HandshakeType.HelloRequest -> "HelloRequest"
            HandshakeType.ClientHello -> "ClientHello"
            HandshakeType.ServerHello -> "ServerHello"
            HandshakeType.HelloVerifyRequest -> "HelloVerifyRequest"
            HandshakeType.NewSessionTicket -> "NewSessionTicket"
            HandshakeType.EndOfEarlyData -> "EndOfEarlyData"
            HandshakeType.HelloRetryRequest -> "HelloRetryRequest"
            HandshakeType.EncryptedExtensions -> "EncryptedExtensions"
            HandshakeType.Certificate -> "Certificate"
            HandshakeType.ServerKeyExchange -> "ServerKeyExchange"
            HandshakeType.CertificateRequest -> "CertificateRequest"
            HandshakeType.ServerHelloDone -> "ServerHelloDone"
            HandshakeType.CertificateVerify -> "CertificateVerify"
            HandshakeType.ClientKeyExchange -> "ClientKeyExchange"
            HandshakeType.Finished -> "Finished"
            HandshakeType.CertificateURL -> "CertificateURL"
            HandshakeType.CertificateStatus -> "CertificateStatus"
            HandshakeType.KeyUpdate -> "KeyUpdate"
            HandshakeType.CompressedCertificate -> "CompressedCertificate"
            HandshakeType.MessageHash -> "MessageHash"
            is HandshakeType.Unknown -> null
        }

    public override fun encode(bytes: MutableList<UByte>) {
        fromUByte(this).encode(bytes)
    }

    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public fun fmt(f: StringBuilder) {
        when (this) {
            HandshakeType.HelloRequest -> f.append("HelloRequest")
            HandshakeType.ClientHello -> f.append("ClientHello")
            HandshakeType.ServerHello -> f.append("ServerHello")
            HandshakeType.HelloVerifyRequest -> f.append("HelloVerifyRequest")
            HandshakeType.NewSessionTicket -> f.append("NewSessionTicket")
            HandshakeType.EndOfEarlyData -> f.append("EndOfEarlyData")
            HandshakeType.HelloRetryRequest -> f.append("HelloRetryRequest")
            HandshakeType.EncryptedExtensions -> f.append("EncryptedExtensions")
            HandshakeType.Certificate -> f.append("Certificate")
            HandshakeType.ServerKeyExchange -> f.append("ServerKeyExchange")
            HandshakeType.CertificateRequest -> f.append("CertificateRequest")
            HandshakeType.ServerHelloDone -> f.append("ServerHelloDone")
            HandshakeType.CertificateVerify -> f.append("CertificateVerify")
            HandshakeType.ClientKeyExchange -> f.append("ClientKeyExchange")
            HandshakeType.Finished -> f.append("Finished")
            HandshakeType.CertificateURL -> f.append("CertificateURL")
            HandshakeType.CertificateStatus -> f.append("CertificateStatus")
            HandshakeType.KeyUpdate -> f.append("KeyUpdate")
            HandshakeType.CompressedCertificate -> f.append("CompressedCertificate")
            HandshakeType.MessageHash -> f.append("MessageHash")
            else -> f.append("HandshakeType(0x").append(fromUByte(this).toString(16)).append(")")
        }
    }

    public companion object : CodecReader<HandshakeType> {
        public override fun read(r: Reader): Result<HandshakeType> =
            run {
                val matchVal = codecUByte(r)
                if (matchVal.isSuccess) {
                    val x = matchVal.getOrThrow()
                    Result.success(HandshakeType.from(x))
                } else {
                    Result.failure(InvalidMessage.MissingData("HandshakeType"))
                }
            }

        public fun from(x: UByte): HandshakeType =
            when (x.toUInt()) {
                0x00u -> HandshakeType.HelloRequest
                0x01u -> HandshakeType.ClientHello
                0x02u -> HandshakeType.ServerHello
                0x03u -> HandshakeType.HelloVerifyRequest
                0x04u -> HandshakeType.NewSessionTicket
                0x05u -> HandshakeType.EndOfEarlyData
                0x06u -> HandshakeType.HelloRetryRequest
                0x08u -> HandshakeType.EncryptedExtensions
                0x0bu -> HandshakeType.Certificate
                0x0cu -> HandshakeType.ServerKeyExchange
                0x0du -> HandshakeType.CertificateRequest
                0x0eu -> HandshakeType.ServerHelloDone
                0x0fu -> HandshakeType.CertificateVerify
                0x10u -> HandshakeType.ClientKeyExchange
                0x14u -> HandshakeType.Finished
                0x15u -> HandshakeType.CertificateURL
                0x16u -> HandshakeType.CertificateStatus
                0x18u -> HandshakeType.KeyUpdate
                0x19u -> HandshakeType.CompressedCertificate
                0xfeu -> HandshakeType.MessageHash
                else -> {
                    val x1 = x
                    HandshakeType.Unknown(x1)
                }
            }
    }
}

public fun fromUByte(value: HandshakeType): UByte =
    when (value) {
        HandshakeType.HelloRequest -> 0x00u
        HandshakeType.ClientHello -> 0x01u
        HandshakeType.ServerHello -> 0x02u
        HandshakeType.HelloVerifyRequest -> 0x03u
        HandshakeType.NewSessionTicket -> 0x04u
        HandshakeType.EndOfEarlyData -> 0x05u
        HandshakeType.HelloRetryRequest -> 0x06u
        HandshakeType.EncryptedExtensions -> 0x08u
        HandshakeType.Certificate -> 0x0bu
        HandshakeType.ServerKeyExchange -> 0x0cu
        HandshakeType.CertificateRequest -> 0x0du
        HandshakeType.ServerHelloDone -> 0x0eu
        HandshakeType.CertificateVerify -> 0x0fu
        HandshakeType.ClientKeyExchange -> 0x10u
        HandshakeType.Finished -> 0x14u
        HandshakeType.CertificateURL -> 0x15u
        HandshakeType.CertificateStatus -> 0x16u
        HandshakeType.KeyUpdate -> 0x18u
        HandshakeType.CompressedCertificate -> 0x19u
        HandshakeType.MessageHash -> 0xfeu
        is HandshakeType.Unknown -> {
            val (x) = value
            x
        }
    }

/**
 * The `ContentType` TLS protocol enum.  Values in this enum are taken
 * from the various RFCs covering TLS, and are listed by IANA.
 * The `Unknown` item is used when processing unrecognised ordinals.
 */
public sealed class ContentType : Codec {
    public data object ChangeCipherSpec : ContentType()
    public data object Alert : ContentType()
    public data object Handshake : ContentType()
    public data object ApplicationData : ContentType()
    public data object Heartbeat : ContentType()
    public data class Unknown(
        public val value: UByte,
    ) : ContentType()

    public fun eq(other: ContentType): Boolean = this == other

    public fun clone(): ContentType = this

    public fun toArray(): UByteArray = fromUByte(this).toBeBytes()

    public fun asStr(): String? =
        when (this) {
            ContentType.ChangeCipherSpec -> "ChangeCipherSpec"
            ContentType.Alert -> "Alert"
            ContentType.Handshake -> "Handshake"
            ContentType.ApplicationData -> "ApplicationData"
            ContentType.Heartbeat -> "Heartbeat"
            is ContentType.Unknown -> null
        }

    public override fun encode(bytes: MutableList<UByte>) {
        fromUByte(this).encode(bytes)
    }

    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public fun fmt(f: StringBuilder) {
        when (this) {
            ContentType.ChangeCipherSpec -> f.append("ChangeCipherSpec")
            ContentType.Alert -> f.append("Alert")
            ContentType.Handshake -> f.append("Handshake")
            ContentType.ApplicationData -> f.append("ApplicationData")
            ContentType.Heartbeat -> f.append("Heartbeat")
            else -> f.append("ContentType(0x").append(fromUByte(this).toString(16)).append(")")
        }
    }

    public companion object : CodecReader<ContentType> {
        public override fun read(r: Reader): Result<ContentType> =
            run {
                val matchVal = codecUByte(r)
                if (matchVal.isSuccess) {
                    val x = matchVal.getOrThrow()
                    Result.success(ContentType.from(x))
                } else {
                    Result.failure(InvalidMessage.MissingData("ContentType"))
                }
            }

        public fun from(x: UByte): ContentType =
            when (x.toUInt()) {
                0x14u -> ContentType.ChangeCipherSpec
                0x15u -> ContentType.Alert
                0x16u -> ContentType.Handshake
                0x17u -> ContentType.ApplicationData
                0x18u -> ContentType.Heartbeat
                else -> {
                    val x1 = x
                    ContentType.Unknown(x1)
                }
            }
    }
}

public fun fromUByte(value: ContentType): UByte =
    when (value) {
        ContentType.ChangeCipherSpec -> 0x14u
        ContentType.Alert -> 0x15u
        ContentType.Handshake -> 0x16u
        ContentType.ApplicationData -> 0x17u
        ContentType.Heartbeat -> 0x18u
        is ContentType.Unknown -> {
            val (x) = value
            x
        }
    }

/**
 * The `ProtocolVersion` TLS protocol enum.  Values in this enum are taken
 * from the various RFCs covering TLS, and are listed by IANA.
 * The `Unknown` item is used when processing unrecognised ordinals.
 */
public sealed class ProtocolVersion : Codec {
    public data object SSLv2 : ProtocolVersion()
    public data object SSLv3 : ProtocolVersion()
    public data object Tlsv10 : ProtocolVersion()
    public data object Tlsv11 : ProtocolVersion()
    public data object Tlsv12 : ProtocolVersion()
    public data object Tlsv13 : ProtocolVersion()
    public data object Dtlsv10 : ProtocolVersion()
    public data object Dtlsv12 : ProtocolVersion()
    public data object Dtlsv13 : ProtocolVersion()
    public data class Unknown(
        public val value: UShort,
    ) : ProtocolVersion()

    public fun eq(other: ProtocolVersion): Boolean = this == other

    public fun clone(): ProtocolVersion = this

    public fun toArray(): UByteArray = fromUShort(this).toBeBytes()

    public fun asStr(): String? =
        when (this) {
            ProtocolVersion.SSLv2 -> "SSLv2"
            ProtocolVersion.SSLv3 -> "SSLv3"
            ProtocolVersion.Tlsv10 -> "TLSv1_0"
            ProtocolVersion.Tlsv11 -> "TLSv1_1"
            ProtocolVersion.Tlsv12 -> "TLSv1_2"
            ProtocolVersion.Tlsv13 -> "TLSv1_3"
            ProtocolVersion.Dtlsv10 -> "DTLSv1_0"
            ProtocolVersion.Dtlsv12 -> "DTLSv1_2"
            ProtocolVersion.Dtlsv13 -> "DTLSv1_3"
            is ProtocolVersion.Unknown -> null
        }

    public override fun encode(bytes: MutableList<UByte>) {
        fromUShort(this).encode(bytes)
    }

    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public fun fmt(f: StringBuilder) {
        when (this) {
            ProtocolVersion.SSLv2 -> f.append("SSLv2")
            ProtocolVersion.SSLv3 -> f.append("SSLv3")
            ProtocolVersion.Tlsv10 -> f.append("TLSv1_0")
            ProtocolVersion.Tlsv11 -> f.append("TLSv1_1")
            ProtocolVersion.Tlsv12 -> f.append("TLSv1_2")
            ProtocolVersion.Tlsv13 -> f.append("TLSv1_3")
            ProtocolVersion.Dtlsv10 -> f.append("DTLSv1_0")
            ProtocolVersion.Dtlsv12 -> f.append("DTLSv1_2")
            ProtocolVersion.Dtlsv13 -> f.append("DTLSv1_3")
            else -> f.append("ProtocolVersion(0x").append(fromUShort(this).toString(16)).append(")")
        }
    }

    public companion object : CodecReader<ProtocolVersion> {
        public override fun read(r: Reader): Result<ProtocolVersion> =
            run {
                val matchVal = codecUShort(r)
                if (matchVal.isSuccess) {
                    val x = matchVal.getOrThrow()
                    Result.success(ProtocolVersion.from(x))
                } else {
                    Result.failure(InvalidMessage.MissingData("ProtocolVersion"))
                }
            }

        public fun from(x: UShort): ProtocolVersion =
            when (x.toUInt()) {
                0x0002u -> ProtocolVersion.SSLv2
                0x0300u -> ProtocolVersion.SSLv3
                0x0301u -> ProtocolVersion.Tlsv10
                0x0302u -> ProtocolVersion.Tlsv11
                0x0303u -> ProtocolVersion.Tlsv12
                0x0304u -> ProtocolVersion.Tlsv13
                0xFEFFu -> ProtocolVersion.Dtlsv10
                0xFEFDu -> ProtocolVersion.Dtlsv12
                0xFEFCu -> ProtocolVersion.Dtlsv13
                else -> {
                    val x1 = x
                    ProtocolVersion.Unknown(x1)
                }
            }
    }
}

public fun fromUShort(value: ProtocolVersion): UShort =
    when (value) {
        ProtocolVersion.SSLv2 -> 0x0002u
        ProtocolVersion.SSLv3 -> 0x0300u
        ProtocolVersion.Tlsv10 -> 0x0301u
        ProtocolVersion.Tlsv11 -> 0x0302u
        ProtocolVersion.Tlsv12 -> 0x0303u
        ProtocolVersion.Tlsv13 -> 0x0304u
        ProtocolVersion.Dtlsv10 -> 0xFEFFu
        ProtocolVersion.Dtlsv12 -> 0xFEFDu
        ProtocolVersion.Dtlsv13 -> 0xFEFCu
        is ProtocolVersion.Unknown -> {
            val (x) = value
            x
        }
    }

/**
 * The `CipherSuite` TLS protocol enum.  Values in this enum are taken
 * from the various RFCs covering TLS, and are listed by IANA.
 * The `Unknown` item is used when processing unrecognised ordinals.
 */
public sealed class CipherSuite : Codec {
    public data object TlsNullWithNullNull : CipherSuite()
    public data object TlsPskWithAes128GcmSha256 : CipherSuite()
    public data object TlsPskWithAes256GcmSha384 : CipherSuite()
    public data object TlsEmptyRenegotiationInfoScsv : CipherSuite()
    public data object Tls13Aes128GcmSha256 : CipherSuite()
    public data object Tls13Aes256GcmSha384 : CipherSuite()
    public data object Tls13Chacha20Poly1305Sha256 : CipherSuite()
    public data object Tls13Aes128CcmSha256 : CipherSuite()
    public data object Tls13Aes128Ccm8Sha256 : CipherSuite()
    public data object TlsEcdheEcdsaWithAes128CbcSha : CipherSuite()
    public data object TlsEcdheEcdsaWithAes256CbcSha : CipherSuite()
    public data object TlsEcdheRsaWithAes128CbcSha : CipherSuite()
    public data object TlsEcdheRsaWithAes256CbcSha : CipherSuite()
    public data object TlsEcdheEcdsaWithAes128CbcSha256 : CipherSuite()
    public data object TlsEcdheEcdsaWithAes256CbcSha384 : CipherSuite()
    public data object TlsEcdheRsaWithAes128CbcSha256 : CipherSuite()
    public data object TlsEcdheRsaWithAes256CbcSha384 : CipherSuite()
    public data object TlsEcdheEcdsaWithAes128GcmSha256 : CipherSuite()
    public data object TlsEcdheEcdsaWithAes256GcmSha384 : CipherSuite()
    public data object TlsEcdheRsaWithAes128GcmSha256 : CipherSuite()
    public data object TlsEcdheRsaWithAes256GcmSha384 : CipherSuite()
    public data object TlsEcdheRsaWithChacha20Poly1305Sha256 : CipherSuite()
    public data object TlsEcdheEcdsaWithChacha20Poly1305Sha256 : CipherSuite()
    public data object TlsRsaWithNullMd5 : CipherSuite()
    public data object TlsRsaWithNullSha : CipherSuite()
    public data object TlsRsaExportWithRc440Md5 : CipherSuite()
    public data object TlsRsaWithRc4128Md5 : CipherSuite()
    public data object TlsRsaWithRc4128Sha : CipherSuite()
    public data object TlsRsaExportWithRc2Cbc40Md5 : CipherSuite()
    public data object TlsRsaWithIdeaCbcSha : CipherSuite()
    public data object TlsRsaExportWithDes40CbcSha : CipherSuite()
    public data object TlsRsaWithDesCbcSha : CipherSuite()
    public data object TlsRsaWith3desEdeCbcSha : CipherSuite()
    public data object TlsDhDssExportWithDes40CbcSha : CipherSuite()
    public data object TlsDhDssWithDesCbcSha : CipherSuite()
    public data object TlsDhDssWith3desEdeCbcSha : CipherSuite()
    public data object TlsDhRsaExportWithDes40CbcSha : CipherSuite()
    public data object TlsDhRsaWithDesCbcSha : CipherSuite()
    public data object TlsDhRsaWith3desEdeCbcSha : CipherSuite()
    public data object TlsDheDssExportWithDes40CbcSha : CipherSuite()
    public data object TlsDheDssWithDesCbcSha : CipherSuite()
    public data object TlsDheDssWith3desEdeCbcSha : CipherSuite()
    public data object TlsDheRsaExportWithDes40CbcSha : CipherSuite()
    public data object TlsDheRsaWithDesCbcSha : CipherSuite()
    public data object TlsDheRsaWith3desEdeCbcSha : CipherSuite()
    public data object TlsDhAnonExportWithRc440Md5 : CipherSuite()
    public data object TlsDhAnonWithRc4128Md5 : CipherSuite()
    public data object TlsDhAnonExportWithDes40CbcSha : CipherSuite()
    public data object TlsDhAnonWithDesCbcSha : CipherSuite()
    public data object TlsDhAnonWith3desEdeCbcSha : CipherSuite()
    public data object SslFortezzaKeaWithNullSha : CipherSuite()
    public data object SslFortezzaKeaWithFortezzaCbcSha : CipherSuite()
    public data object TlsKrb5WithDesCbcShaOrSslFortezzaKeaWithRc4128Sha : CipherSuite()
    public data object TlsKrb5With3desEdeCbcSha : CipherSuite()
    public data object TlsKrb5WithRc4128Sha : CipherSuite()
    public data object TlsKrb5WithIdeaCbcSha : CipherSuite()
    public data object TlsKrb5WithDesCbcMd5 : CipherSuite()
    public data object TlsKrb5With3desEdeCbcMd5 : CipherSuite()
    public data object TlsKrb5WithRc4128Md5 : CipherSuite()
    public data object TlsKrb5WithIdeaCbcMd5 : CipherSuite()
    public data object TlsKrb5ExportWithDesCbc40Sha : CipherSuite()
    public data object TlsKrb5ExportWithRc2Cbc40Sha : CipherSuite()
    public data object TlsKrb5ExportWithRc440Sha : CipherSuite()
    public data object TlsKrb5ExportWithDesCbc40Md5 : CipherSuite()
    public data object TlsKrb5ExportWithRc2Cbc40Md5 : CipherSuite()
    public data object TlsKrb5ExportWithRc440Md5 : CipherSuite()
    public data object TlsPskWithNullSha : CipherSuite()
    public data object TlsDhePskWithNullSha : CipherSuite()
    public data object TlsRsaPskWithNullSha : CipherSuite()
    public data object TlsRsaWithAes128CbcSha : CipherSuite()
    public data object TlsDhDssWithAes128CbcSha : CipherSuite()
    public data object TlsDhRsaWithAes128CbcSha : CipherSuite()
    public data object TlsDheDssWithAes128CbcSha : CipherSuite()
    public data object TlsDheRsaWithAes128CbcSha : CipherSuite()
    public data object TlsDhAnonWithAes128CbcSha : CipherSuite()
    public data object TlsRsaWithAes256CbcSha : CipherSuite()
    public data object TlsDhDssWithAes256CbcSha : CipherSuite()
    public data object TlsDhRsaWithAes256CbcSha : CipherSuite()
    public data object TlsDheDssWithAes256CbcSha : CipherSuite()
    public data object TlsDheRsaWithAes256CbcSha : CipherSuite()
    public data object TlsDhAnonWithAes256CbcSha : CipherSuite()
    public data object TlsRsaWithNullSha256 : CipherSuite()
    public data object TlsRsaWithAes128CbcSha256 : CipherSuite()
    public data object TlsRsaWithAes256CbcSha256 : CipherSuite()
    public data object TlsDhDssWithAes128CbcSha256 : CipherSuite()
    public data object TlsDhRsaWithAes128CbcSha256 : CipherSuite()
    public data object TlsDheDssWithAes128CbcSha256 : CipherSuite()
    public data object TlsRsaWithCamellia128CbcSha : CipherSuite()
    public data object TlsDhDssWithCamellia128CbcSha : CipherSuite()
    public data object TlsDhRsaWithCamellia128CbcSha : CipherSuite()
    public data object TlsDheDssWithCamellia128CbcSha : CipherSuite()
    public data object TlsDheRsaWithCamellia128CbcSha : CipherSuite()
    public data object TlsDhAnonWithCamellia128CbcSha : CipherSuite()
    public data object TlsEcdhEcdsaWithNullShaDraft : CipherSuite()
    public data object TlsEcdhEcdsaWithRc4128ShaDraft : CipherSuite()
    public data object TlsEcdhEcdsaWithDesCbcShaDraft : CipherSuite()
    public data object TlsEcdhEcdsaWith3desEdeCbcShaDraft : CipherSuite()
    public data object TlsEcdhEcdsaWithAes128CbcShaDraft : CipherSuite()
    public data object TlsEcdhEcdsaWithAes256CbcShaDraft : CipherSuite()
    public data object TlsEcdhEcnraWithDesCbcShaDraft : CipherSuite()
    public data object TlsEcdhEcnraWith3desEdeCbcShaDraft : CipherSuite()
    public data object TlsEcmqvEcdsaNullShaDraft : CipherSuite()
    public data object TlsEcmqvEcdsaWithRc4128ShaDraft : CipherSuite()
    public data object TlsEcmqvEcdsaWithDesCbcShaDraft : CipherSuite()
    public data object TlsEcmqvEcdsaWith3desEdeCbcShaDraft : CipherSuite()
    public data object TlsEcmqvEcnraNullShaDraft : CipherSuite()
    public data object TlsEcmqvEcnraWithRc4128ShaDraft : CipherSuite()
    public data object TlsEcmqvEcnraWithDesCbcShaDraft : CipherSuite()
    public data object TlsEcmqvEcnraWith3desEdeCbcShaDraft : CipherSuite()
    public data object TlsEcdhAnonNullWithShaDraft : CipherSuite()
    public data object TlsEcdhAnonWithRc4128ShaDraft : CipherSuite()
    public data object TlsEcdhAnonWithDesCbcShaDraft : CipherSuite()
    public data object TlsEcdhAnonWith3desEdeCbcShaDraft : CipherSuite()
    public data object TlsEcdhAnonExportWithDes40CbcShaDraft : CipherSuite()
    public data object TlsEcdhAnonExportWithRc440ShaDraft : CipherSuite()
    public data object TlsRsaExport1024WithRc456Md5 : CipherSuite()
    public data object TlsRsaExport1024WithRc2Cbc56Md5 : CipherSuite()
    public data object TlsRsaExport1024WithDesCbcSha : CipherSuite()
    public data object TlsDheDssExport1024WithDesCbcSha : CipherSuite()
    public data object TlsRsaExport1024WithRc456Sha : CipherSuite()
    public data object TlsDheDssExport1024WithRc456Sha : CipherSuite()
    public data object TlsDheDssWithRc4128Sha : CipherSuite()
    public data object TlsDheRsaWithAes128CbcSha256 : CipherSuite()
    public data object TlsDhDssWithAes256CbcSha256 : CipherSuite()
    public data object TlsDhRsaWithAes256CbcSha256 : CipherSuite()
    public data object TlsDheDssWithAes256CbcSha256 : CipherSuite()
    public data object TlsDheRsaWithAes256CbcSha256 : CipherSuite()
    public data object TlsDhAnonWithAes128CbcSha256 : CipherSuite()
    public data object TlsDhAnonWithAes256CbcSha256 : CipherSuite()
    public data object TlsDheDssWith3desEdeCbcRmd : CipherSuite()
    public data object TlsDheDssWithAes128CbcRmd : CipherSuite()
    public data object TlsDheDssWithAes256CbcRmd : CipherSuite()
    public data object TlsDheRsaWith3desEdeCbcRmd : CipherSuite()
    public data object TlsDheRsaWithAes128CbcRmd : CipherSuite()
    public data object TlsDheRsaWithAes256CbcRmd : CipherSuite()
    public data object TlsRsaWith3desEdeCbcRmd : CipherSuite()
    public data object TlsRsaWithAes128CbcRmd : CipherSuite()
    public data object TlsRsaWithAes256CbcRmd : CipherSuite()
    public data object TlsGostr341094With28147CntImit : CipherSuite()
    public data object TlsGostr341001With28147CntImit : CipherSuite()
    public data object TlsGostr341094WithNullGostr3411 : CipherSuite()
    public data object TlsGostr341001WithNullGostr3411 : CipherSuite()
    public data object TlsRsaWithCamellia256CbcSha : CipherSuite()
    public data object TlsDhDssWithCamellia256CbcSha : CipherSuite()
    public data object TlsDhRsaWithCamellia256CbcSha : CipherSuite()
    public data object TlsDheDssWithCamellia256CbcSha : CipherSuite()
    public data object TlsDheRsaWithCamellia256CbcSha : CipherSuite()
    public data object TlsDhAnonWithCamellia256CbcSha : CipherSuite()
    public data object TlsPskWithRc4128Sha : CipherSuite()
    public data object TlsPskWith3desEdeCbcSha : CipherSuite()
    public data object TlsPskWithAes128CbcSha : CipherSuite()
    public data object TlsPskWithAes256CbcSha : CipherSuite()
    public data object TlsDhePskWithRc4128Sha : CipherSuite()
    public data object TlsDhePskWith3desEdeCbcSha : CipherSuite()
    public data object TlsDhePskWithAes128CbcSha : CipherSuite()
    public data object TlsDhePskWithAes256CbcSha : CipherSuite()
    public data object TlsRsaPskWithRc4128Sha : CipherSuite()
    public data object TlsRsaPskWith3desEdeCbcSha : CipherSuite()
    public data object TlsRsaPskWithAes128CbcSha : CipherSuite()
    public data object TlsRsaPskWithAes256CbcSha : CipherSuite()
    public data object TlsRsaWithSeedCbcSha : CipherSuite()
    public data object TlsDhDssWithSeedCbcSha : CipherSuite()
    public data object TlsDhRsaWithSeedCbcSha : CipherSuite()
    public data object TlsDheDssWithSeedCbcSha : CipherSuite()
    public data object TlsDheRsaWithSeedCbcSha : CipherSuite()
    public data object TlsDhAnonWithSeedCbcSha : CipherSuite()
    public data object TlsRsaWithAes128GcmSha256 : CipherSuite()
    public data object TlsRsaWithAes256GcmSha384 : CipherSuite()
    public data object TlsDheRsaWithAes128GcmSha256 : CipherSuite()
    public data object TlsDheRsaWithAes256GcmSha384 : CipherSuite()
    public data object TlsDhRsaWithAes128GcmSha256 : CipherSuite()
    public data object TlsDhRsaWithAes256GcmSha384 : CipherSuite()
    public data object TlsDheDssWithAes128GcmSha256 : CipherSuite()
    public data object TlsDheDssWithAes256GcmSha384 : CipherSuite()
    public data object TlsDhDssWithAes128GcmSha256 : CipherSuite()
    public data object TlsDhDssWithAes256GcmSha384 : CipherSuite()
    public data object TlsDhAnonWithAes128GcmSha256 : CipherSuite()
    public data object TlsDhAnonWithAes256GcmSha384 : CipherSuite()
    public data object TlsDhePskWithAes128GcmSha256 : CipherSuite()
    public data object TlsDhePskWithAes256GcmSha384 : CipherSuite()
    public data object TlsRsaPskWithAes128GcmSha256 : CipherSuite()
    public data object TlsRsaPskWithAes256GcmSha384 : CipherSuite()
    public data object TlsPskWithAes128CbcSha256 : CipherSuite()
    public data object TlsPskWithAes256CbcSha384 : CipherSuite()
    public data object TlsPskWithNullSha256 : CipherSuite()
    public data object TlsPskWithNullSha384 : CipherSuite()
    public data object TlsDhePskWithAes128CbcSha256 : CipherSuite()
    public data object TlsDhePskWithAes256CbcSha384 : CipherSuite()
    public data object TlsDhePskWithNullSha256 : CipherSuite()
    public data object TlsDhePskWithNullSha384 : CipherSuite()
    public data object TlsRsaPskWithAes128CbcSha256 : CipherSuite()
    public data object TlsRsaPskWithAes256CbcSha384 : CipherSuite()
    public data object TlsRsaPskWithNullSha256 : CipherSuite()
    public data object TlsRsaPskWithNullSha384 : CipherSuite()
    public data object TlsRsaWithCamellia128CbcSha256 : CipherSuite()
    public data object TlsDhDssWithCamellia128CbcSha256 : CipherSuite()
    public data object TlsDhRsaWithCamellia128CbcSha256 : CipherSuite()
    public data object TlsDheDssWithCamellia128CbcSha256 : CipherSuite()
    public data object TlsDheRsaWithCamellia128CbcSha256 : CipherSuite()
    public data object TlsDhAnonWithCamellia128CbcSha256 : CipherSuite()
    public data object TlsRsaWithCamellia256CbcSha256 : CipherSuite()
    public data object TlsDhDssWithCamellia256CbcSha256 : CipherSuite()
    public data object TlsDhRsaWithCamellia256CbcSha256 : CipherSuite()
    public data object TlsDheDssWithCamellia256CbcSha256 : CipherSuite()
    public data object TlsDheRsaWithCamellia256CbcSha256 : CipherSuite()
    public data object TlsDhAnonWithCamellia256CbcSha256 : CipherSuite()
    public data object TlsEcdhEcdsaWithNullSha : CipherSuite()
    public data object TlsEcdhEcdsaWithRc4128Sha : CipherSuite()
    public data object TlsEcdhEcdsaWith3desEdeCbcSha : CipherSuite()
    public data object TlsEcdhEcdsaWithAes128CbcSha : CipherSuite()
    public data object TlsEcdhEcdsaWithAes256CbcSha : CipherSuite()
    public data object TlsEcdheEcdsaWithNullSha : CipherSuite()
    public data object TlsEcdheEcdsaWithRc4128Sha : CipherSuite()
    public data object TlsEcdheEcdsaWith3desEdeCbcSha : CipherSuite()
    public data object TlsEcdhRsaWithNullSha : CipherSuite()
    public data object TlsEcdhRsaWithRc4128Sha : CipherSuite()
    public data object TlsEcdhRsaWith3desEdeCbcSha : CipherSuite()
    public data object TlsEcdhRsaWithAes128CbcSha : CipherSuite()
    public data object TlsEcdhRsaWithAes256CbcSha : CipherSuite()
    public data object TlsEcdheRsaWithNullSha : CipherSuite()
    public data object TlsEcdheRsaWithRc4128Sha : CipherSuite()
    public data object TlsEcdheRsaWith3desEdeCbcSha : CipherSuite()
    public data object TlsEcdhAnonWithNullSha : CipherSuite()
    public data object TlsEcdhAnonWithRc4128Sha : CipherSuite()
    public data object TlsEcdhAnonWith3desEdeCbcSha : CipherSuite()
    public data object TlsEcdhAnonWithAes128CbcSha : CipherSuite()
    public data object TlsEcdhAnonWithAes256CbcSha : CipherSuite()
    public data object TlsSrpShaWith3desEdeCbcSha : CipherSuite()
    public data object TlsSrpShaRsaWith3desEdeCbcSha : CipherSuite()
    public data object TlsSrpShaDssWith3desEdeCbcSha : CipherSuite()
    public data object TlsSrpShaWithAes128CbcSha : CipherSuite()
    public data object TlsSrpShaRsaWithAes128CbcSha : CipherSuite()
    public data object TlsSrpShaDssWithAes128CbcSha : CipherSuite()
    public data object TlsSrpShaWithAes256CbcSha : CipherSuite()
    public data object TlsSrpShaRsaWithAes256CbcSha : CipherSuite()
    public data object TlsSrpShaDssWithAes256CbcSha : CipherSuite()
    public data object TlsEcdhEcdsaWithAes128CbcSha256 : CipherSuite()
    public data object TlsEcdhEcdsaWithAes256CbcSha384 : CipherSuite()
    public data object TlsEcdhRsaWithAes128CbcSha256 : CipherSuite()
    public data object TlsEcdhRsaWithAes256CbcSha384 : CipherSuite()
    public data object TlsEcdhEcdsaWithAes128GcmSha256 : CipherSuite()
    public data object TlsEcdhEcdsaWithAes256GcmSha384 : CipherSuite()
    public data object TlsEcdhRsaWithAes128GcmSha256 : CipherSuite()
    public data object TlsEcdhRsaWithAes256GcmSha384 : CipherSuite()
    public data object TlsEcdhePskWithRc4128Sha : CipherSuite()
    public data object TlsEcdhePskWith3desEdeCbcSha : CipherSuite()
    public data object TlsEcdhePskWithAes128CbcSha : CipherSuite()
    public data object TlsEcdhePskWithAes256CbcSha : CipherSuite()
    public data object TlsEcdhePskWithAes128CbcSha256 : CipherSuite()
    public data object TlsEcdhePskWithAes256CbcSha384 : CipherSuite()
    public data object TlsEcdhePskWithNullSha : CipherSuite()
    public data object TlsEcdhePskWithNullSha256 : CipherSuite()
    public data object TlsEcdhePskWithNullSha384 : CipherSuite()
    public data object TlsRsaWithAria128CbcSha256 : CipherSuite()
    public data object TlsRsaWithAria256CbcSha384 : CipherSuite()
    public data object TlsDhDssWithAria128CbcSha256 : CipherSuite()
    public data object TlsDhDssWithAria256CbcSha384 : CipherSuite()
    public data object TlsDhRsaWithAria128CbcSha256 : CipherSuite()
    public data object TlsDhRsaWithAria256CbcSha384 : CipherSuite()
    public data object TlsDheDssWithAria128CbcSha256 : CipherSuite()
    public data object TlsDheDssWithAria256CbcSha384 : CipherSuite()
    public data object TlsDheRsaWithAria128CbcSha256 : CipherSuite()
    public data object TlsDheRsaWithAria256CbcSha384 : CipherSuite()
    public data object TlsDhAnonWithAria128CbcSha256 : CipherSuite()
    public data object TlsDhAnonWithAria256CbcSha384 : CipherSuite()
    public data object TlsEcdheEcdsaWithAria128CbcSha256 : CipherSuite()
    public data object TlsEcdheEcdsaWithAria256CbcSha384 : CipherSuite()
    public data object TlsEcdhEcdsaWithAria128CbcSha256 : CipherSuite()
    public data object TlsEcdhEcdsaWithAria256CbcSha384 : CipherSuite()
    public data object TlsEcdheRsaWithAria128CbcSha256 : CipherSuite()
    public data object TlsEcdheRsaWithAria256CbcSha384 : CipherSuite()
    public data object TlsEcdhRsaWithAria128CbcSha256 : CipherSuite()
    public data object TlsEcdhRsaWithAria256CbcSha384 : CipherSuite()
    public data object TlsRsaWithAria128GcmSha256 : CipherSuite()
    public data object TlsRsaWithAria256GcmSha384 : CipherSuite()
    public data object TlsDheRsaWithAria128GcmSha256 : CipherSuite()
    public data object TlsDheRsaWithAria256GcmSha384 : CipherSuite()
    public data object TlsDhRsaWithAria128GcmSha256 : CipherSuite()
    public data object TlsDhRsaWithAria256GcmSha384 : CipherSuite()
    public data object TlsDheDssWithAria128GcmSha256 : CipherSuite()
    public data object TlsDheDssWithAria256GcmSha384 : CipherSuite()
    public data object TlsDhDssWithAria128GcmSha256 : CipherSuite()
    public data object TlsDhDssWithAria256GcmSha384 : CipherSuite()
    public data object TlsDhAnonWithAria128GcmSha256 : CipherSuite()
    public data object TlsDhAnonWithAria256GcmSha384 : CipherSuite()
    public data object TlsEcdheEcdsaWithAria128GcmSha256 : CipherSuite()
    public data object TlsEcdheEcdsaWithAria256GcmSha384 : CipherSuite()
    public data object TlsEcdhEcdsaWithAria128GcmSha256 : CipherSuite()
    public data object TlsEcdhEcdsaWithAria256GcmSha384 : CipherSuite()
    public data object TlsEcdheRsaWithAria128GcmSha256 : CipherSuite()
    public data object TlsEcdheRsaWithAria256GcmSha384 : CipherSuite()
    public data object TlsEcdhRsaWithAria128GcmSha256 : CipherSuite()
    public data object TlsEcdhRsaWithAria256GcmSha384 : CipherSuite()
    public data object TlsPskWithAria128CbcSha256 : CipherSuite()
    public data object TlsPskWithAria256CbcSha384 : CipherSuite()
    public data object TlsDhePskWithAria128CbcSha256 : CipherSuite()
    public data object TlsDhePskWithAria256CbcSha384 : CipherSuite()
    public data object TlsRsaPskWithAria128CbcSha256 : CipherSuite()
    public data object TlsRsaPskWithAria256CbcSha384 : CipherSuite()
    public data object TlsPskWithAria128GcmSha256 : CipherSuite()
    public data object TlsPskWithAria256GcmSha384 : CipherSuite()
    public data object TlsDhePskWithAria128GcmSha256 : CipherSuite()
    public data object TlsDhePskWithAria256GcmSha384 : CipherSuite()
    public data object TlsRsaPskWithAria128GcmSha256 : CipherSuite()
    public data object TlsRsaPskWithAria256GcmSha384 : CipherSuite()
    public data object TlsEcdhePskWithAria128CbcSha256 : CipherSuite()
    public data object TlsEcdhePskWithAria256CbcSha384 : CipherSuite()
    public data object TlsEcdheEcdsaWithCamellia128CbcSha256 : CipherSuite()
    public data object TlsEcdheEcdsaWithCamellia256CbcSha384 : CipherSuite()
    public data object TlsEcdhEcdsaWithCamellia128CbcSha256 : CipherSuite()
    public data object TlsEcdhEcdsaWithCamellia256CbcSha384 : CipherSuite()
    public data object TlsEcdheRsaWithCamellia128CbcSha256 : CipherSuite()
    public data object TlsEcdheRsaWithCamellia256CbcSha384 : CipherSuite()
    public data object TlsEcdhRsaWithCamellia128CbcSha256 : CipherSuite()
    public data object TlsEcdhRsaWithCamellia256CbcSha384 : CipherSuite()
    public data object TlsRsaWithCamellia128GcmSha256 : CipherSuite()
    public data object TlsRsaWithCamellia256GcmSha384 : CipherSuite()
    public data object TlsDheRsaWithCamellia128GcmSha256 : CipherSuite()
    public data object TlsDheRsaWithCamellia256GcmSha384 : CipherSuite()
    public data object TlsDhRsaWithCamellia128GcmSha256 : CipherSuite()
    public data object TlsDhRsaWithCamellia256GcmSha384 : CipherSuite()
    public data object TlsDheDssWithCamellia128GcmSha256 : CipherSuite()
    public data object TlsDheDssWithCamellia256GcmSha384 : CipherSuite()
    public data object TlsDhDssWithCamellia128GcmSha256 : CipherSuite()
    public data object TlsDhDssWithCamellia256GcmSha384 : CipherSuite()
    public data object TlsDhAnonWithCamellia128GcmSha256 : CipherSuite()
    public data object TlsDhAnonWithCamellia256GcmSha384 : CipherSuite()
    public data object TlsEcdheEcdsaWithCamellia128GcmSha256 : CipherSuite()
    public data object TlsEcdheEcdsaWithCamellia256GcmSha384 : CipherSuite()
    public data object TlsEcdhEcdsaWithCamellia128GcmSha256 : CipherSuite()
    public data object TlsEcdhEcdsaWithCamellia256GcmSha384 : CipherSuite()
    public data object TlsEcdheRsaWithCamellia128GcmSha256 : CipherSuite()
    public data object TlsEcdheRsaWithCamellia256GcmSha384 : CipherSuite()
    public data object TlsEcdhRsaWithCamellia128GcmSha256 : CipherSuite()
    public data object TlsEcdhRsaWithCamellia256GcmSha384 : CipherSuite()
    public data object TlsPskWithCamellia128GcmSha256 : CipherSuite()
    public data object TlsPskWithCamellia256GcmSha384 : CipherSuite()
    public data object TlsDhePskWithCamellia128GcmSha256 : CipherSuite()
    public data object TlsDhePskWithCamellia256GcmSha384 : CipherSuite()
    public data object TlsRsaPskWithCamellia128GcmSha256 : CipherSuite()
    public data object TlsRsaPskWithCamellia256GcmSha384 : CipherSuite()
    public data object TlsPskWithCamellia128CbcSha256 : CipherSuite()
    public data object TlsPskWithCamellia256CbcSha384 : CipherSuite()
    public data object TlsDhePskWithCamellia128CbcSha256 : CipherSuite()
    public data object TlsDhePskWithCamellia256CbcSha384 : CipherSuite()
    public data object TlsRsaPskWithCamellia128CbcSha256 : CipherSuite()
    public data object TlsRsaPskWithCamellia256CbcSha384 : CipherSuite()
    public data object TlsEcdhePskWithCamellia128CbcSha256 : CipherSuite()
    public data object TlsEcdhePskWithCamellia256CbcSha384 : CipherSuite()
    public data object TlsRsaWithAes128Ccm : CipherSuite()
    public data object TlsRsaWithAes256Ccm : CipherSuite()
    public data object TlsDheRsaWithAes128Ccm : CipherSuite()
    public data object TlsDheRsaWithAes256Ccm : CipherSuite()
    public data object TlsRsaWithAes128Ccm8 : CipherSuite()
    public data object TlsRsaWithAes256Ccm8 : CipherSuite()
    public data object TlsDheRsaWithAes128Ccm8 : CipherSuite()
    public data object TlsDheRsaWithAes256Ccm8 : CipherSuite()
    public data object TlsPskWithAes128Ccm : CipherSuite()
    public data object TlsPskWithAes256Ccm : CipherSuite()
    public data object TlsDhePskWithAes128Ccm : CipherSuite()
    public data object TlsDhePskWithAes256Ccm : CipherSuite()
    public data object TlsPskWithAes128Ccm8 : CipherSuite()
    public data object TlsPskWithAes256Ccm8 : CipherSuite()
    public data object TlsPskDheWithAes128Ccm8 : CipherSuite()
    public data object TlsPskDheWithAes256Ccm8 : CipherSuite()
    public data object TlsEcdheEcdsaWithAes128Ccm : CipherSuite()
    public data object TlsEcdheEcdsaWithAes256Ccm : CipherSuite()
    public data object TlsEcdheEcdsaWithAes128Ccm8 : CipherSuite()
    public data object TlsEcdheEcdsaWithAes256Ccm8 : CipherSuite()
    public data object TlsDheRsaWithChacha20Poly1305Sha256 : CipherSuite()
    public data object TlsPskWithChacha20Poly1305Sha256 : CipherSuite()
    public data object TlsEcdhePskWithChacha20Poly1305Sha256 : CipherSuite()
    public data object TlsDhePskWithChacha20Poly1305Sha256 : CipherSuite()
    public data object TlsRsaPskWithChacha20Poly1305Sha256 : CipherSuite()
    public data object SslRsaFipsWithDesCbcSha : CipherSuite()
    public data object SslRsaFipsWith3desEdeCbcSha : CipherSuite()
    public data class Unknown(
        public val value: UShort,
    ) : CipherSuite()

    public fun eq(other: CipherSuite): Boolean = this == other

    public fun clone(): CipherSuite = this

    public fun toArray(): UByteArray = fromUShort(this).toBeBytes()

    public fun asStr(): String? =
        when (this) {
            CipherSuite.TlsNullWithNullNull -> "TLS_NULL_WITH_NULL_NULL"
            CipherSuite.TlsPskWithAes128GcmSha256 -> "TLS_PSK_WITH_AES_128_GCM_SHA256"
            CipherSuite.TlsPskWithAes256GcmSha384 -> "TLS_PSK_WITH_AES_256_GCM_SHA384"
            CipherSuite.TlsEmptyRenegotiationInfoScsv -> "TLS_EMPTY_RENEGOTIATION_INFO_SCSV"
            CipherSuite.Tls13Aes128GcmSha256 -> "TLS13_AES_128_GCM_SHA256"
            CipherSuite.Tls13Aes256GcmSha384 -> "TLS13_AES_256_GCM_SHA384"
            CipherSuite.Tls13Chacha20Poly1305Sha256 -> "TLS13_CHACHA20_POLY1305_SHA256"
            CipherSuite.Tls13Aes128CcmSha256 -> "TLS13_AES_128_CCM_SHA256"
            CipherSuite.Tls13Aes128Ccm8Sha256 -> "TLS13_AES_128_CCM_8_SHA256"
            CipherSuite.TlsEcdheEcdsaWithAes128CbcSha -> "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"
            CipherSuite.TlsEcdheEcdsaWithAes256CbcSha -> "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA"
            CipherSuite.TlsEcdheRsaWithAes128CbcSha -> "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"
            CipherSuite.TlsEcdheRsaWithAes256CbcSha -> "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"
            CipherSuite.TlsEcdheEcdsaWithAes128CbcSha256 -> "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"
            CipherSuite.TlsEcdheEcdsaWithAes256CbcSha384 -> "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384"
            CipherSuite.TlsEcdheRsaWithAes128CbcSha256 -> "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"
            CipherSuite.TlsEcdheRsaWithAes256CbcSha384 -> "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384"
            CipherSuite.TlsEcdheEcdsaWithAes128GcmSha256 -> "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
            CipherSuite.TlsEcdheEcdsaWithAes256GcmSha384 -> "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
            CipherSuite.TlsEcdheRsaWithAes128GcmSha256 -> "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
            CipherSuite.TlsEcdheRsaWithAes256GcmSha384 -> "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
            CipherSuite.TlsEcdheRsaWithChacha20Poly1305Sha256 -> "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
            CipherSuite.TlsEcdheEcdsaWithChacha20Poly1305Sha256 -> "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
            CipherSuite.TlsRsaWithNullMd5 -> "TLS_RSA_WITH_NULL_MD5"
            CipherSuite.TlsRsaWithNullSha -> "TLS_RSA_WITH_NULL_SHA"
            CipherSuite.TlsRsaExportWithRc440Md5 -> "TLS_RSA_EXPORT_WITH_RC4_40_MD5"
            CipherSuite.TlsRsaWithRc4128Md5 -> "TLS_RSA_WITH_RC4_128_MD5"
            CipherSuite.TlsRsaWithRc4128Sha -> "TLS_RSA_WITH_RC4_128_SHA"
            CipherSuite.TlsRsaExportWithRc2Cbc40Md5 -> "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5"
            CipherSuite.TlsRsaWithIdeaCbcSha -> "TLS_RSA_WITH_IDEA_CBC_SHA"
            CipherSuite.TlsRsaExportWithDes40CbcSha -> "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA"
            CipherSuite.TlsRsaWithDesCbcSha -> "TLS_RSA_WITH_DES_CBC_SHA"
            CipherSuite.TlsRsaWith3desEdeCbcSha -> "TLS_RSA_WITH_3DES_EDE_CBC_SHA"
            CipherSuite.TlsDhDssExportWithDes40CbcSha -> "TLS_DH_DSS_EXPORT_WITH_DES40_CBC_SHA"
            CipherSuite.TlsDhDssWithDesCbcSha -> "TLS_DH_DSS_WITH_DES_CBC_SHA"
            CipherSuite.TlsDhDssWith3desEdeCbcSha -> "TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA"
            CipherSuite.TlsDhRsaExportWithDes40CbcSha -> "TLS_DH_RSA_EXPORT_WITH_DES40_CBC_SHA"
            CipherSuite.TlsDhRsaWithDesCbcSha -> "TLS_DH_RSA_WITH_DES_CBC_SHA"
            CipherSuite.TlsDhRsaWith3desEdeCbcSha -> "TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA"
            CipherSuite.TlsDheDssExportWithDes40CbcSha -> "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA"
            CipherSuite.TlsDheDssWithDesCbcSha -> "TLS_DHE_DSS_WITH_DES_CBC_SHA"
            CipherSuite.TlsDheDssWith3desEdeCbcSha -> "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA"
            CipherSuite.TlsDheRsaExportWithDes40CbcSha -> "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA"
            CipherSuite.TlsDheRsaWithDesCbcSha -> "TLS_DHE_RSA_WITH_DES_CBC_SHA"
            CipherSuite.TlsDheRsaWith3desEdeCbcSha -> "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA"
            CipherSuite.TlsDhAnonExportWithRc440Md5 -> "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5"
            CipherSuite.TlsDhAnonWithRc4128Md5 -> "TLS_DH_anon_WITH_RC4_128_MD5"
            CipherSuite.TlsDhAnonExportWithDes40CbcSha -> "TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA"
            CipherSuite.TlsDhAnonWithDesCbcSha -> "TLS_DH_anon_WITH_DES_CBC_SHA"
            CipherSuite.TlsDhAnonWith3desEdeCbcSha -> "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA"
            CipherSuite.SslFortezzaKeaWithNullSha -> "SSL_FORTEZZA_KEA_WITH_NULL_SHA"
            CipherSuite.SslFortezzaKeaWithFortezzaCbcSha -> "SSL_FORTEZZA_KEA_WITH_FORTEZZA_CBC_SHA"
            CipherSuite.TlsKrb5WithDesCbcShaOrSslFortezzaKeaWithRc4128Sha -> "TLS_KRB5_WITH_DES_CBC_SHA_or_SSL_FORTEZZA_KEA_WITH_RC4_128_SHA"
            CipherSuite.TlsKrb5With3desEdeCbcSha -> "TLS_KRB5_WITH_3DES_EDE_CBC_SHA"
            CipherSuite.TlsKrb5WithRc4128Sha -> "TLS_KRB5_WITH_RC4_128_SHA"
            CipherSuite.TlsKrb5WithIdeaCbcSha -> "TLS_KRB5_WITH_IDEA_CBC_SHA"
            CipherSuite.TlsKrb5WithDesCbcMd5 -> "TLS_KRB5_WITH_DES_CBC_MD5"
            CipherSuite.TlsKrb5With3desEdeCbcMd5 -> "TLS_KRB5_WITH_3DES_EDE_CBC_MD5"
            CipherSuite.TlsKrb5WithRc4128Md5 -> "TLS_KRB5_WITH_RC4_128_MD5"
            CipherSuite.TlsKrb5WithIdeaCbcMd5 -> "TLS_KRB5_WITH_IDEA_CBC_MD5"
            CipherSuite.TlsKrb5ExportWithDesCbc40Sha -> "TLS_KRB5_EXPORT_WITH_DES_CBC_40_SHA"
            CipherSuite.TlsKrb5ExportWithRc2Cbc40Sha -> "TLS_KRB5_EXPORT_WITH_RC2_CBC_40_SHA"
            CipherSuite.TlsKrb5ExportWithRc440Sha -> "TLS_KRB5_EXPORT_WITH_RC4_40_SHA"
            CipherSuite.TlsKrb5ExportWithDesCbc40Md5 -> "TLS_KRB5_EXPORT_WITH_DES_CBC_40_MD5"
            CipherSuite.TlsKrb5ExportWithRc2Cbc40Md5 -> "TLS_KRB5_EXPORT_WITH_RC2_CBC_40_MD5"
            CipherSuite.TlsKrb5ExportWithRc440Md5 -> "TLS_KRB5_EXPORT_WITH_RC4_40_MD5"
            CipherSuite.TlsPskWithNullSha -> "TLS_PSK_WITH_NULL_SHA"
            CipherSuite.TlsDhePskWithNullSha -> "TLS_DHE_PSK_WITH_NULL_SHA"
            CipherSuite.TlsRsaPskWithNullSha -> "TLS_RSA_PSK_WITH_NULL_SHA"
            CipherSuite.TlsRsaWithAes128CbcSha -> "TLS_RSA_WITH_AES_128_CBC_SHA"
            CipherSuite.TlsDhDssWithAes128CbcSha -> "TLS_DH_DSS_WITH_AES_128_CBC_SHA"
            CipherSuite.TlsDhRsaWithAes128CbcSha -> "TLS_DH_RSA_WITH_AES_128_CBC_SHA"
            CipherSuite.TlsDheDssWithAes128CbcSha -> "TLS_DHE_DSS_WITH_AES_128_CBC_SHA"
            CipherSuite.TlsDheRsaWithAes128CbcSha -> "TLS_DHE_RSA_WITH_AES_128_CBC_SHA"
            CipherSuite.TlsDhAnonWithAes128CbcSha -> "TLS_DH_anon_WITH_AES_128_CBC_SHA"
            CipherSuite.TlsRsaWithAes256CbcSha -> "TLS_RSA_WITH_AES_256_CBC_SHA"
            CipherSuite.TlsDhDssWithAes256CbcSha -> "TLS_DH_DSS_WITH_AES_256_CBC_SHA"
            CipherSuite.TlsDhRsaWithAes256CbcSha -> "TLS_DH_RSA_WITH_AES_256_CBC_SHA"
            CipherSuite.TlsDheDssWithAes256CbcSha -> "TLS_DHE_DSS_WITH_AES_256_CBC_SHA"
            CipherSuite.TlsDheRsaWithAes256CbcSha -> "TLS_DHE_RSA_WITH_AES_256_CBC_SHA"
            CipherSuite.TlsDhAnonWithAes256CbcSha -> "TLS_DH_anon_WITH_AES_256_CBC_SHA"
            CipherSuite.TlsRsaWithNullSha256 -> "TLS_RSA_WITH_NULL_SHA256"
            CipherSuite.TlsRsaWithAes128CbcSha256 -> "TLS_RSA_WITH_AES_128_CBC_SHA256"
            CipherSuite.TlsRsaWithAes256CbcSha256 -> "TLS_RSA_WITH_AES_256_CBC_SHA256"
            CipherSuite.TlsDhDssWithAes128CbcSha256 -> "TLS_DH_DSS_WITH_AES_128_CBC_SHA256"
            CipherSuite.TlsDhRsaWithAes128CbcSha256 -> "TLS_DH_RSA_WITH_AES_128_CBC_SHA256"
            CipherSuite.TlsDheDssWithAes128CbcSha256 -> "TLS_DHE_DSS_WITH_AES_128_CBC_SHA256"
            CipherSuite.TlsRsaWithCamellia128CbcSha -> "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA"
            CipherSuite.TlsDhDssWithCamellia128CbcSha -> "TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA"
            CipherSuite.TlsDhRsaWithCamellia128CbcSha -> "TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA"
            CipherSuite.TlsDheDssWithCamellia128CbcSha -> "TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA"
            CipherSuite.TlsDheRsaWithCamellia128CbcSha -> "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA"
            CipherSuite.TlsDhAnonWithCamellia128CbcSha -> "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA"
            CipherSuite.TlsEcdhEcdsaWithNullShaDraft -> "TLS_ECDH_ECDSA_WITH_NULL_SHA_draft"
            CipherSuite.TlsEcdhEcdsaWithRc4128ShaDraft -> "TLS_ECDH_ECDSA_WITH_RC4_128_SHA_draft"
            CipherSuite.TlsEcdhEcdsaWithDesCbcShaDraft -> "TLS_ECDH_ECDSA_WITH_DES_CBC_SHA_draft"
            CipherSuite.TlsEcdhEcdsaWith3desEdeCbcShaDraft -> "TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA_draft"
            CipherSuite.TlsEcdhEcdsaWithAes128CbcShaDraft -> "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA_draft"
            CipherSuite.TlsEcdhEcdsaWithAes256CbcShaDraft -> "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA_draft"
            CipherSuite.TlsEcdhEcnraWithDesCbcShaDraft -> "TLS_ECDH_ECNRA_WITH_DES_CBC_SHA_draft"
            CipherSuite.TlsEcdhEcnraWith3desEdeCbcShaDraft -> "TLS_ECDH_ECNRA_WITH_3DES_EDE_CBC_SHA_draft"
            CipherSuite.TlsEcmqvEcdsaNullShaDraft -> "TLS_ECMQV_ECDSA_NULL_SHA_draft"
            CipherSuite.TlsEcmqvEcdsaWithRc4128ShaDraft -> "TLS_ECMQV_ECDSA_WITH_RC4_128_SHA_draft"
            CipherSuite.TlsEcmqvEcdsaWithDesCbcShaDraft -> "TLS_ECMQV_ECDSA_WITH_DES_CBC_SHA_draft"
            CipherSuite.TlsEcmqvEcdsaWith3desEdeCbcShaDraft -> "TLS_ECMQV_ECDSA_WITH_3DES_EDE_CBC_SHA_draft"
            CipherSuite.TlsEcmqvEcnraNullShaDraft -> "TLS_ECMQV_ECNRA_NULL_SHA_draft"
            CipherSuite.TlsEcmqvEcnraWithRc4128ShaDraft -> "TLS_ECMQV_ECNRA_WITH_RC4_128_SHA_draft"
            CipherSuite.TlsEcmqvEcnraWithDesCbcShaDraft -> "TLS_ECMQV_ECNRA_WITH_DES_CBC_SHA_draft"
            CipherSuite.TlsEcmqvEcnraWith3desEdeCbcShaDraft -> "TLS_ECMQV_ECNRA_WITH_3DES_EDE_CBC_SHA_draft"
            CipherSuite.TlsEcdhAnonNullWithShaDraft -> "TLS_ECDH_anon_NULL_WITH_SHA_draft"
            CipherSuite.TlsEcdhAnonWithRc4128ShaDraft -> "TLS_ECDH_anon_WITH_RC4_128_SHA_draft"
            CipherSuite.TlsEcdhAnonWithDesCbcShaDraft -> "TLS_ECDH_anon_WITH_DES_CBC_SHA_draft"
            CipherSuite.TlsEcdhAnonWith3desEdeCbcShaDraft -> "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA_draft"
            CipherSuite.TlsEcdhAnonExportWithDes40CbcShaDraft -> "TLS_ECDH_anon_EXPORT_WITH_DES40_CBC_SHA_draft"
            CipherSuite.TlsEcdhAnonExportWithRc440ShaDraft -> "TLS_ECDH_anon_EXPORT_WITH_RC4_40_SHA_draft"
            CipherSuite.TlsRsaExport1024WithRc456Md5 -> "TLS_RSA_EXPORT1024_WITH_RC4_56_MD5"
            CipherSuite.TlsRsaExport1024WithRc2Cbc56Md5 -> "TLS_RSA_EXPORT1024_WITH_RC2_CBC_56_MD5"
            CipherSuite.TlsRsaExport1024WithDesCbcSha -> "TLS_RSA_EXPORT1024_WITH_DES_CBC_SHA"
            CipherSuite.TlsDheDssExport1024WithDesCbcSha -> "TLS_DHE_DSS_EXPORT1024_WITH_DES_CBC_SHA"
            CipherSuite.TlsRsaExport1024WithRc456Sha -> "TLS_RSA_EXPORT1024_WITH_RC4_56_SHA"
            CipherSuite.TlsDheDssExport1024WithRc456Sha -> "TLS_DHE_DSS_EXPORT1024_WITH_RC4_56_SHA"
            CipherSuite.TlsDheDssWithRc4128Sha -> "TLS_DHE_DSS_WITH_RC4_128_SHA"
            CipherSuite.TlsDheRsaWithAes128CbcSha256 -> "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256"
            CipherSuite.TlsDhDssWithAes256CbcSha256 -> "TLS_DH_DSS_WITH_AES_256_CBC_SHA256"
            CipherSuite.TlsDhRsaWithAes256CbcSha256 -> "TLS_DH_RSA_WITH_AES_256_CBC_SHA256"
            CipherSuite.TlsDheDssWithAes256CbcSha256 -> "TLS_DHE_DSS_WITH_AES_256_CBC_SHA256"
            CipherSuite.TlsDheRsaWithAes256CbcSha256 -> "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256"
            CipherSuite.TlsDhAnonWithAes128CbcSha256 -> "TLS_DH_anon_WITH_AES_128_CBC_SHA256"
            CipherSuite.TlsDhAnonWithAes256CbcSha256 -> "TLS_DH_anon_WITH_AES_256_CBC_SHA256"
            CipherSuite.TlsDheDssWith3desEdeCbcRmd -> "TLS_DHE_DSS_WITH_3DES_EDE_CBC_RMD"
            CipherSuite.TlsDheDssWithAes128CbcRmd -> "TLS_DHE_DSS_WITH_AES_128_CBC_RMD"
            CipherSuite.TlsDheDssWithAes256CbcRmd -> "TLS_DHE_DSS_WITH_AES_256_CBC_RMD"
            CipherSuite.TlsDheRsaWith3desEdeCbcRmd -> "TLS_DHE_RSA_WITH_3DES_EDE_CBC_RMD"
            CipherSuite.TlsDheRsaWithAes128CbcRmd -> "TLS_DHE_RSA_WITH_AES_128_CBC_RMD"
            CipherSuite.TlsDheRsaWithAes256CbcRmd -> "TLS_DHE_RSA_WITH_AES_256_CBC_RMD"
            CipherSuite.TlsRsaWith3desEdeCbcRmd -> "TLS_RSA_WITH_3DES_EDE_CBC_RMD"
            CipherSuite.TlsRsaWithAes128CbcRmd -> "TLS_RSA_WITH_AES_128_CBC_RMD"
            CipherSuite.TlsRsaWithAes256CbcRmd -> "TLS_RSA_WITH_AES_256_CBC_RMD"
            CipherSuite.TlsGostr341094With28147CntImit -> "TLS_GOSTR341094_WITH_28147_CNT_IMIT"
            CipherSuite.TlsGostr341001With28147CntImit -> "TLS_GOSTR341001_WITH_28147_CNT_IMIT"
            CipherSuite.TlsGostr341094WithNullGostr3411 -> "TLS_GOSTR341094_WITH_NULL_GOSTR3411"
            CipherSuite.TlsGostr341001WithNullGostr3411 -> "TLS_GOSTR341001_WITH_NULL_GOSTR3411"
            CipherSuite.TlsRsaWithCamellia256CbcSha -> "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA"
            CipherSuite.TlsDhDssWithCamellia256CbcSha -> "TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA"
            CipherSuite.TlsDhRsaWithCamellia256CbcSha -> "TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA"
            CipherSuite.TlsDheDssWithCamellia256CbcSha -> "TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA"
            CipherSuite.TlsDheRsaWithCamellia256CbcSha -> "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA"
            CipherSuite.TlsDhAnonWithCamellia256CbcSha -> "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA"
            CipherSuite.TlsPskWithRc4128Sha -> "TLS_PSK_WITH_RC4_128_SHA"
            CipherSuite.TlsPskWith3desEdeCbcSha -> "TLS_PSK_WITH_3DES_EDE_CBC_SHA"
            CipherSuite.TlsPskWithAes128CbcSha -> "TLS_PSK_WITH_AES_128_CBC_SHA"
            CipherSuite.TlsPskWithAes256CbcSha -> "TLS_PSK_WITH_AES_256_CBC_SHA"
            CipherSuite.TlsDhePskWithRc4128Sha -> "TLS_DHE_PSK_WITH_RC4_128_SHA"
            CipherSuite.TlsDhePskWith3desEdeCbcSha -> "TLS_DHE_PSK_WITH_3DES_EDE_CBC_SHA"
            CipherSuite.TlsDhePskWithAes128CbcSha -> "TLS_DHE_PSK_WITH_AES_128_CBC_SHA"
            CipherSuite.TlsDhePskWithAes256CbcSha -> "TLS_DHE_PSK_WITH_AES_256_CBC_SHA"
            CipherSuite.TlsRsaPskWithRc4128Sha -> "TLS_RSA_PSK_WITH_RC4_128_SHA"
            CipherSuite.TlsRsaPskWith3desEdeCbcSha -> "TLS_RSA_PSK_WITH_3DES_EDE_CBC_SHA"
            CipherSuite.TlsRsaPskWithAes128CbcSha -> "TLS_RSA_PSK_WITH_AES_128_CBC_SHA"
            CipherSuite.TlsRsaPskWithAes256CbcSha -> "TLS_RSA_PSK_WITH_AES_256_CBC_SHA"
            CipherSuite.TlsRsaWithSeedCbcSha -> "TLS_RSA_WITH_SEED_CBC_SHA"
            CipherSuite.TlsDhDssWithSeedCbcSha -> "TLS_DH_DSS_WITH_SEED_CBC_SHA"
            CipherSuite.TlsDhRsaWithSeedCbcSha -> "TLS_DH_RSA_WITH_SEED_CBC_SHA"
            CipherSuite.TlsDheDssWithSeedCbcSha -> "TLS_DHE_DSS_WITH_SEED_CBC_SHA"
            CipherSuite.TlsDheRsaWithSeedCbcSha -> "TLS_DHE_RSA_WITH_SEED_CBC_SHA"
            CipherSuite.TlsDhAnonWithSeedCbcSha -> "TLS_DH_anon_WITH_SEED_CBC_SHA"
            CipherSuite.TlsRsaWithAes128GcmSha256 -> "TLS_RSA_WITH_AES_128_GCM_SHA256"
            CipherSuite.TlsRsaWithAes256GcmSha384 -> "TLS_RSA_WITH_AES_256_GCM_SHA384"
            CipherSuite.TlsDheRsaWithAes128GcmSha256 -> "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"
            CipherSuite.TlsDheRsaWithAes256GcmSha384 -> "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"
            CipherSuite.TlsDhRsaWithAes128GcmSha256 -> "TLS_DH_RSA_WITH_AES_128_GCM_SHA256"
            CipherSuite.TlsDhRsaWithAes256GcmSha384 -> "TLS_DH_RSA_WITH_AES_256_GCM_SHA384"
            CipherSuite.TlsDheDssWithAes128GcmSha256 -> "TLS_DHE_DSS_WITH_AES_128_GCM_SHA256"
            CipherSuite.TlsDheDssWithAes256GcmSha384 -> "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384"
            CipherSuite.TlsDhDssWithAes128GcmSha256 -> "TLS_DH_DSS_WITH_AES_128_GCM_SHA256"
            CipherSuite.TlsDhDssWithAes256GcmSha384 -> "TLS_DH_DSS_WITH_AES_256_GCM_SHA384"
            CipherSuite.TlsDhAnonWithAes128GcmSha256 -> "TLS_DH_anon_WITH_AES_128_GCM_SHA256"
            CipherSuite.TlsDhAnonWithAes256GcmSha384 -> "TLS_DH_anon_WITH_AES_256_GCM_SHA384"
            CipherSuite.TlsDhePskWithAes128GcmSha256 -> "TLS_DHE_PSK_WITH_AES_128_GCM_SHA256"
            CipherSuite.TlsDhePskWithAes256GcmSha384 -> "TLS_DHE_PSK_WITH_AES_256_GCM_SHA384"
            CipherSuite.TlsRsaPskWithAes128GcmSha256 -> "TLS_RSA_PSK_WITH_AES_128_GCM_SHA256"
            CipherSuite.TlsRsaPskWithAes256GcmSha384 -> "TLS_RSA_PSK_WITH_AES_256_GCM_SHA384"
            CipherSuite.TlsPskWithAes128CbcSha256 -> "TLS_PSK_WITH_AES_128_CBC_SHA256"
            CipherSuite.TlsPskWithAes256CbcSha384 -> "TLS_PSK_WITH_AES_256_CBC_SHA384"
            CipherSuite.TlsPskWithNullSha256 -> "TLS_PSK_WITH_NULL_SHA256"
            CipherSuite.TlsPskWithNullSha384 -> "TLS_PSK_WITH_NULL_SHA384"
            CipherSuite.TlsDhePskWithAes128CbcSha256 -> "TLS_DHE_PSK_WITH_AES_128_CBC_SHA256"
            CipherSuite.TlsDhePskWithAes256CbcSha384 -> "TLS_DHE_PSK_WITH_AES_256_CBC_SHA384"
            CipherSuite.TlsDhePskWithNullSha256 -> "TLS_DHE_PSK_WITH_NULL_SHA256"
            CipherSuite.TlsDhePskWithNullSha384 -> "TLS_DHE_PSK_WITH_NULL_SHA384"
            CipherSuite.TlsRsaPskWithAes128CbcSha256 -> "TLS_RSA_PSK_WITH_AES_128_CBC_SHA256"
            CipherSuite.TlsRsaPskWithAes256CbcSha384 -> "TLS_RSA_PSK_WITH_AES_256_CBC_SHA384"
            CipherSuite.TlsRsaPskWithNullSha256 -> "TLS_RSA_PSK_WITH_NULL_SHA256"
            CipherSuite.TlsRsaPskWithNullSha384 -> "TLS_RSA_PSK_WITH_NULL_SHA384"
            CipherSuite.TlsRsaWithCamellia128CbcSha256 -> "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256"
            CipherSuite.TlsDhDssWithCamellia128CbcSha256 -> "TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA256"
            CipherSuite.TlsDhRsaWithCamellia128CbcSha256 -> "TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA256"
            CipherSuite.TlsDheDssWithCamellia128CbcSha256 -> "TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256"
            CipherSuite.TlsDheRsaWithCamellia128CbcSha256 -> "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256"
            CipherSuite.TlsDhAnonWithCamellia128CbcSha256 -> "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA256"
            CipherSuite.TlsRsaWithCamellia256CbcSha256 -> "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256"
            CipherSuite.TlsDhDssWithCamellia256CbcSha256 -> "TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA256"
            CipherSuite.TlsDhRsaWithCamellia256CbcSha256 -> "TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA256"
            CipherSuite.TlsDheDssWithCamellia256CbcSha256 -> "TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256"
            CipherSuite.TlsDheRsaWithCamellia256CbcSha256 -> "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256"
            CipherSuite.TlsDhAnonWithCamellia256CbcSha256 -> "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA256"
            CipherSuite.TlsEcdhEcdsaWithNullSha -> "TLS_ECDH_ECDSA_WITH_NULL_SHA"
            CipherSuite.TlsEcdhEcdsaWithRc4128Sha -> "TLS_ECDH_ECDSA_WITH_RC4_128_SHA"
            CipherSuite.TlsEcdhEcdsaWith3desEdeCbcSha -> "TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA"
            CipherSuite.TlsEcdhEcdsaWithAes128CbcSha -> "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA"
            CipherSuite.TlsEcdhEcdsaWithAes256CbcSha -> "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA"
            CipherSuite.TlsEcdheEcdsaWithNullSha -> "TLS_ECDHE_ECDSA_WITH_NULL_SHA"
            CipherSuite.TlsEcdheEcdsaWithRc4128Sha -> "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA"
            CipherSuite.TlsEcdheEcdsaWith3desEdeCbcSha -> "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA"
            CipherSuite.TlsEcdhRsaWithNullSha -> "TLS_ECDH_RSA_WITH_NULL_SHA"
            CipherSuite.TlsEcdhRsaWithRc4128Sha -> "TLS_ECDH_RSA_WITH_RC4_128_SHA"
            CipherSuite.TlsEcdhRsaWith3desEdeCbcSha -> "TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA"
            CipherSuite.TlsEcdhRsaWithAes128CbcSha -> "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA"
            CipherSuite.TlsEcdhRsaWithAes256CbcSha -> "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA"
            CipherSuite.TlsEcdheRsaWithNullSha -> "TLS_ECDHE_RSA_WITH_NULL_SHA"
            CipherSuite.TlsEcdheRsaWithRc4128Sha -> "TLS_ECDHE_RSA_WITH_RC4_128_SHA"
            CipherSuite.TlsEcdheRsaWith3desEdeCbcSha -> "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"
            CipherSuite.TlsEcdhAnonWithNullSha -> "TLS_ECDH_anon_WITH_NULL_SHA"
            CipherSuite.TlsEcdhAnonWithRc4128Sha -> "TLS_ECDH_anon_WITH_RC4_128_SHA"
            CipherSuite.TlsEcdhAnonWith3desEdeCbcSha -> "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA"
            CipherSuite.TlsEcdhAnonWithAes128CbcSha -> "TLS_ECDH_anon_WITH_AES_128_CBC_SHA"
            CipherSuite.TlsEcdhAnonWithAes256CbcSha -> "TLS_ECDH_anon_WITH_AES_256_CBC_SHA"
            CipherSuite.TlsSrpShaWith3desEdeCbcSha -> "TLS_SRP_SHA_WITH_3DES_EDE_CBC_SHA"
            CipherSuite.TlsSrpShaRsaWith3desEdeCbcSha -> "TLS_SRP_SHA_RSA_WITH_3DES_EDE_CBC_SHA"
            CipherSuite.TlsSrpShaDssWith3desEdeCbcSha -> "TLS_SRP_SHA_DSS_WITH_3DES_EDE_CBC_SHA"
            CipherSuite.TlsSrpShaWithAes128CbcSha -> "TLS_SRP_SHA_WITH_AES_128_CBC_SHA"
            CipherSuite.TlsSrpShaRsaWithAes128CbcSha -> "TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA"
            CipherSuite.TlsSrpShaDssWithAes128CbcSha -> "TLS_SRP_SHA_DSS_WITH_AES_128_CBC_SHA"
            CipherSuite.TlsSrpShaWithAes256CbcSha -> "TLS_SRP_SHA_WITH_AES_256_CBC_SHA"
            CipherSuite.TlsSrpShaRsaWithAes256CbcSha -> "TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA"
            CipherSuite.TlsSrpShaDssWithAes256CbcSha -> "TLS_SRP_SHA_DSS_WITH_AES_256_CBC_SHA"
            CipherSuite.TlsEcdhEcdsaWithAes128CbcSha256 -> "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256"
            CipherSuite.TlsEcdhEcdsaWithAes256CbcSha384 -> "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384"
            CipherSuite.TlsEcdhRsaWithAes128CbcSha256 -> "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256"
            CipherSuite.TlsEcdhRsaWithAes256CbcSha384 -> "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384"
            CipherSuite.TlsEcdhEcdsaWithAes128GcmSha256 -> "TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256"
            CipherSuite.TlsEcdhEcdsaWithAes256GcmSha384 -> "TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384"
            CipherSuite.TlsEcdhRsaWithAes128GcmSha256 -> "TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256"
            CipherSuite.TlsEcdhRsaWithAes256GcmSha384 -> "TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384"
            CipherSuite.TlsEcdhePskWithRc4128Sha -> "TLS_ECDHE_PSK_WITH_RC4_128_SHA"
            CipherSuite.TlsEcdhePskWith3desEdeCbcSha -> "TLS_ECDHE_PSK_WITH_3DES_EDE_CBC_SHA"
            CipherSuite.TlsEcdhePskWithAes128CbcSha -> "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA"
            CipherSuite.TlsEcdhePskWithAes256CbcSha -> "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA"
            CipherSuite.TlsEcdhePskWithAes128CbcSha256 -> "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256"
            CipherSuite.TlsEcdhePskWithAes256CbcSha384 -> "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384"
            CipherSuite.TlsEcdhePskWithNullSha -> "TLS_ECDHE_PSK_WITH_NULL_SHA"
            CipherSuite.TlsEcdhePskWithNullSha256 -> "TLS_ECDHE_PSK_WITH_NULL_SHA256"
            CipherSuite.TlsEcdhePskWithNullSha384 -> "TLS_ECDHE_PSK_WITH_NULL_SHA384"
            CipherSuite.TlsRsaWithAria128CbcSha256 -> "TLS_RSA_WITH_ARIA_128_CBC_SHA256"
            CipherSuite.TlsRsaWithAria256CbcSha384 -> "TLS_RSA_WITH_ARIA_256_CBC_SHA384"
            CipherSuite.TlsDhDssWithAria128CbcSha256 -> "TLS_DH_DSS_WITH_ARIA_128_CBC_SHA256"
            CipherSuite.TlsDhDssWithAria256CbcSha384 -> "TLS_DH_DSS_WITH_ARIA_256_CBC_SHA384"
            CipherSuite.TlsDhRsaWithAria128CbcSha256 -> "TLS_DH_RSA_WITH_ARIA_128_CBC_SHA256"
            CipherSuite.TlsDhRsaWithAria256CbcSha384 -> "TLS_DH_RSA_WITH_ARIA_256_CBC_SHA384"
            CipherSuite.TlsDheDssWithAria128CbcSha256 -> "TLS_DHE_DSS_WITH_ARIA_128_CBC_SHA256"
            CipherSuite.TlsDheDssWithAria256CbcSha384 -> "TLS_DHE_DSS_WITH_ARIA_256_CBC_SHA384"
            CipherSuite.TlsDheRsaWithAria128CbcSha256 -> "TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256"
            CipherSuite.TlsDheRsaWithAria256CbcSha384 -> "TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384"
            CipherSuite.TlsDhAnonWithAria128CbcSha256 -> "TLS_DH_anon_WITH_ARIA_128_CBC_SHA256"
            CipherSuite.TlsDhAnonWithAria256CbcSha384 -> "TLS_DH_anon_WITH_ARIA_256_CBC_SHA384"
            CipherSuite.TlsEcdheEcdsaWithAria128CbcSha256 -> "TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256"
            CipherSuite.TlsEcdheEcdsaWithAria256CbcSha384 -> "TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384"
            CipherSuite.TlsEcdhEcdsaWithAria128CbcSha256 -> "TLS_ECDH_ECDSA_WITH_ARIA_128_CBC_SHA256"
            CipherSuite.TlsEcdhEcdsaWithAria256CbcSha384 -> "TLS_ECDH_ECDSA_WITH_ARIA_256_CBC_SHA384"
            CipherSuite.TlsEcdheRsaWithAria128CbcSha256 -> "TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256"
            CipherSuite.TlsEcdheRsaWithAria256CbcSha384 -> "TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384"
            CipherSuite.TlsEcdhRsaWithAria128CbcSha256 -> "TLS_ECDH_RSA_WITH_ARIA_128_CBC_SHA256"
            CipherSuite.TlsEcdhRsaWithAria256CbcSha384 -> "TLS_ECDH_RSA_WITH_ARIA_256_CBC_SHA384"
            CipherSuite.TlsRsaWithAria128GcmSha256 -> "TLS_RSA_WITH_ARIA_128_GCM_SHA256"
            CipherSuite.TlsRsaWithAria256GcmSha384 -> "TLS_RSA_WITH_ARIA_256_GCM_SHA384"
            CipherSuite.TlsDheRsaWithAria128GcmSha256 -> "TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256"
            CipherSuite.TlsDheRsaWithAria256GcmSha384 -> "TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384"
            CipherSuite.TlsDhRsaWithAria128GcmSha256 -> "TLS_DH_RSA_WITH_ARIA_128_GCM_SHA256"
            CipherSuite.TlsDhRsaWithAria256GcmSha384 -> "TLS_DH_RSA_WITH_ARIA_256_GCM_SHA384"
            CipherSuite.TlsDheDssWithAria128GcmSha256 -> "TLS_DHE_DSS_WITH_ARIA_128_GCM_SHA256"
            CipherSuite.TlsDheDssWithAria256GcmSha384 -> "TLS_DHE_DSS_WITH_ARIA_256_GCM_SHA384"
            CipherSuite.TlsDhDssWithAria128GcmSha256 -> "TLS_DH_DSS_WITH_ARIA_128_GCM_SHA256"
            CipherSuite.TlsDhDssWithAria256GcmSha384 -> "TLS_DH_DSS_WITH_ARIA_256_GCM_SHA384"
            CipherSuite.TlsDhAnonWithAria128GcmSha256 -> "TLS_DH_anon_WITH_ARIA_128_GCM_SHA256"
            CipherSuite.TlsDhAnonWithAria256GcmSha384 -> "TLS_DH_anon_WITH_ARIA_256_GCM_SHA384"
            CipherSuite.TlsEcdheEcdsaWithAria128GcmSha256 -> "TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256"
            CipherSuite.TlsEcdheEcdsaWithAria256GcmSha384 -> "TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384"
            CipherSuite.TlsEcdhEcdsaWithAria128GcmSha256 -> "TLS_ECDH_ECDSA_WITH_ARIA_128_GCM_SHA256"
            CipherSuite.TlsEcdhEcdsaWithAria256GcmSha384 -> "TLS_ECDH_ECDSA_WITH_ARIA_256_GCM_SHA384"
            CipherSuite.TlsEcdheRsaWithAria128GcmSha256 -> "TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256"
            CipherSuite.TlsEcdheRsaWithAria256GcmSha384 -> "TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384"
            CipherSuite.TlsEcdhRsaWithAria128GcmSha256 -> "TLS_ECDH_RSA_WITH_ARIA_128_GCM_SHA256"
            CipherSuite.TlsEcdhRsaWithAria256GcmSha384 -> "TLS_ECDH_RSA_WITH_ARIA_256_GCM_SHA384"
            CipherSuite.TlsPskWithAria128CbcSha256 -> "TLS_PSK_WITH_ARIA_128_CBC_SHA256"
            CipherSuite.TlsPskWithAria256CbcSha384 -> "TLS_PSK_WITH_ARIA_256_CBC_SHA384"
            CipherSuite.TlsDhePskWithAria128CbcSha256 -> "TLS_DHE_PSK_WITH_ARIA_128_CBC_SHA256"
            CipherSuite.TlsDhePskWithAria256CbcSha384 -> "TLS_DHE_PSK_WITH_ARIA_256_CBC_SHA384"
            CipherSuite.TlsRsaPskWithAria128CbcSha256 -> "TLS_RSA_PSK_WITH_ARIA_128_CBC_SHA256"
            CipherSuite.TlsRsaPskWithAria256CbcSha384 -> "TLS_RSA_PSK_WITH_ARIA_256_CBC_SHA384"
            CipherSuite.TlsPskWithAria128GcmSha256 -> "TLS_PSK_WITH_ARIA_128_GCM_SHA256"
            CipherSuite.TlsPskWithAria256GcmSha384 -> "TLS_PSK_WITH_ARIA_256_GCM_SHA384"
            CipherSuite.TlsDhePskWithAria128GcmSha256 -> "TLS_DHE_PSK_WITH_ARIA_128_GCM_SHA256"
            CipherSuite.TlsDhePskWithAria256GcmSha384 -> "TLS_DHE_PSK_WITH_ARIA_256_GCM_SHA384"
            CipherSuite.TlsRsaPskWithAria128GcmSha256 -> "TLS_RSA_PSK_WITH_ARIA_128_GCM_SHA256"
            CipherSuite.TlsRsaPskWithAria256GcmSha384 -> "TLS_RSA_PSK_WITH_ARIA_256_GCM_SHA384"
            CipherSuite.TlsEcdhePskWithAria128CbcSha256 -> "TLS_ECDHE_PSK_WITH_ARIA_128_CBC_SHA256"
            CipherSuite.TlsEcdhePskWithAria256CbcSha384 -> "TLS_ECDHE_PSK_WITH_ARIA_256_CBC_SHA384"
            CipherSuite.TlsEcdheEcdsaWithCamellia128CbcSha256 -> "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256"
            CipherSuite.TlsEcdheEcdsaWithCamellia256CbcSha384 -> "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384"
            CipherSuite.TlsEcdhEcdsaWithCamellia128CbcSha256 -> "TLS_ECDH_ECDSA_WITH_CAMELLIA_128_CBC_SHA256"
            CipherSuite.TlsEcdhEcdsaWithCamellia256CbcSha384 -> "TLS_ECDH_ECDSA_WITH_CAMELLIA_256_CBC_SHA384"
            CipherSuite.TlsEcdheRsaWithCamellia128CbcSha256 -> "TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256"
            CipherSuite.TlsEcdheRsaWithCamellia256CbcSha384 -> "TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384"
            CipherSuite.TlsEcdhRsaWithCamellia128CbcSha256 -> "TLS_ECDH_RSA_WITH_CAMELLIA_128_CBC_SHA256"
            CipherSuite.TlsEcdhRsaWithCamellia256CbcSha384 -> "TLS_ECDH_RSA_WITH_CAMELLIA_256_CBC_SHA384"
            CipherSuite.TlsRsaWithCamellia128GcmSha256 -> "TLS_RSA_WITH_CAMELLIA_128_GCM_SHA256"
            CipherSuite.TlsRsaWithCamellia256GcmSha384 -> "TLS_RSA_WITH_CAMELLIA_256_GCM_SHA384"
            CipherSuite.TlsDheRsaWithCamellia128GcmSha256 -> "TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256"
            CipherSuite.TlsDheRsaWithCamellia256GcmSha384 -> "TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384"
            CipherSuite.TlsDhRsaWithCamellia128GcmSha256 -> "TLS_DH_RSA_WITH_CAMELLIA_128_GCM_SHA256"
            CipherSuite.TlsDhRsaWithCamellia256GcmSha384 -> "TLS_DH_RSA_WITH_CAMELLIA_256_GCM_SHA384"
            CipherSuite.TlsDheDssWithCamellia128GcmSha256 -> "TLS_DHE_DSS_WITH_CAMELLIA_128_GCM_SHA256"
            CipherSuite.TlsDheDssWithCamellia256GcmSha384 -> "TLS_DHE_DSS_WITH_CAMELLIA_256_GCM_SHA384"
            CipherSuite.TlsDhDssWithCamellia128GcmSha256 -> "TLS_DH_DSS_WITH_CAMELLIA_128_GCM_SHA256"
            CipherSuite.TlsDhDssWithCamellia256GcmSha384 -> "TLS_DH_DSS_WITH_CAMELLIA_256_GCM_SHA384"
            CipherSuite.TlsDhAnonWithCamellia128GcmSha256 -> "TLS_DH_anon_WITH_CAMELLIA_128_GCM_SHA256"
            CipherSuite.TlsDhAnonWithCamellia256GcmSha384 -> "TLS_DH_anon_WITH_CAMELLIA_256_GCM_SHA384"
            CipherSuite.TlsEcdheEcdsaWithCamellia128GcmSha256 -> "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256"
            CipherSuite.TlsEcdheEcdsaWithCamellia256GcmSha384 -> "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384"
            CipherSuite.TlsEcdhEcdsaWithCamellia128GcmSha256 -> "TLS_ECDH_ECDSA_WITH_CAMELLIA_128_GCM_SHA256"
            CipherSuite.TlsEcdhEcdsaWithCamellia256GcmSha384 -> "TLS_ECDH_ECDSA_WITH_CAMELLIA_256_GCM_SHA384"
            CipherSuite.TlsEcdheRsaWithCamellia128GcmSha256 -> "TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256"
            CipherSuite.TlsEcdheRsaWithCamellia256GcmSha384 -> "TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384"
            CipherSuite.TlsEcdhRsaWithCamellia128GcmSha256 -> "TLS_ECDH_RSA_WITH_CAMELLIA_128_GCM_SHA256"
            CipherSuite.TlsEcdhRsaWithCamellia256GcmSha384 -> "TLS_ECDH_RSA_WITH_CAMELLIA_256_GCM_SHA384"
            CipherSuite.TlsPskWithCamellia128GcmSha256 -> "TLS_PSK_WITH_CAMELLIA_128_GCM_SHA256"
            CipherSuite.TlsPskWithCamellia256GcmSha384 -> "TLS_PSK_WITH_CAMELLIA_256_GCM_SHA384"
            CipherSuite.TlsDhePskWithCamellia128GcmSha256 -> "TLS_DHE_PSK_WITH_CAMELLIA_128_GCM_SHA256"
            CipherSuite.TlsDhePskWithCamellia256GcmSha384 -> "TLS_DHE_PSK_WITH_CAMELLIA_256_GCM_SHA384"
            CipherSuite.TlsRsaPskWithCamellia128GcmSha256 -> "TLS_RSA_PSK_WITH_CAMELLIA_128_GCM_SHA256"
            CipherSuite.TlsRsaPskWithCamellia256GcmSha384 -> "TLS_RSA_PSK_WITH_CAMELLIA_256_GCM_SHA384"
            CipherSuite.TlsPskWithCamellia128CbcSha256 -> "TLS_PSK_WITH_CAMELLIA_128_CBC_SHA256"
            CipherSuite.TlsPskWithCamellia256CbcSha384 -> "TLS_PSK_WITH_CAMELLIA_256_CBC_SHA384"
            CipherSuite.TlsDhePskWithCamellia128CbcSha256 -> "TLS_DHE_PSK_WITH_CAMELLIA_128_CBC_SHA256"
            CipherSuite.TlsDhePskWithCamellia256CbcSha384 -> "TLS_DHE_PSK_WITH_CAMELLIA_256_CBC_SHA384"
            CipherSuite.TlsRsaPskWithCamellia128CbcSha256 -> "TLS_RSA_PSK_WITH_CAMELLIA_128_CBC_SHA256"
            CipherSuite.TlsRsaPskWithCamellia256CbcSha384 -> "TLS_RSA_PSK_WITH_CAMELLIA_256_CBC_SHA384"
            CipherSuite.TlsEcdhePskWithCamellia128CbcSha256 -> "TLS_ECDHE_PSK_WITH_CAMELLIA_128_CBC_SHA256"
            CipherSuite.TlsEcdhePskWithCamellia256CbcSha384 -> "TLS_ECDHE_PSK_WITH_CAMELLIA_256_CBC_SHA384"
            CipherSuite.TlsRsaWithAes128Ccm -> "TLS_RSA_WITH_AES_128_CCM"
            CipherSuite.TlsRsaWithAes256Ccm -> "TLS_RSA_WITH_AES_256_CCM"
            CipherSuite.TlsDheRsaWithAes128Ccm -> "TLS_DHE_RSA_WITH_AES_128_CCM"
            CipherSuite.TlsDheRsaWithAes256Ccm -> "TLS_DHE_RSA_WITH_AES_256_CCM"
            CipherSuite.TlsRsaWithAes128Ccm8 -> "TLS_RSA_WITH_AES_128_CCM_8"
            CipherSuite.TlsRsaWithAes256Ccm8 -> "TLS_RSA_WITH_AES_256_CCM_8"
            CipherSuite.TlsDheRsaWithAes128Ccm8 -> "TLS_DHE_RSA_WITH_AES_128_CCM_8"
            CipherSuite.TlsDheRsaWithAes256Ccm8 -> "TLS_DHE_RSA_WITH_AES_256_CCM_8"
            CipherSuite.TlsPskWithAes128Ccm -> "TLS_PSK_WITH_AES_128_CCM"
            CipherSuite.TlsPskWithAes256Ccm -> "TLS_PSK_WITH_AES_256_CCM"
            CipherSuite.TlsDhePskWithAes128Ccm -> "TLS_DHE_PSK_WITH_AES_128_CCM"
            CipherSuite.TlsDhePskWithAes256Ccm -> "TLS_DHE_PSK_WITH_AES_256_CCM"
            CipherSuite.TlsPskWithAes128Ccm8 -> "TLS_PSK_WITH_AES_128_CCM_8"
            CipherSuite.TlsPskWithAes256Ccm8 -> "TLS_PSK_WITH_AES_256_CCM_8"
            CipherSuite.TlsPskDheWithAes128Ccm8 -> "TLS_PSK_DHE_WITH_AES_128_CCM_8"
            CipherSuite.TlsPskDheWithAes256Ccm8 -> "TLS_PSK_DHE_WITH_AES_256_CCM_8"
            CipherSuite.TlsEcdheEcdsaWithAes128Ccm -> "TLS_ECDHE_ECDSA_WITH_AES_128_CCM"
            CipherSuite.TlsEcdheEcdsaWithAes256Ccm -> "TLS_ECDHE_ECDSA_WITH_AES_256_CCM"
            CipherSuite.TlsEcdheEcdsaWithAes128Ccm8 -> "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8"
            CipherSuite.TlsEcdheEcdsaWithAes256Ccm8 -> "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8"
            CipherSuite.TlsDheRsaWithChacha20Poly1305Sha256 -> "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
            CipherSuite.TlsPskWithChacha20Poly1305Sha256 -> "TLS_PSK_WITH_CHACHA20_POLY1305_SHA256"
            CipherSuite.TlsEcdhePskWithChacha20Poly1305Sha256 -> "TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256"
            CipherSuite.TlsDhePskWithChacha20Poly1305Sha256 -> "TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256"
            CipherSuite.TlsRsaPskWithChacha20Poly1305Sha256 -> "TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256"
            CipherSuite.SslRsaFipsWithDesCbcSha -> "SSL_RSA_FIPS_WITH_DES_CBC_SHA"
            CipherSuite.SslRsaFipsWith3desEdeCbcSha -> "SSL_RSA_FIPS_WITH_3DES_EDE_CBC_SHA"
            is CipherSuite.Unknown -> null
        }

    public override fun encode(bytes: MutableList<UByte>) {
        fromUShort(this).encode(bytes)
    }

    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public fun fmt(f: StringBuilder) {
        when (this) {
            CipherSuite.TlsNullWithNullNull -> f.append("TLS_NULL_WITH_NULL_NULL")
            CipherSuite.TlsPskWithAes128GcmSha256 -> f.append("TLS_PSK_WITH_AES_128_GCM_SHA256")
            CipherSuite.TlsPskWithAes256GcmSha384 -> f.append("TLS_PSK_WITH_AES_256_GCM_SHA384")
            CipherSuite.TlsEmptyRenegotiationInfoScsv -> f.append("TLS_EMPTY_RENEGOTIATION_INFO_SCSV")
            CipherSuite.Tls13Aes128GcmSha256 -> f.append("TLS13_AES_128_GCM_SHA256")
            CipherSuite.Tls13Aes256GcmSha384 -> f.append("TLS13_AES_256_GCM_SHA384")
            CipherSuite.Tls13Chacha20Poly1305Sha256 -> f.append("TLS13_CHACHA20_POLY1305_SHA256")
            CipherSuite.Tls13Aes128CcmSha256 -> f.append("TLS13_AES_128_CCM_SHA256")
            CipherSuite.Tls13Aes128Ccm8Sha256 -> f.append("TLS13_AES_128_CCM_8_SHA256")
            CipherSuite.TlsEcdheEcdsaWithAes128CbcSha -> f.append("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA")
            CipherSuite.TlsEcdheEcdsaWithAes256CbcSha -> f.append("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA")
            CipherSuite.TlsEcdheRsaWithAes128CbcSha -> f.append("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA")
            CipherSuite.TlsEcdheRsaWithAes256CbcSha -> f.append("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA")
            CipherSuite.TlsEcdheEcdsaWithAes128CbcSha256 -> f.append("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256")
            CipherSuite.TlsEcdheEcdsaWithAes256CbcSha384 -> f.append("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384")
            CipherSuite.TlsEcdheRsaWithAes128CbcSha256 -> f.append("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256")
            CipherSuite.TlsEcdheRsaWithAes256CbcSha384 -> f.append("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384")
            CipherSuite.TlsEcdheEcdsaWithAes128GcmSha256 -> f.append("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256")
            CipherSuite.TlsEcdheEcdsaWithAes256GcmSha384 -> f.append("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384")
            CipherSuite.TlsEcdheRsaWithAes128GcmSha256 -> f.append("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
            CipherSuite.TlsEcdheRsaWithAes256GcmSha384 -> f.append("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384")
            CipherSuite.TlsEcdheRsaWithChacha20Poly1305Sha256 -> f.append("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256")
            CipherSuite.TlsEcdheEcdsaWithChacha20Poly1305Sha256 -> f.append("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256")
            else -> f.append("CipherSuite(0x").append(fromUShort(this).toString(16)).append(")")
        }
    }

    public companion object : CodecReader<CipherSuite> {
        public override fun read(r: Reader): Result<CipherSuite> =
            run {
                val matchVal = codecUShort(r)
                if (matchVal.isSuccess) {
                    val x = matchVal.getOrThrow()
                    Result.success(CipherSuite.from(x))
                } else {
                    Result.failure(InvalidMessage.MissingData("CipherSuite"))
                }
            }

        public fun from(x: UShort): CipherSuite =
            when (x.toUInt()) {
                0x0000u -> CipherSuite.TlsNullWithNullNull
                0x00a8u -> CipherSuite.TlsPskWithAes128GcmSha256
                0x00a9u -> CipherSuite.TlsPskWithAes256GcmSha384
                0x00ffu -> CipherSuite.TlsEmptyRenegotiationInfoScsv
                0x1301u -> CipherSuite.Tls13Aes128GcmSha256
                0x1302u -> CipherSuite.Tls13Aes256GcmSha384
                0x1303u -> CipherSuite.Tls13Chacha20Poly1305Sha256
                0x1304u -> CipherSuite.Tls13Aes128CcmSha256
                0x1305u -> CipherSuite.Tls13Aes128Ccm8Sha256
                0xc009u -> CipherSuite.TlsEcdheEcdsaWithAes128CbcSha
                0xc00au -> CipherSuite.TlsEcdheEcdsaWithAes256CbcSha
                0xc013u -> CipherSuite.TlsEcdheRsaWithAes128CbcSha
                0xc014u -> CipherSuite.TlsEcdheRsaWithAes256CbcSha
                0xc023u -> CipherSuite.TlsEcdheEcdsaWithAes128CbcSha256
                0xc024u -> CipherSuite.TlsEcdheEcdsaWithAes256CbcSha384
                0xc027u -> CipherSuite.TlsEcdheRsaWithAes128CbcSha256
                0xc028u -> CipherSuite.TlsEcdheRsaWithAes256CbcSha384
                0xc02bu -> CipherSuite.TlsEcdheEcdsaWithAes128GcmSha256
                0xc02cu -> CipherSuite.TlsEcdheEcdsaWithAes256GcmSha384
                0xc02fu -> CipherSuite.TlsEcdheRsaWithAes128GcmSha256
                0xc030u -> CipherSuite.TlsEcdheRsaWithAes256GcmSha384
                0xcca8u -> CipherSuite.TlsEcdheRsaWithChacha20Poly1305Sha256
                0xcca9u -> CipherSuite.TlsEcdheEcdsaWithChacha20Poly1305Sha256
                0x0001u -> CipherSuite.TlsRsaWithNullMd5
                0x0002u -> CipherSuite.TlsRsaWithNullSha
                0x0003u -> CipherSuite.TlsRsaExportWithRc440Md5
                0x0004u -> CipherSuite.TlsRsaWithRc4128Md5
                0x0005u -> CipherSuite.TlsRsaWithRc4128Sha
                0x0006u -> CipherSuite.TlsRsaExportWithRc2Cbc40Md5
                0x0007u -> CipherSuite.TlsRsaWithIdeaCbcSha
                0x0008u -> CipherSuite.TlsRsaExportWithDes40CbcSha
                0x0009u -> CipherSuite.TlsRsaWithDesCbcSha
                0x000au -> CipherSuite.TlsRsaWith3desEdeCbcSha
                0x000bu -> CipherSuite.TlsDhDssExportWithDes40CbcSha
                0x000cu -> CipherSuite.TlsDhDssWithDesCbcSha
                0x000du -> CipherSuite.TlsDhDssWith3desEdeCbcSha
                0x000eu -> CipherSuite.TlsDhRsaExportWithDes40CbcSha
                0x000fu -> CipherSuite.TlsDhRsaWithDesCbcSha
                0x0010u -> CipherSuite.TlsDhRsaWith3desEdeCbcSha
                0x0011u -> CipherSuite.TlsDheDssExportWithDes40CbcSha
                0x0012u -> CipherSuite.TlsDheDssWithDesCbcSha
                0x0013u -> CipherSuite.TlsDheDssWith3desEdeCbcSha
                0x0014u -> CipherSuite.TlsDheRsaExportWithDes40CbcSha
                0x0015u -> CipherSuite.TlsDheRsaWithDesCbcSha
                0x0016u -> CipherSuite.TlsDheRsaWith3desEdeCbcSha
                0x0017u -> CipherSuite.TlsDhAnonExportWithRc440Md5
                0x0018u -> CipherSuite.TlsDhAnonWithRc4128Md5
                0x0019u -> CipherSuite.TlsDhAnonExportWithDes40CbcSha
                0x001au -> CipherSuite.TlsDhAnonWithDesCbcSha
                0x001bu -> CipherSuite.TlsDhAnonWith3desEdeCbcSha
                0x001cu -> CipherSuite.SslFortezzaKeaWithNullSha
                0x001du -> CipherSuite.SslFortezzaKeaWithFortezzaCbcSha
                0x001eu -> CipherSuite.TlsKrb5WithDesCbcShaOrSslFortezzaKeaWithRc4128Sha
                0x001fu -> CipherSuite.TlsKrb5With3desEdeCbcSha
                0x0020u -> CipherSuite.TlsKrb5WithRc4128Sha
                0x0021u -> CipherSuite.TlsKrb5WithIdeaCbcSha
                0x0022u -> CipherSuite.TlsKrb5WithDesCbcMd5
                0x0023u -> CipherSuite.TlsKrb5With3desEdeCbcMd5
                0x0024u -> CipherSuite.TlsKrb5WithRc4128Md5
                0x0025u -> CipherSuite.TlsKrb5WithIdeaCbcMd5
                0x0026u -> CipherSuite.TlsKrb5ExportWithDesCbc40Sha
                0x0027u -> CipherSuite.TlsKrb5ExportWithRc2Cbc40Sha
                0x0028u -> CipherSuite.TlsKrb5ExportWithRc440Sha
                0x0029u -> CipherSuite.TlsKrb5ExportWithDesCbc40Md5
                0x002au -> CipherSuite.TlsKrb5ExportWithRc2Cbc40Md5
                0x002bu -> CipherSuite.TlsKrb5ExportWithRc440Md5
                0x002cu -> CipherSuite.TlsPskWithNullSha
                0x002du -> CipherSuite.TlsDhePskWithNullSha
                0x002eu -> CipherSuite.TlsRsaPskWithNullSha
                0x002fu -> CipherSuite.TlsRsaWithAes128CbcSha
                0x0030u -> CipherSuite.TlsDhDssWithAes128CbcSha
                0x0031u -> CipherSuite.TlsDhRsaWithAes128CbcSha
                0x0032u -> CipherSuite.TlsDheDssWithAes128CbcSha
                0x0033u -> CipherSuite.TlsDheRsaWithAes128CbcSha
                0x0034u -> CipherSuite.TlsDhAnonWithAes128CbcSha
                0x0035u -> CipherSuite.TlsRsaWithAes256CbcSha
                0x0036u -> CipherSuite.TlsDhDssWithAes256CbcSha
                0x0037u -> CipherSuite.TlsDhRsaWithAes256CbcSha
                0x0038u -> CipherSuite.TlsDheDssWithAes256CbcSha
                0x0039u -> CipherSuite.TlsDheRsaWithAes256CbcSha
                0x003au -> CipherSuite.TlsDhAnonWithAes256CbcSha
                0x003bu -> CipherSuite.TlsRsaWithNullSha256
                0x003cu -> CipherSuite.TlsRsaWithAes128CbcSha256
                0x003du -> CipherSuite.TlsRsaWithAes256CbcSha256
                0x003eu -> CipherSuite.TlsDhDssWithAes128CbcSha256
                0x003fu -> CipherSuite.TlsDhRsaWithAes128CbcSha256
                0x0040u -> CipherSuite.TlsDheDssWithAes128CbcSha256
                0x0041u -> CipherSuite.TlsRsaWithCamellia128CbcSha
                0x0042u -> CipherSuite.TlsDhDssWithCamellia128CbcSha
                0x0043u -> CipherSuite.TlsDhRsaWithCamellia128CbcSha
                0x0044u -> CipherSuite.TlsDheDssWithCamellia128CbcSha
                0x0045u -> CipherSuite.TlsDheRsaWithCamellia128CbcSha
                0x0046u -> CipherSuite.TlsDhAnonWithCamellia128CbcSha
                0x0047u -> CipherSuite.TlsEcdhEcdsaWithNullShaDraft
                0x0048u -> CipherSuite.TlsEcdhEcdsaWithRc4128ShaDraft
                0x0049u -> CipherSuite.TlsEcdhEcdsaWithDesCbcShaDraft
                0x004au -> CipherSuite.TlsEcdhEcdsaWith3desEdeCbcShaDraft
                0x004bu -> CipherSuite.TlsEcdhEcdsaWithAes128CbcShaDraft
                0x004cu -> CipherSuite.TlsEcdhEcdsaWithAes256CbcShaDraft
                0x004du -> CipherSuite.TlsEcdhEcnraWithDesCbcShaDraft
                0x004eu -> CipherSuite.TlsEcdhEcnraWith3desEdeCbcShaDraft
                0x004fu -> CipherSuite.TlsEcmqvEcdsaNullShaDraft
                0x0050u -> CipherSuite.TlsEcmqvEcdsaWithRc4128ShaDraft
                0x0051u -> CipherSuite.TlsEcmqvEcdsaWithDesCbcShaDraft
                0x0052u -> CipherSuite.TlsEcmqvEcdsaWith3desEdeCbcShaDraft
                0x0053u -> CipherSuite.TlsEcmqvEcnraNullShaDraft
                0x0054u -> CipherSuite.TlsEcmqvEcnraWithRc4128ShaDraft
                0x0055u -> CipherSuite.TlsEcmqvEcnraWithDesCbcShaDraft
                0x0056u -> CipherSuite.TlsEcmqvEcnraWith3desEdeCbcShaDraft
                0x0057u -> CipherSuite.TlsEcdhAnonNullWithShaDraft
                0x0058u -> CipherSuite.TlsEcdhAnonWithRc4128ShaDraft
                0x0059u -> CipherSuite.TlsEcdhAnonWithDesCbcShaDraft
                0x005au -> CipherSuite.TlsEcdhAnonWith3desEdeCbcShaDraft
                0x005bu -> CipherSuite.TlsEcdhAnonExportWithDes40CbcShaDraft
                0x005cu -> CipherSuite.TlsEcdhAnonExportWithRc440ShaDraft
                0x0060u -> CipherSuite.TlsRsaExport1024WithRc456Md5
                0x0061u -> CipherSuite.TlsRsaExport1024WithRc2Cbc56Md5
                0x0062u -> CipherSuite.TlsRsaExport1024WithDesCbcSha
                0x0063u -> CipherSuite.TlsDheDssExport1024WithDesCbcSha
                0x0064u -> CipherSuite.TlsRsaExport1024WithRc456Sha
                0x0065u -> CipherSuite.TlsDheDssExport1024WithRc456Sha
                0x0066u -> CipherSuite.TlsDheDssWithRc4128Sha
                0x0067u -> CipherSuite.TlsDheRsaWithAes128CbcSha256
                0x0068u -> CipherSuite.TlsDhDssWithAes256CbcSha256
                0x0069u -> CipherSuite.TlsDhRsaWithAes256CbcSha256
                0x006au -> CipherSuite.TlsDheDssWithAes256CbcSha256
                0x006bu -> CipherSuite.TlsDheRsaWithAes256CbcSha256
                0x006cu -> CipherSuite.TlsDhAnonWithAes128CbcSha256
                0x006du -> CipherSuite.TlsDhAnonWithAes256CbcSha256
                0x0072u -> CipherSuite.TlsDheDssWith3desEdeCbcRmd
                0x0073u -> CipherSuite.TlsDheDssWithAes128CbcRmd
                0x0074u -> CipherSuite.TlsDheDssWithAes256CbcRmd
                0x0077u -> CipherSuite.TlsDheRsaWith3desEdeCbcRmd
                0x0078u -> CipherSuite.TlsDheRsaWithAes128CbcRmd
                0x0079u -> CipherSuite.TlsDheRsaWithAes256CbcRmd
                0x007cu -> CipherSuite.TlsRsaWith3desEdeCbcRmd
                0x007du -> CipherSuite.TlsRsaWithAes128CbcRmd
                0x007eu -> CipherSuite.TlsRsaWithAes256CbcRmd
                0x0080u -> CipherSuite.TlsGostr341094With28147CntImit
                0x0081u -> CipherSuite.TlsGostr341001With28147CntImit
                0x0082u -> CipherSuite.TlsGostr341094WithNullGostr3411
                0x0083u -> CipherSuite.TlsGostr341001WithNullGostr3411
                0x0084u -> CipherSuite.TlsRsaWithCamellia256CbcSha
                0x0085u -> CipherSuite.TlsDhDssWithCamellia256CbcSha
                0x0086u -> CipherSuite.TlsDhRsaWithCamellia256CbcSha
                0x0087u -> CipherSuite.TlsDheDssWithCamellia256CbcSha
                0x0088u -> CipherSuite.TlsDheRsaWithCamellia256CbcSha
                0x0089u -> CipherSuite.TlsDhAnonWithCamellia256CbcSha
                0x008au -> CipherSuite.TlsPskWithRc4128Sha
                0x008bu -> CipherSuite.TlsPskWith3desEdeCbcSha
                0x008cu -> CipherSuite.TlsPskWithAes128CbcSha
                0x008du -> CipherSuite.TlsPskWithAes256CbcSha
                0x008eu -> CipherSuite.TlsDhePskWithRc4128Sha
                0x008fu -> CipherSuite.TlsDhePskWith3desEdeCbcSha
                0x0090u -> CipherSuite.TlsDhePskWithAes128CbcSha
                0x0091u -> CipherSuite.TlsDhePskWithAes256CbcSha
                0x0092u -> CipherSuite.TlsRsaPskWithRc4128Sha
                0x0093u -> CipherSuite.TlsRsaPskWith3desEdeCbcSha
                0x0094u -> CipherSuite.TlsRsaPskWithAes128CbcSha
                0x0095u -> CipherSuite.TlsRsaPskWithAes256CbcSha
                0x0096u -> CipherSuite.TlsRsaWithSeedCbcSha
                0x0097u -> CipherSuite.TlsDhDssWithSeedCbcSha
                0x0098u -> CipherSuite.TlsDhRsaWithSeedCbcSha
                0x0099u -> CipherSuite.TlsDheDssWithSeedCbcSha
                0x009au -> CipherSuite.TlsDheRsaWithSeedCbcSha
                0x009bu -> CipherSuite.TlsDhAnonWithSeedCbcSha
                0x009cu -> CipherSuite.TlsRsaWithAes128GcmSha256
                0x009du -> CipherSuite.TlsRsaWithAes256GcmSha384
                0x009eu -> CipherSuite.TlsDheRsaWithAes128GcmSha256
                0x009fu -> CipherSuite.TlsDheRsaWithAes256GcmSha384
                0x00a0u -> CipherSuite.TlsDhRsaWithAes128GcmSha256
                0x00a1u -> CipherSuite.TlsDhRsaWithAes256GcmSha384
                0x00a2u -> CipherSuite.TlsDheDssWithAes128GcmSha256
                0x00a3u -> CipherSuite.TlsDheDssWithAes256GcmSha384
                0x00a4u -> CipherSuite.TlsDhDssWithAes128GcmSha256
                0x00a5u -> CipherSuite.TlsDhDssWithAes256GcmSha384
                0x00a6u -> CipherSuite.TlsDhAnonWithAes128GcmSha256
                0x00a7u -> CipherSuite.TlsDhAnonWithAes256GcmSha384
                0x00aau -> CipherSuite.TlsDhePskWithAes128GcmSha256
                0x00abu -> CipherSuite.TlsDhePskWithAes256GcmSha384
                0x00acu -> CipherSuite.TlsRsaPskWithAes128GcmSha256
                0x00adu -> CipherSuite.TlsRsaPskWithAes256GcmSha384
                0x00aeu -> CipherSuite.TlsPskWithAes128CbcSha256
                0x00afu -> CipherSuite.TlsPskWithAes256CbcSha384
                0x00b0u -> CipherSuite.TlsPskWithNullSha256
                0x00b1u -> CipherSuite.TlsPskWithNullSha384
                0x00b2u -> CipherSuite.TlsDhePskWithAes128CbcSha256
                0x00b3u -> CipherSuite.TlsDhePskWithAes256CbcSha384
                0x00b4u -> CipherSuite.TlsDhePskWithNullSha256
                0x00b5u -> CipherSuite.TlsDhePskWithNullSha384
                0x00b6u -> CipherSuite.TlsRsaPskWithAes128CbcSha256
                0x00b7u -> CipherSuite.TlsRsaPskWithAes256CbcSha384
                0x00b8u -> CipherSuite.TlsRsaPskWithNullSha256
                0x00b9u -> CipherSuite.TlsRsaPskWithNullSha384
                0x00bau -> CipherSuite.TlsRsaWithCamellia128CbcSha256
                0x00bbu -> CipherSuite.TlsDhDssWithCamellia128CbcSha256
                0x00bcu -> CipherSuite.TlsDhRsaWithCamellia128CbcSha256
                0x00bdu -> CipherSuite.TlsDheDssWithCamellia128CbcSha256
                0x00beu -> CipherSuite.TlsDheRsaWithCamellia128CbcSha256
                0x00bfu -> CipherSuite.TlsDhAnonWithCamellia128CbcSha256
                0x00c0u -> CipherSuite.TlsRsaWithCamellia256CbcSha256
                0x00c1u -> CipherSuite.TlsDhDssWithCamellia256CbcSha256
                0x00c2u -> CipherSuite.TlsDhRsaWithCamellia256CbcSha256
                0x00c3u -> CipherSuite.TlsDheDssWithCamellia256CbcSha256
                0x00c4u -> CipherSuite.TlsDheRsaWithCamellia256CbcSha256
                0x00c5u -> CipherSuite.TlsDhAnonWithCamellia256CbcSha256
                0xc001u -> CipherSuite.TlsEcdhEcdsaWithNullSha
                0xc002u -> CipherSuite.TlsEcdhEcdsaWithRc4128Sha
                0xc003u -> CipherSuite.TlsEcdhEcdsaWith3desEdeCbcSha
                0xc004u -> CipherSuite.TlsEcdhEcdsaWithAes128CbcSha
                0xc005u -> CipherSuite.TlsEcdhEcdsaWithAes256CbcSha
                0xc006u -> CipherSuite.TlsEcdheEcdsaWithNullSha
                0xc007u -> CipherSuite.TlsEcdheEcdsaWithRc4128Sha
                0xc008u -> CipherSuite.TlsEcdheEcdsaWith3desEdeCbcSha
                0xc00bu -> CipherSuite.TlsEcdhRsaWithNullSha
                0xc00cu -> CipherSuite.TlsEcdhRsaWithRc4128Sha
                0xc00du -> CipherSuite.TlsEcdhRsaWith3desEdeCbcSha
                0xc00eu -> CipherSuite.TlsEcdhRsaWithAes128CbcSha
                0xc00fu -> CipherSuite.TlsEcdhRsaWithAes256CbcSha
                0xc010u -> CipherSuite.TlsEcdheRsaWithNullSha
                0xc011u -> CipherSuite.TlsEcdheRsaWithRc4128Sha
                0xc012u -> CipherSuite.TlsEcdheRsaWith3desEdeCbcSha
                0xc015u -> CipherSuite.TlsEcdhAnonWithNullSha
                0xc016u -> CipherSuite.TlsEcdhAnonWithRc4128Sha
                0xc017u -> CipherSuite.TlsEcdhAnonWith3desEdeCbcSha
                0xc018u -> CipherSuite.TlsEcdhAnonWithAes128CbcSha
                0xc019u -> CipherSuite.TlsEcdhAnonWithAes256CbcSha
                0xc01au -> CipherSuite.TlsSrpShaWith3desEdeCbcSha
                0xc01bu -> CipherSuite.TlsSrpShaRsaWith3desEdeCbcSha
                0xc01cu -> CipherSuite.TlsSrpShaDssWith3desEdeCbcSha
                0xc01du -> CipherSuite.TlsSrpShaWithAes128CbcSha
                0xc01eu -> CipherSuite.TlsSrpShaRsaWithAes128CbcSha
                0xc01fu -> CipherSuite.TlsSrpShaDssWithAes128CbcSha
                0xc020u -> CipherSuite.TlsSrpShaWithAes256CbcSha
                0xc021u -> CipherSuite.TlsSrpShaRsaWithAes256CbcSha
                0xc022u -> CipherSuite.TlsSrpShaDssWithAes256CbcSha
                0xc025u -> CipherSuite.TlsEcdhEcdsaWithAes128CbcSha256
                0xc026u -> CipherSuite.TlsEcdhEcdsaWithAes256CbcSha384
                0xc029u -> CipherSuite.TlsEcdhRsaWithAes128CbcSha256
                0xc02au -> CipherSuite.TlsEcdhRsaWithAes256CbcSha384
                0xc02du -> CipherSuite.TlsEcdhEcdsaWithAes128GcmSha256
                0xc02eu -> CipherSuite.TlsEcdhEcdsaWithAes256GcmSha384
                0xc031u -> CipherSuite.TlsEcdhRsaWithAes128GcmSha256
                0xc032u -> CipherSuite.TlsEcdhRsaWithAes256GcmSha384
                0xc033u -> CipherSuite.TlsEcdhePskWithRc4128Sha
                0xc034u -> CipherSuite.TlsEcdhePskWith3desEdeCbcSha
                0xc035u -> CipherSuite.TlsEcdhePskWithAes128CbcSha
                0xc036u -> CipherSuite.TlsEcdhePskWithAes256CbcSha
                0xc037u -> CipherSuite.TlsEcdhePskWithAes128CbcSha256
                0xc038u -> CipherSuite.TlsEcdhePskWithAes256CbcSha384
                0xc039u -> CipherSuite.TlsEcdhePskWithNullSha
                0xc03au -> CipherSuite.TlsEcdhePskWithNullSha256
                0xc03bu -> CipherSuite.TlsEcdhePskWithNullSha384
                0xc03cu -> CipherSuite.TlsRsaWithAria128CbcSha256
                0xc03du -> CipherSuite.TlsRsaWithAria256CbcSha384
                0xc03eu -> CipherSuite.TlsDhDssWithAria128CbcSha256
                0xc03fu -> CipherSuite.TlsDhDssWithAria256CbcSha384
                0xc040u -> CipherSuite.TlsDhRsaWithAria128CbcSha256
                0xc041u -> CipherSuite.TlsDhRsaWithAria256CbcSha384
                0xc042u -> CipherSuite.TlsDheDssWithAria128CbcSha256
                0xc043u -> CipherSuite.TlsDheDssWithAria256CbcSha384
                0xc044u -> CipherSuite.TlsDheRsaWithAria128CbcSha256
                0xc045u -> CipherSuite.TlsDheRsaWithAria256CbcSha384
                0xc046u -> CipherSuite.TlsDhAnonWithAria128CbcSha256
                0xc047u -> CipherSuite.TlsDhAnonWithAria256CbcSha384
                0xc048u -> CipherSuite.TlsEcdheEcdsaWithAria128CbcSha256
                0xc049u -> CipherSuite.TlsEcdheEcdsaWithAria256CbcSha384
                0xc04au -> CipherSuite.TlsEcdhEcdsaWithAria128CbcSha256
                0xc04bu -> CipherSuite.TlsEcdhEcdsaWithAria256CbcSha384
                0xc04cu -> CipherSuite.TlsEcdheRsaWithAria128CbcSha256
                0xc04du -> CipherSuite.TlsEcdheRsaWithAria256CbcSha384
                0xc04eu -> CipherSuite.TlsEcdhRsaWithAria128CbcSha256
                0xc04fu -> CipherSuite.TlsEcdhRsaWithAria256CbcSha384
                0xc050u -> CipherSuite.TlsRsaWithAria128GcmSha256
                0xc051u -> CipherSuite.TlsRsaWithAria256GcmSha384
                0xc052u -> CipherSuite.TlsDheRsaWithAria128GcmSha256
                0xc053u -> CipherSuite.TlsDheRsaWithAria256GcmSha384
                0xc054u -> CipherSuite.TlsDhRsaWithAria128GcmSha256
                0xc055u -> CipherSuite.TlsDhRsaWithAria256GcmSha384
                0xc056u -> CipherSuite.TlsDheDssWithAria128GcmSha256
                0xc057u -> CipherSuite.TlsDheDssWithAria256GcmSha384
                0xc058u -> CipherSuite.TlsDhDssWithAria128GcmSha256
                0xc059u -> CipherSuite.TlsDhDssWithAria256GcmSha384
                0xc05au -> CipherSuite.TlsDhAnonWithAria128GcmSha256
                0xc05bu -> CipherSuite.TlsDhAnonWithAria256GcmSha384
                0xc05cu -> CipherSuite.TlsEcdheEcdsaWithAria128GcmSha256
                0xc05du -> CipherSuite.TlsEcdheEcdsaWithAria256GcmSha384
                0xc05eu -> CipherSuite.TlsEcdhEcdsaWithAria128GcmSha256
                0xc05fu -> CipherSuite.TlsEcdhEcdsaWithAria256GcmSha384
                0xc060u -> CipherSuite.TlsEcdheRsaWithAria128GcmSha256
                0xc061u -> CipherSuite.TlsEcdheRsaWithAria256GcmSha384
                0xc062u -> CipherSuite.TlsEcdhRsaWithAria128GcmSha256
                0xc063u -> CipherSuite.TlsEcdhRsaWithAria256GcmSha384
                0xc064u -> CipherSuite.TlsPskWithAria128CbcSha256
                0xc065u -> CipherSuite.TlsPskWithAria256CbcSha384
                0xc066u -> CipherSuite.TlsDhePskWithAria128CbcSha256
                0xc067u -> CipherSuite.TlsDhePskWithAria256CbcSha384
                0xc068u -> CipherSuite.TlsRsaPskWithAria128CbcSha256
                0xc069u -> CipherSuite.TlsRsaPskWithAria256CbcSha384
                0xc06au -> CipherSuite.TlsPskWithAria128GcmSha256
                0xc06bu -> CipherSuite.TlsPskWithAria256GcmSha384
                0xc06cu -> CipherSuite.TlsDhePskWithAria128GcmSha256
                0xc06du -> CipherSuite.TlsDhePskWithAria256GcmSha384
                0xc06eu -> CipherSuite.TlsRsaPskWithAria128GcmSha256
                0xc06fu -> CipherSuite.TlsRsaPskWithAria256GcmSha384
                0xc070u -> CipherSuite.TlsEcdhePskWithAria128CbcSha256
                0xc071u -> CipherSuite.TlsEcdhePskWithAria256CbcSha384
                0xc072u -> CipherSuite.TlsEcdheEcdsaWithCamellia128CbcSha256
                0xc073u -> CipherSuite.TlsEcdheEcdsaWithCamellia256CbcSha384
                0xc074u -> CipherSuite.TlsEcdhEcdsaWithCamellia128CbcSha256
                0xc075u -> CipherSuite.TlsEcdhEcdsaWithCamellia256CbcSha384
                0xc076u -> CipherSuite.TlsEcdheRsaWithCamellia128CbcSha256
                0xc077u -> CipherSuite.TlsEcdheRsaWithCamellia256CbcSha384
                0xc078u -> CipherSuite.TlsEcdhRsaWithCamellia128CbcSha256
                0xc079u -> CipherSuite.TlsEcdhRsaWithCamellia256CbcSha384
                0xc07au -> CipherSuite.TlsRsaWithCamellia128GcmSha256
                0xc07bu -> CipherSuite.TlsRsaWithCamellia256GcmSha384
                0xc07cu -> CipherSuite.TlsDheRsaWithCamellia128GcmSha256
                0xc07du -> CipherSuite.TlsDheRsaWithCamellia256GcmSha384
                0xc07eu -> CipherSuite.TlsDhRsaWithCamellia128GcmSha256
                0xc07fu -> CipherSuite.TlsDhRsaWithCamellia256GcmSha384
                0xc080u -> CipherSuite.TlsDheDssWithCamellia128GcmSha256
                0xc081u -> CipherSuite.TlsDheDssWithCamellia256GcmSha384
                0xc082u -> CipherSuite.TlsDhDssWithCamellia128GcmSha256
                0xc083u -> CipherSuite.TlsDhDssWithCamellia256GcmSha384
                0xc084u -> CipherSuite.TlsDhAnonWithCamellia128GcmSha256
                0xc085u -> CipherSuite.TlsDhAnonWithCamellia256GcmSha384
                0xc086u -> CipherSuite.TlsEcdheEcdsaWithCamellia128GcmSha256
                0xc087u -> CipherSuite.TlsEcdheEcdsaWithCamellia256GcmSha384
                0xc088u -> CipherSuite.TlsEcdhEcdsaWithCamellia128GcmSha256
                0xc089u -> CipherSuite.TlsEcdhEcdsaWithCamellia256GcmSha384
                0xc08au -> CipherSuite.TlsEcdheRsaWithCamellia128GcmSha256
                0xc08bu -> CipherSuite.TlsEcdheRsaWithCamellia256GcmSha384
                0xc08cu -> CipherSuite.TlsEcdhRsaWithCamellia128GcmSha256
                0xc08du -> CipherSuite.TlsEcdhRsaWithCamellia256GcmSha384
                0xc08eu -> CipherSuite.TlsPskWithCamellia128GcmSha256
                0xc08fu -> CipherSuite.TlsPskWithCamellia256GcmSha384
                0xc090u -> CipherSuite.TlsDhePskWithCamellia128GcmSha256
                0xc091u -> CipherSuite.TlsDhePskWithCamellia256GcmSha384
                0xc092u -> CipherSuite.TlsRsaPskWithCamellia128GcmSha256
                0xc093u -> CipherSuite.TlsRsaPskWithCamellia256GcmSha384
                0xc094u -> CipherSuite.TlsPskWithCamellia128CbcSha256
                0xc095u -> CipherSuite.TlsPskWithCamellia256CbcSha384
                0xc096u -> CipherSuite.TlsDhePskWithCamellia128CbcSha256
                0xc097u -> CipherSuite.TlsDhePskWithCamellia256CbcSha384
                0xc098u -> CipherSuite.TlsRsaPskWithCamellia128CbcSha256
                0xc099u -> CipherSuite.TlsRsaPskWithCamellia256CbcSha384
                0xc09au -> CipherSuite.TlsEcdhePskWithCamellia128CbcSha256
                0xc09bu -> CipherSuite.TlsEcdhePskWithCamellia256CbcSha384
                0xc09cu -> CipherSuite.TlsRsaWithAes128Ccm
                0xc09du -> CipherSuite.TlsRsaWithAes256Ccm
                0xc09eu -> CipherSuite.TlsDheRsaWithAes128Ccm
                0xc09fu -> CipherSuite.TlsDheRsaWithAes256Ccm
                0xc0a0u -> CipherSuite.TlsRsaWithAes128Ccm8
                0xc0a1u -> CipherSuite.TlsRsaWithAes256Ccm8
                0xc0a2u -> CipherSuite.TlsDheRsaWithAes128Ccm8
                0xc0a3u -> CipherSuite.TlsDheRsaWithAes256Ccm8
                0xc0a4u -> CipherSuite.TlsPskWithAes128Ccm
                0xc0a5u -> CipherSuite.TlsPskWithAes256Ccm
                0xc0a6u -> CipherSuite.TlsDhePskWithAes128Ccm
                0xc0a7u -> CipherSuite.TlsDhePskWithAes256Ccm
                0xc0a8u -> CipherSuite.TlsPskWithAes128Ccm8
                0xc0a9u -> CipherSuite.TlsPskWithAes256Ccm8
                0xc0aau -> CipherSuite.TlsPskDheWithAes128Ccm8
                0xc0abu -> CipherSuite.TlsPskDheWithAes256Ccm8
                0xc0acu -> CipherSuite.TlsEcdheEcdsaWithAes128Ccm
                0xc0adu -> CipherSuite.TlsEcdheEcdsaWithAes256Ccm
                0xc0aeu -> CipherSuite.TlsEcdheEcdsaWithAes128Ccm8
                0xc0afu -> CipherSuite.TlsEcdheEcdsaWithAes256Ccm8
                0xccaau -> CipherSuite.TlsDheRsaWithChacha20Poly1305Sha256
                0xccabu -> CipherSuite.TlsPskWithChacha20Poly1305Sha256
                0xccacu -> CipherSuite.TlsEcdhePskWithChacha20Poly1305Sha256
                0xccadu -> CipherSuite.TlsDhePskWithChacha20Poly1305Sha256
                0xccaeu -> CipherSuite.TlsRsaPskWithChacha20Poly1305Sha256
                0xfefeu -> CipherSuite.SslRsaFipsWithDesCbcSha
                0xfeffu -> CipherSuite.SslRsaFipsWith3desEdeCbcSha
                else -> {
                    val x1 = x
                    CipherSuite.Unknown(x1)
                }
            }
    }
}

public fun fromUShort(value: CipherSuite): UShort =
    when (value) {
        CipherSuite.TlsNullWithNullNull -> 0x0000u
        CipherSuite.TlsPskWithAes128GcmSha256 -> 0x00a8u
        CipherSuite.TlsPskWithAes256GcmSha384 -> 0x00a9u
        CipherSuite.TlsEmptyRenegotiationInfoScsv -> 0x00ffu
        CipherSuite.Tls13Aes128GcmSha256 -> 0x1301u
        CipherSuite.Tls13Aes256GcmSha384 -> 0x1302u
        CipherSuite.Tls13Chacha20Poly1305Sha256 -> 0x1303u
        CipherSuite.Tls13Aes128CcmSha256 -> 0x1304u
        CipherSuite.Tls13Aes128Ccm8Sha256 -> 0x1305u
        CipherSuite.TlsEcdheEcdsaWithAes128CbcSha -> 0xc009u
        CipherSuite.TlsEcdheEcdsaWithAes256CbcSha -> 0xc00au
        CipherSuite.TlsEcdheRsaWithAes128CbcSha -> 0xc013u
        CipherSuite.TlsEcdheRsaWithAes256CbcSha -> 0xc014u
        CipherSuite.TlsEcdheEcdsaWithAes128CbcSha256 -> 0xc023u
        CipherSuite.TlsEcdheEcdsaWithAes256CbcSha384 -> 0xc024u
        CipherSuite.TlsEcdheRsaWithAes128CbcSha256 -> 0xc027u
        CipherSuite.TlsEcdheRsaWithAes256CbcSha384 -> 0xc028u
        CipherSuite.TlsEcdheEcdsaWithAes128GcmSha256 -> 0xc02bu
        CipherSuite.TlsEcdheEcdsaWithAes256GcmSha384 -> 0xc02cu
        CipherSuite.TlsEcdheRsaWithAes128GcmSha256 -> 0xc02fu
        CipherSuite.TlsEcdheRsaWithAes256GcmSha384 -> 0xc030u
        CipherSuite.TlsEcdheRsaWithChacha20Poly1305Sha256 -> 0xcca8u
        CipherSuite.TlsEcdheEcdsaWithChacha20Poly1305Sha256 -> 0xcca9u
        CipherSuite.TlsRsaWithNullMd5 -> 0x0001u
        CipherSuite.TlsRsaWithNullSha -> 0x0002u
        CipherSuite.TlsRsaExportWithRc440Md5 -> 0x0003u
        CipherSuite.TlsRsaWithRc4128Md5 -> 0x0004u
        CipherSuite.TlsRsaWithRc4128Sha -> 0x0005u
        CipherSuite.TlsRsaExportWithRc2Cbc40Md5 -> 0x0006u
        CipherSuite.TlsRsaWithIdeaCbcSha -> 0x0007u
        CipherSuite.TlsRsaExportWithDes40CbcSha -> 0x0008u
        CipherSuite.TlsRsaWithDesCbcSha -> 0x0009u
        CipherSuite.TlsRsaWith3desEdeCbcSha -> 0x000au
        CipherSuite.TlsDhDssExportWithDes40CbcSha -> 0x000bu
        CipherSuite.TlsDhDssWithDesCbcSha -> 0x000cu
        CipherSuite.TlsDhDssWith3desEdeCbcSha -> 0x000du
        CipherSuite.TlsDhRsaExportWithDes40CbcSha -> 0x000eu
        CipherSuite.TlsDhRsaWithDesCbcSha -> 0x000fu
        CipherSuite.TlsDhRsaWith3desEdeCbcSha -> 0x0010u
        CipherSuite.TlsDheDssExportWithDes40CbcSha -> 0x0011u
        CipherSuite.TlsDheDssWithDesCbcSha -> 0x0012u
        CipherSuite.TlsDheDssWith3desEdeCbcSha -> 0x0013u
        CipherSuite.TlsDheRsaExportWithDes40CbcSha -> 0x0014u
        CipherSuite.TlsDheRsaWithDesCbcSha -> 0x0015u
        CipherSuite.TlsDheRsaWith3desEdeCbcSha -> 0x0016u
        CipherSuite.TlsDhAnonExportWithRc440Md5 -> 0x0017u
        CipherSuite.TlsDhAnonWithRc4128Md5 -> 0x0018u
        CipherSuite.TlsDhAnonExportWithDes40CbcSha -> 0x0019u
        CipherSuite.TlsDhAnonWithDesCbcSha -> 0x001au
        CipherSuite.TlsDhAnonWith3desEdeCbcSha -> 0x001bu
        CipherSuite.SslFortezzaKeaWithNullSha -> 0x001cu
        CipherSuite.SslFortezzaKeaWithFortezzaCbcSha -> 0x001du
        CipherSuite.TlsKrb5WithDesCbcShaOrSslFortezzaKeaWithRc4128Sha -> 0x001eu
        CipherSuite.TlsKrb5With3desEdeCbcSha -> 0x001fu
        CipherSuite.TlsKrb5WithRc4128Sha -> 0x0020u
        CipherSuite.TlsKrb5WithIdeaCbcSha -> 0x0021u
        CipherSuite.TlsKrb5WithDesCbcMd5 -> 0x0022u
        CipherSuite.TlsKrb5With3desEdeCbcMd5 -> 0x0023u
        CipherSuite.TlsKrb5WithRc4128Md5 -> 0x0024u
        CipherSuite.TlsKrb5WithIdeaCbcMd5 -> 0x0025u
        CipherSuite.TlsKrb5ExportWithDesCbc40Sha -> 0x0026u
        CipherSuite.TlsKrb5ExportWithRc2Cbc40Sha -> 0x0027u
        CipherSuite.TlsKrb5ExportWithRc440Sha -> 0x0028u
        CipherSuite.TlsKrb5ExportWithDesCbc40Md5 -> 0x0029u
        CipherSuite.TlsKrb5ExportWithRc2Cbc40Md5 -> 0x002au
        CipherSuite.TlsKrb5ExportWithRc440Md5 -> 0x002bu
        CipherSuite.TlsPskWithNullSha -> 0x002cu
        CipherSuite.TlsDhePskWithNullSha -> 0x002du
        CipherSuite.TlsRsaPskWithNullSha -> 0x002eu
        CipherSuite.TlsRsaWithAes128CbcSha -> 0x002fu
        CipherSuite.TlsDhDssWithAes128CbcSha -> 0x0030u
        CipherSuite.TlsDhRsaWithAes128CbcSha -> 0x0031u
        CipherSuite.TlsDheDssWithAes128CbcSha -> 0x0032u
        CipherSuite.TlsDheRsaWithAes128CbcSha -> 0x0033u
        CipherSuite.TlsDhAnonWithAes128CbcSha -> 0x0034u
        CipherSuite.TlsRsaWithAes256CbcSha -> 0x0035u
        CipherSuite.TlsDhDssWithAes256CbcSha -> 0x0036u
        CipherSuite.TlsDhRsaWithAes256CbcSha -> 0x0037u
        CipherSuite.TlsDheDssWithAes256CbcSha -> 0x0038u
        CipherSuite.TlsDheRsaWithAes256CbcSha -> 0x0039u
        CipherSuite.TlsDhAnonWithAes256CbcSha -> 0x003au
        CipherSuite.TlsRsaWithNullSha256 -> 0x003bu
        CipherSuite.TlsRsaWithAes128CbcSha256 -> 0x003cu
        CipherSuite.TlsRsaWithAes256CbcSha256 -> 0x003du
        CipherSuite.TlsDhDssWithAes128CbcSha256 -> 0x003eu
        CipherSuite.TlsDhRsaWithAes128CbcSha256 -> 0x003fu
        CipherSuite.TlsDheDssWithAes128CbcSha256 -> 0x0040u
        CipherSuite.TlsRsaWithCamellia128CbcSha -> 0x0041u
        CipherSuite.TlsDhDssWithCamellia128CbcSha -> 0x0042u
        CipherSuite.TlsDhRsaWithCamellia128CbcSha -> 0x0043u
        CipherSuite.TlsDheDssWithCamellia128CbcSha -> 0x0044u
        CipherSuite.TlsDheRsaWithCamellia128CbcSha -> 0x0045u
        CipherSuite.TlsDhAnonWithCamellia128CbcSha -> 0x0046u
        CipherSuite.TlsEcdhEcdsaWithNullShaDraft -> 0x0047u
        CipherSuite.TlsEcdhEcdsaWithRc4128ShaDraft -> 0x0048u
        CipherSuite.TlsEcdhEcdsaWithDesCbcShaDraft -> 0x0049u
        CipherSuite.TlsEcdhEcdsaWith3desEdeCbcShaDraft -> 0x004au
        CipherSuite.TlsEcdhEcdsaWithAes128CbcShaDraft -> 0x004bu
        CipherSuite.TlsEcdhEcdsaWithAes256CbcShaDraft -> 0x004cu
        CipherSuite.TlsEcdhEcnraWithDesCbcShaDraft -> 0x004du
        CipherSuite.TlsEcdhEcnraWith3desEdeCbcShaDraft -> 0x004eu
        CipherSuite.TlsEcmqvEcdsaNullShaDraft -> 0x004fu
        CipherSuite.TlsEcmqvEcdsaWithRc4128ShaDraft -> 0x0050u
        CipherSuite.TlsEcmqvEcdsaWithDesCbcShaDraft -> 0x0051u
        CipherSuite.TlsEcmqvEcdsaWith3desEdeCbcShaDraft -> 0x0052u
        CipherSuite.TlsEcmqvEcnraNullShaDraft -> 0x0053u
        CipherSuite.TlsEcmqvEcnraWithRc4128ShaDraft -> 0x0054u
        CipherSuite.TlsEcmqvEcnraWithDesCbcShaDraft -> 0x0055u
        CipherSuite.TlsEcmqvEcnraWith3desEdeCbcShaDraft -> 0x0056u
        CipherSuite.TlsEcdhAnonNullWithShaDraft -> 0x0057u
        CipherSuite.TlsEcdhAnonWithRc4128ShaDraft -> 0x0058u
        CipherSuite.TlsEcdhAnonWithDesCbcShaDraft -> 0x0059u
        CipherSuite.TlsEcdhAnonWith3desEdeCbcShaDraft -> 0x005au
        CipherSuite.TlsEcdhAnonExportWithDes40CbcShaDraft -> 0x005bu
        CipherSuite.TlsEcdhAnonExportWithRc440ShaDraft -> 0x005cu
        CipherSuite.TlsRsaExport1024WithRc456Md5 -> 0x0060u
        CipherSuite.TlsRsaExport1024WithRc2Cbc56Md5 -> 0x0061u
        CipherSuite.TlsRsaExport1024WithDesCbcSha -> 0x0062u
        CipherSuite.TlsDheDssExport1024WithDesCbcSha -> 0x0063u
        CipherSuite.TlsRsaExport1024WithRc456Sha -> 0x0064u
        CipherSuite.TlsDheDssExport1024WithRc456Sha -> 0x0065u
        CipherSuite.TlsDheDssWithRc4128Sha -> 0x0066u
        CipherSuite.TlsDheRsaWithAes128CbcSha256 -> 0x0067u
        CipherSuite.TlsDhDssWithAes256CbcSha256 -> 0x0068u
        CipherSuite.TlsDhRsaWithAes256CbcSha256 -> 0x0069u
        CipherSuite.TlsDheDssWithAes256CbcSha256 -> 0x006au
        CipherSuite.TlsDheRsaWithAes256CbcSha256 -> 0x006bu
        CipherSuite.TlsDhAnonWithAes128CbcSha256 -> 0x006cu
        CipherSuite.TlsDhAnonWithAes256CbcSha256 -> 0x006du
        CipherSuite.TlsDheDssWith3desEdeCbcRmd -> 0x0072u
        CipherSuite.TlsDheDssWithAes128CbcRmd -> 0x0073u
        CipherSuite.TlsDheDssWithAes256CbcRmd -> 0x0074u
        CipherSuite.TlsDheRsaWith3desEdeCbcRmd -> 0x0077u
        CipherSuite.TlsDheRsaWithAes128CbcRmd -> 0x0078u
        CipherSuite.TlsDheRsaWithAes256CbcRmd -> 0x0079u
        CipherSuite.TlsRsaWith3desEdeCbcRmd -> 0x007cu
        CipherSuite.TlsRsaWithAes128CbcRmd -> 0x007du
        CipherSuite.TlsRsaWithAes256CbcRmd -> 0x007eu
        CipherSuite.TlsGostr341094With28147CntImit -> 0x0080u
        CipherSuite.TlsGostr341001With28147CntImit -> 0x0081u
        CipherSuite.TlsGostr341094WithNullGostr3411 -> 0x0082u
        CipherSuite.TlsGostr341001WithNullGostr3411 -> 0x0083u
        CipherSuite.TlsRsaWithCamellia256CbcSha -> 0x0084u
        CipherSuite.TlsDhDssWithCamellia256CbcSha -> 0x0085u
        CipherSuite.TlsDhRsaWithCamellia256CbcSha -> 0x0086u
        CipherSuite.TlsDheDssWithCamellia256CbcSha -> 0x0087u
        CipherSuite.TlsDheRsaWithCamellia256CbcSha -> 0x0088u
        CipherSuite.TlsDhAnonWithCamellia256CbcSha -> 0x0089u
        CipherSuite.TlsPskWithRc4128Sha -> 0x008au
        CipherSuite.TlsPskWith3desEdeCbcSha -> 0x008bu
        CipherSuite.TlsPskWithAes128CbcSha -> 0x008cu
        CipherSuite.TlsPskWithAes256CbcSha -> 0x008du
        CipherSuite.TlsDhePskWithRc4128Sha -> 0x008eu
        CipherSuite.TlsDhePskWith3desEdeCbcSha -> 0x008fu
        CipherSuite.TlsDhePskWithAes128CbcSha -> 0x0090u
        CipherSuite.TlsDhePskWithAes256CbcSha -> 0x0091u
        CipherSuite.TlsRsaPskWithRc4128Sha -> 0x0092u
        CipherSuite.TlsRsaPskWith3desEdeCbcSha -> 0x0093u
        CipherSuite.TlsRsaPskWithAes128CbcSha -> 0x0094u
        CipherSuite.TlsRsaPskWithAes256CbcSha -> 0x0095u
        CipherSuite.TlsRsaWithSeedCbcSha -> 0x0096u
        CipherSuite.TlsDhDssWithSeedCbcSha -> 0x0097u
        CipherSuite.TlsDhRsaWithSeedCbcSha -> 0x0098u
        CipherSuite.TlsDheDssWithSeedCbcSha -> 0x0099u
        CipherSuite.TlsDheRsaWithSeedCbcSha -> 0x009au
        CipherSuite.TlsDhAnonWithSeedCbcSha -> 0x009bu
        CipherSuite.TlsRsaWithAes128GcmSha256 -> 0x009cu
        CipherSuite.TlsRsaWithAes256GcmSha384 -> 0x009du
        CipherSuite.TlsDheRsaWithAes128GcmSha256 -> 0x009eu
        CipherSuite.TlsDheRsaWithAes256GcmSha384 -> 0x009fu
        CipherSuite.TlsDhRsaWithAes128GcmSha256 -> 0x00a0u
        CipherSuite.TlsDhRsaWithAes256GcmSha384 -> 0x00a1u
        CipherSuite.TlsDheDssWithAes128GcmSha256 -> 0x00a2u
        CipherSuite.TlsDheDssWithAes256GcmSha384 -> 0x00a3u
        CipherSuite.TlsDhDssWithAes128GcmSha256 -> 0x00a4u
        CipherSuite.TlsDhDssWithAes256GcmSha384 -> 0x00a5u
        CipherSuite.TlsDhAnonWithAes128GcmSha256 -> 0x00a6u
        CipherSuite.TlsDhAnonWithAes256GcmSha384 -> 0x00a7u
        CipherSuite.TlsDhePskWithAes128GcmSha256 -> 0x00aau
        CipherSuite.TlsDhePskWithAes256GcmSha384 -> 0x00abu
        CipherSuite.TlsRsaPskWithAes128GcmSha256 -> 0x00acu
        CipherSuite.TlsRsaPskWithAes256GcmSha384 -> 0x00adu
        CipherSuite.TlsPskWithAes128CbcSha256 -> 0x00aeu
        CipherSuite.TlsPskWithAes256CbcSha384 -> 0x00afu
        CipherSuite.TlsPskWithNullSha256 -> 0x00b0u
        CipherSuite.TlsPskWithNullSha384 -> 0x00b1u
        CipherSuite.TlsDhePskWithAes128CbcSha256 -> 0x00b2u
        CipherSuite.TlsDhePskWithAes256CbcSha384 -> 0x00b3u
        CipherSuite.TlsDhePskWithNullSha256 -> 0x00b4u
        CipherSuite.TlsDhePskWithNullSha384 -> 0x00b5u
        CipherSuite.TlsRsaPskWithAes128CbcSha256 -> 0x00b6u
        CipherSuite.TlsRsaPskWithAes256CbcSha384 -> 0x00b7u
        CipherSuite.TlsRsaPskWithNullSha256 -> 0x00b8u
        CipherSuite.TlsRsaPskWithNullSha384 -> 0x00b9u
        CipherSuite.TlsRsaWithCamellia128CbcSha256 -> 0x00bau
        CipherSuite.TlsDhDssWithCamellia128CbcSha256 -> 0x00bbu
        CipherSuite.TlsDhRsaWithCamellia128CbcSha256 -> 0x00bcu
        CipherSuite.TlsDheDssWithCamellia128CbcSha256 -> 0x00bdu
        CipherSuite.TlsDheRsaWithCamellia128CbcSha256 -> 0x00beu
        CipherSuite.TlsDhAnonWithCamellia128CbcSha256 -> 0x00bfu
        CipherSuite.TlsRsaWithCamellia256CbcSha256 -> 0x00c0u
        CipherSuite.TlsDhDssWithCamellia256CbcSha256 -> 0x00c1u
        CipherSuite.TlsDhRsaWithCamellia256CbcSha256 -> 0x00c2u
        CipherSuite.TlsDheDssWithCamellia256CbcSha256 -> 0x00c3u
        CipherSuite.TlsDheRsaWithCamellia256CbcSha256 -> 0x00c4u
        CipherSuite.TlsDhAnonWithCamellia256CbcSha256 -> 0x00c5u
        CipherSuite.TlsEcdhEcdsaWithNullSha -> 0xc001u
        CipherSuite.TlsEcdhEcdsaWithRc4128Sha -> 0xc002u
        CipherSuite.TlsEcdhEcdsaWith3desEdeCbcSha -> 0xc003u
        CipherSuite.TlsEcdhEcdsaWithAes128CbcSha -> 0xc004u
        CipherSuite.TlsEcdhEcdsaWithAes256CbcSha -> 0xc005u
        CipherSuite.TlsEcdheEcdsaWithNullSha -> 0xc006u
        CipherSuite.TlsEcdheEcdsaWithRc4128Sha -> 0xc007u
        CipherSuite.TlsEcdheEcdsaWith3desEdeCbcSha -> 0xc008u
        CipherSuite.TlsEcdhRsaWithNullSha -> 0xc00bu
        CipherSuite.TlsEcdhRsaWithRc4128Sha -> 0xc00cu
        CipherSuite.TlsEcdhRsaWith3desEdeCbcSha -> 0xc00du
        CipherSuite.TlsEcdhRsaWithAes128CbcSha -> 0xc00eu
        CipherSuite.TlsEcdhRsaWithAes256CbcSha -> 0xc00fu
        CipherSuite.TlsEcdheRsaWithNullSha -> 0xc010u
        CipherSuite.TlsEcdheRsaWithRc4128Sha -> 0xc011u
        CipherSuite.TlsEcdheRsaWith3desEdeCbcSha -> 0xc012u
        CipherSuite.TlsEcdhAnonWithNullSha -> 0xc015u
        CipherSuite.TlsEcdhAnonWithRc4128Sha -> 0xc016u
        CipherSuite.TlsEcdhAnonWith3desEdeCbcSha -> 0xc017u
        CipherSuite.TlsEcdhAnonWithAes128CbcSha -> 0xc018u
        CipherSuite.TlsEcdhAnonWithAes256CbcSha -> 0xc019u
        CipherSuite.TlsSrpShaWith3desEdeCbcSha -> 0xc01au
        CipherSuite.TlsSrpShaRsaWith3desEdeCbcSha -> 0xc01bu
        CipherSuite.TlsSrpShaDssWith3desEdeCbcSha -> 0xc01cu
        CipherSuite.TlsSrpShaWithAes128CbcSha -> 0xc01du
        CipherSuite.TlsSrpShaRsaWithAes128CbcSha -> 0xc01eu
        CipherSuite.TlsSrpShaDssWithAes128CbcSha -> 0xc01fu
        CipherSuite.TlsSrpShaWithAes256CbcSha -> 0xc020u
        CipherSuite.TlsSrpShaRsaWithAes256CbcSha -> 0xc021u
        CipherSuite.TlsSrpShaDssWithAes256CbcSha -> 0xc022u
        CipherSuite.TlsEcdhEcdsaWithAes128CbcSha256 -> 0xc025u
        CipherSuite.TlsEcdhEcdsaWithAes256CbcSha384 -> 0xc026u
        CipherSuite.TlsEcdhRsaWithAes128CbcSha256 -> 0xc029u
        CipherSuite.TlsEcdhRsaWithAes256CbcSha384 -> 0xc02au
        CipherSuite.TlsEcdhEcdsaWithAes128GcmSha256 -> 0xc02du
        CipherSuite.TlsEcdhEcdsaWithAes256GcmSha384 -> 0xc02eu
        CipherSuite.TlsEcdhRsaWithAes128GcmSha256 -> 0xc031u
        CipherSuite.TlsEcdhRsaWithAes256GcmSha384 -> 0xc032u
        CipherSuite.TlsEcdhePskWithRc4128Sha -> 0xc033u
        CipherSuite.TlsEcdhePskWith3desEdeCbcSha -> 0xc034u
        CipherSuite.TlsEcdhePskWithAes128CbcSha -> 0xc035u
        CipherSuite.TlsEcdhePskWithAes256CbcSha -> 0xc036u
        CipherSuite.TlsEcdhePskWithAes128CbcSha256 -> 0xc037u
        CipherSuite.TlsEcdhePskWithAes256CbcSha384 -> 0xc038u
        CipherSuite.TlsEcdhePskWithNullSha -> 0xc039u
        CipherSuite.TlsEcdhePskWithNullSha256 -> 0xc03au
        CipherSuite.TlsEcdhePskWithNullSha384 -> 0xc03bu
        CipherSuite.TlsRsaWithAria128CbcSha256 -> 0xc03cu
        CipherSuite.TlsRsaWithAria256CbcSha384 -> 0xc03du
        CipherSuite.TlsDhDssWithAria128CbcSha256 -> 0xc03eu
        CipherSuite.TlsDhDssWithAria256CbcSha384 -> 0xc03fu
        CipherSuite.TlsDhRsaWithAria128CbcSha256 -> 0xc040u
        CipherSuite.TlsDhRsaWithAria256CbcSha384 -> 0xc041u
        CipherSuite.TlsDheDssWithAria128CbcSha256 -> 0xc042u
        CipherSuite.TlsDheDssWithAria256CbcSha384 -> 0xc043u
        CipherSuite.TlsDheRsaWithAria128CbcSha256 -> 0xc044u
        CipherSuite.TlsDheRsaWithAria256CbcSha384 -> 0xc045u
        CipherSuite.TlsDhAnonWithAria128CbcSha256 -> 0xc046u
        CipherSuite.TlsDhAnonWithAria256CbcSha384 -> 0xc047u
        CipherSuite.TlsEcdheEcdsaWithAria128CbcSha256 -> 0xc048u
        CipherSuite.TlsEcdheEcdsaWithAria256CbcSha384 -> 0xc049u
        CipherSuite.TlsEcdhEcdsaWithAria128CbcSha256 -> 0xc04au
        CipherSuite.TlsEcdhEcdsaWithAria256CbcSha384 -> 0xc04bu
        CipherSuite.TlsEcdheRsaWithAria128CbcSha256 -> 0xc04cu
        CipherSuite.TlsEcdheRsaWithAria256CbcSha384 -> 0xc04du
        CipherSuite.TlsEcdhRsaWithAria128CbcSha256 -> 0xc04eu
        CipherSuite.TlsEcdhRsaWithAria256CbcSha384 -> 0xc04fu
        CipherSuite.TlsRsaWithAria128GcmSha256 -> 0xc050u
        CipherSuite.TlsRsaWithAria256GcmSha384 -> 0xc051u
        CipherSuite.TlsDheRsaWithAria128GcmSha256 -> 0xc052u
        CipherSuite.TlsDheRsaWithAria256GcmSha384 -> 0xc053u
        CipherSuite.TlsDhRsaWithAria128GcmSha256 -> 0xc054u
        CipherSuite.TlsDhRsaWithAria256GcmSha384 -> 0xc055u
        CipherSuite.TlsDheDssWithAria128GcmSha256 -> 0xc056u
        CipherSuite.TlsDheDssWithAria256GcmSha384 -> 0xc057u
        CipherSuite.TlsDhDssWithAria128GcmSha256 -> 0xc058u
        CipherSuite.TlsDhDssWithAria256GcmSha384 -> 0xc059u
        CipherSuite.TlsDhAnonWithAria128GcmSha256 -> 0xc05au
        CipherSuite.TlsDhAnonWithAria256GcmSha384 -> 0xc05bu
        CipherSuite.TlsEcdheEcdsaWithAria128GcmSha256 -> 0xc05cu
        CipherSuite.TlsEcdheEcdsaWithAria256GcmSha384 -> 0xc05du
        CipherSuite.TlsEcdhEcdsaWithAria128GcmSha256 -> 0xc05eu
        CipherSuite.TlsEcdhEcdsaWithAria256GcmSha384 -> 0xc05fu
        CipherSuite.TlsEcdheRsaWithAria128GcmSha256 -> 0xc060u
        CipherSuite.TlsEcdheRsaWithAria256GcmSha384 -> 0xc061u
        CipherSuite.TlsEcdhRsaWithAria128GcmSha256 -> 0xc062u
        CipherSuite.TlsEcdhRsaWithAria256GcmSha384 -> 0xc063u
        CipherSuite.TlsPskWithAria128CbcSha256 -> 0xc064u
        CipherSuite.TlsPskWithAria256CbcSha384 -> 0xc065u
        CipherSuite.TlsDhePskWithAria128CbcSha256 -> 0xc066u
        CipherSuite.TlsDhePskWithAria256CbcSha384 -> 0xc067u
        CipherSuite.TlsRsaPskWithAria128CbcSha256 -> 0xc068u
        CipherSuite.TlsRsaPskWithAria256CbcSha384 -> 0xc069u
        CipherSuite.TlsPskWithAria128GcmSha256 -> 0xc06au
        CipherSuite.TlsPskWithAria256GcmSha384 -> 0xc06bu
        CipherSuite.TlsDhePskWithAria128GcmSha256 -> 0xc06cu
        CipherSuite.TlsDhePskWithAria256GcmSha384 -> 0xc06du
        CipherSuite.TlsRsaPskWithAria128GcmSha256 -> 0xc06eu
        CipherSuite.TlsRsaPskWithAria256GcmSha384 -> 0xc06fu
        CipherSuite.TlsEcdhePskWithAria128CbcSha256 -> 0xc070u
        CipherSuite.TlsEcdhePskWithAria256CbcSha384 -> 0xc071u
        CipherSuite.TlsEcdheEcdsaWithCamellia128CbcSha256 -> 0xc072u
        CipherSuite.TlsEcdheEcdsaWithCamellia256CbcSha384 -> 0xc073u
        CipherSuite.TlsEcdhEcdsaWithCamellia128CbcSha256 -> 0xc074u
        CipherSuite.TlsEcdhEcdsaWithCamellia256CbcSha384 -> 0xc075u
        CipherSuite.TlsEcdheRsaWithCamellia128CbcSha256 -> 0xc076u
        CipherSuite.TlsEcdheRsaWithCamellia256CbcSha384 -> 0xc077u
        CipherSuite.TlsEcdhRsaWithCamellia128CbcSha256 -> 0xc078u
        CipherSuite.TlsEcdhRsaWithCamellia256CbcSha384 -> 0xc079u
        CipherSuite.TlsRsaWithCamellia128GcmSha256 -> 0xc07au
        CipherSuite.TlsRsaWithCamellia256GcmSha384 -> 0xc07bu
        CipherSuite.TlsDheRsaWithCamellia128GcmSha256 -> 0xc07cu
        CipherSuite.TlsDheRsaWithCamellia256GcmSha384 -> 0xc07du
        CipherSuite.TlsDhRsaWithCamellia128GcmSha256 -> 0xc07eu
        CipherSuite.TlsDhRsaWithCamellia256GcmSha384 -> 0xc07fu
        CipherSuite.TlsDheDssWithCamellia128GcmSha256 -> 0xc080u
        CipherSuite.TlsDheDssWithCamellia256GcmSha384 -> 0xc081u
        CipherSuite.TlsDhDssWithCamellia128GcmSha256 -> 0xc082u
        CipherSuite.TlsDhDssWithCamellia256GcmSha384 -> 0xc083u
        CipherSuite.TlsDhAnonWithCamellia128GcmSha256 -> 0xc084u
        CipherSuite.TlsDhAnonWithCamellia256GcmSha384 -> 0xc085u
        CipherSuite.TlsEcdheEcdsaWithCamellia128GcmSha256 -> 0xc086u
        CipherSuite.TlsEcdheEcdsaWithCamellia256GcmSha384 -> 0xc087u
        CipherSuite.TlsEcdhEcdsaWithCamellia128GcmSha256 -> 0xc088u
        CipherSuite.TlsEcdhEcdsaWithCamellia256GcmSha384 -> 0xc089u
        CipherSuite.TlsEcdheRsaWithCamellia128GcmSha256 -> 0xc08au
        CipherSuite.TlsEcdheRsaWithCamellia256GcmSha384 -> 0xc08bu
        CipherSuite.TlsEcdhRsaWithCamellia128GcmSha256 -> 0xc08cu
        CipherSuite.TlsEcdhRsaWithCamellia256GcmSha384 -> 0xc08du
        CipherSuite.TlsPskWithCamellia128GcmSha256 -> 0xc08eu
        CipherSuite.TlsPskWithCamellia256GcmSha384 -> 0xc08fu
        CipherSuite.TlsDhePskWithCamellia128GcmSha256 -> 0xc090u
        CipherSuite.TlsDhePskWithCamellia256GcmSha384 -> 0xc091u
        CipherSuite.TlsRsaPskWithCamellia128GcmSha256 -> 0xc092u
        CipherSuite.TlsRsaPskWithCamellia256GcmSha384 -> 0xc093u
        CipherSuite.TlsPskWithCamellia128CbcSha256 -> 0xc094u
        CipherSuite.TlsPskWithCamellia256CbcSha384 -> 0xc095u
        CipherSuite.TlsDhePskWithCamellia128CbcSha256 -> 0xc096u
        CipherSuite.TlsDhePskWithCamellia256CbcSha384 -> 0xc097u
        CipherSuite.TlsRsaPskWithCamellia128CbcSha256 -> 0xc098u
        CipherSuite.TlsRsaPskWithCamellia256CbcSha384 -> 0xc099u
        CipherSuite.TlsEcdhePskWithCamellia128CbcSha256 -> 0xc09au
        CipherSuite.TlsEcdhePskWithCamellia256CbcSha384 -> 0xc09bu
        CipherSuite.TlsRsaWithAes128Ccm -> 0xc09cu
        CipherSuite.TlsRsaWithAes256Ccm -> 0xc09du
        CipherSuite.TlsDheRsaWithAes128Ccm -> 0xc09eu
        CipherSuite.TlsDheRsaWithAes256Ccm -> 0xc09fu
        CipherSuite.TlsRsaWithAes128Ccm8 -> 0xc0a0u
        CipherSuite.TlsRsaWithAes256Ccm8 -> 0xc0a1u
        CipherSuite.TlsDheRsaWithAes128Ccm8 -> 0xc0a2u
        CipherSuite.TlsDheRsaWithAes256Ccm8 -> 0xc0a3u
        CipherSuite.TlsPskWithAes128Ccm -> 0xc0a4u
        CipherSuite.TlsPskWithAes256Ccm -> 0xc0a5u
        CipherSuite.TlsDhePskWithAes128Ccm -> 0xc0a6u
        CipherSuite.TlsDhePskWithAes256Ccm -> 0xc0a7u
        CipherSuite.TlsPskWithAes128Ccm8 -> 0xc0a8u
        CipherSuite.TlsPskWithAes256Ccm8 -> 0xc0a9u
        CipherSuite.TlsPskDheWithAes128Ccm8 -> 0xc0aau
        CipherSuite.TlsPskDheWithAes256Ccm8 -> 0xc0abu
        CipherSuite.TlsEcdheEcdsaWithAes128Ccm -> 0xc0acu
        CipherSuite.TlsEcdheEcdsaWithAes256Ccm -> 0xc0adu
        CipherSuite.TlsEcdheEcdsaWithAes128Ccm8 -> 0xc0aeu
        CipherSuite.TlsEcdheEcdsaWithAes256Ccm8 -> 0xc0afu
        CipherSuite.TlsDheRsaWithChacha20Poly1305Sha256 -> 0xccaau
        CipherSuite.TlsPskWithChacha20Poly1305Sha256 -> 0xccabu
        CipherSuite.TlsEcdhePskWithChacha20Poly1305Sha256 -> 0xccacu
        CipherSuite.TlsDhePskWithChacha20Poly1305Sha256 -> 0xccadu
        CipherSuite.TlsRsaPskWithChacha20Poly1305Sha256 -> 0xccaeu
        CipherSuite.SslRsaFipsWithDesCbcSha -> 0xfefeu
        CipherSuite.SslRsaFipsWith3desEdeCbcSha -> 0xfeffu
        is CipherSuite.Unknown -> {
            val (x) = value
            x
        }
    }

/**
 * The `SignatureScheme` TLS protocol enum.  Values in this enum are taken
 * from the various RFCs covering TLS, and are listed by IANA.
 * The `Unknown` item is used when processing unrecognised ordinals.
 */
public sealed class SignatureScheme : Codec {
    public data object RsaPkcs1Sha1 : SignatureScheme()
    public data object EcdsaSha1Legacy : SignatureScheme()
    public data object RsaPkcs1Sha256 : SignatureScheme()
    public data object EcdsaNistp256Sha256 : SignatureScheme()
    public data object RsaPkcs1Sha384 : SignatureScheme()
    public data object EcdsaNistp384Sha384 : SignatureScheme()
    public data object RsaPkcs1Sha512 : SignatureScheme()
    public data object EcdsaNistp521Sha512 : SignatureScheme()
    public data object RsaPssSha256 : SignatureScheme()
    public data object RsaPssSha384 : SignatureScheme()
    public data object RsaPssSha512 : SignatureScheme()
    public data object Ed25519 : SignatureScheme()
    public data object Ed448 : SignatureScheme()
    public data object MlDsa44 : SignatureScheme()
    public data object MlDsa65 : SignatureScheme()
    public data object MlDsa87 : SignatureScheme()
    public data class Unknown(
        public val value: UShort,
    ) : SignatureScheme()

    public fun eq(other: SignatureScheme): Boolean = this == other

    public fun clone(): SignatureScheme = this

    public fun toArray(): UByteArray = fromUShort(this).toBeBytes()

    public fun asStr(): String? =
        when (this) {
            SignatureScheme.RsaPkcs1Sha1 -> "RSA_PKCS1_SHA1"
            SignatureScheme.EcdsaSha1Legacy -> "ECDSA_SHA1_Legacy"
            SignatureScheme.RsaPkcs1Sha256 -> "RSA_PKCS1_SHA256"
            SignatureScheme.EcdsaNistp256Sha256 -> "ECDSA_NISTP256_SHA256"
            SignatureScheme.RsaPkcs1Sha384 -> "RSA_PKCS1_SHA384"
            SignatureScheme.EcdsaNistp384Sha384 -> "ECDSA_NISTP384_SHA384"
            SignatureScheme.RsaPkcs1Sha512 -> "RSA_PKCS1_SHA512"
            SignatureScheme.EcdsaNistp521Sha512 -> "ECDSA_NISTP521_SHA512"
            SignatureScheme.RsaPssSha256 -> "RSA_PSS_SHA256"
            SignatureScheme.RsaPssSha384 -> "RSA_PSS_SHA384"
            SignatureScheme.RsaPssSha512 -> "RSA_PSS_SHA512"
            SignatureScheme.Ed25519 -> "ED25519"
            SignatureScheme.Ed448 -> "ED448"
            SignatureScheme.MlDsa44 -> "ML_DSA_44"
            SignatureScheme.MlDsa65 -> "ML_DSA_65"
            SignatureScheme.MlDsa87 -> "ML_DSA_87"
            is SignatureScheme.Unknown -> null
        }

    public override fun encode(bytes: MutableList<UByte>) {
        fromUShort(this).encode(bytes)
    }

    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public fun fmt(f: StringBuilder) {
        when (this) {
            SignatureScheme.RsaPkcs1Sha1 -> f.append("RSA_PKCS1_SHA1")
            SignatureScheme.EcdsaSha1Legacy -> f.append("ECDSA_SHA1_Legacy")
            SignatureScheme.RsaPkcs1Sha256 -> f.append("RSA_PKCS1_SHA256")
            SignatureScheme.EcdsaNistp256Sha256 -> f.append("ECDSA_NISTP256_SHA256")
            SignatureScheme.RsaPkcs1Sha384 -> f.append("RSA_PKCS1_SHA384")
            SignatureScheme.EcdsaNistp384Sha384 -> f.append("ECDSA_NISTP384_SHA384")
            SignatureScheme.RsaPkcs1Sha512 -> f.append("RSA_PKCS1_SHA512")
            SignatureScheme.EcdsaNistp521Sha512 -> f.append("ECDSA_NISTP521_SHA512")
            SignatureScheme.RsaPssSha256 -> f.append("RSA_PSS_SHA256")
            SignatureScheme.RsaPssSha384 -> f.append("RSA_PSS_SHA384")
            SignatureScheme.RsaPssSha512 -> f.append("RSA_PSS_SHA512")
            SignatureScheme.Ed25519 -> f.append("ED25519")
            SignatureScheme.Ed448 -> f.append("ED448")
            SignatureScheme.MlDsa44 -> f.append("ML_DSA_44")
            SignatureScheme.MlDsa65 -> f.append("ML_DSA_65")
            SignatureScheme.MlDsa87 -> f.append("ML_DSA_87")
            else -> f.append("SignatureScheme(0x").append(fromUShort(this).toString(16)).append(")")
        }
    }

    internal fun algorithm(): SignatureAlgorithm =
        when (this) {
            SignatureScheme.RsaPkcs1Sha1, SignatureScheme.RsaPkcs1Sha256, SignatureScheme.RsaPkcs1Sha384, SignatureScheme.RsaPkcs1Sha512, SignatureScheme.RsaPssSha256, SignatureScheme.RsaPssSha384, SignatureScheme.RsaPssSha512 -> SignatureAlgorithm.Rsa
            SignatureScheme.EcdsaSha1Legacy, SignatureScheme.EcdsaNistp256Sha256, SignatureScheme.EcdsaNistp384Sha384, SignatureScheme.EcdsaNistp521Sha512 -> SignatureAlgorithm.Ecdsa
            SignatureScheme.Ed25519 -> SignatureAlgorithm.Ed25519
            SignatureScheme.Ed448 -> SignatureAlgorithm.Ed448
            else -> SignatureAlgorithm.Unknown(0u)
        }

    /**
     * Whether a particular `SignatureScheme` is allowed for TLS protocol signatures
     * in TLS1.3.
     *
     * This prevents (eg) RSA_PKCS1_SHA256 being offered or accepted, even if our
     * verifier supports it for other protocol versions.
     *
     * See RFC8446 s4.2.3: <https://datatracker.ietf.org/doc/html/rfc8446#section-4.2.3>
     *
     * This is a denylist so that newly-allocated `SignatureScheme`s values are
     * allowed in TLS1.3 by default.
     */
    internal fun supportedInTls13(): Boolean {
        val (hash, sign) = this.toArray()
        when (HashAlgorithm.from(hash)) {
            HashAlgorithm.None, HashAlgorithm.Md5, HashAlgorithm.Sha1, HashAlgorithm.Sha224 -> {
                return false
            }
            else -> Unit
        }
        return !when (SignatureAlgorithm.from(sign)) {
            SignatureAlgorithm.Anonymous, SignatureAlgorithm.Rsa, SignatureAlgorithm.Dsa -> true
            else -> false
        }
    }

    public companion object : CodecReader<SignatureScheme> {
        public override fun read(r: Reader): Result<SignatureScheme> =
            run {
                val matchVal = codecUShort(r)
                if (matchVal.isSuccess) {
                    val x = matchVal.getOrThrow()
                    Result.success(SignatureScheme.from(x))
                } else {
                    Result.failure(InvalidMessage.MissingData("SignatureScheme"))
                }
            }

        public fun from(x: UShort): SignatureScheme =
            when (x.toUInt()) {
                0x0201u -> SignatureScheme.RsaPkcs1Sha1
                0x0203u -> SignatureScheme.EcdsaSha1Legacy
                0x0401u -> SignatureScheme.RsaPkcs1Sha256
                0x0403u -> SignatureScheme.EcdsaNistp256Sha256
                0x0501u -> SignatureScheme.RsaPkcs1Sha384
                0x0503u -> SignatureScheme.EcdsaNistp384Sha384
                0x0601u -> SignatureScheme.RsaPkcs1Sha512
                0x0603u -> SignatureScheme.EcdsaNistp521Sha512
                0x0804u -> SignatureScheme.RsaPssSha256
                0x0805u -> SignatureScheme.RsaPssSha384
                0x0806u -> SignatureScheme.RsaPssSha512
                0x0807u -> SignatureScheme.Ed25519
                0x0808u -> SignatureScheme.Ed448
                0x0904u -> SignatureScheme.MlDsa44
                0x0905u -> SignatureScheme.MlDsa65
                0x0906u -> SignatureScheme.MlDsa87
                else -> {
                    val x1 = x
                    SignatureScheme.Unknown(x1)
                }
            }
    }
}

public fun fromUShort(value: SignatureScheme): UShort =
    when (value) {
        SignatureScheme.RsaPkcs1Sha1 -> 0x0201u
        SignatureScheme.EcdsaSha1Legacy -> 0x0203u
        SignatureScheme.RsaPkcs1Sha256 -> 0x0401u
        SignatureScheme.EcdsaNistp256Sha256 -> 0x0403u
        SignatureScheme.RsaPkcs1Sha384 -> 0x0501u
        SignatureScheme.EcdsaNistp384Sha384 -> 0x0503u
        SignatureScheme.RsaPkcs1Sha512 -> 0x0601u
        SignatureScheme.EcdsaNistp521Sha512 -> 0x0603u
        SignatureScheme.RsaPssSha256 -> 0x0804u
        SignatureScheme.RsaPssSha384 -> 0x0805u
        SignatureScheme.RsaPssSha512 -> 0x0806u
        SignatureScheme.Ed25519 -> 0x0807u
        SignatureScheme.Ed448 -> 0x0808u
        SignatureScheme.MlDsa44 -> 0x0904u
        SignatureScheme.MlDsa65 -> 0x0905u
        SignatureScheme.MlDsa87 -> 0x0906u
        is SignatureScheme.Unknown -> {
            val (x) = value
            x
        }
    }

/**
 * The `SignatureAlgorithm` TLS protocol enum.  Values in this enum are taken
 * from the various RFCs covering TLS, and are listed by IANA.
 * The `Unknown` item is used when processing unrecognised ordinals.
 */
public sealed class SignatureAlgorithm : Codec {
    public data object Anonymous : SignatureAlgorithm()
    public data object Rsa : SignatureAlgorithm()
    public data object Dsa : SignatureAlgorithm()
    public data object Ecdsa : SignatureAlgorithm()
    public data object Ed25519 : SignatureAlgorithm()
    public data object Ed448 : SignatureAlgorithm()
    public data class Unknown(
        public val value: UByte,
    ) : SignatureAlgorithm()

    public fun eq(other: SignatureAlgorithm): Boolean = this == other

    public fun clone(): SignatureAlgorithm = this

    public fun toArray(): UByteArray = fromUByte(this).toBeBytes()

    public fun asStr(): String? =
        when (this) {
            SignatureAlgorithm.Anonymous -> "Anonymous"
            SignatureAlgorithm.Rsa -> "RSA"
            SignatureAlgorithm.Dsa -> "DSA"
            SignatureAlgorithm.Ecdsa -> "ECDSA"
            SignatureAlgorithm.Ed25519 -> "ED25519"
            SignatureAlgorithm.Ed448 -> "ED448"
            is SignatureAlgorithm.Unknown -> null
        }

    public override fun encode(bytes: MutableList<UByte>) {
        fromUByte(this).encode(bytes)
    }

    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public fun fmt(f: StringBuilder) {
        when (this) {
            SignatureAlgorithm.Anonymous -> f.append("Anonymous")
            SignatureAlgorithm.Rsa -> f.append("RSA")
            SignatureAlgorithm.Dsa -> f.append("DSA")
            SignatureAlgorithm.Ecdsa -> f.append("ECDSA")
            SignatureAlgorithm.Ed25519 -> f.append("ED25519")
            SignatureAlgorithm.Ed448 -> f.append("ED448")
            else -> f.append("SignatureAlgorithm(0x").append(fromUByte(this).toString(16)).append(")")
        }
    }

    public companion object : CodecReader<SignatureAlgorithm> {
        public override fun read(r: Reader): Result<SignatureAlgorithm> =
            run {
                val matchVal = codecUByte(r)
                if (matchVal.isSuccess) {
                    val x = matchVal.getOrThrow()
                    Result.success(SignatureAlgorithm.from(x))
                } else {
                    Result.failure(InvalidMessage.MissingData("SignatureAlgorithm"))
                }
            }

        public fun from(x: UByte): SignatureAlgorithm =
            when (x.toUInt()) {
                0x00u -> SignatureAlgorithm.Anonymous
                0x01u -> SignatureAlgorithm.Rsa
                0x02u -> SignatureAlgorithm.Dsa
                0x03u -> SignatureAlgorithm.Ecdsa
                0x07u -> SignatureAlgorithm.Ed25519
                0x08u -> SignatureAlgorithm.Ed448
                else -> {
                    val x1 = x
                    SignatureAlgorithm.Unknown(x1)
                }
            }
    }
}

public fun fromUByte(value: SignatureAlgorithm): UByte =
    when (value) {
        SignatureAlgorithm.Anonymous -> 0x00u
        SignatureAlgorithm.Rsa -> 0x01u
        SignatureAlgorithm.Dsa -> 0x02u
        SignatureAlgorithm.Ecdsa -> 0x03u
        SignatureAlgorithm.Ed25519 -> 0x07u
        SignatureAlgorithm.Ed448 -> 0x08u
        is SignatureAlgorithm.Unknown -> {
            val (x) = value
            x
        }
    }

/**
 * The "TLS Certificate Compression Algorithm IDs" TLS protocol enum.
 * Values in this enum are taken from [RFC8879].
 *
 * [RFC8879]: https://www.rfc-editor.org/rfc/rfc8879.html#section-7.3
 */
public sealed class CertificateCompressionAlgorithm : Codec {
    public data object Zlib : CertificateCompressionAlgorithm()
    public data object Brotli : CertificateCompressionAlgorithm()
    public data object Zstd : CertificateCompressionAlgorithm()
    public data class Unknown(
        public val value: UShort,
    ) : CertificateCompressionAlgorithm()

    public fun eq(other: CertificateCompressionAlgorithm): Boolean = this == other

    public fun clone(): CertificateCompressionAlgorithm = this

    public fun toArray(): UByteArray = fromUShort(this).toBeBytes()

    public fun asStr(): String? =
        when (this) {
            CertificateCompressionAlgorithm.Zlib -> "Zlib"
            CertificateCompressionAlgorithm.Brotli -> "Brotli"
            CertificateCompressionAlgorithm.Zstd -> "Zstd"
            is CertificateCompressionAlgorithm.Unknown -> null
        }

    public override fun encode(bytes: MutableList<UByte>) {
        fromUShort(this).encode(bytes)
    }

    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public fun fmt(f: StringBuilder) {
        when (this) {
            CertificateCompressionAlgorithm.Zlib -> f.append("Zlib")
            CertificateCompressionAlgorithm.Brotli -> f.append("Brotli")
            CertificateCompressionAlgorithm.Zstd -> f.append("Zstd")
            else -> f.append("CertificateCompressionAlgorithm(0x").append(fromUShort(this).toString(16)).append(")")
        }
    }

    public companion object : CodecReader<CertificateCompressionAlgorithm> {
        public override fun read(r: Reader): Result<CertificateCompressionAlgorithm> =
            run {
                val matchVal = codecUShort(r)
                if (matchVal.isSuccess) {
                    val x = matchVal.getOrThrow()
                    Result.success(CertificateCompressionAlgorithm.from(x))
                } else {
                    Result.failure(InvalidMessage.MissingData("CertificateCompressionAlgorithm"))
                }
            }

        public fun from(x: UShort): CertificateCompressionAlgorithm =
            when (x.toUInt()) {
                1u -> CertificateCompressionAlgorithm.Zlib
                2u -> CertificateCompressionAlgorithm.Brotli
                3u -> CertificateCompressionAlgorithm.Zstd
                else -> {
                    val x1 = x
                    CertificateCompressionAlgorithm.Unknown(x1)
                }
            }
    }
}

public fun fromUShort(value: CertificateCompressionAlgorithm): UShort =
    when (value) {
        CertificateCompressionAlgorithm.Zlib -> 1u
        CertificateCompressionAlgorithm.Brotli -> 2u
        CertificateCompressionAlgorithm.Zstd -> 3u
        is CertificateCompressionAlgorithm.Unknown -> {
            val (x) = value
            x
        }
    }

/**
 * The `CertificateType` enum sent in the certType extensions.
 * Values in this enum are taken from the various RFCs covering TLS, and are listed by IANA.
 *
 * [RFC 6091 Section 5]: <https://datatracker.ietf.org/doc/html/rfc6091#section-5>
 * [RFC 7250 Section 7]: <https://datatracker.ietf.org/doc/html/rfc7250#section-7>
 */
public sealed class CertificateType : Codec {
    public data object X509 : CertificateType()
    public data object RawPublicKey : CertificateType()
    public data class Unknown(
        public val value: UByte,
    ) : CertificateType()

    public fun eq(other: CertificateType): Boolean = this == other

    public fun clone(): CertificateType = this

    public fun toArray(): UByteArray = fromUByte(this).toBeBytes()

    public fun asStr(): String? =
        when (this) {
            CertificateType.X509 -> "X509"
            CertificateType.RawPublicKey -> "RawPublicKey"
            is CertificateType.Unknown -> null
        }

    public override fun encode(bytes: MutableList<UByte>) {
        fromUByte(this).encode(bytes)
    }

    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public fun fmt(f: StringBuilder) {
        when (this) {
            CertificateType.X509 -> f.append("X509")
            CertificateType.RawPublicKey -> f.append("RawPublicKey")
            else -> f.append("CertificateType(0x").append(fromUByte(this).toString(16)).append(")")
        }
    }

    public companion object : CodecReader<CertificateType> {
        public fun default(): CertificateType = CertificateType.X509

        public override fun read(r: Reader): Result<CertificateType> =
            run {
                val matchVal = codecUByte(r)
                if (matchVal.isSuccess) {
                    val x = matchVal.getOrThrow()
                    Result.success(CertificateType.from(x))
                } else {
                    Result.failure(InvalidMessage.MissingData("CertificateType"))
                }
            }

        public fun from(x: UByte): CertificateType =
            when (x.toUInt()) {
                0x00u -> CertificateType.X509
                0x02u -> CertificateType.RawPublicKey
                else -> {
                    val x1 = x
                    CertificateType.Unknown(x1)
                }
            }
    }
}

public fun fromUByte(value: CertificateType): UByte =
    when (value) {
        CertificateType.X509 -> 0x00u
        CertificateType.RawPublicKey -> 0x02u
        is CertificateType.Unknown -> {
            val (x) = value
            x
        }
    }

/**
 * The type of Encrypted Client Hello (`EchClientHelloType`).
 *
 * Specified in [draft-ietf-tls-esni Section 5].
 *
 * [draft-ietf-tls-esni Section 5]: <https://www.ietf.org/archive/id/draft-ietf-tls-esni-18.html#section-5>
 */
public sealed class EchClientHelloType : Codec {
    public data object ClientHelloOuter : EchClientHelloType()
    public data object ClientHelloInner : EchClientHelloType()
    public data class Unknown(
        public val value: UByte,
    ) : EchClientHelloType()

    public fun eq(other: EchClientHelloType): Boolean = this == other

    public fun clone(): EchClientHelloType = this

    public fun toArray(): UByteArray = fromUByte(this).toBeBytes()

    public fun asStr(): String? =
        when (this) {
            EchClientHelloType.ClientHelloOuter -> "ClientHelloOuter"
            EchClientHelloType.ClientHelloInner -> "ClientHelloInner"
            is EchClientHelloType.Unknown -> null
        }

    public override fun encode(bytes: MutableList<UByte>) {
        fromUByte(this).encode(bytes)
    }

    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public fun fmt(f: StringBuilder) {
        when (this) {
            EchClientHelloType.ClientHelloOuter -> f.append("ClientHelloOuter")
            EchClientHelloType.ClientHelloInner -> f.append("ClientHelloInner")
            else -> f.append("EchClientHelloType(0x").append(fromUByte(this).toString(16)).append(")")
        }
    }

    public companion object : CodecReader<EchClientHelloType> {
        public override fun read(r: Reader): Result<EchClientHelloType> =
            run {
                val matchVal = codecUByte(r)
                if (matchVal.isSuccess) {
                    val x = matchVal.getOrThrow()
                    Result.success(EchClientHelloType.from(x))
                } else {
                    Result.failure(InvalidMessage.MissingData("EchClientHelloType"))
                }
            }

        public fun from(x: UByte): EchClientHelloType =
            when (x.toUInt()) {
                0u -> EchClientHelloType.ClientHelloOuter
                1u -> EchClientHelloType.ClientHelloInner
                else -> {
                    val x1 = x
                    EchClientHelloType.Unknown(x1)
                }
            }
    }
}

public fun fromUByte(value: EchClientHelloType): UByte =
    when (value) {
        EchClientHelloType.ClientHelloOuter -> 0u
        EchClientHelloType.ClientHelloInner -> 1u
        is EchClientHelloType.Unknown -> {
            val (x) = value
            x
        }
    }
