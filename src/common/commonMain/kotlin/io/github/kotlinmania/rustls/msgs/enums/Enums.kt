// port-lint: source msgs/enums.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.msgs.enums

import io.github.kotlinmania.rustls.InvalidMessage
import io.github.kotlinmania.rustls.crypto.hash.Output
import io.github.kotlinmania.rustls.msgs.codec.Codec
import io.github.kotlinmania.rustls.msgs.codec.CodecReader
import io.github.kotlinmania.rustls.msgs.codec.Reader
import io.github.kotlinmania.rustls.msgs.codec.codecUByte
import io.github.kotlinmania.rustls.msgs.codec.codecUShort
import io.github.kotlinmania.rustls.msgs.codec.encode
import io.github.kotlinmania.rustls.msgs.codec.toBeBytes
import io.github.kotlinmania.rustls.msgs.handshake.KeyExchangeAlgorithm

/**
 * The `HashAlgorithm` TLS protocol enum.  Values in this enum are taken
 * from the various RFCs covering TLS, and are listed by IANA.
 * The `Unknown` item is used when processing unrecognised ordinals.
 */
public sealed class HashAlgorithm : Codec {
    public data object None : HashAlgorithm()
    public data object Md5 : HashAlgorithm()
    public data object Sha1 : HashAlgorithm()
    public data object Sha224 : HashAlgorithm()
    public data object Sha256 : HashAlgorithm()
    public data object Sha384 : HashAlgorithm()
    public data object Sha512 : HashAlgorithm()
    public data class Unknown(
        public val value: UByte,
    ) : HashAlgorithm()

    public fun eq(other: HashAlgorithm): Boolean = this == other

    public fun clone(): HashAlgorithm = this

    public fun toArray(): UByteArray = fromUByte(this).toBeBytes()

    public fun asStr(): String? =
        when (this) {
            HashAlgorithm.None -> "NONE"
            HashAlgorithm.Md5 -> "MD5"
            HashAlgorithm.Sha1 -> "SHA1"
            HashAlgorithm.Sha224 -> "SHA224"
            HashAlgorithm.Sha256 -> "SHA256"
            HashAlgorithm.Sha384 -> "SHA384"
            HashAlgorithm.Sha512 -> "SHA512"
            is HashAlgorithm.Unknown -> null
        }

    public override fun encode(bytes: MutableList<UByte>) {
        fromUByte(this).encode(bytes)
    }

    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public fun fmt(f: StringBuilder) {
        when (this) {
            HashAlgorithm.None -> f.append("NONE")
            HashAlgorithm.Md5 -> f.append("MD5")
            HashAlgorithm.Sha1 -> f.append("SHA1")
            HashAlgorithm.Sha224 -> f.append("SHA224")
            HashAlgorithm.Sha256 -> f.append("SHA256")
            HashAlgorithm.Sha384 -> f.append("SHA384")
            HashAlgorithm.Sha512 -> f.append("SHA512")
            else -> f.append("HashAlgorithm(0x").append(fromUByte(this).toString(16)).append(")")
        }
    }

    /**
     * Returns the hash of the empty input.
     *
     * This returns `null` for some hash algorithms, so the caller
     * should be prepared to do the computation themselves in this case.
     */
    internal fun hashForEmptyInput(): Output? =
        when (this) {
            HashAlgorithm.Sha256 -> Output.new(listOf<UByte>(0xe3u, 0xb0u, 0xc4u, 0x42u, 0x98u, 0xfcu, 0x1cu, 0x14u, 0x9au, 0xfbu, 0xf4u, 0xc8u, 0x99u, 0x6fu, 0xb9u, 0x24u, 0x27u, 0xaeu, 0x41u, 0xe4u, 0x64u, 0x9bu, 0x93u, 0x4cu, 0xa4u, 0x95u, 0x99u, 0x1bu, 0x78u, 0x52u, 0xb8u, 0x55u))
            HashAlgorithm.Sha384 -> Output.new(listOf<UByte>(0x38u, 0xb0u, 0x60u, 0xa7u, 0x51u, 0xacu, 0x96u, 0x38u, 0x4cu, 0xd9u, 0x32u, 0x7eu, 0xb1u, 0xb1u, 0xe3u, 0x6au, 0x21u, 0xfdu, 0xb7u, 0x11u, 0x14u, 0xbeu, 0x07u, 0x43u, 0x4cu, 0x0cu, 0xc7u, 0xbfu, 0x63u, 0xf6u, 0xe1u, 0xdau, 0x27u, 0x4eu, 0xdeu, 0xbfu, 0xe7u, 0x6fu, 0x65u, 0xfbu, 0xd5u, 0x1au, 0xd2u, 0xf1u, 0x48u, 0x98u, 0xb9u, 0x5bu))
            else -> null
        }

    public companion object : CodecReader<HashAlgorithm> {
        public override fun read(r: Reader): Result<HashAlgorithm> =
            run {
                val matchVal = codecUByte(r)
                if (matchVal.isSuccess) {
                    val x = matchVal.getOrThrow()
                    Result.success(HashAlgorithm.from(x))
                } else {
                    Result.failure(InvalidMessage.MissingData("HashAlgorithm"))
                }
            }

        public fun from(x: UByte): HashAlgorithm =
            when (x.toUInt()) {
                0x00u -> HashAlgorithm.None
                0x01u -> HashAlgorithm.Md5
                0x02u -> HashAlgorithm.Sha1
                0x03u -> HashAlgorithm.Sha224
                0x04u -> HashAlgorithm.Sha256
                0x05u -> HashAlgorithm.Sha384
                0x06u -> HashAlgorithm.Sha512
                else -> {
                    val x1 = x
                    HashAlgorithm.Unknown(x1)
                }
            }
    }
}

public fun fromUByte(value: HashAlgorithm): UByte =
    when (value) {
        HashAlgorithm.None -> 0x00u
        HashAlgorithm.Md5 -> 0x01u
        HashAlgorithm.Sha1 -> 0x02u
        HashAlgorithm.Sha224 -> 0x03u
        HashAlgorithm.Sha256 -> 0x04u
        HashAlgorithm.Sha384 -> 0x05u
        HashAlgorithm.Sha512 -> 0x06u
        is HashAlgorithm.Unknown -> {
            val (x) = value
            x
        }
    }

/**
 * The `ClientCertificateType` TLS protocol enum.  Values in this enum are taken
 * from the various RFCs covering TLS, and are listed by IANA.
 * The `Unknown` item is used when processing unrecognised ordinals.
 */
internal sealed class ClientCertificateType : Codec {
    public data object RSASign : ClientCertificateType()
    public data object DSSSign : ClientCertificateType()
    public data object RSAFixedDH : ClientCertificateType()
    public data object DSSFixedDH : ClientCertificateType()
    public data object RSAEphemeralDH : ClientCertificateType()
    public data object DSSEphemeralDH : ClientCertificateType()
    public data object FortezzaDMS : ClientCertificateType()
    public data object ECDSASign : ClientCertificateType()
    public data object RSAFixedECDH : ClientCertificateType()
    public data object ECDSAFixedECDH : ClientCertificateType()
    public data class Unknown(
        public val value: UByte,
    ) : ClientCertificateType()

    public fun eq(other: ClientCertificateType): Boolean = this == other

    public fun clone(): ClientCertificateType = this

    internal fun toArray(): UByteArray = fromUByte(this).toBeBytes()

    internal fun asStr(): String? =
        when (this) {
            ClientCertificateType.RSASign -> "RSASign"
            ClientCertificateType.DSSSign -> "DSSSign"
            ClientCertificateType.RSAFixedDH -> "RSAFixedDH"
            ClientCertificateType.DSSFixedDH -> "DSSFixedDH"
            ClientCertificateType.RSAEphemeralDH -> "RSAEphemeralDH"
            ClientCertificateType.DSSEphemeralDH -> "DSSEphemeralDH"
            ClientCertificateType.FortezzaDMS -> "FortezzaDMS"
            ClientCertificateType.ECDSASign -> "ECDSASign"
            ClientCertificateType.RSAFixedECDH -> "RSAFixedECDH"
            ClientCertificateType.ECDSAFixedECDH -> "ECDSAFixedECDH"
            is ClientCertificateType.Unknown -> null
        }

    public override fun encode(bytes: MutableList<UByte>) {
        fromUByte(this).encode(bytes)
    }

    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public fun fmt(f: StringBuilder) {
        when (this) {
            ClientCertificateType.RSASign -> f.append("RSASign")
            ClientCertificateType.DSSSign -> f.append("DSSSign")
            ClientCertificateType.RSAFixedDH -> f.append("RSAFixedDH")
            ClientCertificateType.DSSFixedDH -> f.append("DSSFixedDH")
            ClientCertificateType.RSAEphemeralDH -> f.append("RSAEphemeralDH")
            ClientCertificateType.DSSEphemeralDH -> f.append("DSSEphemeralDH")
            ClientCertificateType.FortezzaDMS -> f.append("FortezzaDMS")
            ClientCertificateType.ECDSASign -> f.append("ECDSASign")
            ClientCertificateType.RSAFixedECDH -> f.append("RSAFixedECDH")
            ClientCertificateType.ECDSAFixedECDH -> f.append("ECDSAFixedECDH")
            else -> f.append("ClientCertificateType(0x").append(fromUByte(this).toString(16)).append(")")
        }
    }

    public companion object : CodecReader<ClientCertificateType> {
        public override fun read(r: Reader): Result<ClientCertificateType> =
            run {
                val matchVal = codecUByte(r)
                if (matchVal.isSuccess) {
                    val x = matchVal.getOrThrow()
                    Result.success(ClientCertificateType.from(x))
                } else {
                    Result.failure(InvalidMessage.MissingData("ClientCertificateType"))
                }
            }

        public fun from(x: UByte): ClientCertificateType =
            when (x.toUInt()) {
                0x01u -> ClientCertificateType.RSASign
                0x02u -> ClientCertificateType.DSSSign
                0x03u -> ClientCertificateType.RSAFixedDH
                0x04u -> ClientCertificateType.DSSFixedDH
                0x05u -> ClientCertificateType.RSAEphemeralDH
                0x06u -> ClientCertificateType.DSSEphemeralDH
                0x14u -> ClientCertificateType.FortezzaDMS
                0x40u -> ClientCertificateType.ECDSASign
                0x41u -> ClientCertificateType.RSAFixedECDH
                0x42u -> ClientCertificateType.ECDSAFixedECDH
                else -> {
                    val x1 = x
                    ClientCertificateType.Unknown(x1)
                }
            }
    }
}

internal fun fromUByte(value: ClientCertificateType): UByte =
    when (value) {
        ClientCertificateType.RSASign -> 0x01u
        ClientCertificateType.DSSSign -> 0x02u
        ClientCertificateType.RSAFixedDH -> 0x03u
        ClientCertificateType.DSSFixedDH -> 0x04u
        ClientCertificateType.RSAEphemeralDH -> 0x05u
        ClientCertificateType.DSSEphemeralDH -> 0x06u
        ClientCertificateType.FortezzaDMS -> 0x14u
        ClientCertificateType.ECDSASign -> 0x40u
        ClientCertificateType.RSAFixedECDH -> 0x41u
        ClientCertificateType.ECDSAFixedECDH -> 0x42u
        is ClientCertificateType.Unknown -> {
            val (x) = value
            x
        }
    }

/**
 * The `Compression` TLS protocol enum.  Values in this enum are taken
 * from the various RFCs covering TLS, and are listed by IANA.
 * The `Unknown` item is used when processing unrecognised ordinals.
 */
public sealed class Compression : Codec {
    public data object Null : Compression()
    public data object Deflate : Compression()
    public data object Lsz : Compression()
    public data class Unknown(
        public val value: UByte,
    ) : Compression()

    public fun eq(other: Compression): Boolean = this == other

    public fun clone(): Compression = this

    public fun toArray(): UByteArray = fromUByte(this).toBeBytes()

    public fun asStr(): String? =
        when (this) {
            Compression.Null -> "Null"
            Compression.Deflate -> "Deflate"
            Compression.Lsz -> "LSZ"
            is Compression.Unknown -> null
        }

    public override fun encode(bytes: MutableList<UByte>) {
        fromUByte(this).encode(bytes)
    }

    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public fun fmt(f: StringBuilder) {
        when (this) {
            Compression.Null -> f.append("Null")
            Compression.Deflate -> f.append("Deflate")
            Compression.Lsz -> f.append("LSZ")
            else -> f.append("Compression(0x").append(fromUByte(this).toString(16)).append(")")
        }
    }

    public companion object : CodecReader<Compression> {
        public override fun read(r: Reader): Result<Compression> =
            run {
                val matchVal = codecUByte(r)
                if (matchVal.isSuccess) {
                    val x = matchVal.getOrThrow()
                    Result.success(Compression.from(x))
                } else {
                    Result.failure(InvalidMessage.MissingData("Compression"))
                }
            }

        public fun from(x: UByte): Compression =
            when (x.toUInt()) {
                0x00u -> Compression.Null
                0x01u -> Compression.Deflate
                0x40u -> Compression.Lsz
                else -> {
                    val x1 = x
                    Compression.Unknown(x1)
                }
            }
    }
}

public fun fromUByte(value: Compression): UByte =
    when (value) {
        Compression.Null -> 0x00u
        Compression.Deflate -> 0x01u
        Compression.Lsz -> 0x40u
        is Compression.Unknown -> {
            val (x) = value
            x
        }
    }

/**
 * The `AlertLevel` TLS protocol enum.  Values in this enum are taken
 * from the various RFCs covering TLS, and are listed by IANA.
 * The `Unknown` item is used when processing unrecognised ordinals.
 */
public sealed class AlertLevel : Codec {
    public data object Warning : AlertLevel()
    public data object Fatal : AlertLevel()
    public data class Unknown(
        public val value: UByte,
    ) : AlertLevel()

    public fun eq(other: AlertLevel): Boolean = this == other

    public fun clone(): AlertLevel = this

    public fun toArray(): UByteArray = fromUByte(this).toBeBytes()

    public fun asStr(): String? =
        when (this) {
            AlertLevel.Warning -> "Warning"
            AlertLevel.Fatal -> "Fatal"
            is AlertLevel.Unknown -> null
        }

    public override fun encode(bytes: MutableList<UByte>) {
        fromUByte(this).encode(bytes)
    }

    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public fun fmt(f: StringBuilder) {
        when (this) {
            AlertLevel.Warning -> f.append("Warning")
            AlertLevel.Fatal -> f.append("Fatal")
            else -> f.append("AlertLevel(0x").append(fromUByte(this).toString(16)).append(")")
        }
    }

    public companion object : CodecReader<AlertLevel> {
        public override fun read(r: Reader): Result<AlertLevel> =
            run {
                val matchVal = codecUByte(r)
                if (matchVal.isSuccess) {
                    val x = matchVal.getOrThrow()
                    Result.success(AlertLevel.from(x))
                } else {
                    Result.failure(InvalidMessage.MissingData("AlertLevel"))
                }
            }

        public fun from(x: UByte): AlertLevel =
            when (x.toUInt()) {
                0x01u -> AlertLevel.Warning
                0x02u -> AlertLevel.Fatal
                else -> {
                    val x1 = x
                    AlertLevel.Unknown(x1)
                }
            }
    }
}

public fun fromUByte(value: AlertLevel): UByte =
    when (value) {
        AlertLevel.Warning -> 0x01u
        AlertLevel.Fatal -> 0x02u
        is AlertLevel.Unknown -> {
            val (x) = value
            x
        }
    }

/**
 * The `HeartbeatMessageType` TLS protocol enum.  Values in this enum are taken
 * from the various RFCs covering TLS, and are listed by IANA.
 * The `Unknown` item is used when processing unrecognised ordinals.
 */
internal sealed class HeartbeatMessageType : Codec {
    public data object Request : HeartbeatMessageType()
    public data object Response : HeartbeatMessageType()
    public data class Unknown(
        public val value: UByte,
    ) : HeartbeatMessageType()

    public fun eq(other: HeartbeatMessageType): Boolean = this == other

    public fun clone(): HeartbeatMessageType = this

    internal fun toArray(): UByteArray = fromUByte(this).toBeBytes()

    internal fun asStr(): String? =
        when (this) {
            HeartbeatMessageType.Request -> "Request"
            HeartbeatMessageType.Response -> "Response"
            is HeartbeatMessageType.Unknown -> null
        }

    public override fun encode(bytes: MutableList<UByte>) {
        fromUByte(this).encode(bytes)
    }

    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public fun fmt(f: StringBuilder) {
        when (this) {
            HeartbeatMessageType.Request -> f.append("Request")
            HeartbeatMessageType.Response -> f.append("Response")
            else -> f.append("HeartbeatMessageType(0x").append(fromUByte(this).toString(16)).append(")")
        }
    }

    public companion object : CodecReader<HeartbeatMessageType> {
        public override fun read(r: Reader): Result<HeartbeatMessageType> =
            run {
                val matchVal = codecUByte(r)
                if (matchVal.isSuccess) {
                    val x = matchVal.getOrThrow()
                    Result.success(HeartbeatMessageType.from(x))
                } else {
                    Result.failure(InvalidMessage.MissingData("HeartbeatMessageType"))
                }
            }

        public fun from(x: UByte): HeartbeatMessageType =
            when (x.toUInt()) {
                0x01u -> HeartbeatMessageType.Request
                0x02u -> HeartbeatMessageType.Response
                else -> {
                    val x1 = x
                    HeartbeatMessageType.Unknown(x1)
                }
            }
    }
}

internal fun fromUByte(value: HeartbeatMessageType): UByte =
    when (value) {
        HeartbeatMessageType.Request -> 0x01u
        HeartbeatMessageType.Response -> 0x02u
        is HeartbeatMessageType.Unknown -> {
            val (x) = value
            x
        }
    }

/**
 * The `ExtensionType` TLS protocol enum.  Values in this enum are taken
 * from the various RFCs covering TLS, and are listed by IANA.
 * The `Unknown` item is used when processing unrecognised ordinals.
 */
public sealed class ExtensionType : Codec {
    public data object ServerName : ExtensionType()
    public data object MaxFragmentLength : ExtensionType()
    public data object ClientCertificateUrl : ExtensionType()
    public data object TrustedCAKeys : ExtensionType()
    public data object TruncatedHMAC : ExtensionType()
    public data object StatusRequest : ExtensionType()
    public data object UserMapping : ExtensionType()
    public data object ClientAuthz : ExtensionType()
    public data object ServerAuthz : ExtensionType()
    public data object CertificateType : ExtensionType()
    public data object EllipticCurves : ExtensionType()
    public data object ECPointFormats : ExtensionType()
    public data object Srp : ExtensionType()
    public data object SignatureAlgorithms : ExtensionType()
    public data object UseSRTP : ExtensionType()
    public data object Heartbeat : ExtensionType()
    public data object ALProtocolNegotiation : ExtensionType()
    public data object Sct : ExtensionType()
    public data object ClientCertificateType : ExtensionType()
    public data object ServerCertificateType : ExtensionType()
    public data object Padding : ExtensionType()
    public data object ExtendedMasterSecret : ExtensionType()
    public data object CompressCertificate : ExtensionType()
    public data object SessionTicket : ExtensionType()
    public data object PreSharedKey : ExtensionType()
    public data object EarlyData : ExtensionType()
    public data object SupportedVersions : ExtensionType()
    public data object Cookie : ExtensionType()
    public data object PSKKeyExchangeModes : ExtensionType()
    public data object TicketEarlyDataInfo : ExtensionType()
    public data object CertificateAuthorities : ExtensionType()
    public data object OIDFilters : ExtensionType()
    public data object PostHandshakeAuth : ExtensionType()
    public data object SignatureAlgorithmsCert : ExtensionType()
    public data object KeyShare : ExtensionType()
    public data object TransportParameters : ExtensionType()
    public data object NextProtocolNegotiation : ExtensionType()
    public data object ChannelId : ExtensionType()
    public data object RenegotiationInfo : ExtensionType()
    public data object TransportParametersDraft : ExtensionType()
    public data object EncryptedClientHello : ExtensionType()
    public data object EncryptedClientHelloOuterExtensions : ExtensionType()
    public data class Unknown(
        public val value: UShort,
    ) : ExtensionType()

    public fun eq(other: ExtensionType): Boolean = this == other

    public fun clone(): ExtensionType = this

    public fun toArray(): UByteArray = fromUShort(this).toBeBytes()

    public fun asStr(): String? =
        when (this) {
            ExtensionType.ServerName -> "ServerName"
            ExtensionType.MaxFragmentLength -> "MaxFragmentLength"
            ExtensionType.ClientCertificateUrl -> "ClientCertificateUrl"
            ExtensionType.TrustedCAKeys -> "TrustedCAKeys"
            ExtensionType.TruncatedHMAC -> "TruncatedHMAC"
            ExtensionType.StatusRequest -> "StatusRequest"
            ExtensionType.UserMapping -> "UserMapping"
            ExtensionType.ClientAuthz -> "ClientAuthz"
            ExtensionType.ServerAuthz -> "ServerAuthz"
            ExtensionType.CertificateType -> "CertificateType"
            ExtensionType.EllipticCurves -> "EllipticCurves"
            ExtensionType.ECPointFormats -> "ECPointFormats"
            ExtensionType.Srp -> "SRP"
            ExtensionType.SignatureAlgorithms -> "SignatureAlgorithms"
            ExtensionType.UseSRTP -> "UseSRTP"
            ExtensionType.Heartbeat -> "Heartbeat"
            ExtensionType.ALProtocolNegotiation -> "ALProtocolNegotiation"
            ExtensionType.Sct -> "SCT"
            ExtensionType.ClientCertificateType -> "ClientCertificateType"
            ExtensionType.ServerCertificateType -> "ServerCertificateType"
            ExtensionType.Padding -> "Padding"
            ExtensionType.ExtendedMasterSecret -> "ExtendedMasterSecret"
            ExtensionType.CompressCertificate -> "CompressCertificate"
            ExtensionType.SessionTicket -> "SessionTicket"
            ExtensionType.PreSharedKey -> "PreSharedKey"
            ExtensionType.EarlyData -> "EarlyData"
            ExtensionType.SupportedVersions -> "SupportedVersions"
            ExtensionType.Cookie -> "Cookie"
            ExtensionType.PSKKeyExchangeModes -> "PSKKeyExchangeModes"
            ExtensionType.TicketEarlyDataInfo -> "TicketEarlyDataInfo"
            ExtensionType.CertificateAuthorities -> "CertificateAuthorities"
            ExtensionType.OIDFilters -> "OIDFilters"
            ExtensionType.PostHandshakeAuth -> "PostHandshakeAuth"
            ExtensionType.SignatureAlgorithmsCert -> "SignatureAlgorithmsCert"
            ExtensionType.KeyShare -> "KeyShare"
            ExtensionType.TransportParameters -> "TransportParameters"
            ExtensionType.NextProtocolNegotiation -> "NextProtocolNegotiation"
            ExtensionType.ChannelId -> "ChannelId"
            ExtensionType.RenegotiationInfo -> "RenegotiationInfo"
            ExtensionType.TransportParametersDraft -> "TransportParametersDraft"
            ExtensionType.EncryptedClientHello -> "EncryptedClientHello"
            ExtensionType.EncryptedClientHelloOuterExtensions -> "EncryptedClientHelloOuterExtensions"
            is ExtensionType.Unknown -> null
        }

    public override fun encode(bytes: MutableList<UByte>) {
        fromUShort(this).encode(bytes)
    }

    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public fun fmt(f: StringBuilder) {
        when (this) {
            ExtensionType.ServerName -> f.append("ServerName")
            ExtensionType.MaxFragmentLength -> f.append("MaxFragmentLength")
            ExtensionType.ClientCertificateUrl -> f.append("ClientCertificateUrl")
            ExtensionType.TrustedCAKeys -> f.append("TrustedCAKeys")
            ExtensionType.TruncatedHMAC -> f.append("TruncatedHMAC")
            ExtensionType.StatusRequest -> f.append("StatusRequest")
            ExtensionType.UserMapping -> f.append("UserMapping")
            ExtensionType.ClientAuthz -> f.append("ClientAuthz")
            ExtensionType.ServerAuthz -> f.append("ServerAuthz")
            ExtensionType.CertificateType -> f.append("CertificateType")
            ExtensionType.EllipticCurves -> f.append("EllipticCurves")
            ExtensionType.ECPointFormats -> f.append("ECPointFormats")
            ExtensionType.Srp -> f.append("SRP")
            ExtensionType.SignatureAlgorithms -> f.append("SignatureAlgorithms")
            ExtensionType.UseSRTP -> f.append("UseSRTP")
            ExtensionType.Heartbeat -> f.append("Heartbeat")
            ExtensionType.ALProtocolNegotiation -> f.append("ALProtocolNegotiation")
            ExtensionType.Sct -> f.append("SCT")
            ExtensionType.ClientCertificateType -> f.append("ClientCertificateType")
            ExtensionType.ServerCertificateType -> f.append("ServerCertificateType")
            ExtensionType.Padding -> f.append("Padding")
            ExtensionType.ExtendedMasterSecret -> f.append("ExtendedMasterSecret")
            ExtensionType.CompressCertificate -> f.append("CompressCertificate")
            ExtensionType.SessionTicket -> f.append("SessionTicket")
            ExtensionType.PreSharedKey -> f.append("PreSharedKey")
            ExtensionType.EarlyData -> f.append("EarlyData")
            ExtensionType.SupportedVersions -> f.append("SupportedVersions")
            ExtensionType.Cookie -> f.append("Cookie")
            ExtensionType.PSKKeyExchangeModes -> f.append("PSKKeyExchangeModes")
            ExtensionType.TicketEarlyDataInfo -> f.append("TicketEarlyDataInfo")
            ExtensionType.CertificateAuthorities -> f.append("CertificateAuthorities")
            ExtensionType.OIDFilters -> f.append("OIDFilters")
            ExtensionType.PostHandshakeAuth -> f.append("PostHandshakeAuth")
            ExtensionType.SignatureAlgorithmsCert -> f.append("SignatureAlgorithmsCert")
            ExtensionType.KeyShare -> f.append("KeyShare")
            ExtensionType.TransportParameters -> f.append("TransportParameters")
            ExtensionType.NextProtocolNegotiation -> f.append("NextProtocolNegotiation")
            ExtensionType.ChannelId -> f.append("ChannelId")
            ExtensionType.RenegotiationInfo -> f.append("RenegotiationInfo")
            ExtensionType.TransportParametersDraft -> f.append("TransportParametersDraft")
            ExtensionType.EncryptedClientHello -> f.append("EncryptedClientHello")
            ExtensionType.EncryptedClientHelloOuterExtensions -> f.append("EncryptedClientHelloOuterExtensions")
            else -> f.append("ExtensionType(0x").append(fromUShort(this).toString(16)).append(")")
        }
    }

    /**
     * Returns true if the extension type can be compressed in an "inner" client hello for ECH.
     *
     * This function should only return true for extension types where the inner hello and outer
     * hello extensions values will always be identical. Extensions that may be identical
     * sometimes (e.g. server name, cert compression methods), but not always, SHOULD NOT be
     * compressed.
     *
     * See [draft-ietf-esni-18 §5](https://datatracker.ietf.org/doc/html/draft-ietf-tls-esni-18#section-5)
     * and [draft-ietf-esni-18 §10.5](https://datatracker.ietf.org/doc/html/draft-ietf-tls-esni-18#section-10.5)
     * for more information.
     */
    internal fun echCompress(): Boolean =
        when (this) {
            ExtensionType.StatusRequest, ExtensionType.EllipticCurves, ExtensionType.SignatureAlgorithms, ExtensionType.SignatureAlgorithmsCert, ExtensionType.ALProtocolNegotiation, ExtensionType.SupportedVersions, ExtensionType.Cookie, ExtensionType.KeyShare, ExtensionType.PSKKeyExchangeModes -> true
            else -> false
        }

    public companion object : CodecReader<ExtensionType> {
        public override fun read(r: Reader): Result<ExtensionType> =
            run {
                val matchVal = codecUShort(r)
                if (matchVal.isSuccess) {
                    val x = matchVal.getOrThrow()
                    Result.success(ExtensionType.from(x))
                } else {
                    Result.failure(InvalidMessage.MissingData("ExtensionType"))
                }
            }

        public fun from(x: UShort): ExtensionType =
            when (x.toUInt()) {
                0x0000u -> ExtensionType.ServerName
                0x0001u -> ExtensionType.MaxFragmentLength
                0x0002u -> ExtensionType.ClientCertificateUrl
                0x0003u -> ExtensionType.TrustedCAKeys
                0x0004u -> ExtensionType.TruncatedHMAC
                0x0005u -> ExtensionType.StatusRequest
                0x0006u -> ExtensionType.UserMapping
                0x0007u -> ExtensionType.ClientAuthz
                0x0008u -> ExtensionType.ServerAuthz
                0x0009u -> ExtensionType.CertificateType
                0x000au -> ExtensionType.EllipticCurves
                0x000bu -> ExtensionType.ECPointFormats
                0x000cu -> ExtensionType.Srp
                0x000du -> ExtensionType.SignatureAlgorithms
                0x000eu -> ExtensionType.UseSRTP
                0x000fu -> ExtensionType.Heartbeat
                0x0010u -> ExtensionType.ALProtocolNegotiation
                0x0012u -> ExtensionType.Sct
                0x0013u -> ExtensionType.ClientCertificateType
                0x0014u -> ExtensionType.ServerCertificateType
                0x0015u -> ExtensionType.Padding
                0x0017u -> ExtensionType.ExtendedMasterSecret
                0x001bu -> ExtensionType.CompressCertificate
                0x0023u -> ExtensionType.SessionTicket
                0x0029u -> ExtensionType.PreSharedKey
                0x002au -> ExtensionType.EarlyData
                0x002bu -> ExtensionType.SupportedVersions
                0x002cu -> ExtensionType.Cookie
                0x002du -> ExtensionType.PSKKeyExchangeModes
                0x002eu -> ExtensionType.TicketEarlyDataInfo
                0x002fu -> ExtensionType.CertificateAuthorities
                0x0030u -> ExtensionType.OIDFilters
                0x0031u -> ExtensionType.PostHandshakeAuth
                0x0032u -> ExtensionType.SignatureAlgorithmsCert
                0x0033u -> ExtensionType.KeyShare
                0x0039u -> ExtensionType.TransportParameters
                0x3374u -> ExtensionType.NextProtocolNegotiation
                0x754fu -> ExtensionType.ChannelId
                0xff01u -> ExtensionType.RenegotiationInfo
                0xffa5u -> ExtensionType.TransportParametersDraft
                0xfe0du -> ExtensionType.EncryptedClientHello
                0xfd00u -> ExtensionType.EncryptedClientHelloOuterExtensions
                else -> {
                    val x1 = x
                    ExtensionType.Unknown(x1)
                }
            }
    }
}

public fun fromUShort(value: ExtensionType): UShort =
    when (value) {
        ExtensionType.ServerName -> 0x0000u
        ExtensionType.MaxFragmentLength -> 0x0001u
        ExtensionType.ClientCertificateUrl -> 0x0002u
        ExtensionType.TrustedCAKeys -> 0x0003u
        ExtensionType.TruncatedHMAC -> 0x0004u
        ExtensionType.StatusRequest -> 0x0005u
        ExtensionType.UserMapping -> 0x0006u
        ExtensionType.ClientAuthz -> 0x0007u
        ExtensionType.ServerAuthz -> 0x0008u
        ExtensionType.CertificateType -> 0x0009u
        ExtensionType.EllipticCurves -> 0x000au
        ExtensionType.ECPointFormats -> 0x000bu
        ExtensionType.Srp -> 0x000cu
        ExtensionType.SignatureAlgorithms -> 0x000du
        ExtensionType.UseSRTP -> 0x000eu
        ExtensionType.Heartbeat -> 0x000fu
        ExtensionType.ALProtocolNegotiation -> 0x0010u
        ExtensionType.Sct -> 0x0012u
        ExtensionType.ClientCertificateType -> 0x0013u
        ExtensionType.ServerCertificateType -> 0x0014u
        ExtensionType.Padding -> 0x0015u
        ExtensionType.ExtendedMasterSecret -> 0x0017u
        ExtensionType.CompressCertificate -> 0x001bu
        ExtensionType.SessionTicket -> 0x0023u
        ExtensionType.PreSharedKey -> 0x0029u
        ExtensionType.EarlyData -> 0x002au
        ExtensionType.SupportedVersions -> 0x002bu
        ExtensionType.Cookie -> 0x002cu
        ExtensionType.PSKKeyExchangeModes -> 0x002du
        ExtensionType.TicketEarlyDataInfo -> 0x002eu
        ExtensionType.CertificateAuthorities -> 0x002fu
        ExtensionType.OIDFilters -> 0x0030u
        ExtensionType.PostHandshakeAuth -> 0x0031u
        ExtensionType.SignatureAlgorithmsCert -> 0x0032u
        ExtensionType.KeyShare -> 0x0033u
        ExtensionType.TransportParameters -> 0x0039u
        ExtensionType.NextProtocolNegotiation -> 0x3374u
        ExtensionType.ChannelId -> 0x754fu
        ExtensionType.RenegotiationInfo -> 0xff01u
        ExtensionType.TransportParametersDraft -> 0xffa5u
        ExtensionType.EncryptedClientHello -> 0xfe0du
        ExtensionType.EncryptedClientHelloOuterExtensions -> 0xfd00u
        is ExtensionType.Unknown -> {
            val (x) = value
            x
        }
    }

/**
 * The `ServerNameType` TLS protocol enum.  Values in this enum are taken
 * from the various RFCs covering TLS, and are listed by IANA.
 * The `Unknown` item is used when processing unrecognised ordinals.
 */
internal sealed class ServerNameType : Codec {
    public data object HostName : ServerNameType()
    public data class Unknown(
        public val value: UByte,
    ) : ServerNameType()

    public fun eq(other: ServerNameType): Boolean = this == other

    public fun clone(): ServerNameType = this

    internal fun toArray(): UByteArray = fromUByte(this).toBeBytes()

    internal fun asStr(): String? =
        when (this) {
            ServerNameType.HostName -> "HostName"
            is ServerNameType.Unknown -> null
        }

    public override fun encode(bytes: MutableList<UByte>) {
        fromUByte(this).encode(bytes)
    }

    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public fun fmt(f: StringBuilder) {
        when (this) {
            ServerNameType.HostName -> f.append("HostName")
            else -> f.append("ServerNameType(0x").append(fromUByte(this).toString(16)).append(")")
        }
    }

    public companion object : CodecReader<ServerNameType> {
        public override fun read(r: Reader): Result<ServerNameType> =
            run {
                val matchVal = codecUByte(r)
                if (matchVal.isSuccess) {
                    val x = matchVal.getOrThrow()
                    Result.success(ServerNameType.from(x))
                } else {
                    Result.failure(InvalidMessage.MissingData("ServerNameType"))
                }
            }

        public fun from(x: UByte): ServerNameType =
            when (x.toUInt()) {
                0x00u -> ServerNameType.HostName
                else -> {
                    val x1 = x
                    ServerNameType.Unknown(x1)
                }
            }
    }
}

internal fun fromUByte(value: ServerNameType): UByte =
    when (value) {
        ServerNameType.HostName -> 0x00u
        is ServerNameType.Unknown -> {
            val (x) = value
            x
        }
    }

/**
 * The `NamedCurve` TLS protocol enum.  Values in this enum are taken
 * from the various RFCs covering TLS, and are listed by IANA.
 * The `Unknown` item is used when processing unrecognised ordinals.
 *
 * This enum is used for recognizing elliptic curve parameters advertised
 * by a peer during a TLS handshake. It is **not** a list of curves that
 * Rustls supports. See [crypto.ring.kxGroup] for the list of supported
 * elliptic curve groups.
 */
internal sealed class NamedCurve : Codec {
    public data object Sect163k1 : NamedCurve()
    public data object Sect163r1 : NamedCurve()
    public data object Sect163r2 : NamedCurve()
    public data object Sect193r1 : NamedCurve()
    public data object Sect193r2 : NamedCurve()
    public data object Sect233k1 : NamedCurve()
    public data object Sect233r1 : NamedCurve()
    public data object Sect239k1 : NamedCurve()
    public data object Sect283k1 : NamedCurve()
    public data object Sect283r1 : NamedCurve()
    public data object Sect409k1 : NamedCurve()
    public data object Sect409r1 : NamedCurve()
    public data object Sect571k1 : NamedCurve()
    public data object Sect571r1 : NamedCurve()
    public data object Secp160k1 : NamedCurve()
    public data object Secp160r1 : NamedCurve()
    public data object Secp160r2 : NamedCurve()
    public data object Secp192k1 : NamedCurve()
    public data object Secp192r1 : NamedCurve()
    public data object Secp224k1 : NamedCurve()
    public data object Secp224r1 : NamedCurve()
    public data object Secp256k1 : NamedCurve()
    public data object Secp256r1 : NamedCurve()
    public data object Secp384r1 : NamedCurve()
    public data object Secp521r1 : NamedCurve()
    public data object Brainpoolp256r1 : NamedCurve()
    public data object Brainpoolp384r1 : NamedCurve()
    public data object Brainpoolp512r1 : NamedCurve()
    public data object X25519 : NamedCurve()
    public data object X448 : NamedCurve()
    public data object ArbitraryExplicitPrimeCurves : NamedCurve()
    public data object ArbitraryExplicitChar2Curves : NamedCurve()
    public data class Unknown(
        public val value: UShort,
    ) : NamedCurve()

    public fun eq(other: NamedCurve): Boolean = this == other

    public fun clone(): NamedCurve = this

    internal fun toArray(): UByteArray = fromUShort(this).toBeBytes()

    internal fun asStr(): String? =
        when (this) {
            NamedCurve.Sect163k1 -> "sect163k1"
            NamedCurve.Sect163r1 -> "sect163r1"
            NamedCurve.Sect163r2 -> "sect163r2"
            NamedCurve.Sect193r1 -> "sect193r1"
            NamedCurve.Sect193r2 -> "sect193r2"
            NamedCurve.Sect233k1 -> "sect233k1"
            NamedCurve.Sect233r1 -> "sect233r1"
            NamedCurve.Sect239k1 -> "sect239k1"
            NamedCurve.Sect283k1 -> "sect283k1"
            NamedCurve.Sect283r1 -> "sect283r1"
            NamedCurve.Sect409k1 -> "sect409k1"
            NamedCurve.Sect409r1 -> "sect409r1"
            NamedCurve.Sect571k1 -> "sect571k1"
            NamedCurve.Sect571r1 -> "sect571r1"
            NamedCurve.Secp160k1 -> "secp160k1"
            NamedCurve.Secp160r1 -> "secp160r1"
            NamedCurve.Secp160r2 -> "secp160r2"
            NamedCurve.Secp192k1 -> "secp192k1"
            NamedCurve.Secp192r1 -> "secp192r1"
            NamedCurve.Secp224k1 -> "secp224k1"
            NamedCurve.Secp224r1 -> "secp224r1"
            NamedCurve.Secp256k1 -> "secp256k1"
            NamedCurve.Secp256r1 -> "secp256r1"
            NamedCurve.Secp384r1 -> "secp384r1"
            NamedCurve.Secp521r1 -> "secp521r1"
            NamedCurve.Brainpoolp256r1 -> "brainpoolp256r1"
            NamedCurve.Brainpoolp384r1 -> "brainpoolp384r1"
            NamedCurve.Brainpoolp512r1 -> "brainpoolp512r1"
            NamedCurve.X25519 -> "X25519"
            NamedCurve.X448 -> "X448"
            NamedCurve.ArbitraryExplicitPrimeCurves -> "arbitrary_explicit_prime_curves"
            NamedCurve.ArbitraryExplicitChar2Curves -> "arbitrary_explicit_char2_curves"
            is NamedCurve.Unknown -> null
        }

    public override fun encode(bytes: MutableList<UByte>) {
        fromUShort(this).encode(bytes)
    }

    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public fun fmt(f: StringBuilder) {
        when (this) {
            NamedCurve.Sect163k1 -> f.append("sect163k1")
            NamedCurve.Sect163r1 -> f.append("sect163r1")
            NamedCurve.Sect163r2 -> f.append("sect163r2")
            NamedCurve.Sect193r1 -> f.append("sect193r1")
            NamedCurve.Sect193r2 -> f.append("sect193r2")
            NamedCurve.Sect233k1 -> f.append("sect233k1")
            NamedCurve.Sect233r1 -> f.append("sect233r1")
            NamedCurve.Sect239k1 -> f.append("sect239k1")
            NamedCurve.Sect283k1 -> f.append("sect283k1")
            NamedCurve.Sect283r1 -> f.append("sect283r1")
            NamedCurve.Sect409k1 -> f.append("sect409k1")
            NamedCurve.Sect409r1 -> f.append("sect409r1")
            NamedCurve.Sect571k1 -> f.append("sect571k1")
            NamedCurve.Sect571r1 -> f.append("sect571r1")
            NamedCurve.Secp160k1 -> f.append("secp160k1")
            NamedCurve.Secp160r1 -> f.append("secp160r1")
            NamedCurve.Secp160r2 -> f.append("secp160r2")
            NamedCurve.Secp192k1 -> f.append("secp192k1")
            NamedCurve.Secp192r1 -> f.append("secp192r1")
            NamedCurve.Secp224k1 -> f.append("secp224k1")
            NamedCurve.Secp224r1 -> f.append("secp224r1")
            NamedCurve.Secp256k1 -> f.append("secp256k1")
            NamedCurve.Secp256r1 -> f.append("secp256r1")
            NamedCurve.Secp384r1 -> f.append("secp384r1")
            NamedCurve.Secp521r1 -> f.append("secp521r1")
            NamedCurve.Brainpoolp256r1 -> f.append("brainpoolp256r1")
            NamedCurve.Brainpoolp384r1 -> f.append("brainpoolp384r1")
            NamedCurve.Brainpoolp512r1 -> f.append("brainpoolp512r1")
            NamedCurve.X25519 -> f.append("X25519")
            NamedCurve.X448 -> f.append("X448")
            NamedCurve.ArbitraryExplicitPrimeCurves -> f.append("arbitrary_explicit_prime_curves")
            NamedCurve.ArbitraryExplicitChar2Curves -> f.append("arbitrary_explicit_char2_curves")
            else -> f.append("NamedCurve(0x").append(fromUShort(this).toString(16)).append(")")
        }
    }

    public companion object : CodecReader<NamedCurve> {
        public override fun read(r: Reader): Result<NamedCurve> =
            run {
                val matchVal = codecUShort(r)
                if (matchVal.isSuccess) {
                    val x = matchVal.getOrThrow()
                    Result.success(NamedCurve.from(x))
                } else {
                    Result.failure(InvalidMessage.MissingData("NamedCurve"))
                }
            }

        public fun from(x: UShort): NamedCurve =
            when (x.toUInt()) {
                0x0001u -> NamedCurve.Sect163k1
                0x0002u -> NamedCurve.Sect163r1
                0x0003u -> NamedCurve.Sect163r2
                0x0004u -> NamedCurve.Sect193r1
                0x0005u -> NamedCurve.Sect193r2
                0x0006u -> NamedCurve.Sect233k1
                0x0007u -> NamedCurve.Sect233r1
                0x0008u -> NamedCurve.Sect239k1
                0x0009u -> NamedCurve.Sect283k1
                0x000au -> NamedCurve.Sect283r1
                0x000bu -> NamedCurve.Sect409k1
                0x000cu -> NamedCurve.Sect409r1
                0x000du -> NamedCurve.Sect571k1
                0x000eu -> NamedCurve.Sect571r1
                0x000fu -> NamedCurve.Secp160k1
                0x0010u -> NamedCurve.Secp160r1
                0x0011u -> NamedCurve.Secp160r2
                0x0012u -> NamedCurve.Secp192k1
                0x0013u -> NamedCurve.Secp192r1
                0x0014u -> NamedCurve.Secp224k1
                0x0015u -> NamedCurve.Secp224r1
                0x0016u -> NamedCurve.Secp256k1
                0x0017u -> NamedCurve.Secp256r1
                0x0018u -> NamedCurve.Secp384r1
                0x0019u -> NamedCurve.Secp521r1
                0x001au -> NamedCurve.Brainpoolp256r1
                0x001bu -> NamedCurve.Brainpoolp384r1
                0x001cu -> NamedCurve.Brainpoolp512r1
                0x001du -> NamedCurve.X25519
                0x001eu -> NamedCurve.X448
                0xff01u -> NamedCurve.ArbitraryExplicitPrimeCurves
                0xff02u -> NamedCurve.ArbitraryExplicitChar2Curves
                else -> {
                    val x1 = x
                    NamedCurve.Unknown(x1)
                }
            }
    }
}

internal fun fromUShort(value: NamedCurve): UShort =
    when (value) {
        NamedCurve.Sect163k1 -> 0x0001u
        NamedCurve.Sect163r1 -> 0x0002u
        NamedCurve.Sect163r2 -> 0x0003u
        NamedCurve.Sect193r1 -> 0x0004u
        NamedCurve.Sect193r2 -> 0x0005u
        NamedCurve.Sect233k1 -> 0x0006u
        NamedCurve.Sect233r1 -> 0x0007u
        NamedCurve.Sect239k1 -> 0x0008u
        NamedCurve.Sect283k1 -> 0x0009u
        NamedCurve.Sect283r1 -> 0x000au
        NamedCurve.Sect409k1 -> 0x000bu
        NamedCurve.Sect409r1 -> 0x000cu
        NamedCurve.Sect571k1 -> 0x000du
        NamedCurve.Sect571r1 -> 0x000eu
        NamedCurve.Secp160k1 -> 0x000fu
        NamedCurve.Secp160r1 -> 0x0010u
        NamedCurve.Secp160r2 -> 0x0011u
        NamedCurve.Secp192k1 -> 0x0012u
        NamedCurve.Secp192r1 -> 0x0013u
        NamedCurve.Secp224k1 -> 0x0014u
        NamedCurve.Secp224r1 -> 0x0015u
        NamedCurve.Secp256k1 -> 0x0016u
        NamedCurve.Secp256r1 -> 0x0017u
        NamedCurve.Secp384r1 -> 0x0018u
        NamedCurve.Secp521r1 -> 0x0019u
        NamedCurve.Brainpoolp256r1 -> 0x001au
        NamedCurve.Brainpoolp384r1 -> 0x001bu
        NamedCurve.Brainpoolp512r1 -> 0x001cu
        NamedCurve.X25519 -> 0x001du
        NamedCurve.X448 -> 0x001eu
        NamedCurve.ArbitraryExplicitPrimeCurves -> 0xff01u
        NamedCurve.ArbitraryExplicitChar2Curves -> 0xff02u
        is NamedCurve.Unknown -> {
            val (x) = value
            x
        }
    }

/**
 * The `NamedGroup` TLS protocol enum.  Values in this enum are taken
 * from the various RFCs covering TLS, and are listed by IANA.
 * The `Unknown` item is used when processing unrecognised ordinals.
 */
public sealed class NamedGroup : Codec {
    public data object Secp256r1 : NamedGroup()
    public data object Secp384r1 : NamedGroup()
    public data object Secp521r1 : NamedGroup()
    public data object X25519 : NamedGroup()
    public data object X448 : NamedGroup()
    public data object Ffdhe2048 : NamedGroup()
    public data object Ffdhe3072 : NamedGroup()
    public data object Ffdhe4096 : NamedGroup()
    public data object Ffdhe6144 : NamedGroup()
    public data object Ffdhe8192 : NamedGroup()
    public data object Mlkem512 : NamedGroup()
    public data object Mlkem768 : NamedGroup()
    public data object Mlkem1024 : NamedGroup()
    public data object Secp256r1Mlkem768 : NamedGroup()
    public data object X25519mlkem768 : NamedGroup()
    public data class Unknown(
        public val value: UShort,
    ) : NamedGroup()

    public fun eq(other: NamedGroup): Boolean = this == other

    public fun clone(): NamedGroup = this

    public fun toArray(): UByteArray = fromUShort(this).toBeBytes()

    public fun asStr(): String? =
        when (this) {
            NamedGroup.Secp256r1 -> "secp256r1"
            NamedGroup.Secp384r1 -> "secp384r1"
            NamedGroup.Secp521r1 -> "secp521r1"
            NamedGroup.X25519 -> "X25519"
            NamedGroup.X448 -> "X448"
            NamedGroup.Ffdhe2048 -> "FFDHE2048"
            NamedGroup.Ffdhe3072 -> "FFDHE3072"
            NamedGroup.Ffdhe4096 -> "FFDHE4096"
            NamedGroup.Ffdhe6144 -> "FFDHE6144"
            NamedGroup.Ffdhe8192 -> "FFDHE8192"
            NamedGroup.Mlkem512 -> "MLKEM512"
            NamedGroup.Mlkem768 -> "MLKEM768"
            NamedGroup.Mlkem1024 -> "MLKEM1024"
            NamedGroup.Secp256r1Mlkem768 -> "secp256r1MLKEM768"
            NamedGroup.X25519mlkem768 -> "X25519MLKEM768"
            is NamedGroup.Unknown -> null
        }

    public override fun encode(bytes: MutableList<UByte>) {
        fromUShort(this).encode(bytes)
    }

    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public fun fmt(f: StringBuilder) {
        when (this) {
            NamedGroup.Secp256r1 -> f.append("secp256r1")
            NamedGroup.Secp384r1 -> f.append("secp384r1")
            NamedGroup.Secp521r1 -> f.append("secp521r1")
            NamedGroup.X25519 -> f.append("X25519")
            NamedGroup.X448 -> f.append("X448")
            NamedGroup.Ffdhe2048 -> f.append("FFDHE2048")
            NamedGroup.Ffdhe3072 -> f.append("FFDHE3072")
            NamedGroup.Ffdhe4096 -> f.append("FFDHE4096")
            NamedGroup.Ffdhe6144 -> f.append("FFDHE6144")
            NamedGroup.Ffdhe8192 -> f.append("FFDHE8192")
            NamedGroup.Mlkem512 -> f.append("MLKEM512")
            NamedGroup.Mlkem768 -> f.append("MLKEM768")
            NamedGroup.Mlkem1024 -> f.append("MLKEM1024")
            NamedGroup.Secp256r1Mlkem768 -> f.append("secp256r1MLKEM768")
            NamedGroup.X25519mlkem768 -> f.append("X25519MLKEM768")
            else -> f.append("NamedGroup(0x").append(fromUShort(this).toString(16)).append(")")
        }
    }

    /**
     * Return the key exchange algorithm associated with this `NamedGroup`
     */
    public fun keyExchangeAlgorithm(): KeyExchangeAlgorithm =
        run {
            val matchVal = fromUShort(this)
            when {
                (0x100 until 0x200).contains(matchVal.toInt()) -> {
                    val x = matchVal
                    KeyExchangeAlgorithm.DHE
                }
                else -> KeyExchangeAlgorithm.ECDHE
            }
        }

    public companion object : CodecReader<NamedGroup> {
        public override fun read(r: Reader): Result<NamedGroup> =
            run {
                val matchVal = codecUShort(r)
                if (matchVal.isSuccess) {
                    val x = matchVal.getOrThrow()
                    Result.success(NamedGroup.from(x))
                } else {
                    Result.failure(InvalidMessage.MissingData("NamedGroup"))
                }
            }

        public fun from(x: UShort): NamedGroup =
            when (x.toUInt()) {
                0x0017u -> NamedGroup.Secp256r1
                0x0018u -> NamedGroup.Secp384r1
                0x0019u -> NamedGroup.Secp521r1
                0x001du -> NamedGroup.X25519
                0x001eu -> NamedGroup.X448
                0x0100u -> NamedGroup.Ffdhe2048
                0x0101u -> NamedGroup.Ffdhe3072
                0x0102u -> NamedGroup.Ffdhe4096
                0x0103u -> NamedGroup.Ffdhe6144
                0x0104u -> NamedGroup.Ffdhe8192
                0x0200u -> NamedGroup.Mlkem512
                0x0201u -> NamedGroup.Mlkem768
                0x0202u -> NamedGroup.Mlkem1024
                0x11ebu -> NamedGroup.Secp256r1Mlkem768
                0x11ecu -> NamedGroup.X25519mlkem768
                else -> {
                    val x1 = x
                    NamedGroup.Unknown(x1)
                }
            }
    }
}

public fun fromUShort(value: NamedGroup): UShort =
    when (value) {
        NamedGroup.Secp256r1 -> 0x0017u
        NamedGroup.Secp384r1 -> 0x0018u
        NamedGroup.Secp521r1 -> 0x0019u
        NamedGroup.X25519 -> 0x001du
        NamedGroup.X448 -> 0x001eu
        NamedGroup.Ffdhe2048 -> 0x0100u
        NamedGroup.Ffdhe3072 -> 0x0101u
        NamedGroup.Ffdhe4096 -> 0x0102u
        NamedGroup.Ffdhe6144 -> 0x0103u
        NamedGroup.Ffdhe8192 -> 0x0104u
        NamedGroup.Mlkem512 -> 0x0200u
        NamedGroup.Mlkem768 -> 0x0201u
        NamedGroup.Mlkem1024 -> 0x0202u
        NamedGroup.Secp256r1Mlkem768 -> 0x11ebu
        NamedGroup.X25519mlkem768 -> 0x11ecu
        is NamedGroup.Unknown -> {
            val (x) = value
            x
        }
    }

/**
 * The `ECPointFormat` TLS protocol enum.  Values in this enum are taken
 * from the various RFCs covering TLS, and are listed by IANA.
 * The `Unknown` item is used when processing unrecognised ordinals.
 */
public sealed class ECPointFormat : Codec {
    public data object Uncompressed : ECPointFormat()
    public data object ANSIX962CompressedPrime : ECPointFormat()
    public data object ANSIX962CompressedChar2 : ECPointFormat()
    public data class Unknown(
        public val value: UByte,
    ) : ECPointFormat()

    public fun eq(other: ECPointFormat): Boolean = this == other

    public fun clone(): ECPointFormat = this

    public fun toArray(): UByteArray = fromUByte(this).toBeBytes()

    public fun asStr(): String? =
        when (this) {
            ECPointFormat.Uncompressed -> "Uncompressed"
            ECPointFormat.ANSIX962CompressedPrime -> "ANSIX962CompressedPrime"
            ECPointFormat.ANSIX962CompressedChar2 -> "ANSIX962CompressedChar2"
            is ECPointFormat.Unknown -> null
        }

    public override fun encode(bytes: MutableList<UByte>) {
        fromUByte(this).encode(bytes)
    }

    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public fun fmt(f: StringBuilder) {
        when (this) {
            ECPointFormat.Uncompressed -> f.append("Uncompressed")
            ECPointFormat.ANSIX962CompressedPrime -> f.append("ANSIX962CompressedPrime")
            ECPointFormat.ANSIX962CompressedChar2 -> f.append("ANSIX962CompressedChar2")
            else -> f.append("ECPointFormat(0x").append(fromUByte(this).toString(16)).append(")")
        }
    }

    public companion object : CodecReader<ECPointFormat> {
        public override fun read(r: Reader): Result<ECPointFormat> =
            run {
                val matchVal = codecUByte(r)
                if (matchVal.isSuccess) {
                    val x = matchVal.getOrThrow()
                    Result.success(ECPointFormat.from(x))
                } else {
                    Result.failure(InvalidMessage.MissingData("ECPointFormat"))
                }
            }

        public fun from(x: UByte): ECPointFormat =
            when (x.toUInt()) {
                0x00u -> ECPointFormat.Uncompressed
                0x01u -> ECPointFormat.ANSIX962CompressedPrime
                0x02u -> ECPointFormat.ANSIX962CompressedChar2
                else -> {
                    val x1 = x
                    ECPointFormat.Unknown(x1)
                }
            }
    }
}

public fun fromUByte(value: ECPointFormat): UByte =
    when (value) {
        ECPointFormat.Uncompressed -> 0x00u
        ECPointFormat.ANSIX962CompressedPrime -> 0x01u
        ECPointFormat.ANSIX962CompressedChar2 -> 0x02u
        is ECPointFormat.Unknown -> {
            val (x) = value
            x
        }
    }

/**
 * The `HeartbeatMode` TLS protocol enum.  Values in this enum are taken
 * from the various RFCs covering TLS, and are listed by IANA.
 * The `Unknown` item is used when processing unrecognised ordinals.
 */
internal sealed class HeartbeatMode : Codec {
    public data object PeerAllowedToSend : HeartbeatMode()
    public data object PeerNotAllowedToSend : HeartbeatMode()
    public data class Unknown(
        public val value: UByte,
    ) : HeartbeatMode()

    public fun eq(other: HeartbeatMode): Boolean = this == other

    public fun clone(): HeartbeatMode = this

    internal fun toArray(): UByteArray = fromUByte(this).toBeBytes()

    internal fun asStr(): String? =
        when (this) {
            HeartbeatMode.PeerAllowedToSend -> "PeerAllowedToSend"
            HeartbeatMode.PeerNotAllowedToSend -> "PeerNotAllowedToSend"
            is HeartbeatMode.Unknown -> null
        }

    public override fun encode(bytes: MutableList<UByte>) {
        fromUByte(this).encode(bytes)
    }

    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public fun fmt(f: StringBuilder) {
        when (this) {
            HeartbeatMode.PeerAllowedToSend -> f.append("PeerAllowedToSend")
            HeartbeatMode.PeerNotAllowedToSend -> f.append("PeerNotAllowedToSend")
            else -> f.append("HeartbeatMode(0x").append(fromUByte(this).toString(16)).append(")")
        }
    }

    public companion object : CodecReader<HeartbeatMode> {
        public override fun read(r: Reader): Result<HeartbeatMode> =
            run {
                val matchVal = codecUByte(r)
                if (matchVal.isSuccess) {
                    val x = matchVal.getOrThrow()
                    Result.success(HeartbeatMode.from(x))
                } else {
                    Result.failure(InvalidMessage.MissingData("HeartbeatMode"))
                }
            }

        public fun from(x: UByte): HeartbeatMode =
            when (x.toUInt()) {
                0x01u -> HeartbeatMode.PeerAllowedToSend
                0x02u -> HeartbeatMode.PeerNotAllowedToSend
                else -> {
                    val x1 = x
                    HeartbeatMode.Unknown(x1)
                }
            }
    }
}

internal fun fromUByte(value: HeartbeatMode): UByte =
    when (value) {
        HeartbeatMode.PeerAllowedToSend -> 0x01u
        HeartbeatMode.PeerNotAllowedToSend -> 0x02u
        is HeartbeatMode.Unknown -> {
            val (x) = value
            x
        }
    }

/**
 * The `ECCurveType` TLS protocol enum.  Values in this enum are taken
 * from the various RFCs covering TLS, and are listed by IANA.
 * The `Unknown` item is used when processing unrecognised ordinals.
 */
internal sealed class ECCurveType : Codec {
    public data object ExplicitPrime : ECCurveType()
    public data object ExplicitChar2 : ECCurveType()
    public data object NamedCurve : ECCurveType()
    public data class Unknown(
        public val value: UByte,
    ) : ECCurveType()

    public fun eq(other: ECCurveType): Boolean = this == other

    public fun clone(): ECCurveType = this

    internal fun toArray(): UByteArray = fromUByte(this).toBeBytes()

    internal fun asStr(): String? =
        when (this) {
            ECCurveType.ExplicitPrime -> "ExplicitPrime"
            ECCurveType.ExplicitChar2 -> "ExplicitChar2"
            ECCurveType.NamedCurve -> "NamedCurve"
            is ECCurveType.Unknown -> null
        }

    public override fun encode(bytes: MutableList<UByte>) {
        fromUByte(this).encode(bytes)
    }

    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public fun fmt(f: StringBuilder) {
        when (this) {
            ECCurveType.ExplicitPrime -> f.append("ExplicitPrime")
            ECCurveType.ExplicitChar2 -> f.append("ExplicitChar2")
            ECCurveType.NamedCurve -> f.append("NamedCurve")
            else -> f.append("ECCurveType(0x").append(fromUByte(this).toString(16)).append(")")
        }
    }

    public companion object : CodecReader<ECCurveType> {
        public override fun read(r: Reader): Result<ECCurveType> =
            run {
                val matchVal = codecUByte(r)
                if (matchVal.isSuccess) {
                    val x = matchVal.getOrThrow()
                    Result.success(ECCurveType.from(x))
                } else {
                    Result.failure(InvalidMessage.MissingData("ECCurveType"))
                }
            }

        public fun from(x: UByte): ECCurveType =
            when (x.toUInt()) {
                0x01u -> ECCurveType.ExplicitPrime
                0x02u -> ECCurveType.ExplicitChar2
                0x03u -> ECCurveType.NamedCurve
                else -> {
                    val x1 = x
                    ECCurveType.Unknown(x1)
                }
            }
    }
}

internal fun fromUByte(value: ECCurveType): UByte =
    when (value) {
        ECCurveType.ExplicitPrime -> 0x01u
        ECCurveType.ExplicitChar2 -> 0x02u
        ECCurveType.NamedCurve -> 0x03u
        is ECCurveType.Unknown -> {
            val (x) = value
            x
        }
    }

/**
 * The `PskKeyExchangeMode` TLS protocol enum.  Values in this enum are taken
 * from the various RFCs covering TLS, and are listed by IANA.
 * The `Unknown` item is used when processing unrecognised ordinals.
 */
public sealed class PskKeyExchangeMode : Codec {
    public data object PskKe : PskKeyExchangeMode()
    public data object PskDheKe : PskKeyExchangeMode()
    public data class Unknown(
        public val value: UByte,
    ) : PskKeyExchangeMode()

    public fun eq(other: PskKeyExchangeMode): Boolean = this == other

    public fun clone(): PskKeyExchangeMode = this

    public fun toArray(): UByteArray = fromUByte(this).toBeBytes()

    public fun asStr(): String? =
        when (this) {
            PskKeyExchangeMode.PskKe -> "PSK_KE"
            PskKeyExchangeMode.PskDheKe -> "PSK_DHE_KE"
            is PskKeyExchangeMode.Unknown -> null
        }

    public override fun encode(bytes: MutableList<UByte>) {
        fromUByte(this).encode(bytes)
    }

    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public fun fmt(f: StringBuilder) {
        when (this) {
            PskKeyExchangeMode.PskKe -> f.append("PSK_KE")
            PskKeyExchangeMode.PskDheKe -> f.append("PSK_DHE_KE")
            else -> f.append("PskKeyExchangeMode(0x").append(fromUByte(this).toString(16)).append(")")
        }
    }

    public companion object : CodecReader<PskKeyExchangeMode> {
        public override fun read(r: Reader): Result<PskKeyExchangeMode> =
            run {
                val matchVal = codecUByte(r)
                if (matchVal.isSuccess) {
                    val x = matchVal.getOrThrow()
                    Result.success(PskKeyExchangeMode.from(x))
                } else {
                    Result.failure(InvalidMessage.MissingData("PskKeyExchangeMode"))
                }
            }

        public fun from(x: UByte): PskKeyExchangeMode =
            when (x.toUInt()) {
                0x00u -> PskKeyExchangeMode.PskKe
                0x01u -> PskKeyExchangeMode.PskDheKe
                else -> {
                    val x1 = x
                    PskKeyExchangeMode.Unknown(x1)
                }
            }
    }
}

public fun fromUByte(value: PskKeyExchangeMode): UByte =
    when (value) {
        PskKeyExchangeMode.PskKe -> 0x00u
        PskKeyExchangeMode.PskDheKe -> 0x01u
        is PskKeyExchangeMode.Unknown -> {
            val (x) = value
            x
        }
    }

/**
 * The `KeyUpdateRequest` TLS protocol enum.  Values in this enum are taken
 * from the various RFCs covering TLS, and are listed by IANA.
 * The `Unknown` item is used when processing unrecognised ordinals.
 */
public sealed class KeyUpdateRequest : Codec {
    public data object UpdateNotRequested : KeyUpdateRequest()
    public data object UpdateRequested : KeyUpdateRequest()
    public data class Unknown(
        public val value: UByte,
    ) : KeyUpdateRequest()

    public fun eq(other: KeyUpdateRequest): Boolean = this == other

    public fun clone(): KeyUpdateRequest = this

    public fun toArray(): UByteArray = fromUByte(this).toBeBytes()

    public fun asStr(): String? =
        when (this) {
            KeyUpdateRequest.UpdateNotRequested -> "UpdateNotRequested"
            KeyUpdateRequest.UpdateRequested -> "UpdateRequested"
            is KeyUpdateRequest.Unknown -> null
        }

    public override fun encode(bytes: MutableList<UByte>) {
        fromUByte(this).encode(bytes)
    }

    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public fun fmt(f: StringBuilder) {
        when (this) {
            KeyUpdateRequest.UpdateNotRequested -> f.append("UpdateNotRequested")
            KeyUpdateRequest.UpdateRequested -> f.append("UpdateRequested")
            else -> f.append("KeyUpdateRequest(0x").append(fromUByte(this).toString(16)).append(")")
        }
    }

    public companion object : CodecReader<KeyUpdateRequest> {
        public override fun read(r: Reader): Result<KeyUpdateRequest> =
            run {
                val matchVal = codecUByte(r)
                if (matchVal.isSuccess) {
                    val x = matchVal.getOrThrow()
                    Result.success(KeyUpdateRequest.from(x))
                } else {
                    Result.failure(InvalidMessage.MissingData("KeyUpdateRequest"))
                }
            }

        public fun from(x: UByte): KeyUpdateRequest =
            when (x.toUInt()) {
                0x00u -> KeyUpdateRequest.UpdateNotRequested
                0x01u -> KeyUpdateRequest.UpdateRequested
                else -> {
                    val x1 = x
                    KeyUpdateRequest.Unknown(x1)
                }
            }
    }
}

public fun fromUByte(value: KeyUpdateRequest): UByte =
    when (value) {
        KeyUpdateRequest.UpdateNotRequested -> 0x00u
        KeyUpdateRequest.UpdateRequested -> 0x01u
        is KeyUpdateRequest.Unknown -> {
            val (x) = value
            x
        }
    }

/**
 * The `CertificateStatusType` TLS protocol enum.  Values in this enum are taken
 * from the various RFCs covering TLS, and are listed by IANA.
 * The `Unknown` item is used when processing unrecognised ordinals.
 */
public sealed class CertificateStatusType : Codec {
    public data object Ocsp : CertificateStatusType()
    public data class Unknown(
        public val value: UByte,
    ) : CertificateStatusType()

    public fun eq(other: CertificateStatusType): Boolean = this == other

    public fun clone(): CertificateStatusType = this

    public fun toArray(): UByteArray = fromUByte(this).toBeBytes()

    public fun asStr(): String? =
        when (this) {
            CertificateStatusType.Ocsp -> "OCSP"
            is CertificateStatusType.Unknown -> null
        }

    public override fun encode(bytes: MutableList<UByte>) {
        fromUByte(this).encode(bytes)
    }

    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public fun fmt(f: StringBuilder) {
        when (this) {
            CertificateStatusType.Ocsp -> f.append("OCSP")
            else -> f.append("CertificateStatusType(0x").append(fromUByte(this).toString(16)).append(")")
        }
    }

    public companion object : CodecReader<CertificateStatusType> {
        public override fun read(r: Reader): Result<CertificateStatusType> =
            run {
                val matchVal = codecUByte(r)
                if (matchVal.isSuccess) {
                    val x = matchVal.getOrThrow()
                    Result.success(CertificateStatusType.from(x))
                } else {
                    Result.failure(InvalidMessage.MissingData("CertificateStatusType"))
                }
            }

        public fun from(x: UByte): CertificateStatusType =
            when (x.toUInt()) {
                0x01u -> CertificateStatusType.Ocsp
                else -> {
                    val x1 = x
                    CertificateStatusType.Unknown(x1)
                }
            }
    }
}

public fun fromUByte(value: CertificateStatusType): UByte =
    when (value) {
        CertificateStatusType.Ocsp -> 0x01u
        is CertificateStatusType.Unknown -> {
            val (x) = value
            x
        }
    }

/**
 * The Key Encapsulation Mechanism (`Kem`) type for HPKE operations.
 * Listed by IANA, as specified in [RFC 9180 Section 7.1]
 *
 * [RFC 9180 Section 7.1]: <https://datatracker.ietf.org/doc/html/rfc9180#kemid-values>
 */
public sealed class HpkeKem : Codec {
    public data object DhkemP256HkdfSha256 : HpkeKem()
    public data object DhkemP384HkdfSha384 : HpkeKem()
    public data object DhkemP521HkdfSha512 : HpkeKem()
    public data object DhkemX25519HkdfSha256 : HpkeKem()
    public data object DhkemX448HkdfSha512 : HpkeKem()
    public data class Unknown(
        public val value: UShort,
    ) : HpkeKem()

    public fun eq(other: HpkeKem): Boolean = this == other

    public fun clone(): HpkeKem = this

    public fun toArray(): UByteArray = fromUShort(this).toBeBytes()

    public fun asStr(): String? =
        when (this) {
            HpkeKem.DhkemP256HkdfSha256 -> "DHKEM_P256_HKDF_SHA256"
            HpkeKem.DhkemP384HkdfSha384 -> "DHKEM_P384_HKDF_SHA384"
            HpkeKem.DhkemP521HkdfSha512 -> "DHKEM_P521_HKDF_SHA512"
            HpkeKem.DhkemX25519HkdfSha256 -> "DHKEM_X25519_HKDF_SHA256"
            HpkeKem.DhkemX448HkdfSha512 -> "DHKEM_X448_HKDF_SHA512"
            is HpkeKem.Unknown -> null
        }

    public override fun encode(bytes: MutableList<UByte>) {
        fromUShort(this).encode(bytes)
    }

    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public fun fmt(f: StringBuilder) {
        when (this) {
            HpkeKem.DhkemP256HkdfSha256 -> f.append("DHKEM_P256_HKDF_SHA256")
            HpkeKem.DhkemP384HkdfSha384 -> f.append("DHKEM_P384_HKDF_SHA384")
            HpkeKem.DhkemP521HkdfSha512 -> f.append("DHKEM_P521_HKDF_SHA512")
            HpkeKem.DhkemX25519HkdfSha256 -> f.append("DHKEM_X25519_HKDF_SHA256")
            HpkeKem.DhkemX448HkdfSha512 -> f.append("DHKEM_X448_HKDF_SHA512")
            else -> f.append("HpkeKem(0x").append(fromUShort(this).toString(16)).append(")")
        }
    }

    public companion object : CodecReader<HpkeKem> {
        public override fun read(r: Reader): Result<HpkeKem> =
            run {
                val matchVal = codecUShort(r)
                if (matchVal.isSuccess) {
                    val x = matchVal.getOrThrow()
                    Result.success(HpkeKem.from(x))
                } else {
                    Result.failure(InvalidMessage.MissingData("HpkeKem"))
                }
            }

        public fun from(x: UShort): HpkeKem =
            when (x.toUInt()) {
                0x0010u -> HpkeKem.DhkemP256HkdfSha256
                0x0011u -> HpkeKem.DhkemP384HkdfSha384
                0x0012u -> HpkeKem.DhkemP521HkdfSha512
                0x0020u -> HpkeKem.DhkemX25519HkdfSha256
                0x0021u -> HpkeKem.DhkemX448HkdfSha512
                else -> {
                    val x1 = x
                    HpkeKem.Unknown(x1)
                }
            }
    }
}

public fun fromUShort(value: HpkeKem): UShort =
    when (value) {
        HpkeKem.DhkemP256HkdfSha256 -> 0x0010u
        HpkeKem.DhkemP384HkdfSha384 -> 0x0011u
        HpkeKem.DhkemP521HkdfSha512 -> 0x0012u
        HpkeKem.DhkemX25519HkdfSha256 -> 0x0020u
        HpkeKem.DhkemX448HkdfSha512 -> 0x0021u
        is HpkeKem.Unknown -> {
            val (x) = value
            x
        }
    }

/**
 * The Key Derivation Function (`Kdf`) type for HPKE operations.
 * Listed by IANA, as specified in [RFC 9180 Section 7.2]
 *
 * [RFC 9180 Section 7.2]: <https://datatracker.ietf.org/doc/html/rfc9180#name-key-derivation-functions-kd>
 */
public sealed class HpkeKdf : Codec {
    public data object HkdfSha256 : HpkeKdf()
    public data object HkdfSha384 : HpkeKdf()
    public data object HkdfSha512 : HpkeKdf()
    public data class Unknown(
        public val value: UShort,
    ) : HpkeKdf()

    public fun eq(other: HpkeKdf): Boolean = this == other

    public fun clone(): HpkeKdf = this

    public fun toArray(): UByteArray = fromUShort(this).toBeBytes()

    public fun asStr(): String? =
        when (this) {
            HpkeKdf.HkdfSha256 -> "HKDF_SHA256"
            HpkeKdf.HkdfSha384 -> "HKDF_SHA384"
            HpkeKdf.HkdfSha512 -> "HKDF_SHA512"
            is HpkeKdf.Unknown -> null
        }

    public override fun encode(bytes: MutableList<UByte>) {
        fromUShort(this).encode(bytes)
    }

    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public fun fmt(f: StringBuilder) {
        when (this) {
            HpkeKdf.HkdfSha256 -> f.append("HKDF_SHA256")
            HpkeKdf.HkdfSha384 -> f.append("HKDF_SHA384")
            HpkeKdf.HkdfSha512 -> f.append("HKDF_SHA512")
            else -> f.append("HpkeKdf(0x").append(fromUShort(this).toString(16)).append(")")
        }
    }

    public companion object {
        public fun default(): HpkeKdf = HpkeKdf.HkdfSha256

        public fun read(r: Reader): Result<HpkeKdf> =
            run {
                val matchVal = codecUShort(r)
                if (matchVal.isSuccess) {
                    val x = matchVal.getOrThrow()
                    Result.success(HpkeKdf.from(x))
                } else {
                    Result.failure(InvalidMessage.MissingData("HpkeKdf"))
                }
            }

        public fun from(x: UShort): HpkeKdf =
            when (x.toUInt()) {
                0x0001u -> HpkeKdf.HkdfSha256
                0x0002u -> HpkeKdf.HkdfSha384
                0x0003u -> HpkeKdf.HkdfSha512
                else -> {
                    val x1 = x
                    HpkeKdf.Unknown(x1)
                }
            }
    }
}

public fun fromUShort(value: HpkeKdf): UShort =
    when (value) {
        HpkeKdf.HkdfSha256 -> 0x0001u
        HpkeKdf.HkdfSha384 -> 0x0002u
        HpkeKdf.HkdfSha512 -> 0x0003u
        is HpkeKdf.Unknown -> {
            val (x) = value
            x
        }
    }

/**
 * The Authenticated Encryption with Associated Data (`Aead`) type for HPKE operations.
 * Listed by IANA, as specified in [RFC 9180 Section 7.3]
 *
 * [RFC 9180 Section 7.3]: <https://datatracker.ietf.org/doc/html/rfc9180#name-authenticated-encryption-wi>
 */
public sealed class HpkeAead : Codec {
    public data object Aes128Gcm : HpkeAead()
    public data object Aes256Gcm : HpkeAead()
    public data object Chacha20Poly1305 : HpkeAead()
    public data object ExportOnly : HpkeAead()
    public data class Unknown(
        public val value: UShort,
    ) : HpkeAead()

    public fun eq(other: HpkeAead): Boolean = this == other

    public fun clone(): HpkeAead = this

    public fun toArray(): UByteArray = fromUShort(this).toBeBytes()

    public fun asStr(): String? =
        when (this) {
            HpkeAead.Aes128Gcm -> "AES_128_GCM"
            HpkeAead.Aes256Gcm -> "AES_256_GCM"
            HpkeAead.Chacha20Poly1305 -> "CHACHA20_POLY_1305"
            HpkeAead.ExportOnly -> "EXPORT_ONLY"
            is HpkeAead.Unknown -> null
        }

    public override fun encode(bytes: MutableList<UByte>) {
        fromUShort(this).encode(bytes)
    }

    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public fun fmt(f: StringBuilder) {
        when (this) {
            HpkeAead.Aes128Gcm -> f.append("AES_128_GCM")
            HpkeAead.Aes256Gcm -> f.append("AES_256_GCM")
            HpkeAead.Chacha20Poly1305 -> f.append("CHACHA20_POLY_1305")
            HpkeAead.ExportOnly -> f.append("EXPORT_ONLY")
            else -> f.append("HpkeAead(0x").append(fromUShort(this).toString(16)).append(")")
        }
    }

    /**
     * Returns the length of the tag for the AEAD algorithm, or none if the AEAD is EXPORT_ONLY.
     */
    internal fun tagLen(): Int? =
        when (this) {
            HpkeAead.Aes128Gcm, HpkeAead.Aes256Gcm, HpkeAead.Chacha20Poly1305 -> 16
            else -> null
        }

    public companion object {
        public fun default(): HpkeAead = HpkeAead.Aes128Gcm

        public fun read(r: Reader): Result<HpkeAead> =
            run {
                val matchVal = codecUShort(r)
                if (matchVal.isSuccess) {
                    val x = matchVal.getOrThrow()
                    Result.success(HpkeAead.from(x))
                } else {
                    Result.failure(InvalidMessage.MissingData("HpkeAead"))
                }
            }

        public fun from(x: UShort): HpkeAead =
            when (x.toUInt()) {
                0x0001u -> HpkeAead.Aes128Gcm
                0x0002u -> HpkeAead.Aes256Gcm
                0x0003u -> HpkeAead.Chacha20Poly1305
                0xFFFFu -> HpkeAead.ExportOnly
                else -> {
                    val x1 = x
                    HpkeAead.Unknown(x1)
                }
            }
    }
}

public fun fromUShort(value: HpkeAead): UShort =
    when (value) {
        HpkeAead.Aes128Gcm -> 0x0001u
        HpkeAead.Aes256Gcm -> 0x0002u
        HpkeAead.Chacha20Poly1305 -> 0x0003u
        HpkeAead.ExportOnly -> 0xFFFFu
        is HpkeAead.Unknown -> {
            val (x) = value
            x
        }
    }

/**
 * The Encrypted Client Hello protocol version (`EchVersion`).
 *
 * Specified in [draft-ietf-tls-esni Section 4].
 * Note(Note): Update reference once RFC is published.
 *
 * [draft-ietf-tls-esni Section 4]: <https://www.ietf.org/archive/id/draft-ietf-tls-esni-17.html#section-4>
 */
public sealed class EchVersion : Codec {
    public data object V18 : EchVersion()
    public data class Unknown(
        public val value: UShort,
    ) : EchVersion()

    public fun eq(other: EchVersion): Boolean = this == other

    public fun clone(): EchVersion = this

    public fun toArray(): UByteArray = fromUShort(this).toBeBytes()

    public fun asStr(): String? =
        when (this) {
            EchVersion.V18 -> "V18"
            is EchVersion.Unknown -> null
        }

    public override fun encode(bytes: MutableList<UByte>) {
        fromUShort(this).encode(bytes)
    }

    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public fun fmt(f: StringBuilder) {
        when (this) {
            EchVersion.V18 -> f.append("V18")
            else -> f.append("EchVersion(0x").append(fromUShort(this).toString(16)).append(")")
        }
    }

    public companion object : CodecReader<EchVersion> {
        public override fun read(r: Reader): Result<EchVersion> =
            run {
                val matchVal = codecUShort(r)
                if (matchVal.isSuccess) {
                    val x = matchVal.getOrThrow()
                    Result.success(EchVersion.from(x))
                } else {
                    Result.failure(InvalidMessage.MissingData("EchVersion"))
                }
            }

        public fun from(x: UShort): EchVersion =
            when (x.toUInt()) {
                0xfe0du -> EchVersion.V18
                else -> {
                    val x1 = x
                    EchVersion.Unknown(x1)
                }
            }
    }
}

public fun fromUShort(value: EchVersion): UShort =
    when (value) {
        EchVersion.V18 -> 0xfe0du
        is EchVersion.Unknown -> {
            val (x) = value
            x
        }
    }
