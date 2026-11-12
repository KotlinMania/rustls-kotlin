// port-lint: source msgs/handshake.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.msgs.handshake

import io.github.kotlinmania.log.Arguments
import io.github.kotlinmania.log.warn
import io.github.kotlinmania.rustls.InvalidMessage
import io.github.kotlinmania.rustls.crypto.ActiveKeyExchange
import io.github.kotlinmania.rustls.crypto.SecureRandom
import io.github.kotlinmania.rustls.enums.*
import io.github.kotlinmania.rustls.msgs.base.*
import io.github.kotlinmania.rustls.msgs.codec.*
import io.github.kotlinmania.rustls.msgs.enums.*
import io.github.kotlinmania.rustls.msgs.ffdhegroups.FfdheGroup
import io.github.kotlinmania.rustls.rand.randomU16
import io.github.kotlinmania.rustls.verify.DigitallySignedStruct
import io.github.kotlinmania.rustls.x509.wrapInSequence
import io.github.kotlinmania.rustlspkitypes.CertificateDer
import io.github.kotlinmania.rustlspkitypes.DnsName
import io.github.kotlinmania.rustlspkitypes.ServerName

// Create a newtype wrapper around a given type.
//
// This is used to create newtypes for the various TLS message types which is used to wrap
// the `PayloadU8` or `PayloadU16` types. This is typically used for types where we don't need
// anything other than access to the underlying bytes.

private class DebugStruct(
    private val out: StringBuilder,
    private val name: String,
) {
    private val fields: MutableList<String> = mutableListOf()

    public fun field(name: String, value: Any?): DebugStruct =
        apply {
            fields.add("$name: ${if (value === Unit) "()" else value}")
        }

    public fun finish() {
        if (fields.isEmpty()) {
            out.append(name)
        } else {
            out
                .append(name)
                .append(" { ")
                .append(fields.joinToString(", "))
                .append(" }")
        }
    }

    public fun finishNonExhaustive() {
        fields.add("..")
        finish()
    }
}

internal class Random private constructor(
    internal val value: UByteArray,
) : Codec {
    internal fun clone(): Random = from(value)
    override fun equals(other: Any?): Boolean = other is Random && value.contentEquals(other.value)
    override fun hashCode(): Int = value.contentHashCode()
    internal fun fmt(f: StringBuilder) {
        hex(f, value.asList())
    }
    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()
    override fun encode(bytes: MutableList<UByte>) {
        bytes.addAll(value.asList())
    }
    companion object : CodecReader<Random> {
        override fun read(r: Reader): Result<Random> {
            val bytes = r.take(32) ?: return Result.failure(InvalidMessage.MissingData("Random"))
            return Result.success(from(bytes.toUByteArray()))
        }
        internal fun new(secureRandom: SecureRandom): Result<Random> {
            val data = ByteArray(32)
            secureRandom.fill(data).getOrElse { return Result.failure(it) }
            return Result.success(from(data.asUByteArray()))
        }
        internal fun from(bytes: UByteArray): Random {
            require(bytes.size == 32)
            return Random(bytes.copyOf())
        }
    }
}

private val helloRetryRequestRandom: Random = Random.from(ubyteArrayOf(0xcfu, 0x21u, 0xadu, 0x74u, 0xe5u, 0x9au, 0x61u, 0x11u, 0xbeu, 0x1du, 0x8cu, 0x02u, 0x1eu, 0x65u, 0xb8u, 0x91u, 0xc2u, 0xa2u, 0x11u, 0x16u, 0x7au, 0xbbu, 0x8cu, 0x5eu, 0x07u, 0x9eu, 0x09u, 0xe2u, 0xc8u, 0xa8u, 0x33u, 0x9cu))

private val zeroRandom: Random = Random.from(UByteArray(32))

internal class SessionId private constructor(
    private val data: UByteArray,
    private val len: Int,
) : Codec {
    internal fun clone(): SessionId = SessionId(data.copyOf(), len)
    internal fun fmt(f: StringBuilder) {
        hex(f, asRef())
    }
    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()
    internal fun eq(other: SessionId): Boolean {
        if (len != other.len) return false
        var diff = 0
        for (i in 0 until len) diff = diff or (data[i].toInt() xor other.data[i].toInt())
        return diff == 0
    }
    override fun equals(other: Any?): Boolean = other is SessionId && eq(other)
    override fun hashCode(): Int = asRef().hashCode()
    override fun encode(bytes: MutableList<UByte>) {
        check(len <= 32)
        bytes.add(len.toUByte())
        bytes.addAll(asRef())
    }
    internal fun isEmpty(): Boolean = len == 0
    internal fun asRef(): List<UByte> = data.asList().subList(0, len)
    companion object : CodecReader<SessionId> {
        override fun read(r: Reader): Result<SessionId> =
            readValue {
                val len = codecUByte(r).getOrThrow().toInt()
                if (len > 32) throw InvalidMessage.TrailingData("SessionID")
                val bytes = r.take(len) ?: throw InvalidMessage.MissingData("SessionID")
                val data = UByteArray(32)
                bytes.toUByteArray().copyInto(data)
                SessionId(data, len)
            }
        internal fun random(secureRandom: SecureRandom): Result<SessionId> {
            val data = ByteArray(32)
            secureRandom.fill(data).getOrElse { return Result.failure(it) }
            return Result.success(SessionId(data.asUByteArray(), 32))
        }
        internal fun empty(): SessionId = SessionId(UByteArray(32), 0)
    }
}

public class UnknownExtension internal constructor(
    internal var typ: ExtensionType,
    internal var payload: Payload,
) {
    internal fun clone(): UnknownExtension = UnknownExtension(typ, payload.clone())
    override fun equals(other: Any?): Boolean = other is UnknownExtension && typ == other.typ && payload == other.payload
    override fun hashCode(): Int = 31 * typ.hashCode() + payload.hashCode()
    override fun toString(): String = "UnknownExtension { typ: $typ, payload: $payload }"
    internal fun encode(bytes: MutableList<UByte>) {
        payload.encode(bytes)
    }
    companion object {
        internal fun read(typ: ExtensionType, r: Reader): UnknownExtension = UnknownExtension(typ, Payload.read(r).intoOwned())
    }
}

internal data class SupportedEcPointFormats(
    internal var uncompressed: Boolean = true,
) : Codec {
    override fun encode(bytes: MutableList<UByte>) {
        LengthPrefixedBuffer.new(ecPointFormats.sizeLen, bytes).use { if (uncompressed) ECPointFormat.Uncompressed.encode(it.buf) }
    }
    internal fun clone(): SupportedEcPointFormats = copy()
    companion object : CodecReader<SupportedEcPointFormats> {
        override fun read(r: Reader): Result<SupportedEcPointFormats> =
            readValue {
                var uncompressed = false
                for (pf in TlsListIter.new(r, ecPointFormats).getOrThrow()) if (pf.getOrThrow() == ECPointFormat.Uncompressed) uncompressed = true
                SupportedEcPointFormats(uncompressed)
            }
        internal fun default(): SupportedEcPointFormats = SupportedEcPointFormats(true)
    }
}

internal sealed class ServerNamePayload : Codec {
    /** A successfully decoded value. */
    data class SingleDnsName(
        val value: DnsName,
    ) : ServerNamePayload()

    /** A DNS name which was actually an IP address. */
    data object IpAddress : ServerNamePayload()

    /** A successfully decoded, but syntactically invalid value. */
    data object Invalid : ServerNamePayload()
    internal fun intoOwned(): ServerNamePayload =
        when (this) {
            is SingleDnsName -> SingleDnsName(value.toOwned())
            IpAddress -> IpAddress
            Invalid -> Invalid
        }
    internal fun clone(): ServerNamePayload =
        when (this) {
            is SingleDnsName -> SingleDnsName(value.toOwned())
            IpAddress -> IpAddress
            Invalid -> Invalid
        }
    override fun encode(bytes: MutableList<UByte>) {
        LengthPrefixedBuffer.new(serverNamesLength, bytes).use { body ->
            if (this !is SingleDnsName) return
            ServerNameType.HostName.encode(body.buf)
            val name =
                value
                    .asRef()
                    .encodeToByteArray()
                    .asUByteArray()
                    .asList()
            name.size.toUShort().encode(body.buf)
            body.buf.addAll(name)
        }
    }
    companion object : CodecReader<ServerNamePayload> {
        override fun read(r: Reader): Result<ServerNamePayload> =
            readValue {
                var found: ServerNamePayload? = null
                val sub = r.sub(serverNamesLength.read(r).getOrThrow()).getOrThrow()
                while (sub.anyLeft()) {
                    val typ = ServerNameType.read(sub).getOrThrow()
                    if (typ != ServerNameType.HostName) {
                        sub.rest()
                        break
                    }
                    val payload = HostNamePayload.read(sub).getOrThrow()
                    if (found != null) {
                        warn(Arguments("Illegal SNI extension: duplicate host_name received", emptyList()))
                        throw InvalidMessage.InvalidServerName
                    }
                    found =
                        when (payload) {
                            is HostNamePayload.HostName -> SingleDnsName(payload.value.toOwned())
                            is HostNamePayload.IpAddress -> {
                                warn(Arguments("Illegal SNI extension: ignoring IP address presented as hostname (${payload.value})", emptyList()))
                                IpAddress
                            }
                            is HostNamePayload.Invalid -> {
                                val name =
                                    payload.value.value
                                        .map { it.toByte() }
                                        .toByteArray()
                                        .decodeToString()
                                warn(Arguments("Illegal SNI hostname received $name", emptyList()))
                                Invalid
                            }
                        }
                }
                found ?: Invalid
            }
        internal fun from(value: DnsName): ServerNamePayload = SingleDnsName(trimHostnameTrailingDotForSni(value))
    }
}

internal sealed class HostNamePayload {
    data class HostName(
        val value: DnsName,
    ) : HostNamePayload()
    data class IpAddress(
        val value: PayloadU16<NonEmpty>,
    ) : HostNamePayload()
    data class Invalid(
        val value: PayloadU16<NonEmpty>,
    ) : HostNamePayload()
    companion object : CodecReader<HostNamePayload> {
        override fun read(r: Reader): Result<HostNamePayload> =
            readValue {
                val raw = PayloadU16.read(r, NonEmpty).getOrThrow()
                when (val name = ServerName.tryFrom(raw.value.map { it.toByte() }.toByteArray()).getOrNull()) {
                    is ServerName.DnsNameValue -> HostName(name.dnsName.toOwned())
                    is ServerName.IpAddressValue -> IpAddress(raw)
                    else -> Invalid(raw)
                }
            }
    }
}

/**
 * RFC7301: `opaque ProtocolName<1 .. 2 ^ 8 - 1>;`
 */
internal class ProtocolName(
    internal var value: PayloadU8<NonEmpty>,
) : Codec {
    internal fun clone(): ProtocolName = ProtocolName(value.clone())
    internal fun asRef(): List<UByte> = value.value
    override fun encode(bytes: MutableList<UByte>) {
        value.encode(bytes)
    }
    override fun toString(): String = "ProtocolName($value)"
    override fun equals(other: Any?): Boolean = other is ProtocolName && value == other.value
    override fun hashCode(): Int = value.hashCode()
    companion object : CodecReader<ProtocolName> {
        internal fun from(bytes: List<UByte>): ProtocolName = ProtocolName(PayloadU8.new(bytes, NonEmpty))
        override fun read(r: Reader): Result<ProtocolName> = PayloadU8.read(r, NonEmpty).map { ProtocolName(it) }
    }
}

/**
 * RFC7301 encodes a single protocol name as `List<ProtocolName>`
 */
internal class SingleProtocolName(
    internal val value: ProtocolName,
) : Codec {
    override fun toString(): String = "SingleProtocolName($value)"

    internal fun clone(): SingleProtocolName = SingleProtocolName(value.clone())
    override fun encode(bytes: MutableList<UByte>) {
        LengthPrefixedBuffer.new(protocolNames.sizeLen, bytes).use { value.encode(it.buf) }
    }
    internal fun asRef(): ProtocolName = value
    companion object : CodecReader<SingleProtocolName> {
        internal fun new(single: ProtocolName): SingleProtocolName = SingleProtocolName(single)
        override fun read(r: Reader): Result<SingleProtocolName> =
            readValue {
                val sub = r.sub(protocolNames.sizeLen.read(r).getOrThrow()).getOrThrow()
                val item = ProtocolName.read(sub).getOrThrow()
                if (sub.anyLeft()) throw InvalidMessage.TrailingData("SingleProtocolName")
                SingleProtocolName(item)
            }
    }
}

// --- TLS 1.3 Key shares ---
internal class KeyShareEntry(
    internal var group: NamedGroup,
/**
     * RFC8446: `opaque keyExchange<1 .. 2 ^ 16 - 1>;`
     */
    internal var payload: PayloadU16<NonEmpty>,
) : Codec {
    override fun toString(): String = structString("KeyShareEntry", "group" to group, "payload" to payload)

    internal fun clone(): KeyShareEntry = KeyShareEntry(group, payload.clone())
    override fun encode(bytes: MutableList<UByte>) {
        group.encode(bytes)
        payload.encode(bytes)
    }
    companion object : CodecReader<KeyShareEntry> {
        internal fun new(group: NamedGroup, payload: List<UByte>): KeyShareEntry = KeyShareEntry(group, PayloadU16.new(payload, NonEmpty))
        override fun read(r: Reader): Result<KeyShareEntry> = readValue { KeyShareEntry(NamedGroup.read(r).getOrThrow(), PayloadU16.read(r, NonEmpty).getOrThrow()) }
    }
}

// --- TLS 1.3 PresharedKey offers ---
internal class PresharedKeyIdentity(
/**
     * RFC8446: `opaque identity<1 .. 2 ^ 16 - 1>;`
     */
    internal var identity: PayloadU16<NonEmpty>,
    internal var obfuscatedTicketAge: UInt,
) : Codec {
    override fun toString(): String = structString("PresharedKeyIdentity", "identity" to identity, "obfuscated_ticket_age" to obfuscatedTicketAge)

    internal fun clone(): PresharedKeyIdentity = PresharedKeyIdentity(identity.clone(), obfuscatedTicketAge)
    override fun encode(bytes: MutableList<UByte>) {
        identity.encode(bytes)
        obfuscatedTicketAge.encode(bytes)
    }
    companion object : CodecReader<PresharedKeyIdentity> {
        internal fun new(id: List<UByte>, age: UInt): PresharedKeyIdentity = PresharedKeyIdentity(PayloadU16.new(id, NonEmpty), age)
        override fun read(r: Reader): Result<PresharedKeyIdentity> = readValue { PresharedKeyIdentity(PayloadU16.read(r, NonEmpty).getOrThrow(), codecUInt(r).getOrThrow()) }
    }
}

/**
 * RFC8446: `opaque PskBinderEntry<32 .. 255>;`
 */
internal class PresharedKeyBinder(
    internal var value: PayloadU8<NonEmpty>,
) : Codec {
    internal fun clone(): PresharedKeyBinder = PresharedKeyBinder(value.clone())
    internal fun asRef(): List<UByte> = value.value
    override fun encode(bytes: MutableList<UByte>) {
        value.encode(bytes)
    }
    override fun toString(): String = "PresharedKeyBinder($value)"
    override fun equals(other: Any?): Boolean = other is PresharedKeyBinder && value == other.value
    override fun hashCode(): Int = value.hashCode()
    companion object : CodecReader<PresharedKeyBinder> {
        internal fun from(bytes: List<UByte>): PresharedKeyBinder = PresharedKeyBinder(PayloadU8.new(bytes, NonEmpty))
        override fun read(r: Reader): Result<PresharedKeyBinder> = PayloadU8.read(r, NonEmpty).map { PresharedKeyBinder(it) }
    }
}

internal class PresharedKeyOffer(
    internal var identities: List<PresharedKeyIdentity>,
    internal var binders: List<PresharedKeyBinder>,
) : Codec {
    override fun toString(): String = structString("PresharedKeyOffer", "identities" to identities, "binders" to binders)

    internal fun clone(): PresharedKeyOffer = PresharedKeyOffer(identities.map { it.clone() }, binders.map { it.clone() })
    override fun encode(bytes: MutableList<UByte>) {
        identities.encode(bytes, pskIdentities)
        binders.encode(bytes, pskBinders)
    }
    companion object : CodecReader<PresharedKeyOffer> {
        /** Make a new offer with one entry. */
        internal fun new(id: PresharedKeyIdentity, binder: List<UByte>): PresharedKeyOffer = PresharedKeyOffer(listOf(id), listOf(PresharedKeyBinder.from(binder)))
        override fun read(r: Reader): Result<PresharedKeyOffer> = readValue { PresharedKeyOffer(codecVecT(r, pskIdentities).getOrThrow(), codecVecT(r, pskBinders).getOrThrow()) }
    }
}

// --- RFC6066 certificate status request ---
internal class ResponderId(
    internal var value: PayloadU16<MaybeEmpty>,
) : Codec {
    internal fun clone(): ResponderId = ResponderId(value.clone())
    internal fun asRef(): List<UByte> = value.value
    override fun encode(bytes: MutableList<UByte>) {
        value.encode(bytes)
    }
    override fun toString(): String = "ResponderId($value)"
    override fun equals(other: Any?): Boolean = other is ResponderId && value == other.value
    override fun hashCode(): Int = value.hashCode()
    companion object : CodecReader<ResponderId> {
        internal fun from(bytes: List<UByte>): ResponderId = ResponderId(PayloadU16.new(bytes, MaybeEmpty))
        override fun read(r: Reader): Result<ResponderId> = PayloadU16.read(r, MaybeEmpty).map { ResponderId(it) }
    }
}

internal class OcspCertificateStatusRequest(
    internal var responderIds: List<ResponderId>,
    internal var extensions: PayloadU16<MaybeEmpty>,
) : Codec {
    override fun toString(): String = structString("OcspCertificateStatusRequest", "responder_ids" to responderIds, "extensions" to extensions)

    internal fun clone(): OcspCertificateStatusRequest = OcspCertificateStatusRequest(responderIds.map { it.clone() }, extensions.clone())
    override fun encode(bytes: MutableList<UByte>) {
        CertificateStatusType.Ocsp.encode(bytes)
        responderIds.encode(bytes, responderIdsList)
        extensions.encode(bytes)
    }
    companion object : CodecReader<OcspCertificateStatusRequest> {
        override fun read(r: Reader): Result<OcspCertificateStatusRequest> = readValue { OcspCertificateStatusRequest(codecVecT(r, responderIdsList).getOrThrow(), PayloadU16.read(r).getOrThrow()) }
    }
}

internal sealed class CertificateStatusRequest : Codec {
    data class Ocsp(
        val value: OcspCertificateStatusRequest,
    ) : CertificateStatusRequest()
    data class Unknown(
        val value: Pair<CertificateStatusType, Payload>,
    ) : CertificateStatusRequest()
    internal fun clone(): CertificateStatusRequest =
        when (this) {
            is Ocsp -> Ocsp(value.clone())
            is Unknown -> Unknown(value.first to value.second.clone())
        }
    override fun encode(bytes: MutableList<UByte>) {
        when (this) {
            is Ocsp -> value.encode(bytes)
            is Unknown -> {
                value.first.encode(bytes)
                value.second.encode(bytes)
            }
        }
    }
    companion object : CodecReader<CertificateStatusRequest> {
        override fun read(r: Reader): Result<CertificateStatusRequest> =
            readValue {
                when (val typ = CertificateStatusType.read(r).getOrThrow()) {
                    CertificateStatusType.Ocsp -> Ocsp(OcspCertificateStatusRequest.read(r).getOrThrow())
                    else -> Unknown(typ to Payload.read(r).intoOwned())
                }
            }
        internal fun buildOcsp(): CertificateStatusRequest = Ocsp(OcspCertificateStatusRequest(emptyList(), PayloadU16.empty()))
    }
}

// ---

/**
 * RFC8446: `PskKeyExchangeMode keModes<1 .. 255>;`
 */
internal data class PskKeyExchangeModes(
    internal var pskDhe: Boolean = false,
    internal var psk: Boolean = false,
) : Codec {
    internal fun clone(): PskKeyExchangeModes = copy()
    override fun encode(bytes: MutableList<UByte>) {
        LengthPrefixedBuffer.new(pskModes.sizeLen, bytes).use {
            if (pskDhe) PskKeyExchangeMode.PskDheKe.encode(it.buf)
            if (psk) PskKeyExchangeMode.PskKe.encode(it.buf)
        }
    }
    companion object : CodecReader<PskKeyExchangeModes> {
        override fun read(r: Reader): Result<PskKeyExchangeModes> =
            readValue {
                var pskDhe = false
                var psk = false
                for (ke in TlsListIter.new(r, pskModes).getOrThrow()) {
                    when (ke.getOrThrow()) {
                        PskKeyExchangeMode.PskDheKe -> pskDhe = true
                        PskKeyExchangeMode.PskKe -> psk = true
                        else -> Unit
                    }
                }
                PskKeyExchangeModes(pskDhe, psk)
            }
    }
}

/**
 * The body of the `SupportedVersions` extension when it appears in a
 * `ClientHello`
 *
 * This is documented as a preference-order vector, but we (as a server)
 * ignore the preference of the client.
 *
 * RFC8446: `ProtocolVersion versions<2 .. 254>;`
 */
internal data class SupportedProtocolVersions(
    internal var tls13: Boolean = false,
    internal var tls12: Boolean = false,
) : Codec {
    internal fun clone(): SupportedProtocolVersions = copy()

/**
     * Return true if `filter` returns true for any enabled version.
     */
    internal fun any(filter: (ProtocolVersion) -> Boolean): Boolean {
        if (tls13 && filter(ProtocolVersion.Tlsv13)) return true
        if (tls12 && filter(ProtocolVersion.Tlsv12)) return true
        return false
    }
    override fun encode(bytes: MutableList<UByte>) {
        LengthPrefixedBuffer.new(protocolVersions.sizeLen, bytes).use {
            if (tls13) ProtocolVersion.Tlsv13.encode(it.buf)
            if (tls12) ProtocolVersion.Tlsv12.encode(it.buf)
        }
    }
    companion object : CodecReader<SupportedProtocolVersions> {
        override fun read(r: Reader): Result<SupportedProtocolVersions> =
            readValue {
                var tls13 = false
                var tls12 = false
                for (pv in TlsListIter.new(r, protocolVersions).getOrThrow()) {
                    when (pv.getOrThrow()) {
                        ProtocolVersion.Tlsv13 -> tls13 = true
                        ProtocolVersion.Tlsv12 -> tls12 = true
                        else -> Unit
                    }
                }
                SupportedProtocolVersions(tls13, tls12)
            }
    }
}

/**
 * A precursor to `ClientExtensions`, allowing customisation.
 *
 * This is smaller than `ClientExtensions`, as it only contains the extensions
 * we need to vary between different protocols (eg, TCP-TLS versus QUIC).
 */
internal data class ClientExtensionsInput(
    internal var transportParameters: TransportParameters? = null,
    internal var protocols: List<ProtocolName>? = null,
) {
    internal fun clone(): ClientExtensionsInput = ClientExtensionsInput(transportParameters?.clone(), protocols?.map { it.clone() })
    internal fun intoOwned(): ClientExtensionsInput = ClientExtensionsInput(transportParameters?.intoOwned(), protocols?.map { it.clone() })
    companion object {
        internal fun fromAlpn(alpnProtocols: List<List<UByte>>): ClientExtensionsInput = ClientExtensionsInput(null, if (alpnProtocols.isEmpty()) null else alpnProtocols.map { ProtocolName.from(it) })
    }
}

internal sealed class TransportParameters {
    /** QUIC transport parameters before draft 33 of RFC9001. */
    data class QuicDraft(
        val value: Payload,
    ) : TransportParameters()

    /** QUIC transport parameters from RFC9001. */
    data class Quic(
        val value: Payload,
    ) : TransportParameters()
    internal fun clone(): TransportParameters =
        when (this) {
            is QuicDraft -> QuicDraft(value.clone())
            is Quic -> Quic(value.clone())
        }
    internal fun intoOwned(): TransportParameters =
        when (this) {
            is QuicDraft -> QuicDraft(value.intoOwned())
            is Quic -> Quic(value.intoOwned())
        }
}

/**
 * A representation of extensions present in a `ClientHello` message
 *
 * All extensions are optional (by definition) so are represented with nullable types.
 *
 * Some extensions have an empty value and are represented with `Unit?`.
 *
 * Unknown extensions are dropped during parsing.
 */
internal class ClientExtensions(
/**
     * Requested server name indication (RFC6066)
     */
    internal var serverName: ServerNamePayload? = null,
/**
     * Certificate status is requested (RFC6066)
     */
    internal var certificateStatusRequest: CertificateStatusRequest? = null,
/**
     * Supported groups (RFC4492/RFC8446)
     */
    internal var namedGroups: List<NamedGroup>? = null,
/**
     * Supported EC point formats (RFC4492)
     */
    internal var ecPointFormats: SupportedEcPointFormats? = null,
/**
     * Supported signature schemes (RFC5246/RFC8446)
     */
    internal var signatureSchemes: List<SignatureScheme>? = null,
/**
     * Offered ALPN protocols (RFC6066)
     */
    internal var protocols: List<ProtocolName>? = null,
/**
     * Available client certificate types (RFC7250)
     */
    internal var clientCertificateTypes: List<CertificateType>? = null,
/**
     * Acceptable server certificate types (RFC7250)
     */
    internal var serverCertificateTypes: List<CertificateType>? = null,
/**
     * Extended master secret is requested (RFC7627)
     */
    internal var extendedMasterSecretRequest: Unit? = null,
/**
     * Offered certificate compression methods (RFC8879)
     */
    internal var certificateCompressionAlgorithms: List<CertificateCompressionAlgorithm>? = null,
/**
     * Session ticket offer or request (RFC5077/RFC8446)
     */
    internal var sessionTicket: ClientSessionTicket? = null,
/**
     * Offered preshared keys (RFC8446)
     */
    internal var presharedKeyOffer: PresharedKeyOffer? = null,
/**
     * Early data is requested (RFC8446)
     */
    internal var earlyDataRequest: Unit? = null,
/**
     * Supported TLS versions (RFC8446)
     */
    internal var supportedVersions: SupportedProtocolVersions? = null,
/**
     * Stateless HelloRetryRequest cookie (RFC8446)
     */
    internal var cookie: PayloadU16<NonEmpty>? = null,
/**
     * Offered preshared key modes (RFC8446)
     */
    internal var presharedKeyModes: PskKeyExchangeModes? = null,
/**
     * Certificate authority names (RFC8446)
     */
    internal var certificateAuthorityNames: List<DistinguishedName>? = null,
/**
     * Offered key exchange shares (RFC8446)
     */
    internal var keyShares: List<KeyShareEntry>? = null,
/**
     * QUIC transport parameters (RFC9001)
     */
    internal var transportParameters: Payload? = null,
/**
     * Secure renegotiation (RFC5746)
     */
    internal var renegotiationInfo: PayloadU8<MaybeEmpty>? = null,
/**
     * QUIC transport parameters (RFC9001 prior to draft 33)
     */
    internal var transportParametersDraft: Payload? = null,
/**
     * Encrypted inner client hello (draft-ietf-tls-esni)
     */
    internal var encryptedClientHello: EncryptedClientHello? = null,
/**
     * Encrypted client hello outer extensions (draft-ietf-tls-esni)
     */
    internal var encryptedClientHelloOuter: List<ExtensionType>? = null,
/**
     * Order randomization seed.
     */
    internal var orderSeed: UShort = 0u,
/**
     * Extensions that must appear contiguously.
     */
    internal var contiguousExtensions: List<ExtensionType> = emptyList(),
) : Codec {
    /**
     * Reads one extension typ, length and body from `r`.
     *
     * Unhandled extensions (according to `readExtensionBody()` are inserted into `unknownExtensions`)
     */
    internal fun readOne(r: Reader, unknown: (ExtensionType) -> Result<Unit>): Result<ExtensionType> = schema.readOne(this, r, unknown)

/**
     * Reads one extension body for an extension named by `typ`.
     *
     * Returns `true` if handled, `false` otherwise.
     *
     * `r` is fully consumed if `typ` is unhandled.
     */
    internal fun readExtensionBody(typ: ExtensionType, r: Reader): Result<Boolean> = schema.readBody(this, typ, r)

/**
     * Encode one extension body for `typ` into `output`.
     *
     * Adds nothing to `output` if `typ` is absent from this
     * struct, either because it is `None` or unhandled by
     * this struct.
     */
    internal fun encodeOne(typ: ExtensionType, output: MutableList<UByte>) {
        schema.encodeOne(this, typ, output)
    }

/**
     * Return a list of extensions whose items are `Some`
     */
    internal fun collectUsed(): List<ExtensionType> = schema.used(this)

/**
     * Clone the value of the extension identified by `typ` from `source` to `self`.
     *
     * Does nothing if `typ` is not an extension handled by this object.
     */
    internal fun cloneOne(source: ClientExtensions, typ: ExtensionType) {
        schema.cloneOne(source, this, typ)
    }

/**
     * Remove the extension identified by `typ` from `self`.
     */
    internal fun clear(typ: ExtensionType) {
        schema.clear(this, typ)
    }

/**
     * Return true if all present extensions are named in `allowed`
     */
    internal fun onlyContains(allowed: List<ExtensionType>): Boolean = schema.onlyContains(this, allowed)

/**
     * Return true if any extension named in `exts` is present.
     */
    internal fun containsAny(exts: List<ExtensionType>): Boolean = exts.any { contains(it) }
    internal fun contains(ext: ExtensionType): Boolean = schema.contains(this, ext)
    internal fun clone(): ClientExtensions =
        ClientExtensions(
            serverName = serverName?.let { it.clone() },
            certificateStatusRequest = certificateStatusRequest?.let { it.clone() },
            namedGroups = namedGroups?.let { it.map { it } },
            ecPointFormats = ecPointFormats?.let { it.clone() },
            signatureSchemes = signatureSchemes?.let { it.map { it } },
            protocols = protocols?.let { it.map { it.clone() } },
            clientCertificateTypes = clientCertificateTypes?.let { it.map { it } },
            serverCertificateTypes = serverCertificateTypes?.let { it.map { it } },
            extendedMasterSecretRequest = extendedMasterSecretRequest?.let { it },
            certificateCompressionAlgorithms = certificateCompressionAlgorithms?.let { it.map { it } },
            sessionTicket = sessionTicket?.let { it.clone() },
            presharedKeyOffer = presharedKeyOffer?.let { it.clone() },
            earlyDataRequest = earlyDataRequest?.let { it },
            supportedVersions = supportedVersions?.let { it.clone() },
            cookie = cookie?.let { it.clone() },
            presharedKeyModes = presharedKeyModes?.let { it.clone() },
            certificateAuthorityNames = certificateAuthorityNames?.let { it.map { it.clone() } },
            keyShares = keyShares?.let { it.map { it.clone() } },
            transportParameters = transportParameters?.let { it.clone() },
            renegotiationInfo = renegotiationInfo?.let { it.clone() },
            transportParametersDraft = transportParametersDraft?.let { it.clone() },
            encryptedClientHello = encryptedClientHello?.let { it.clone() },
            encryptedClientHelloOuter = encryptedClientHelloOuter?.let { it.map { it } },
            orderSeed = orderSeed,
            contiguousExtensions = contiguousExtensions.toList(),
        )
    internal fun intoOwned(): ClientExtensions =
        clone().also { out ->
            out.serverName = serverName?.let { it.intoOwned() }
            out.transportParameters = transportParameters?.let { it.intoOwned() }
            out.transportParametersDraft = transportParametersDraft?.let { it.intoOwned() }
        }
    override fun toString(): String =
        StringBuilder()
            .also { f ->
                val ds = DebugStruct(f, "ClientExtensions")
                serverName?.let { ds.field("server_name", it) }
                certificateStatusRequest?.let { ds.field("certificate_status_request", it) }
                namedGroups?.let { ds.field("named_groups", it) }
                ecPointFormats?.let { ds.field("ec_point_formats", it) }
                signatureSchemes?.let { ds.field("signature_schemes", it) }
                protocols?.let { ds.field("protocols", it) }
                clientCertificateTypes?.let { ds.field("client_certificate_types", it) }
                serverCertificateTypes?.let { ds.field("server_certificate_types", it) }
                extendedMasterSecretRequest?.let { ds.field("extended_master_secret_request", it) }
                certificateCompressionAlgorithms?.let { ds.field("certificate_compression_algorithms", it) }
                sessionTicket?.let { ds.field("session_ticket", it) }
                presharedKeyOffer?.let { ds.field("preshared_key_offer", it) }
                earlyDataRequest?.let { ds.field("early_data_request", it) }
                supportedVersions?.let { ds.field("supported_versions", it) }
                cookie?.let { ds.field("cookie", it) }
                presharedKeyModes?.let { ds.field("preshared_key_modes", it) }
                certificateAuthorityNames?.let { ds.field("certificate_authority_names", it) }
                keyShares?.let { ds.field("key_shares", it) }
                transportParameters?.let { ds.field("transport_parameters", it) }
                renegotiationInfo?.let { ds.field("renegotiation_info", it) }
                transportParametersDraft?.let { ds.field("transport_parameters_draft", it) }
                encryptedClientHello?.let { ds.field("encrypted_client_hello", it) }
                encryptedClientHelloOuter?.let { ds.field("encrypted_client_hello_outer", it) }
                ds.field("order_seed", orderSeed)
                ds.field("contiguous_extensions", contiguousExtensions)
                ds.finishNonExhaustive()
            }.toString()

    internal fun usedExtensionsInEncodingOrder(): List<ExtensionType> {
        val exts = orderInsensitiveExtensionsInRandomOrder().toMutableList()
        exts.addAll(contiguousExtensions)
        if (encryptedClientHelloOuter != null) exts.add(ExtensionType.EncryptedClientHelloOuterExtensions)
        if (encryptedClientHello != null) exts.add(ExtensionType.EncryptedClientHello)
        if (presharedKeyOffer != null) exts.add(ExtensionType.PreSharedKey)
        return exts
    }

/**
     * Returns extensions which don't need a specific order, in randomized order.
     *
     * Extensions are encoded in three portions:
     *
     * - First, extensions not otherwise dealt with by other cases.
     *   These are encoded in random order, controlled by `self.orderSeed`,
     *   and this is the set of extensions returned by this function.
     *
     * - Second, extensions named in `self.contiguousExtensions`, in the order
     *   given by that field.
     *
     * - Lastly, any ECH and PSK extensions (in that order).  These
     *   are required to be last by the standard.
     */
    private fun orderInsensitiveExtensionsInRandomOrder(): List<ExtensionType> =
        collectUsed()
            .filter { ext ->
                ext != ExtensionType.PreSharedKey && ext != ExtensionType.EncryptedClientHello && ext != ExtensionType.EncryptedClientHelloOuterExtensions && ext !in contiguousExtensions
            }.sortedBy { ext -> lowQualityIntegerHash((orderSeed.toUInt() shl 16) or fromUShort(ext).toUInt()) }
    override fun encode(bytes: MutableList<UByte>) {
        val order = usedExtensionsInEncodingOrder()
        if (order.isEmpty()) return
        LengthPrefixedBuffer.new(ListLength.U16, bytes).use { body -> for (item in order) encodeOne(item, body.buf) }
    }
    companion object : CodecReader<ClientExtensions> {
        internal val ALL_EXTENSIONS: List<ExtensionType> = listOf(ExtensionType.ServerName, ExtensionType.StatusRequest, ExtensionType.EllipticCurves, ExtensionType.ECPointFormats, ExtensionType.SignatureAlgorithms, ExtensionType.ALProtocolNegotiation, ExtensionType.ClientCertificateType, ExtensionType.ServerCertificateType, ExtensionType.ExtendedMasterSecret, ExtensionType.CompressCertificate, ExtensionType.SessionTicket, ExtensionType.PreSharedKey, ExtensionType.EarlyData, ExtensionType.SupportedVersions, ExtensionType.Cookie, ExtensionType.PSKKeyExchangeModes, ExtensionType.CertificateAuthorities, ExtensionType.KeyShare, ExtensionType.TransportParameters, ExtensionType.RenegotiationInfo, ExtensionType.TransportParametersDraft, ExtensionType.EncryptedClientHello, ExtensionType.EncryptedClientHelloOuterExtensions)
        private val schema =
            ExtensionSchema(
                "ClientExtensions",
                listOf(
                    extensionField<ClientExtensions, ServerNamePayload>(ExtensionType.ServerName, { it.serverName }, { owner, value -> owner.serverName = value }, ServerNamePayload, { value, bytes -> value.encode(bytes) }, { value -> value.clone() }),
                    extensionField<ClientExtensions, CertificateStatusRequest>(ExtensionType.StatusRequest, { it.certificateStatusRequest }, { owner, value -> owner.certificateStatusRequest = value }, CertificateStatusRequest, { value, bytes -> value.encode(bytes) }, { value -> value.clone() }),
                    extensionField<ClientExtensions, List<NamedGroup>>(ExtensionType.EllipticCurves, { it.namedGroups }, { owner, value -> owner.namedGroups = value }, listReader(namedGroups), { value, bytes -> value.encode(bytes, namedGroups) }, { value -> value.map { it } }),
                    extensionField<ClientExtensions, SupportedEcPointFormats>(ExtensionType.ECPointFormats, { it.ecPointFormats }, { owner, value -> owner.ecPointFormats = value }, SupportedEcPointFormats, { value, bytes -> value.encode(bytes) }, { value -> value.clone() }),
                    extensionField<ClientExtensions, List<SignatureScheme>>(ExtensionType.SignatureAlgorithms, { it.signatureSchemes }, { owner, value -> owner.signatureSchemes = value }, listReader(signatureSchemes), { value, bytes -> value.encode(bytes, signatureSchemes) }, { value -> value.map { it } }),
                    extensionField<ClientExtensions, List<ProtocolName>>(ExtensionType.ALProtocolNegotiation, { it.protocols }, { owner, value -> owner.protocols = value }, listReader(protocolNames), { value, bytes -> value.encode(bytes, protocolNames) }, { value -> value.map { it.clone() } }),
                    extensionField<ClientExtensions, List<CertificateType>>(ExtensionType.ClientCertificateType, { it.clientCertificateTypes }, { owner, value -> owner.clientCertificateTypes = value }, listReader(certificateTypes), { value, bytes -> value.encode(bytes, certificateTypes) }, { value -> value.map { it } }),
                    extensionField<ClientExtensions, List<CertificateType>>(ExtensionType.ServerCertificateType, { it.serverCertificateTypes }, { owner, value -> owner.serverCertificateTypes = value }, listReader(certificateTypes), { value, bytes -> value.encode(bytes, certificateTypes) }, { value -> value.map { it } }),
                    extensionField<ClientExtensions, Unit>(ExtensionType.ExtendedMasterSecret, { it.extendedMasterSecretRequest }, { owner, value -> owner.extendedMasterSecretRequest = value }, unitReader, { value, bytes -> value.encode(bytes) }, { }),
                    extensionField<ClientExtensions, List<CertificateCompressionAlgorithm>>(ExtensionType.CompressCertificate, { it.certificateCompressionAlgorithms }, { owner, value -> owner.certificateCompressionAlgorithms = value }, listReader(certificateCompressionAlgorithms), { value, bytes -> value.encode(bytes, certificateCompressionAlgorithms) }, { value -> value.map { it } }),
                    extensionField<ClientExtensions, ClientSessionTicket>(ExtensionType.SessionTicket, { it.sessionTicket }, { owner, value -> owner.sessionTicket = value }, ClientSessionTicket, { value, bytes -> value.encode(bytes) }, { value -> value.clone() }),
                    extensionField<ClientExtensions, PresharedKeyOffer>(ExtensionType.PreSharedKey, { it.presharedKeyOffer }, { owner, value -> owner.presharedKeyOffer = value }, PresharedKeyOffer, { value, bytes -> value.encode(bytes) }, { value -> value.clone() }),
                    extensionField<ClientExtensions, Unit>(ExtensionType.EarlyData, { it.earlyDataRequest }, { owner, value -> owner.earlyDataRequest = value }, unitReader, { value, bytes -> value.encode(bytes) }, { }),
                    extensionField<ClientExtensions, SupportedProtocolVersions>(ExtensionType.SupportedVersions, { it.supportedVersions }, { owner, value -> owner.supportedVersions = value }, SupportedProtocolVersions, { value, bytes -> value.encode(bytes) }, { value -> value.clone() }),
                    extensionField<ClientExtensions, PayloadU16<NonEmpty>>(ExtensionType.Cookie, { it.cookie }, { owner, value -> owner.cookie = value }, nonEmptyU16Reader, { value, bytes -> value.encode(bytes) }, { value -> value.clone() }),
                    extensionField<ClientExtensions, PskKeyExchangeModes>(ExtensionType.PSKKeyExchangeModes, { it.presharedKeyModes }, { owner, value -> owner.presharedKeyModes = value }, PskKeyExchangeModes, { value, bytes -> value.encode(bytes) }, { value -> value.clone() }),
                    extensionField<ClientExtensions, List<DistinguishedName>>(ExtensionType.CertificateAuthorities, { it.certificateAuthorityNames }, { owner, value -> owner.certificateAuthorityNames = value }, listReader(distinguishedNames), { value, bytes -> value.encode(bytes, distinguishedNames) }, { value -> value.map { it.clone() } }),
                    extensionField<ClientExtensions, List<KeyShareEntry>>(ExtensionType.KeyShare, { it.keyShares }, { owner, value -> owner.keyShares = value }, listReader(keyShares), { value, bytes -> value.encode(bytes, keyShares) }, { value -> value.map { it.clone() } }),
                    extensionField<ClientExtensions, Payload>(ExtensionType.TransportParameters, { it.transportParameters }, { owner, value -> owner.transportParameters = value }, Payload.codec, { value, bytes -> value.encode(bytes) }, { value -> value.clone() }),
                    extensionField<ClientExtensions, PayloadU8<MaybeEmpty>>(ExtensionType.RenegotiationInfo, { it.renegotiationInfo }, { owner, value -> owner.renegotiationInfo = value }, PayloadU8, { value, bytes -> value.encode(bytes) }, { value -> value.clone() }),
                    extensionField<ClientExtensions, Payload>(ExtensionType.TransportParametersDraft, { it.transportParametersDraft }, { owner, value -> owner.transportParametersDraft = value }, Payload.codec, { value, bytes -> value.encode(bytes) }, { value -> value.clone() }),
                    extensionField<ClientExtensions, EncryptedClientHello>(ExtensionType.EncryptedClientHello, { it.encryptedClientHello }, { owner, value -> owner.encryptedClientHello = value }, EncryptedClientHello, { value, bytes -> value.encode(bytes) }, { value -> value.clone() }),
                    extensionField<ClientExtensions, List<ExtensionType>>(ExtensionType.EncryptedClientHelloOuterExtensions, { it.encryptedClientHelloOuter }, { owner, value -> owner.encryptedClientHelloOuter = value }, listReader(extensionTypes), { value, bytes -> value.encode(bytes, extensionTypes) }, { value -> value.map { it } }),
                ),
            )
        internal fun default(): ClientExtensions = ClientExtensions()
        override fun read(r: Reader): Result<ClientExtensions> =
            readValue {
                val out = ClientExtensions()
                // The extensions length may be absent when there are no extensions.
                if (!r.anyLeft()) return@readValue out
                val checker = DuplicateExtensionChecker.new()
                val sub = r.sub(codecUShort(r).getOrThrow().toInt()).getOrThrow()
                while (sub.anyLeft()) {
                    val typ = out.readOne(sub) { checker.check(it) }.getOrThrow()
                    if (typ == ExtensionType.PreSharedKey && sub.anyLeft()) throw InvalidMessage.PreSharedKeyIsNotFinalExtension
                }
                out
            }
    }
}

private fun trimHostnameTrailingDotForSni(dnsName: DnsName): DnsName {
    val name = dnsName.asRef()
    // RFC6066 requires ASCII hostnames without a trailing dot.
    return if (name.endsWith('.')) DnsName.tryFrom(name.dropLast(1)).getOrThrow().toOwned() else dnsName.toOwned()
}

internal sealed class ClientSessionTicket : Codec {
    data object Request : ClientSessionTicket()
    data class Offer(
        val value: Payload,
    ) : ClientSessionTicket()
    internal fun clone(): ClientSessionTicket =
        when (this) {
            Request -> Request
            is Offer -> Offer(value.clone())
        }
    override fun encode(bytes: MutableList<UByte>) {
        if (this is Offer) value.encode(bytes)
    }
    companion object : CodecReader<ClientSessionTicket> {
        override fun read(r: Reader): Result<ClientSessionTicket> = Result.success(if (r.anyLeft()) Offer(Payload.read(r).intoOwned()) else Request)
    }
}

internal data class ServerExtensionsInput(
    internal var transportParameters: TransportParameters? = null,
)

internal class ServerExtensions(
/**
     * Supported EC point formats (RFC4492)
     */
    internal var ecPointFormats: SupportedEcPointFormats? = null,
/**
     * Server name indication acknowledgement (RFC6066)
     */
    internal var serverNameAck: Unit? = null,
/**
     * Session ticket acknowledgement (RFC5077)
     */
    internal var sessionTicketAck: Unit? = null,
    internal var renegotiationInfo: PayloadU8<MaybeEmpty>? = null,
/**
     * Selected ALPN protocol (RFC7301)
     */
    internal var selectedProtocol: SingleProtocolName? = null,
/**
     * Key exchange server share (RFC8446)
     */
    internal var keyShare: KeyShareEntry? = null,
/**
     * Selected preshared key index (RFC8446)
     */
    internal var presharedKey: UShort? = null,
/**
     * Required client certificate type (RFC7250)
     */
    internal var clientCertificateType: CertificateType? = null,
/**
     * Selected server certificate type (RFC7250)
     */
    internal var serverCertificateType: CertificateType? = null,
/**
     * Extended master secret is in use (RFC7627)
     */
    internal var extendedMasterSecretAck: Unit? = null,
/**
     * Certificate status acknowledgement (RFC6066)
     */
    internal var certificateStatusRequestAck: Unit? = null,
/**
     * Selected TLS version (RFC8446)
     */
    internal var selectedVersion: ProtocolVersion? = null,
/**
     * QUIC transport parameters (RFC9001)
     */
    internal var transportParameters: Payload? = null,
/**
     * QUIC transport parameters (RFC9001 prior to draft 33)
     */
    internal var transportParametersDraft: Payload? = null,
/**
     * Early data is accepted (RFC8446)
     */
    internal var earlyDataAck: Unit? = null,
/**
     * Encrypted inner client hello response (draft-ietf-tls-esni)
     */
    internal var encryptedClientHelloAck: ServerEncryptedClientHello? = null,
    internal var unknownExtensions: Set<UShort> = emptySet(),
) : Codec {
    /**
     * Reads one extension typ, length and body from `r`.
     *
     * Unhandled extensions (according to `readExtensionBody()` are inserted into `unknownExtensions`)
     */
    internal fun readOne(r: Reader, unknown: (ExtensionType) -> Result<Unit>): Result<ExtensionType> = schema.readOne(this, r, unknown)

/**
     * Reads one extension body for an extension named by `typ`.
     *
     * Returns `true` if handled, `false` otherwise.
     *
     * `r` is fully consumed if `typ` is unhandled.
     */
    internal fun readExtensionBody(typ: ExtensionType, r: Reader): Result<Boolean> = schema.readBody(this, typ, r)

/**
     * Encode one extension body for `typ` into `output`.
     *
     * Adds nothing to `output` if `typ` is absent from this
     * struct, either because it is `None` or unhandled by
     * this struct.
     */
    internal fun encodeOne(typ: ExtensionType, output: MutableList<UByte>) {
        schema.encodeOne(this, typ, output)
    }

/**
     * Return a list of extensions whose items are `Some`
     */
    internal fun collectUsed(): List<ExtensionType> = schema.used(this)

/**
     * Clone the value of the extension identified by `typ` from `source` to `self`.
     *
     * Does nothing if `typ` is not an extension handled by this object.
     */
    internal fun cloneOne(source: ServerExtensions, typ: ExtensionType) {
        schema.cloneOne(source, this, typ)
    }

/**
     * Remove the extension identified by `typ` from `self`.
     */
    internal fun clear(typ: ExtensionType) {
        schema.clear(this, typ)
    }

/**
     * Return true if all present extensions are named in `allowed`
     */
    internal fun onlyContains(allowed: List<ExtensionType>): Boolean = schema.onlyContains(this, allowed)

/**
     * Return true if any extension named in `exts` is present.
     */
    internal fun containsAny(exts: List<ExtensionType>): Boolean = exts.any { contains(it) }
    internal fun contains(ext: ExtensionType): Boolean = schema.contains(this, ext)
    internal fun clone(): ServerExtensions =
        ServerExtensions(
            ecPointFormats = ecPointFormats?.let { it.clone() },
            serverNameAck = serverNameAck?.let { it },
            sessionTicketAck = sessionTicketAck?.let { it },
            renegotiationInfo = renegotiationInfo?.let { it.clone() },
            selectedProtocol = selectedProtocol?.let { it.clone() },
            keyShare = keyShare?.let { it.clone() },
            presharedKey = presharedKey?.let { it },
            clientCertificateType = clientCertificateType?.let { it },
            serverCertificateType = serverCertificateType?.let { it },
            extendedMasterSecretAck = extendedMasterSecretAck?.let { it },
            certificateStatusRequestAck = certificateStatusRequestAck?.let { it },
            selectedVersion = selectedVersion?.let { it },
            transportParameters = transportParameters?.let { it.clone() },
            transportParametersDraft = transportParametersDraft?.let { it.clone() },
            earlyDataAck = earlyDataAck?.let { it },
            encryptedClientHelloAck = encryptedClientHelloAck?.let { it.clone() },
            unknownExtensions = unknownExtensions.toSet(),
        )
    internal fun intoOwned(): ServerExtensions =
        clone().also { out ->
            out.transportParameters = transportParameters?.let { it.intoOwned() }
            out.transportParametersDraft = transportParametersDraft?.let { it.intoOwned() }
        }
    override fun toString(): String =
        StringBuilder()
            .also { f ->
                val ds = DebugStruct(f, "ServerExtensions")
                ecPointFormats?.let { ds.field("ec_point_formats", it) }
                serverNameAck?.let { ds.field("server_name_ack", it) }
                sessionTicketAck?.let { ds.field("session_ticket_ack", it) }
                renegotiationInfo?.let { ds.field("renegotiation_info", it) }
                selectedProtocol?.let { ds.field("selected_protocol", it) }
                keyShare?.let { ds.field("key_share", it) }
                presharedKey?.let { ds.field("preshared_key", it) }
                clientCertificateType?.let { ds.field("client_certificate_type", it) }
                serverCertificateType?.let { ds.field("server_certificate_type", it) }
                extendedMasterSecretAck?.let { ds.field("extended_master_secret_ack", it) }
                certificateStatusRequestAck?.let { ds.field("certificate_status_request_ack", it) }
                selectedVersion?.let { ds.field("selected_version", it) }
                transportParameters?.let { ds.field("transport_parameters", it) }
                transportParametersDraft?.let { ds.field("transport_parameters_draft", it) }
                earlyDataAck?.let { ds.field("early_data_ack", it) }
                encryptedClientHelloAck?.let { ds.field("encrypted_client_hello_ack", it) }
                ds.field("unknown_extensions", unknownExtensions)
                ds.finishNonExhaustive()
            }.toString()

    override fun encode(bytes: MutableList<UByte>) {
        LengthPrefixedBuffer.new(ListLength.U16, bytes).use { body -> for (ext in ALL_EXTENSIONS) encodeOne(ext, body.buf) }
    }
    companion object : CodecReader<ServerExtensions> {
        internal val ALL_EXTENSIONS: List<ExtensionType> = listOf(ExtensionType.ECPointFormats, ExtensionType.ServerName, ExtensionType.SessionTicket, ExtensionType.RenegotiationInfo, ExtensionType.ALProtocolNegotiation, ExtensionType.KeyShare, ExtensionType.PreSharedKey, ExtensionType.ClientCertificateType, ExtensionType.ServerCertificateType, ExtensionType.ExtendedMasterSecret, ExtensionType.StatusRequest, ExtensionType.SupportedVersions, ExtensionType.TransportParameters, ExtensionType.TransportParametersDraft, ExtensionType.EarlyData, ExtensionType.EncryptedClientHello)
        private val schema =
            ExtensionSchema(
                "ServerExtensions",
                listOf(
                    extensionField<ServerExtensions, SupportedEcPointFormats>(ExtensionType.ECPointFormats, { it.ecPointFormats }, { owner, value -> owner.ecPointFormats = value }, SupportedEcPointFormats, { value, bytes -> value.encode(bytes) }, { value -> value.clone() }),
                    extensionField<ServerExtensions, Unit>(ExtensionType.ServerName, { it.serverNameAck }, { owner, value -> owner.serverNameAck = value }, unitReader, { value, bytes -> value.encode(bytes) }, { }),
                    extensionField<ServerExtensions, Unit>(ExtensionType.SessionTicket, { it.sessionTicketAck }, { owner, value -> owner.sessionTicketAck = value }, unitReader, { value, bytes -> value.encode(bytes) }, { }),
                    extensionField<ServerExtensions, PayloadU8<MaybeEmpty>>(ExtensionType.RenegotiationInfo, { it.renegotiationInfo }, { owner, value -> owner.renegotiationInfo = value }, PayloadU8, { value, bytes -> value.encode(bytes) }, { value -> value.clone() }),
                    extensionField<ServerExtensions, SingleProtocolName>(ExtensionType.ALProtocolNegotiation, { it.selectedProtocol }, { owner, value -> owner.selectedProtocol = value }, SingleProtocolName, { value, bytes -> value.encode(bytes) }, { value -> value.clone() }),
                    extensionField<ServerExtensions, KeyShareEntry>(ExtensionType.KeyShare, { it.keyShare }, { owner, value -> owner.keyShare = value }, KeyShareEntry, { value, bytes -> value.encode(bytes) }, { value -> value.clone() }),
                    extensionField<ServerExtensions, UShort>(ExtensionType.PreSharedKey, { it.presharedKey }, { owner, value -> owner.presharedKey = value }, ushortReader, { value, bytes -> value.encode(bytes) }, { value -> value }),
                    extensionField<ServerExtensions, CertificateType>(ExtensionType.ClientCertificateType, { it.clientCertificateType }, { owner, value -> owner.clientCertificateType = value }, CertificateType, { value, bytes -> value.encode(bytes) }, { value -> value }),
                    extensionField<ServerExtensions, CertificateType>(ExtensionType.ServerCertificateType, { it.serverCertificateType }, { owner, value -> owner.serverCertificateType = value }, CertificateType, { value, bytes -> value.encode(bytes) }, { value -> value }),
                    extensionField<ServerExtensions, Unit>(ExtensionType.ExtendedMasterSecret, { it.extendedMasterSecretAck }, { owner, value -> owner.extendedMasterSecretAck = value }, unitReader, { value, bytes -> value.encode(bytes) }, { }),
                    extensionField<ServerExtensions, Unit>(ExtensionType.StatusRequest, { it.certificateStatusRequestAck }, { owner, value -> owner.certificateStatusRequestAck = value }, unitReader, { value, bytes -> value.encode(bytes) }, { }),
                    extensionField<ServerExtensions, ProtocolVersion>(ExtensionType.SupportedVersions, { it.selectedVersion }, { owner, value -> owner.selectedVersion = value }, ProtocolVersion, { value, bytes -> value.encode(bytes) }, { value -> value }),
                    extensionField<ServerExtensions, Payload>(ExtensionType.TransportParameters, { it.transportParameters }, { owner, value -> owner.transportParameters = value }, Payload.codec, { value, bytes -> value.encode(bytes) }, { value -> value.clone() }),
                    extensionField<ServerExtensions, Payload>(ExtensionType.TransportParametersDraft, { it.transportParametersDraft }, { owner, value -> owner.transportParametersDraft = value }, Payload.codec, { value, bytes -> value.encode(bytes) }, { value -> value.clone() }),
                    extensionField<ServerExtensions, Unit>(ExtensionType.EarlyData, { it.earlyDataAck }, { owner, value -> owner.earlyDataAck = value }, unitReader, { value, bytes -> value.encode(bytes) }, { }),
                    extensionField<ServerExtensions, ServerEncryptedClientHello>(ExtensionType.EncryptedClientHello, { it.encryptedClientHelloAck }, { owner, value -> owner.encryptedClientHelloAck = value }, ServerEncryptedClientHello, { value, bytes -> value.encode(bytes) }, { value -> value.clone() }),
                ),
            )
        internal fun default(): ServerExtensions = ServerExtensions()
        override fun read(r: Reader): Result<ServerExtensions> =
            readValue {
                val out = ServerExtensions()
                val checker = DuplicateExtensionChecker.new()
                val sub = r.sub(codecUShort(r).getOrThrow().toInt()).getOrThrow()
                while (sub.anyLeft()) {
                    out.readOne(sub) { checker.check(it) }.getOrThrow()
                }
                out.unknownExtensions = checker.values()
                out
            }
    }
}

internal class ClientHelloPayload(
    internal var clientVersion: ProtocolVersion,
    internal var random: Random,
    internal var sessionId: SessionId,
    internal var cipherSuites: List<CipherSuite>,
    internal var compressionMethods: List<Compression>,
    internal var extensions: ClientExtensions,
) : Codec {
    internal fun clone(): ClientHelloPayload = ClientHelloPayload(clientVersion, random.clone(), sessionId.clone(), cipherSuites.toList(), compressionMethods.toList(), extensions.clone())
    override fun toString(): String = structString("ClientHelloPayload", "client_version" to clientVersion, "random" to random, "session_id" to sessionId, "cipher_suites" to cipherSuites, "compression_methods" to compressionMethods, "extensions" to extensions)
    internal fun echInnerEncoding(toCompress: List<ExtensionType>): List<UByte> = mutableListOf<UByte>().also { payloadEncode(it, Encoding.EchInnerHello(toCompress)) }
    internal fun payloadEncode(bytes: MutableList<UByte>, purpose: Encoding) {
        clientVersion.encode(bytes)
        random.encode(bytes)
        // The encoded inner ClientHello must carry an empty session ID.
        (if (purpose is Encoding.EchInnerHello) SessionId.empty() else sessionId).encode(bytes)
        cipherSuites.encode(bytes, cipherSuitesList)
        compressionMethods.encode(bytes, compressions)
        val toCompress = (purpose as? Encoding.EchInnerHello)?.toCompress
        if (toCompress == null || toCompress.isEmpty()) {
            extensions.encode(bytes)
            return
        }
        val compressed = extensions.clone()
        // Remove full extensions, then replace them with the outer-extension marker.
        for (ext in toCompress) compressed.clear(ext)
        compressed.encryptedClientHelloOuter = toCompress.toList()
        compressed.encode(bytes)
    }
    internal fun hasKeyshareExtensionWithDuplicates(): Boolean = extensions.keyShares?.let { hasDuplicates(it.map { key -> fromUShort(key.group) }) } ?: false
    internal fun hasCertificateCompressionExtensionWithDuplicates(): Boolean = extensions.certificateCompressionAlgorithms?.let { hasDuplicates(it.map { alg -> fromUShort(alg) }) } ?: false
    companion object : CodecReader<ClientHelloPayload> {
        override fun read(r: Reader): Result<ClientHelloPayload> =
            readValue {
                val ret = ClientHelloPayload(ProtocolVersion.read(r).getOrThrow(), Random.read(r).getOrThrow(), SessionId.read(r).getOrThrow(), codecVecT(r, cipherSuitesList).getOrThrow(), codecVecT(r, compressions).getOrThrow(), ClientExtensions.read(r).getOrThrow().intoOwned())
                if (r.anyLeft()) throw InvalidMessage.TrailingData("ClientHelloPayload")
                ret
            }
    }
    override fun encode(bytes: MutableList<UByte>) {
        payloadEncode(bytes, Encoding.Standard)
    }
}

/**
 * A representation of extensions present in a `HelloRetryRequest` message
 */
internal class HelloRetryRequestExtensions(
    internal var keyShare: NamedGroup? = null,
    internal var cookie: PayloadU16<NonEmpty>? = null,
    internal var supportedVersions: ProtocolVersion? = null,
    internal var encryptedClientHello: Payload? = null,
/**
     * Records decoding order of records, and controls encoding order.
     */
    internal var order: List<ExtensionType>? = null,
) : Codec {
    /**
     * Reads one extension typ, length and body from `r`.
     *
     * Unhandled extensions (according to `readExtensionBody()` are inserted into `unknownExtensions`)
     */
    internal fun readOne(r: Reader, unknown: (ExtensionType) -> Result<Unit>): Result<ExtensionType> = schema.readOne(this, r, unknown)

/**
     * Reads one extension body for an extension named by `typ`.
     *
     * Returns `true` if handled, `false` otherwise.
     *
     * `r` is fully consumed if `typ` is unhandled.
     */
    internal fun readExtensionBody(typ: ExtensionType, r: Reader): Result<Boolean> = schema.readBody(this, typ, r)

/**
     * Encode one extension body for `typ` into `output`.
     *
     * Adds nothing to `output` if `typ` is absent from this
     * struct, either because it is `None` or unhandled by
     * this struct.
     */
    internal fun encodeOne(typ: ExtensionType, output: MutableList<UByte>) {
        schema.encodeOne(this, typ, output)
    }

/**
     * Return a list of extensions whose items are `Some`
     */
    internal fun collectUsed(): List<ExtensionType> = schema.used(this)

/**
     * Clone the value of the extension identified by `typ` from `source` to `self`.
     *
     * Does nothing if `typ` is not an extension handled by this object.
     */
    internal fun cloneOne(source: HelloRetryRequestExtensions, typ: ExtensionType) {
        schema.cloneOne(source, this, typ)
    }

/**
     * Remove the extension identified by `typ` from `self`.
     */
    internal fun clear(typ: ExtensionType) {
        schema.clear(this, typ)
    }

/**
     * Return true if all present extensions are named in `allowed`
     */
    internal fun onlyContains(allowed: List<ExtensionType>): Boolean = schema.onlyContains(this, allowed)

/**
     * Return true if any extension named in `exts` is present.
     */
    internal fun containsAny(exts: List<ExtensionType>): Boolean = exts.any { contains(it) }
    internal fun contains(ext: ExtensionType): Boolean = schema.contains(this, ext)
    internal fun clone(): HelloRetryRequestExtensions =
        HelloRetryRequestExtensions(
            keyShare = keyShare?.let { it },
            cookie = cookie?.let { it.clone() },
            supportedVersions = supportedVersions?.let { it },
            encryptedClientHello = encryptedClientHello?.let { it.clone() },
            order = order?.toList(),
        )
    internal fun intoOwned(): HelloRetryRequestExtensions =
        clone().also { out ->
            out.encryptedClientHello = encryptedClientHello?.let { it.intoOwned() }
        }
    override fun toString(): String =
        StringBuilder()
            .also { f ->
                val ds = DebugStruct(f, "HelloRetryRequestExtensions")
                keyShare?.let { ds.field("key_share", it) }
                cookie?.let { ds.field("cookie", it) }
                supportedVersions?.let { ds.field("supported_versions", it) }
                encryptedClientHello?.let { ds.field("encrypted_client_hello", it) }
                ds.field("order", order)
                ds.finishNonExhaustive()
            }.toString()

    override fun encode(bytes: MutableList<UByte>) {
        LengthPrefixedBuffer.new(ListLength.U16, bytes).use { body -> for (ext in order ?: ALL_EXTENSIONS) encodeOne(ext, body.buf) }
    }
    companion object : CodecReader<HelloRetryRequestExtensions> {
        internal val ALL_EXTENSIONS: List<ExtensionType> = listOf(ExtensionType.KeyShare, ExtensionType.Cookie, ExtensionType.SupportedVersions, ExtensionType.EncryptedClientHello)
        private val schema =
            ExtensionSchema(
                "HelloRetryRequestExtensions",
                listOf(
                    extensionField<HelloRetryRequestExtensions, NamedGroup>(ExtensionType.KeyShare, { it.keyShare }, { owner, value -> owner.keyShare = value }, NamedGroup, { value, bytes -> value.encode(bytes) }, { value -> value }),
                    extensionField<HelloRetryRequestExtensions, PayloadU16<NonEmpty>>(ExtensionType.Cookie, { it.cookie }, { owner, value -> owner.cookie = value }, nonEmptyU16Reader, { value, bytes -> value.encode(bytes) }, { value -> value.clone() }),
                    extensionField<HelloRetryRequestExtensions, ProtocolVersion>(ExtensionType.SupportedVersions, { it.supportedVersions }, { owner, value -> owner.supportedVersions = value }, ProtocolVersion, { value, bytes -> value.encode(bytes) }, { value -> value }),
                    extensionField<HelloRetryRequestExtensions, Payload>(ExtensionType.EncryptedClientHello, { it.encryptedClientHello }, { owner, value -> owner.encryptedClientHello = value }, Payload.codec, { value, bytes -> value.encode(bytes) }, { value -> value.clone() }),
                ),
            )
        internal fun default(): HelloRetryRequestExtensions = HelloRetryRequestExtensions()
        override fun read(r: Reader): Result<HelloRetryRequestExtensions> =
            readValue {
                val out = HelloRetryRequestExtensions()
                val order = mutableListOf<ExtensionType>()
                val sub = r.sub(codecUShort(r).getOrThrow().toInt()).getOrThrow()
                while (sub.anyLeft()) {
                    order.add(out.readOne(sub) { Result.failure(InvalidMessage.UnknownHelloRetryRequestExtension) }.getOrThrow())
                }
                out.order = order
                out
            }
    }
}

internal class HelloRetryRequest(
    internal var legacyVersion: ProtocolVersion,
    internal var sessionId: SessionId,
    internal var cipherSuite: CipherSuite,
    internal var extensions: HelloRetryRequestExtensions,
) : Codec {
    internal fun clone(): HelloRetryRequest = HelloRetryRequest(legacyVersion, sessionId.clone(), cipherSuite, extensions.clone())
    override fun toString(): String = structString("HelloRetryRequest", "legacy_version" to legacyVersion, "session_id" to sessionId, "cipher_suite" to cipherSuite, "extensions" to extensions)
    override fun encode(bytes: MutableList<UByte>) {
        payloadEncode(bytes, Encoding.Standard)
    }
    internal fun payloadEncode(bytes: MutableList<UByte>, purpose: Encoding) {
        legacyVersion.encode(bytes)
        helloRetryRequestRandom.encode(bytes)
        sessionId.encode(bytes)
        cipherSuite.encode(bytes)
        Compression.Null.encode(bytes)
        // ECH confirmation replaces the ECH payload with eight zero bytes.
        // See draft-ietf-tls-esni-18 section 7.2.1.
        if (purpose == Encoding.EchConfirmation && extensions.encryptedClientHello != null) {
            extensions.clone().also { it.encryptedClientHello = Payload.Borrowed(List(8) { 0u }) }.encode(bytes)
        } else {
            extensions.encode(bytes)
        }
    }
    companion object : CodecReader<HelloRetryRequest> {
        override fun read(r: Reader): Result<HelloRetryRequest> =
            readValue {
                val session = SessionId.read(r).getOrThrow()
                val suite = CipherSuite.read(r).getOrThrow()
                if (Compression.read(r).getOrThrow() != Compression.Null) throw InvalidMessage.UnsupportedCompression
                HelloRetryRequest(ProtocolVersion.Unknown(0u), session, suite, HelloRetryRequestExtensions.read(r).getOrThrow().intoOwned())
            }
    }
}

internal class ServerHelloPayload(
    internal var legacyVersion: ProtocolVersion,
    internal var random: Random,
    internal var sessionId: SessionId,
    internal var cipherSuite: CipherSuite,
    internal var compressionMethod: Compression,
    internal var extensions: ServerExtensions,
) : Codec {
    internal fun clone(): ServerHelloPayload = ServerHelloPayload(legacyVersion, random.clone(), sessionId.clone(), cipherSuite, compressionMethod, extensions.clone())
    override fun toString(): String = structString("ServerHelloPayload", "legacy_version" to legacyVersion, "random" to random, "session_id" to sessionId, "cipher_suite" to cipherSuite, "compression_method" to compressionMethod, "extensions" to extensions)
    override fun encode(bytes: MutableList<UByte>) {
        payloadEncode(bytes, Encoding.Standard)
    }
    internal fun payloadEncode(bytes: MutableList<UByte>, encoding: Encoding) {
        check(encoding != Encoding.EchConfirmation) { "we cannot compute an ECH confirmation on a received ServerHello" }
        legacyVersion.encode(bytes)
        random.encode(bytes)
        sessionId.encode(bytes)
        cipherSuite.encode(bytes)
        compressionMethod.encode(bytes)
        extensions.encode(bytes)
    }
    companion object : CodecReader<ServerHelloPayload> {
        // Version and random were already decoded by the handshake reader.
        override fun read(r: Reader): Result<ServerHelloPayload> =
            readValue {
                val session = SessionId.read(r).getOrThrow()
                val suite = CipherSuite.read(r).getOrThrow()
                val compression = Compression.read(r).getOrThrow()
                // RFC5246 permits an absent extensions field at the end of ServerHello.
                val extensions = (if (r.anyLeft()) ServerExtensions.read(r).getOrThrow() else ServerExtensions()).intoOwned()
                r.expectEmpty("ServerHelloPayload").getOrThrow()
                ServerHelloPayload(ProtocolVersion.Unknown(0u), zeroRandom.clone(), session, suite, compression, extensions)
            }
    }
}

internal class CertificateChain(
    internal var value: List<CertificateDer> = emptyList(),
) : Codec {
    internal fun clone(): CertificateChain = CertificateChain(value.map { it.intoOwned() })
    internal fun intoOwned(): CertificateChain = CertificateChain(value.map { it.intoOwned() })
    override fun toString(): String = "CertificateChain($value)"
    override fun encode(bytes: MutableList<UByte>) {
        LengthPrefixedBuffer.new(certificateListLength, bytes).use { body -> for (cert in value) cert.encode(body.buf) }
    }
    internal fun deref(): List<CertificateDer> = value
    companion object : CodecReader<CertificateChain> {
        override fun read(r: Reader): Result<CertificateChain> =
            readValue {
                val sub = r.sub(certificateListLength.read(r).getOrThrow()).getOrThrow()
                val certs = mutableListOf<CertificateDer>()
                while (sub.anyLeft()) certs.add(codecCertificateDer(sub).getOrThrow())
                CertificateChain(certs)
            }
    }
}

/**
 * TLS has a 16MB size limit on any handshake message,
 * plus a 16MB limit on any given certificate.
 *
 * We contract that to 64KB to limit the amount of memory allocation
 * that is directly controllable by the peer.
 */
internal const val CERTIFICATE_MAX_SIZE_LIMIT: Int = 0x10000

internal class CertificateExtensions(
    internal var status: CertificateStatus? = null,
) : Codec {
    /**
     * Reads one extension typ, length and body from `r`.
     *
     * Unhandled extensions (according to `readExtensionBody()` are inserted into `unknownExtensions`)
     */
    internal fun readOne(r: Reader, unknown: (ExtensionType) -> Result<Unit>): Result<ExtensionType> = schema.readOne(this, r, unknown)

/**
     * Reads one extension body for an extension named by `typ`.
     *
     * Returns `true` if handled, `false` otherwise.
     *
     * `r` is fully consumed if `typ` is unhandled.
     */
    internal fun readExtensionBody(typ: ExtensionType, r: Reader): Result<Boolean> = schema.readBody(this, typ, r)

/**
     * Encode one extension body for `typ` into `output`.
     *
     * Adds nothing to `output` if `typ` is absent from this
     * struct, either because it is `None` or unhandled by
     * this struct.
     */
    internal fun encodeOne(typ: ExtensionType, output: MutableList<UByte>) {
        schema.encodeOne(this, typ, output)
    }

/**
     * Return a list of extensions whose items are `Some`
     */
    internal fun collectUsed(): List<ExtensionType> = schema.used(this)

/**
     * Clone the value of the extension identified by `typ` from `source` to `self`.
     *
     * Does nothing if `typ` is not an extension handled by this object.
     */
    internal fun cloneOne(source: CertificateExtensions, typ: ExtensionType) {
        schema.cloneOne(source, this, typ)
    }

/**
     * Remove the extension identified by `typ` from `self`.
     */
    internal fun clear(typ: ExtensionType) {
        schema.clear(this, typ)
    }

/**
     * Return true if all present extensions are named in `allowed`
     */
    internal fun onlyContains(allowed: List<ExtensionType>): Boolean = schema.onlyContains(this, allowed)

/**
     * Return true if any extension named in `exts` is present.
     */
    internal fun containsAny(exts: List<ExtensionType>): Boolean = exts.any { contains(it) }
    internal fun contains(ext: ExtensionType): Boolean = schema.contains(this, ext)
    internal fun clone(): CertificateExtensions =
        CertificateExtensions(
            status = status?.let { it.clone() },
        )
    internal fun intoOwned(): CertificateExtensions =
        clone().also { out ->
            out.status = status?.let { it.intoOwned() }
        }
    override fun toString(): String =
        StringBuilder()
            .also { f ->
                val ds = DebugStruct(f, "CertificateExtensions")
                status?.let { ds.field("status", it) }
                ds.finishNonExhaustive()
            }.toString()

    override fun encode(bytes: MutableList<UByte>) {
        LengthPrefixedBuffer.new(ListLength.U16, bytes).use { body -> for (ext in ALL_EXTENSIONS) encodeOne(ext, body.buf) }
    }
    companion object : CodecReader<CertificateExtensions> {
        internal val ALL_EXTENSIONS: List<ExtensionType> = listOf(ExtensionType.StatusRequest)
        private val schema =
            ExtensionSchema(
                "CertificateExtensions",
                listOf(
                    extensionField<CertificateExtensions, CertificateStatus>(ExtensionType.StatusRequest, { it.status }, { owner, value -> owner.status = value }, CertificateStatus, { value, bytes -> value.encode(bytes) }, { value -> value.clone() }),
                ),
            )
        internal fun default(): CertificateExtensions = CertificateExtensions()
        override fun read(r: Reader): Result<CertificateExtensions> =
            readValue {
                val out = CertificateExtensions()
                val sub = r.sub(codecUShort(r).getOrThrow().toInt()).getOrThrow()
                while (sub.anyLeft()) {
                    out.readOne(sub) { Result.failure(InvalidMessage.UnknownCertificateExtension) }.getOrThrow()
                }
                out
            }
    }
}

internal class CertificateEntry(
    internal var cert: CertificateDer,
    internal var extensions: CertificateExtensions,
) : Codec {
    internal fun intoOwned(): CertificateEntry = CertificateEntry(cert.intoOwned(), extensions.intoOwned())
    override fun toString(): String = structString("CertificateEntry", "cert" to cert, "extensions" to extensions)
    override fun encode(bytes: MutableList<UByte>) {
        cert.encode(bytes)
        extensions.encode(bytes)
    }
    companion object : CodecReader<CertificateEntry> {
        internal fun new(cert: CertificateDer): CertificateEntry = CertificateEntry(cert, CertificateExtensions())
        override fun read(r: Reader): Result<CertificateEntry> = readValue { CertificateEntry(codecCertificateDer(r).getOrThrow(), CertificateExtensions.read(r).getOrThrow().intoOwned()) }
    }
}

internal class CertificatePayloadTls13(
    internal var context: PayloadU8<MaybeEmpty>,
    internal var entries: List<CertificateEntry>,
) : Codec {
    override fun toString(): String = structString("CertificatePayloadTls13", "context" to context, "entries" to entries)
    override fun encode(bytes: MutableList<UByte>) {
        context.encode(bytes)
        entries.encode(bytes, certificateEntries)
    }
    internal fun intoOwned(): CertificatePayloadTls13 = CertificatePayloadTls13(context.clone(), entries.map { it.intoOwned() })
    internal fun endEntityOcsp(): List<UByte> =
        entries
            .firstOrNull()
            ?.extensions
            ?.status
            ?.ocspResponse
            ?.value
            ?.clone()
            ?.intoVec() ?: emptyList()
    internal fun intoCertificateChain(): CertificateChain = CertificateChain(entries.map { it.cert })
    companion object : CodecReader<CertificatePayloadTls13> {
        override fun read(r: Reader): Result<CertificatePayloadTls13> = readValue { CertificatePayloadTls13(PayloadU8.read(r).getOrThrow(), codecVecT(r, certificateEntries).getOrThrow()) }
        internal fun new(certs: Iterable<CertificateDer>, ocspResponse: List<UByte>?): CertificatePayloadTls13 =
            CertificatePayloadTls13(
                PayloadU8.empty(),
                certs.mapIndexed { index, cert ->
                    CertificateEntry.new(cert.intoOwned()).also { if (index == 0 && ocspResponse != null) it.extensions.status = CertificateStatus.new(ocspResponse) }
                },
            )
    }
}

/**
 * Describes supported key exchange mechanisms.
 */
public enum class KeyExchangeAlgorithm { DHE, ECDHE }

internal val ALL_KEY_EXCHANGE_ALGORITHMS: List<KeyExchangeAlgorithm> = listOf(KeyExchangeAlgorithm.ECDHE, KeyExchangeAlgorithm.DHE)

// We don't support arbitrary curves.  It's a terrible
// idea and unnecessary attack surface.  Please,
// get a grip.
internal class EcParameters(
    internal var curveType: ECCurveType,
    internal var namedGroup: NamedGroup,
) : Codec {
    override fun toString(): String = structString("EcParameters", "curve_type" to curveType, "named_group" to namedGroup)
    override fun encode(bytes: MutableList<UByte>) {
        curveType.encode(bytes)
        namedGroup.encode(bytes)
    }
    companion object : CodecReader<EcParameters> {
        override fun read(r: Reader): Result<EcParameters> =
            readValue {
                val typ = ECCurveType.read(r).getOrThrow()
                if (typ != ECCurveType.NamedCurve) throw InvalidMessage.UnsupportedCurveType
                EcParameters(typ, NamedGroup.read(r).getOrThrow())
            }
    }
}

internal interface KxDecode<T> {
    /** Decode a key exchange message given its algorithm. */
    fun decode(r: Reader, algo: KeyExchangeAlgorithm): Result<T>
}

internal sealed class ClientKeyExchangeParams : Codec {
    data class Ecdh(
        val value: ClientEcdhParams,
    ) : ClientKeyExchangeParams()
    data class Dh(
        val value: ClientDhParams,
    ) : ClientKeyExchangeParams()
    internal fun pubKey(): List<UByte> =
        when (this) {
            is Ecdh -> value.publicKey.value
            is Dh -> value.publicKey.value
        }
    override fun encode(bytes: MutableList<UByte>) {
        when (this) {
            is Ecdh -> value.encode(bytes)
            is Dh -> value.encode(bytes)
        }
    }
    companion object : KxDecode<ClientKeyExchangeParams> {
        override fun decode(r: Reader, algo: KeyExchangeAlgorithm): Result<ClientKeyExchangeParams> =
            readValue {
                when (algo) {
                    KeyExchangeAlgorithm.ECDHE -> Ecdh(ClientEcdhParams.read(r).getOrThrow())
                    KeyExchangeAlgorithm.DHE -> Dh(ClientDhParams.read(r).getOrThrow())
                }
            }
    }
}

internal class ClientEcdhParams(
/**
     * RFC4492: `opaque point<1 .. 2 ^ 8 - 1>;`
     */
    internal var publicKey: PayloadU8<NonEmpty>,
) : Codec {
    override fun toString(): String = structString("ClientEcdhParams", "public" to publicKey)
    override fun encode(bytes: MutableList<UByte>) {
        publicKey.encode(bytes)
    }
    companion object : CodecReader<ClientEcdhParams> {
        override fun read(r: Reader): Result<ClientEcdhParams> = PayloadU8.read(r, NonEmpty).map { ClientEcdhParams(it) }
    }
}

internal class ClientDhParams(
/**
     * RFC5246: `opaque dhYc<1 .. 2 ^ 16 - 1>;`
     */
    internal var publicKey: PayloadU16<NonEmpty>,
) : Codec {
    override fun toString(): String = structString("ClientDhParams", "public" to publicKey)
    override fun encode(bytes: MutableList<UByte>) {
        publicKey.encode(bytes)
    }
    companion object : CodecReader<ClientDhParams> {
        override fun read(r: Reader): Result<ClientDhParams> = PayloadU16.read(r, NonEmpty).map { ClientDhParams(it) }
    }
}

internal class ServerEcdhParams(
    internal var curveParams: EcParameters,
/**
     * RFC4492: `opaque point<1 .. 2 ^ 8 - 1>;`
     */
    internal var publicKey: PayloadU8<NonEmpty>,
) : Codec {
    override fun toString(): String = structString("ServerEcdhParams", "curve_params" to curveParams, "public" to publicKey)
    override fun encode(bytes: MutableList<UByte>) {
        curveParams.encode(bytes)
        publicKey.encode(bytes)
    }
    companion object : CodecReader<ServerEcdhParams> {
        internal fun new(kx: ActiveKeyExchange): ServerEcdhParams = ServerEcdhParams(EcParameters(ECCurveType.NamedCurve, kx.group()), PayloadU8.new(kx.pubKey(), NonEmpty))
        override fun read(r: Reader): Result<ServerEcdhParams> = readValue { ServerEcdhParams(EcParameters.read(r).getOrThrow(), PayloadU8.read(r, NonEmpty).getOrThrow()) }
    }
}

internal class ServerDhParams(
/**
     * RFC5246: `opaque dhP<1 .. 2 ^ 16 - 1>;`
     */
    internal var dhP: PayloadU16<NonEmpty>,
/**
     * RFC5246: `opaque dhG<1 .. 2 ^ 16 - 1>;`
     */
    internal var dhG: PayloadU16<NonEmpty>,
/**
     * RFC5246: `opaque dhYs<1 .. 2 ^ 16 - 1>;`
     */
    internal var dhYs: PayloadU16<NonEmpty>,
) : Codec {
    override fun toString(): String = structString("ServerDhParams", "dh_p" to dhP, "dh_g" to dhG, "dh_Ys" to dhYs)
    override fun encode(bytes: MutableList<UByte>) {
        dhP.encode(bytes)
        dhG.encode(bytes)
        dhYs.encode(bytes)
    }
    internal fun asFfdheGroup(): FfdheGroup = FfdheGroup.fromParamsTrimmingLeadingZeros(dhP.value, dhG.value)
    companion object : CodecReader<ServerDhParams> {
        internal fun new(kx: ActiveKeyExchange): ServerDhParams {
            val params = kx.ffdheGroup() ?: error("invalid NamedGroup for DHE key exchange: ${kx.group()}")
            return ServerDhParams(PayloadU16.new(params.p, NonEmpty), PayloadU16.new(params.g, NonEmpty), PayloadU16.new(kx.pubKey(), NonEmpty))
        }
        override fun read(r: Reader): Result<ServerDhParams> = readValue { ServerDhParams(PayloadU16.read(r, NonEmpty).getOrThrow(), PayloadU16.read(r, NonEmpty).getOrThrow(), PayloadU16.read(r, NonEmpty).getOrThrow()) }
    }
}

internal sealed class ServerKeyExchangeParams : Codec {
    data class Ecdh(
        val value: ServerEcdhParams,
    ) : ServerKeyExchangeParams()
    data class Dh(
        val value: ServerDhParams,
    ) : ServerKeyExchangeParams()
    internal fun pubKey(): List<UByte> =
        when (this) {
            is Ecdh -> value.publicKey.value
            is Dh -> value.dhYs.value
        }
    override fun encode(bytes: MutableList<UByte>) {
        when (this) {
            is Ecdh -> value.encode(bytes)
            is Dh -> value.encode(bytes)
        }
    }
    companion object : KxDecode<ServerKeyExchangeParams> {
        internal fun new(kx: ActiveKeyExchange): ServerKeyExchangeParams =
            when (kx.group().keyExchangeAlgorithm()) {
                KeyExchangeAlgorithm.DHE -> Dh(ServerDhParams.new(kx))
                KeyExchangeAlgorithm.ECDHE -> Ecdh(ServerEcdhParams.new(kx))
            }
        override fun decode(r: Reader, algo: KeyExchangeAlgorithm): Result<ServerKeyExchangeParams> =
            readValue {
                when (algo) {
                    KeyExchangeAlgorithm.ECDHE -> Ecdh(ServerEcdhParams.read(r).getOrThrow())
                    KeyExchangeAlgorithm.DHE -> Dh(ServerDhParams.read(r).getOrThrow())
                }
            }
    }
}

internal class ServerKeyExchange(
    internal var params: ServerKeyExchangeParams,
    internal var dss: DigitallySignedStruct,
) : Codec {
    override fun toString(): String = structString("ServerKeyExchange", "params" to params, "dss" to dss)
    override fun encode(bytes: MutableList<UByte>) {
        params.encode(bytes)
        dss.encode(bytes)
    }
}

internal sealed class ServerKeyExchangePayload : Codec {
    data class Known(
        val value: ServerKeyExchange,
    ) : ServerKeyExchangePayload()
    data class Unknown(
        val value: Payload,
    ) : ServerKeyExchangePayload()
    override fun encode(bytes: MutableList<UByte>) {
        when (this) {
            is Known -> value.encode(bytes)
            is Unknown -> value.encode(bytes)
        }
    }
    internal fun unwrapGivenKxa(kxa: KeyExchangeAlgorithm): ServerKeyExchange? {
        if (this !is Unknown) return null
        val rd = Reader.init(value.bytes())
        val params = ServerKeyExchangeParams.decode(rd, kxa).getOrNull() ?: return null
        val dss = DigitallySignedStruct.read(rd).getOrNull() ?: return null
        return if (!rd.anyLeft()) ServerKeyExchange(params, dss) else null
    }
    companion object : CodecReader<ServerKeyExchangePayload> {
        internal fun from(value: ServerKeyExchange): ServerKeyExchangePayload = Known(value)

        // Decode opaquely until the negotiated algorithm is known.
        override fun read(r: Reader): Result<ServerKeyExchangePayload> = Result.success(Unknown(Payload.read(r).intoOwned()))
    }
}

/**
 * A `DistinguishedName` is a `List<UByte>` wrapped in internal types.
 *
 * It contains the DER or BER encoded [`Subject` field from RFC 5280](https://datatracker.ietf.org/doc/html/rfc5280#section-4.1.2.6)
 * for a single certificate. The Subject field is [encoded as an RFC 5280 `Name`](https://datatracker.ietf.org/doc/html/rfc5280#page-116).
 * It can be decoded using [x509-parser's FromDer trait](https://docs.rs/x509-parser/latest/x509Parser/prelude/trait.FromDer.html).
 *
 * ```kotlin
 * import x509parser.prelude.FromDer
 *
 * for (name in distinguishedNames) {
 *     println("${X509Name.fromDer(name.first).getOrElse { return Result.failure(it) }.second}")
 * }
 * ```
 *
 * The TLS encoding is defined in RFC5246: `opaque DistinguishedName<1 .. 2 ^ 16 - 1>;`
 */
public class DistinguishedName private constructor(
    internal val value: PayloadU16<NonEmpty>,
) : Codec {
    public fun clone(): DistinguishedName = DistinguishedName(value.clone())
    public fun asRef(): List<UByte> = value.value
    public override fun encode(bytes: MutableList<UByte>) {
        value.encode(bytes)
    }
    public override fun toString(): String = "DistinguishedName($value)"
    public companion object : CodecReader<DistinguishedName> {
        public fun from(bytes: List<UByte>): DistinguishedName = DistinguishedName(PayloadU16.new(bytes, NonEmpty))

/**
         * Create a [DistinguishedName] after prepending its outer SEQUENCE encoding.
         *
         * This can be decoded using [x509-parser's FromDer trait](https://docs.rs/x509-parser/latest/x509Parser/prelude/trait.FromDer.html).
         *
         * ```kotlin
         * import x509parser.prelude.FromDer
         *
         * println("${X509Name.fromDer(dn).getOrElse { return Result.failure(it) }.second}")
         * ```
         */
        public fun inSequence(bytes: List<UByte>): DistinguishedName = from(wrapInSequence(bytes.map { it.toByte() }.toByteArray()).map { it.toUByte() })
        public override fun read(r: Reader): Result<DistinguishedName> = PayloadU16.read(r, NonEmpty).map { DistinguishedName(it) }
    }
}

internal class CertificateRequestPayload(
    internal var certtypes: List<ClientCertificateType>,
    internal var sigschemes: List<SignatureScheme>,
    internal var canames: List<DistinguishedName>,
) : Codec {
    override fun toString(): String = structString("CertificateRequestPayload", "certtypes" to certtypes, "sigschemes" to sigschemes, "canames" to canames)
    override fun encode(bytes: MutableList<UByte>) {
        certtypes.encode(bytes, clientCertificateTypes)
        sigschemes.encode(bytes, signatureSchemes)
        canames.encode(bytes, distinguishedNames)
    }
    companion object : CodecReader<CertificateRequestPayload> {
        override fun read(r: Reader): Result<CertificateRequestPayload> =
            readValue {
                val certtypes = codecVecT(r, clientCertificateTypes).getOrThrow()
                val sigschemes = codecVecT(r, signatureSchemes).getOrThrow()
                val canames = codecVecT(r, distinguishedNames).getOrThrow()
                if (sigschemes.isEmpty()) {
                    warn(Arguments("meaningless CertificateRequest message", emptyList()))
                    throw InvalidMessage.NoSignatureSchemes
                }
                CertificateRequestPayload(certtypes, sigschemes, canames)
            }
    }
}

internal class CertificateRequestExtensions(
    internal var signatureAlgorithms: List<SignatureScheme>? = null,
    internal var authorityNames: List<DistinguishedName>? = null,
    internal var certificateCompressionAlgorithms: List<CertificateCompressionAlgorithm>? = null,
) : Codec {
    /**
     * Reads one extension typ, length and body from `r`.
     *
     * Unhandled extensions (according to `readExtensionBody()` are inserted into `unknownExtensions`)
     */
    internal fun readOne(r: Reader, unknown: (ExtensionType) -> Result<Unit>): Result<ExtensionType> = schema.readOne(this, r, unknown)

/**
     * Reads one extension body for an extension named by `typ`.
     *
     * Returns `true` if handled, `false` otherwise.
     *
     * `r` is fully consumed if `typ` is unhandled.
     */
    internal fun readExtensionBody(typ: ExtensionType, r: Reader): Result<Boolean> = schema.readBody(this, typ, r)

/**
     * Encode one extension body for `typ` into `output`.
     *
     * Adds nothing to `output` if `typ` is absent from this
     * struct, either because it is `None` or unhandled by
     * this struct.
     */
    internal fun encodeOne(typ: ExtensionType, output: MutableList<UByte>) {
        schema.encodeOne(this, typ, output)
    }

/**
     * Return a list of extensions whose items are `Some`
     */
    internal fun collectUsed(): List<ExtensionType> = schema.used(this)

/**
     * Clone the value of the extension identified by `typ` from `source` to `self`.
     *
     * Does nothing if `typ` is not an extension handled by this object.
     */
    internal fun cloneOne(source: CertificateRequestExtensions, typ: ExtensionType) {
        schema.cloneOne(source, this, typ)
    }

/**
     * Remove the extension identified by `typ` from `self`.
     */
    internal fun clear(typ: ExtensionType) {
        schema.clear(this, typ)
    }

/**
     * Return true if all present extensions are named in `allowed`
     */
    internal fun onlyContains(allowed: List<ExtensionType>): Boolean = schema.onlyContains(this, allowed)

/**
     * Return true if any extension named in `exts` is present.
     */
    internal fun containsAny(exts: List<ExtensionType>): Boolean = exts.any { contains(it) }
    internal fun contains(ext: ExtensionType): Boolean = schema.contains(this, ext)
    internal fun clone(): CertificateRequestExtensions =
        CertificateRequestExtensions(
            signatureAlgorithms = signatureAlgorithms?.let { it.map { it } },
            authorityNames = authorityNames?.let { it.map { it.clone() } },
            certificateCompressionAlgorithms = certificateCompressionAlgorithms?.let { it.map { it } },
        )
    internal fun intoOwned(): CertificateRequestExtensions = clone()
    override fun toString(): String =
        StringBuilder()
            .also { f ->
                val ds = DebugStruct(f, "CertificateRequestExtensions")
                signatureAlgorithms?.let { ds.field("signature_algorithms", it) }
                authorityNames?.let { ds.field("authority_names", it) }
                certificateCompressionAlgorithms?.let { ds.field("certificate_compression_algorithms", it) }
                ds.finishNonExhaustive()
            }.toString()

    override fun encode(bytes: MutableList<UByte>) {
        LengthPrefixedBuffer.new(ListLength.U16, bytes).use { body -> for (ext in ALL_EXTENSIONS) encodeOne(ext, body.buf) }
    }
    companion object : CodecReader<CertificateRequestExtensions> {
        internal val ALL_EXTENSIONS: List<ExtensionType> = listOf(ExtensionType.SignatureAlgorithms, ExtensionType.CertificateAuthorities, ExtensionType.CompressCertificate)
        private val schema =
            ExtensionSchema(
                "CertificateRequestExtensions",
                listOf(
                    extensionField<CertificateRequestExtensions, List<SignatureScheme>>(ExtensionType.SignatureAlgorithms, { it.signatureAlgorithms }, { owner, value -> owner.signatureAlgorithms = value }, listReader(signatureSchemes), { value, bytes -> value.encode(bytes, signatureSchemes) }, { value -> value.map { it } }),
                    extensionField<CertificateRequestExtensions, List<DistinguishedName>>(ExtensionType.CertificateAuthorities, { it.authorityNames }, { owner, value -> owner.authorityNames = value }, listReader(distinguishedNames), { value, bytes -> value.encode(bytes, distinguishedNames) }, { value -> value.map { it.clone() } }),
                    extensionField<CertificateRequestExtensions, List<CertificateCompressionAlgorithm>>(ExtensionType.CompressCertificate, { it.certificateCompressionAlgorithms }, { owner, value -> owner.certificateCompressionAlgorithms = value }, listReader(certificateCompressionAlgorithms), { value, bytes -> value.encode(bytes, certificateCompressionAlgorithms) }, { value -> value.map { it } }),
                ),
            )
        internal fun default(): CertificateRequestExtensions = CertificateRequestExtensions()
        override fun read(r: Reader): Result<CertificateRequestExtensions> =
            readValue {
                val out = CertificateRequestExtensions()
                val checker = DuplicateExtensionChecker.new()
                val sub = r.sub(codecUShort(r).getOrThrow().toInt()).getOrThrow()
                while (sub.anyLeft()) {
                    out.readOne(sub) { checker.check(it) }.getOrThrow()
                }
                if (out.signatureAlgorithms?.isEmpty() == true) throw InvalidMessage.NoSignatureSchemes
                out
            }
    }
}

internal class CertificateRequestPayloadTls13(
    internal var context: PayloadU8<MaybeEmpty>,
    internal var extensions: CertificateRequestExtensions,
) : Codec {
    override fun toString(): String = structString("CertificateRequestPayloadTls13", "context" to context, "extensions" to extensions)
    override fun encode(bytes: MutableList<UByte>) {
        context.encode(bytes)
        extensions.encode(bytes)
    }
    companion object : CodecReader<CertificateRequestPayloadTls13> {
        override fun read(r: Reader): Result<CertificateRequestPayloadTls13> = readValue { CertificateRequestPayloadTls13(PayloadU8.read(r).getOrThrow(), CertificateRequestExtensions.read(r).getOrThrow()) }
    }
}

// -- NewSessionTicket --
internal class NewSessionTicketPayload(
    internal var lifetimeHint: UInt,
    // Tickets can be large. Retain their shared owner for the session without copying.
    internal var ticket: PayloadU16<MaybeEmpty>,
) : Codec {
    override fun toString(): String = structString("NewSessionTicketPayload", "lifetime_hint" to lifetimeHint, "ticket" to ticket)
    override fun encode(bytes: MutableList<UByte>) {
        lifetimeHint.encode(bytes)
        ticket.encode(bytes)
    }
    companion object : CodecReader<NewSessionTicketPayload> {
        internal fun new(lifetimeHint: UInt, ticket: List<UByte>): NewSessionTicketPayload = NewSessionTicketPayload(lifetimeHint, PayloadU16.new(ticket))
        override fun read(r: Reader): Result<NewSessionTicketPayload> = readValue { NewSessionTicketPayload(codecUInt(r).getOrThrow(), PayloadU16.read(r).getOrThrow()) }
    }
}

// -- NewSessionTicket electric boogaloo --
internal class NewSessionTicketExtensions(
    internal var maxEarlyDataSize: UInt? = null,
) : Codec {
    /**
     * Reads one extension typ, length and body from `r`.
     *
     * Unhandled extensions (according to `readExtensionBody()` are inserted into `unknownExtensions`)
     */
    internal fun readOne(r: Reader, unknown: (ExtensionType) -> Result<Unit>): Result<ExtensionType> = schema.readOne(this, r, unknown)

/**
     * Reads one extension body for an extension named by `typ`.
     *
     * Returns `true` if handled, `false` otherwise.
     *
     * `r` is fully consumed if `typ` is unhandled.
     */
    internal fun readExtensionBody(typ: ExtensionType, r: Reader): Result<Boolean> = schema.readBody(this, typ, r)

/**
     * Encode one extension body for `typ` into `output`.
     *
     * Adds nothing to `output` if `typ` is absent from this
     * struct, either because it is `None` or unhandled by
     * this struct.
     */
    internal fun encodeOne(typ: ExtensionType, output: MutableList<UByte>) {
        schema.encodeOne(this, typ, output)
    }

/**
     * Return a list of extensions whose items are `Some`
     */
    internal fun collectUsed(): List<ExtensionType> = schema.used(this)

/**
     * Clone the value of the extension identified by `typ` from `source` to `self`.
     *
     * Does nothing if `typ` is not an extension handled by this object.
     */
    internal fun cloneOne(source: NewSessionTicketExtensions, typ: ExtensionType) {
        schema.cloneOne(source, this, typ)
    }

/**
     * Remove the extension identified by `typ` from `self`.
     */
    internal fun clear(typ: ExtensionType) {
        schema.clear(this, typ)
    }

/**
     * Return true if all present extensions are named in `allowed`
     */
    internal fun onlyContains(allowed: List<ExtensionType>): Boolean = schema.onlyContains(this, allowed)

/**
     * Return true if any extension named in `exts` is present.
     */
    internal fun containsAny(exts: List<ExtensionType>): Boolean = exts.any { contains(it) }
    internal fun contains(ext: ExtensionType): Boolean = schema.contains(this, ext)
    internal fun clone(): NewSessionTicketExtensions =
        NewSessionTicketExtensions(
            maxEarlyDataSize = maxEarlyDataSize?.let { it },
        )
    internal fun intoOwned(): NewSessionTicketExtensions = clone()
    override fun toString(): String =
        StringBuilder()
            .also { f ->
                val ds = DebugStruct(f, "NewSessionTicketExtensions")
                maxEarlyDataSize?.let { ds.field("max_early_data_size", it) }
                ds.finishNonExhaustive()
            }.toString()

    override fun encode(bytes: MutableList<UByte>) {
        LengthPrefixedBuffer.new(ListLength.U16, bytes).use { body -> for (ext in ALL_EXTENSIONS) encodeOne(ext, body.buf) }
    }
    companion object : CodecReader<NewSessionTicketExtensions> {
        internal val ALL_EXTENSIONS: List<ExtensionType> = listOf(ExtensionType.EarlyData)
        private val schema =
            ExtensionSchema(
                "NewSessionTicketExtensions",
                listOf(
                    extensionField<NewSessionTicketExtensions, UInt>(ExtensionType.EarlyData, { it.maxEarlyDataSize }, { owner, value -> owner.maxEarlyDataSize = value }, uintReader, { value, bytes -> value.encode(bytes) }, { value -> value }),
                ),
            )
        internal fun default(): NewSessionTicketExtensions = NewSessionTicketExtensions()
        override fun read(r: Reader): Result<NewSessionTicketExtensions> =
            readValue {
                val out = NewSessionTicketExtensions()
                val checker = DuplicateExtensionChecker.new()
                val sub = r.sub(codecUShort(r).getOrThrow().toInt()).getOrThrow()
                while (sub.anyLeft()) {
                    out.readOne(sub) { checker.check(it) }.getOrThrow()
                }
                out
            }
    }
}

internal class NewSessionTicketPayloadTls13(
    internal var lifetime: UInt,
    internal var ageAdd: UInt,
    internal var nonce: PayloadU8<MaybeEmpty>,
    internal var ticket: PayloadU16<MaybeEmpty>,
    internal var extensions: NewSessionTicketExtensions,
) : Codec {
    override fun toString(): String = structString("NewSessionTicketPayloadTls13", "lifetime" to lifetime, "age_add" to ageAdd, "nonce" to nonce, "ticket" to ticket, "extensions" to extensions)
    override fun encode(bytes: MutableList<UByte>) {
        lifetime.encode(bytes)
        ageAdd.encode(bytes)
        nonce.encode(bytes)
        ticket.encode(bytes)
        extensions.encode(bytes)
    }
    companion object : CodecReader<NewSessionTicketPayloadTls13> {
        internal fun new(lifetime: UInt, ageAdd: UInt, nonce: List<UByte>, ticket: List<UByte>): NewSessionTicketPayloadTls13 = NewSessionTicketPayloadTls13(lifetime, ageAdd, PayloadU8.new(nonce), PayloadU16.new(ticket), NewSessionTicketExtensions())
        override fun read(r: Reader): Result<NewSessionTicketPayloadTls13> =
            readValue {
                val lifetime = codecUInt(r).getOrThrow()
                val age = codecUInt(r).getOrThrow()
                val nonce = PayloadU8.read(r).getOrThrow()
                // RFC8446 requires a nonempty ticket, with its own diagnostic.
                val ticket = PayloadU16.read(r, NonEmpty).getOrElse { if (it == InvalidMessage.IllegalEmptyValue) throw InvalidMessage.EmptyTicketValue else throw it }
                NewSessionTicketPayloadTls13(lifetime, age, nonce, PayloadU16.new(ticket.value), NewSessionTicketExtensions.read(r).getOrThrow())
            }
    }
}

// -- RFC6066 certificate status types

/**
 * Only supports OCSP
 */
internal class CertificateStatus(
    internal var ocspResponse: PayloadU24,
) : Codec {
    internal fun clone(): CertificateStatus = CertificateStatus(ocspResponse.clone())
    internal fun intoOwned(): CertificateStatus = CertificateStatus(ocspResponse.intoOwned())
    internal fun intoInner(): List<UByte> = ocspResponse.value.intoVec()
    override fun toString(): String = structString("CertificateStatus", "ocsp_response" to ocspResponse)
    override fun encode(bytes: MutableList<UByte>) {
        CertificateStatusType.Ocsp.encode(bytes)
        ocspResponse.encode(bytes)
    }
    companion object : CodecReader<CertificateStatus> {
        internal fun new(ocsp: List<UByte>): CertificateStatus = CertificateStatus(PayloadU24(Payload.Borrowed(ocsp)))
        override fun read(r: Reader): Result<CertificateStatus> =
            readValue {
                if (CertificateStatusType.read(r).getOrThrow() != CertificateStatusType.Ocsp) throw InvalidMessage.InvalidCertificateStatusType
                CertificateStatus(PayloadU24.read(r).getOrThrow())
            }
    }
}

// -- RFC8879 compressed certificates
internal class CompressedCertificatePayload(
    internal var alg: CertificateCompressionAlgorithm,
    internal var uncompressedLen: UInt,
    internal var compressed: PayloadU24,
) : Codec {
    override fun toString(): String = structString("CompressedCertificatePayload", "alg" to alg, "uncompressed_len" to uncompressedLen, "compressed" to compressed)
    override fun encode(bytes: MutableList<UByte>) {
        alg.encode(bytes)
        U24(uncompressedLen).encode(bytes)
        compressed.encode(bytes)
    }
    internal fun intoOwned(): CompressedCertificatePayload = CompressedCertificatePayload(alg, uncompressedLen, compressed.intoOwned())
    internal fun asBorrowed(): CompressedCertificatePayload = CompressedCertificatePayload(alg, uncompressedLen, PayloadU24(Payload.Borrowed(compressed.value.bytes())))
    companion object : CodecReader<CompressedCertificatePayload> {
        override fun read(r: Reader): Result<CompressedCertificatePayload> = readValue { CompressedCertificatePayload(CertificateCompressionAlgorithm.read(r).getOrThrow(), U24.read(r).getOrThrow().value, PayloadU24.read(r).getOrThrow()) }
    }
}

internal sealed class HandshakePayload {
    data object HelloRequest : HandshakePayload()
    data class ClientHello(
        val value: ClientHelloPayload,
    ) : HandshakePayload()
    data class ServerHello(
        val value: ServerHelloPayload,
    ) : HandshakePayload()
    data class HelloRetryRequest(
        val value: io.github.kotlinmania.rustls.msgs.handshake.HelloRetryRequest,
    ) : HandshakePayload()
    data class Certificate(
        val value: CertificateChain,
    ) : HandshakePayload()
    data class CertificateTls13(
        val value: CertificatePayloadTls13,
    ) : HandshakePayload()
    data class CompressedCertificate(
        val value: CompressedCertificatePayload,
    ) : HandshakePayload()
    data class ServerKeyExchange(
        val value: ServerKeyExchangePayload,
    ) : HandshakePayload()
    data class CertificateRequest(
        val value: CertificateRequestPayload,
    ) : HandshakePayload()
    data class CertificateRequestTls13(
        val value: CertificateRequestPayloadTls13,
    ) : HandshakePayload()
    data class CertificateVerify(
        val value: DigitallySignedStruct,
    ) : HandshakePayload()
    data object ServerHelloDone : HandshakePayload()
    data object EndOfEarlyData : HandshakePayload()
    data class ClientKeyExchange(
        val value: Payload,
    ) : HandshakePayload()
    data class NewSessionTicket(
        val value: NewSessionTicketPayload,
    ) : HandshakePayload()
    data class NewSessionTicketTls13(
        val value: NewSessionTicketPayloadTls13,
    ) : HandshakePayload()
    data class EncryptedExtensions(
        val value: ServerExtensions,
    ) : HandshakePayload()
    data class KeyUpdate(
        val value: KeyUpdateRequest,
    ) : HandshakePayload()
    data class Finished(
        val value: Payload,
    ) : HandshakePayload()
    data class CertificateStatus(
        val value: io.github.kotlinmania.rustls.msgs.handshake.CertificateStatus,
    ) : HandshakePayload()
    data class MessageHash(
        val value: Payload,
    ) : HandshakePayload()
    data class Unknown(
        val value: Pair<HandshakeType, Payload>,
    ) : HandshakePayload()
    internal fun encode(bytes: MutableList<UByte>) {
        when (this) {
            HelloRequest -> Unit
            is ClientHello -> value.encode(bytes)
            is ServerHello -> value.encode(bytes)
            is HelloRetryRequest -> value.encode(bytes)
            is Certificate -> value.encode(bytes)
            is CertificateTls13 -> value.encode(bytes)
            is CompressedCertificate -> value.encode(bytes)
            is ServerKeyExchange -> value.encode(bytes)
            is CertificateRequest -> value.encode(bytes)
            is CertificateRequestTls13 -> value.encode(bytes)
            is CertificateVerify -> value.encode(bytes)
            ServerHelloDone -> Unit
            EndOfEarlyData -> Unit
            is ClientKeyExchange -> value.encode(bytes)
            is NewSessionTicket -> value.encode(bytes)
            is NewSessionTicketTls13 -> value.encode(bytes)
            is EncryptedExtensions -> value.encode(bytes)
            is KeyUpdate -> value.encode(bytes)
            is Finished -> value.encode(bytes)
            is CertificateStatus -> value.encode(bytes)
            is MessageHash -> value.encode(bytes)
            is Unknown -> value.second.encode(bytes)
        }
    }
    internal fun handshakeType(): HandshakeType =
        when (this) {
            HelloRequest -> HandshakeType.HelloRequest
            is ClientHello -> HandshakeType.ClientHello
            is ServerHello -> HandshakeType.ServerHello
            is HelloRetryRequest -> HandshakeType.HelloRetryRequest
            is Certificate -> HandshakeType.Certificate
            is CertificateTls13 -> HandshakeType.Certificate
            is CompressedCertificate -> HandshakeType.CompressedCertificate
            is ServerKeyExchange -> HandshakeType.ServerKeyExchange
            is CertificateRequest -> HandshakeType.CertificateRequest
            is CertificateRequestTls13 -> HandshakeType.CertificateRequest
            is CertificateVerify -> HandshakeType.CertificateVerify
            ServerHelloDone -> HandshakeType.ServerHelloDone
            EndOfEarlyData -> HandshakeType.EndOfEarlyData
            is ClientKeyExchange -> HandshakeType.ClientKeyExchange
            is NewSessionTicket -> HandshakeType.NewSessionTicket
            is NewSessionTicketTls13 -> HandshakeType.NewSessionTicket
            is EncryptedExtensions -> HandshakeType.EncryptedExtensions
            is KeyUpdate -> HandshakeType.KeyUpdate
            is Finished -> HandshakeType.Finished
            is CertificateStatus -> HandshakeType.CertificateStatus
            is MessageHash -> HandshakeType.MessageHash
            is Unknown -> value.first
        }
    internal fun wireHandshakeType(): HandshakeType = if (handshakeType() == HandshakeType.HelloRetryRequest) HandshakeType.ServerHello else handshakeType()
    internal fun intoOwned(): HandshakePayload =
        when (this) {
            HelloRequest -> HelloRequest
            is ClientHello -> ClientHello(value)
            is ServerHello -> ServerHello(value)
            is HelloRetryRequest -> HelloRetryRequest(value)
            is Certificate -> Certificate(value.intoOwned())
            is CertificateTls13 -> CertificateTls13(value.intoOwned())
            is CompressedCertificate -> CompressedCertificate(value.intoOwned())
            is ServerKeyExchange -> ServerKeyExchange(value)
            is CertificateRequest -> CertificateRequest(value)
            is CertificateRequestTls13 -> CertificateRequestTls13(value)
            is CertificateVerify -> CertificateVerify(value)
            ServerHelloDone -> ServerHelloDone
            EndOfEarlyData -> EndOfEarlyData
            is ClientKeyExchange -> ClientKeyExchange(value.intoOwned())
            is NewSessionTicket -> NewSessionTicket(value)
            is NewSessionTicketTls13 -> NewSessionTicketTls13(value)
            is EncryptedExtensions -> EncryptedExtensions(value.intoOwned())
            is KeyUpdate -> KeyUpdate(value)
            is Finished -> Finished(value.intoOwned())
            is CertificateStatus -> CertificateStatus(value.intoOwned())
            is MessageHash -> MessageHash(value.intoOwned())
            is Unknown -> Unknown(value.first to value.second.intoOwned())
        }
}

public class HandshakeMessagePayload internal constructor(
    internal var value: HandshakePayload,
) : Codec {
    public override fun toString(): String = "HandshakeMessagePayload($value)"
    public override fun encode(bytes: MutableList<UByte>) {
        payloadEncode(bytes, Encoding.Standard)
    }
    internal fun payloadEncode(bytes: MutableList<UByte>, encoding: Encoding) {
        value.wireHandshakeType().encode(bytes)
        LengthPrefixedBuffer.new(ListLength.U24(Int.MAX_VALUE, InvalidMessage.MessageTooLarge), bytes).use { nested ->
            // ServerHello and HelloRetryRequest encode differently for ECH confirmation.
            when (val payload = value) {
                is HandshakePayload.ServerHello -> payload.value.payloadEncode(nested.buf, encoding)
                is HandshakePayload.HelloRetryRequest -> payload.value.payloadEncode(nested.buf, encoding)
                else -> payload.encode(nested.buf)
            }
        }
    }
    internal fun encodingForBinderSigning(): List<UByte> {
        val ret = getEncoding()
        return ret.subList(0, ret.size - totalBinderLength())
    }
    internal fun totalBinderLength(): Int {
        val hello = value as? HandshakePayload.ClientHello ?: return 0
        val offer = hello.value.extensions.presharedKeyOffer ?: return 0
        return mutableListOf<UByte>().also { offer.binders.encode(it, pskBinders) }.size
    }
    internal fun intoOwned(): HandshakeMessagePayload = HandshakeMessagePayload(value.intoOwned())
    public companion object : CodecReader<HandshakeMessagePayload> {
        public override fun read(r: Reader): Result<HandshakeMessagePayload> = readVersion(r, ProtocolVersion.Tlsv12)
        internal fun buildHandshakeHash(hash: List<UByte>): HandshakeMessagePayload = HandshakeMessagePayload(HandshakePayload.MessageHash(Payload.new(hash)))
        internal fun readVersion(r: Reader, vers: ProtocolVersion): Result<HandshakeMessagePayload> =
            readValue {
                val typ = HandshakeType.read(r).getOrThrow()
                val len =
                    U24
                        .read(r)
                        .getOrThrow()
                        .value
                        .toInt()
                val sub = r.sub(len).getOrThrow()
                val payload: HandshakePayload =
                    when (typ) {
                        HandshakeType.HelloRequest -> if (sub.left() == 0) HandshakePayload.HelloRequest else HandshakePayload.Unknown(typ to Payload.read(sub))
                        HandshakeType.ClientHello -> HandshakePayload.ClientHello(ClientHelloPayload.read(sub).getOrThrow())
                        HandshakeType.ServerHello -> {
                            val version = ProtocolVersion.read(sub).getOrThrow()
                            val random = Random.read(sub).getOrThrow()
                            if (random == helloRetryRequestRandom) {
                                val hrr = HelloRetryRequest.read(sub).getOrThrow()
                                hrr.legacyVersion = version
                                HandshakePayload.HelloRetryRequest(hrr)
                            } else {
                                val hello = ServerHelloPayload.read(sub).getOrThrow()
                                hello.legacyVersion = version
                                hello.random = random
                                HandshakePayload.ServerHello(hello)
                            }
                        }
                        HandshakeType.Certificate -> if (vers == ProtocolVersion.Tlsv13) HandshakePayload.CertificateTls13(CertificatePayloadTls13.read(sub).getOrThrow()) else HandshakePayload.Certificate(CertificateChain.read(sub).getOrThrow())
                        HandshakeType.ServerKeyExchange -> HandshakePayload.ServerKeyExchange(ServerKeyExchangePayload.read(sub).getOrThrow())
                        HandshakeType.ServerHelloDone -> {
                            sub.expectEmpty("ServerHelloDone").getOrThrow()
                            HandshakePayload.ServerHelloDone
                        }
                        HandshakeType.ClientKeyExchange -> HandshakePayload.ClientKeyExchange(Payload.read(sub))
                        HandshakeType.CertificateRequest -> if (vers == ProtocolVersion.Tlsv13) HandshakePayload.CertificateRequestTls13(CertificateRequestPayloadTls13.read(sub).getOrThrow()) else HandshakePayload.CertificateRequest(CertificateRequestPayload.read(sub).getOrThrow())
                        HandshakeType.CompressedCertificate -> HandshakePayload.CompressedCertificate(CompressedCertificatePayload.read(sub).getOrThrow())
                        HandshakeType.CertificateVerify -> HandshakePayload.CertificateVerify(DigitallySignedStruct.read(sub).getOrThrow())
                        HandshakeType.NewSessionTicket -> if (vers == ProtocolVersion.Tlsv13) HandshakePayload.NewSessionTicketTls13(NewSessionTicketPayloadTls13.read(sub).getOrThrow()) else HandshakePayload.NewSessionTicket(NewSessionTicketPayload.read(sub).getOrThrow())
                        HandshakeType.EncryptedExtensions -> HandshakePayload.EncryptedExtensions(ServerExtensions.read(sub).getOrThrow())
                        HandshakeType.KeyUpdate -> HandshakePayload.KeyUpdate(KeyUpdateRequest.read(sub).getOrThrow())
                        HandshakeType.EndOfEarlyData -> {
                            sub.expectEmpty("EndOfEarlyData").getOrThrow()
                            HandshakePayload.EndOfEarlyData
                        }
                        HandshakeType.Finished -> HandshakePayload.Finished(Payload.read(sub))
                        HandshakeType.CertificateStatus -> HandshakePayload.CertificateStatus(CertificateStatus.read(sub).getOrThrow())
                        HandshakeType.MessageHash -> throw InvalidMessage.UnexpectedMessage("MessageHash")
                        HandshakeType.HelloRetryRequest -> throw InvalidMessage.UnexpectedMessage("HelloRetryRequest")
                        else -> HandshakePayload.Unknown(typ to Payload.read(sub))
                    }
                sub.expectEmpty("HandshakeMessagePayload").getOrThrow()
                HandshakeMessagePayload(payload)
            }
    }
}

public data class HpkeSymmetricCipherSuite(
    public var kdfId: HpkeKdf = HpkeKdf.default(),
    public var aeadId: HpkeAead = HpkeAead.default(),
) : Codec {
    public fun clone(): HpkeSymmetricCipherSuite = copy()
    public override fun encode(bytes: MutableList<UByte>) {
        kdfId.encode(bytes)
        aeadId.encode(bytes)
    }
    public companion object : CodecReader<HpkeSymmetricCipherSuite> {
        public override fun read(r: Reader): Result<HpkeSymmetricCipherSuite> = readValue { HpkeSymmetricCipherSuite(HpkeKdf.read(r).getOrThrow(), HpkeAead.read(r).getOrThrow()) }
        public fun default(): HpkeSymmetricCipherSuite = HpkeSymmetricCipherSuite()
    }
}

public data class HpkeKeyConfig(
    public var configId: UByte,
    public var kemId: HpkeKem,
/**
     * draft-ietf-tls-esni-24: `opaque HpkePublicKey<1 .. 2 ^ 16 - 1>;`
     */
    public var publicKey: NonEmptyPayloadU16,
    public var symmetricCipherSuites: List<HpkeSymmetricCipherSuite>,
) : Codec {
    public fun clone(): HpkeKeyConfig = HpkeKeyConfig(configId, kemId, publicKey.clone(), symmetricCipherSuites.map { it.clone() })
    public override fun encode(bytes: MutableList<UByte>) {
        configId.encode(bytes)
        kemId.encode(bytes)
        publicKey.encode(bytes)
        symmetricCipherSuites.encode(bytes, hpkeSymmetricCipherSuites)
    }
    public companion object : CodecReader<HpkeKeyConfig> {
        public override fun read(r: Reader): Result<HpkeKeyConfig> = readValue { HpkeKeyConfig(codecUByte(r).getOrThrow(), HpkeKem.read(r).getOrThrow(), NonEmptyPayloadU16.read(r).getOrThrow(), codecVecT(r, hpkeSymmetricCipherSuites).getOrThrow()) }
    }
}

public data class EchConfigContents(
    public var keyConfig: HpkeKeyConfig,
    public var maximumNameLength: UByte,
    public var publicName: DnsName,
    public var extensions: List<EchConfigExtension>,
) : Codec {
    public fun clone(): EchConfigContents = EchConfigContents(keyConfig.clone(), maximumNameLength, publicName.toOwned(), extensions.map { it.clone() })

/**
     * Returns true if there is more than one extension of a given
     * type.
     */
    internal fun hasDuplicateExtension(): Boolean = hasDuplicates(extensions.map { fromUShort(it.extType()) })

/**
     * Returns true if there is at least one mandatory unsupported extension.
     */
    internal fun hasUnknownMandatoryExtension(): Boolean =
        extensions.any {
            val typ = it.extType()
            typ is ExtensionType.Unknown && (fromUShort(typ).toUInt() and 0x8000u) != 0u
        }
    public override fun encode(bytes: MutableList<UByte>) {
        keyConfig.encode(bytes)
        maximumNameLength.encode(bytes)
        PayloadU8.encodeSlice(
            publicName
                .asRef()
                .encodeToByteArray()
                .asUByteArray()
                .asList(),
            bytes,
        )
        extensions.encode(bytes, echConfigExtensions)
    }
    public companion object : CodecReader<EchConfigContents> {
        public override fun read(r: Reader): Result<EchConfigContents> =
            readValue {
                val keyConfig = HpkeKeyConfig.read(r).getOrThrow()
                val maximum = codecUByte(r).getOrThrow()
                val raw =
                    PayloadU8
                        .read(r)
                        .getOrThrow()
                        .value
                        .map { it.toByte() }
                        .toByteArray()
                val name = DnsName.tryFrom(raw).getOrElse { throw InvalidMessage.InvalidServerName }.toOwned()
                EchConfigContents(keyConfig, maximum, name, codecVecT(r, echConfigExtensions).getOrThrow())
            }
    }
}

/**
 * An encrypted client hello (ECH) config.
 */
public sealed class EchConfigPayload : Codec {
    /** A recognized V18 ECH configuration. */
    public data class V18(
        public val value: EchConfigContents,
    ) : EchConfigPayload()

    /** An unknown configuration version and its opaque contents. */
    public data class Unknown(
        public val version: EchVersion,
        public val contents: MaybeEmptyPayloadU16,
    ) : EchConfigPayload()
    public fun clone(): EchConfigPayload =
        when (this) {
            is V18 -> V18(value.clone())
            is Unknown -> Unknown(version, contents.clone())
        }
    public override fun encode(bytes: MutableList<UByte>) {
        when (this) {
            is V18 -> {
                EchVersion.V18.encode(bytes)
                LengthPrefixedBuffer.new(ListLength.U16, bytes).use { value.encode(it.buf) }
            }
            is Unknown -> {
                version.encode(bytes)
                contents.encode(bytes)
            }
        }
    }
    public companion object : CodecReader<EchConfigPayload> {
        public override fun read(r: Reader): Result<EchConfigPayload> =
            readValue {
                val version = EchVersion.read(r).getOrThrow()
                val contents = r.sub(codecUShort(r).getOrThrow().toInt()).getOrThrow()
                if (version == EchVersion.V18) V18(EchConfigContents.read(contents).getOrThrow()) else Unknown(version, MaybeEmptyPayloadU16.new(contents.rest()))
            }
    }
}

public sealed class EchConfigExtension : Codec {
    public data class Unknown(
        public val value: UnknownExtension,
    ) : EchConfigExtension()
    public fun clone(): EchConfigExtension =
        when (this) {
            is Unknown -> Unknown(value.clone())
        }
    internal fun extType(): ExtensionType =
        when (this) {
            is Unknown -> value.typ
        }
    public override fun encode(bytes: MutableList<UByte>) {
        extType().encode(bytes)
        LengthPrefixedBuffer.new(ListLength.U16, bytes).use { body ->
            when (this) {
                is Unknown -> value.encode(body.buf)
            }
        }
    }
    public companion object : CodecReader<EchConfigExtension> {
        public override fun read(r: Reader): Result<EchConfigExtension> =
            readValue {
                val typ = ExtensionType.read(r).getOrThrow()
                val sub = r.sub(codecUShort(r).getOrThrow().toInt()).getOrThrow()
                val ext = Unknown(UnknownExtension.read(typ, sub))
                sub.expectEmpty("EchConfigExtension").getOrThrow()
                ext
            }
    }
}

/**
 * Representation of the `ECHClientHello` client extension specified in
 * [draft-ietf-tls-esni Section 5].
 *
 * [draft-ietf-tls-esni Section 5]: <https://www.ietf.org/archive/id/draft-ietf-tls-esni-18.html#section-5>
 */
internal sealed class EncryptedClientHello : Codec {
    /** An outer ClientHello carrying the encrypted inner hello. */
    data class Outer(
        val value: EncryptedClientHelloOuter,
    ) : EncryptedClientHello()

    /** An inner ClientHello; this variant has no payload. */
    data object Inner : EncryptedClientHello()
    internal fun clone(): EncryptedClientHello =
        when (this) {
            is Outer -> Outer(value.clone())
            Inner -> Inner
        }
    override fun encode(bytes: MutableList<UByte>) {
        when (this) {
            is Outer -> {
                EchClientHelloType.ClientHelloOuter.encode(bytes)
                value.encode(bytes)
            }
            Inner -> EchClientHelloType.ClientHelloInner.encode(bytes)
        }
    }
    companion object : CodecReader<EncryptedClientHello> {
        override fun read(r: Reader): Result<EncryptedClientHello> =
            readValue {
                when (EchClientHelloType.read(r).getOrThrow()) {
                    EchClientHelloType.ClientHelloOuter -> Outer(EncryptedClientHelloOuter.read(r).getOrThrow())
                    EchClientHelloType.ClientHelloInner -> Inner
                    else -> throw InvalidMessage.InvalidContentType
                }
            }
    }
}

/**
 * Representation of the ECHClientHello extension with type outer specified in
 * [draft-ietf-tls-esni Section 5].
 *
 * [draft-ietf-tls-esni Section 5]: <https://www.ietf.org/archive/id/draft-ietf-tls-esni-18.html#section-5>
 */
internal class EncryptedClientHelloOuter(
/**
     * The cipher suite used to encrypt ClientHelloInner. Must match a value from
     * ECHConfigContents.cipherSuites list.
     */
    internal var cipherSuite: HpkeSymmetricCipherSuite,
/**
     * The ECHConfigContents.keyConfig.configId for the chosen ECHConfig.
     */
    internal var configId: UByte,
/**
     * The HPKE encapsulated key, used by servers to decrypt the corresponding payload field.
     * This field is empty in a ClientHelloOuter sent in response to a HelloRetryRequest.
     */
    internal var enc: PayloadU16<MaybeEmpty>,
/**
     * The serialized and encrypted ClientHelloInner structure, encrypted using HPKE.
     */
    internal var payload: PayloadU16<NonEmpty>,
) : Codec {
    internal fun clone(): EncryptedClientHelloOuter = EncryptedClientHelloOuter(cipherSuite.clone(), configId, enc.clone(), payload.clone())
    override fun toString(): String = structString("EncryptedClientHelloOuter", "cipher_suite" to cipherSuite, "config_id" to configId, "enc" to enc, "payload" to payload)
    override fun encode(bytes: MutableList<UByte>) {
        cipherSuite.encode(bytes)
        configId.encode(bytes)
        enc.encode(bytes)
        payload.encode(bytes)
    }
    companion object : CodecReader<EncryptedClientHelloOuter> {
        override fun read(r: Reader): Result<EncryptedClientHelloOuter> = readValue { EncryptedClientHelloOuter(HpkeSymmetricCipherSuite.read(r).getOrThrow(), codecUByte(r).getOrThrow(), PayloadU16.read(r).getOrThrow(), PayloadU16.read(r, NonEmpty).getOrThrow()) }
    }
}

/**
 * Representation of the ECHEncryptedExtensions extension specified in
 * [draft-ietf-tls-esni Section 5].
 *
 * [draft-ietf-tls-esni Section 5]: <https://www.ietf.org/archive/id/draft-ietf-tls-esni-18.html#section-5>
 */
internal class ServerEncryptedClientHello(
    internal var retryConfigs: List<EchConfigPayload>,
) : Codec {
    internal fun clone(): ServerEncryptedClientHello = ServerEncryptedClientHello(retryConfigs.map { it.clone() })
    override fun toString(): String = structString("ServerEncryptedClientHello", "retry_configs" to retryConfigs)
    override fun encode(bytes: MutableList<UByte>) {
        retryConfigs.encode(bytes, echConfigPayloads)
    }
    companion object : CodecReader<ServerEncryptedClientHello> {
        override fun read(r: Reader): Result<ServerEncryptedClientHello> = codecVecT(r, echConfigPayloads).map { ServerEncryptedClientHello(it) }
    }
}

/**
 * The method of encoding to use for a handshake message.
 *
 * In some cases a handshake message may be encoded differently depending on the purpose
 * the encoded message is being used for.
 */
internal sealed class Encoding {
    /** Standard RFC8446 encoding. */
    data object Standard : Encoding()

    /** ECH confirmation encoding for HelloRetryRequest. */
    data object EchConfirmation : Encoding()

    /** Encoding for an ECH inner ClientHello. */
    data class EchInnerHello(
        val toCompress: List<ExtensionType>,
    ) : Encoding()
}

private fun <T> hasDuplicates(iter: Iterable<T>): Boolean {
    val seen = mutableSetOf<T>()
    for (item in iter) if (!seen.add(item)) return true
    return false
}

private class DuplicateExtensionChecker private constructor(
    private val seen: MutableSet<UShort>,
) {
    fun check(typ: ExtensionType): Result<Unit> {
        val value = fromUShort(typ)
        return if (seen.add(value)) Result.success(Unit) else Result.failure(InvalidMessage.DuplicateExtension(value))
    }
    fun values(): Set<UShort> = seen.toList().sorted().toSet()
    companion object {
        fun new(): DuplicateExtensionChecker = DuplicateExtensionChecker(mutableSetOf())
    }
}

private fun lowQualityIntegerHash(value: UInt): UInt {
    var x = value
    x = (x + 0x7ed55d16u) + (x shl 12)
    x = (x xor 0xc761c23cu) xor (x shr 19)
    x = (x + 0x165667b1u) + (x shl 5)
    x = (x + 0xd3a2646cu) xor (x shl 9)
    x = (x + 0xfd7046c5u) + (x shl 3)
    x = (x xor 0xb55a4f09u) xor (x shr 16)
    return x
}

private inline fun <T> readValue(block: () -> T): Result<T> =
    try {
        Result.success(block())
    } catch (error: InvalidMessage) {
        Result.failure(error)
    }
private fun <T> listDescriptor(length: ListLength, reader: CodecReader<T>): TlsListElement<T> =
    object : TlsListElement<T> {
        override val sizeLen: ListLength = length
        override fun read(r: Reader): Result<T> = reader.read(r)
    }

/**
 * RFC8422: `ECPointFormat ecPointFormatList<1 .. 2 ^ 8 - 1>`
 */
private val ecPointFormats = listDescriptor(ListLength.NonZeroU8(InvalidMessage.IllegalEmptyList("ECPointFormats")), ECPointFormat)

/**
 * RFC8422: `NamedCurve namedCurveList<2 .. 2 ^ 16 - 1>`
 */
private val namedGroups = listDescriptor(ListLength.NonZeroU16(InvalidMessage.IllegalEmptyList("NamedGroups")), NamedGroup)

/**
 * RFC8446: `SignatureScheme supportedSignatureAlgorithms<2 .. 2 ^ 16 - 2>;`
 */
private val signatureSchemes = listDescriptor(ListLength.NonZeroU16(InvalidMessage.NoSignatureSchemes), SignatureScheme)
private val serverNamesLength = ListLength.NonZeroU16(InvalidMessage.IllegalEmptyList("ServerNames"))
private val protocolNames = listDescriptor(ListLength.NonZeroU16(InvalidMessage.IllegalEmptyList("ProtocolNames")), ProtocolName)
private val pskIdentities = listDescriptor(ListLength.NonZeroU16(InvalidMessage.IllegalEmptyList("PskIdentities")), PresharedKeyIdentity)
private val pskBinders = listDescriptor(ListLength.NonZeroU16(InvalidMessage.IllegalEmptyList("PskBinders")), PresharedKeyBinder)
private val responderIdsList = listDescriptor(ListLength.U16, ResponderId)
private val pskModes = listDescriptor(ListLength.NonZeroU8(InvalidMessage.IllegalEmptyList("PskKeyExchangeModes")), PskKeyExchangeMode)
private val keyShares = listDescriptor(ListLength.U16, KeyShareEntry)
private val protocolVersions = listDescriptor(ListLength.NonZeroU8(InvalidMessage.IllegalEmptyList("ProtocolVersions")), ProtocolVersion)

/**
 * RFC7250: `CertificateType clientCertificateTypes<1 .. 2 ^ 8 - 1>;`
 *
 * Ditto `CertificateType serverCertificateTypes<1 .. 2 ^ 8 - 1>;`
 */
private val certificateTypes = listDescriptor(ListLength.NonZeroU8(InvalidMessage.IllegalEmptyList("CertificateTypes")), CertificateType)

/**
 * RFC8879: `CertificateCompressionAlgorithm algorithms<2 .. 2 ^ 8 - 2>;`
 */
private val certificateCompressionAlgorithms = listDescriptor(ListLength.NonZeroU8(InvalidMessage.IllegalEmptyList("CertificateCompressionAlgorithms")), CertificateCompressionAlgorithm)

private interface ExtensionOperation<S> {
    val typ: ExtensionType
    fun present(owner: S): Boolean
    fun read(owner: S, r: Reader): Result<Unit>
    fun encode(owner: S, output: MutableList<UByte>)
    fun clone(from: S, to: S)
    fun clear(owner: S)
}
private fun <S, T> extensionField(
    typ: ExtensionType,
    get: (S) -> T?,
    set: (S, T?) -> Unit,
    reader: CodecReader<T>,
    encoder: (T, MutableList<UByte>) -> Unit,
    cloner: (T) -> T,
): ExtensionOperation<S> =
    object : ExtensionOperation<S> {
        override val typ: ExtensionType = typ
        override fun present(owner: S): Boolean = get(owner) != null
        override fun read(owner: S, r: Reader): Result<Unit> {
            if (present(owner)) return Result.failure(InvalidMessage.DuplicateExtension(fromUShort(typ)))
            val value = reader.read(r).getOrElse { return Result.failure(it) }
            set(owner, value)
            return Result.success(Unit)
        }
        override fun encode(owner: S, output: MutableList<UByte>) {
            val value = get(owner) ?: return
            typ.encode(output)
            LengthPrefixedBuffer.new(ListLength.U16, output).use { encoder(value, it.buf) }
        }
        override fun clone(from: S, to: S) {
            set(to, get(from)?.let(cloner))
        }
        override fun clear(owner: S) {
            set(owner, null)
        }
    }
private class ExtensionSchema<S>(
    private val name: String,
    private val fields: List<ExtensionOperation<S>>,
) {
    fun readOne(owner: S, r: Reader, unknown: (ExtensionType) -> Result<Unit>): Result<ExtensionType> =
        readValue {
            val typ = ExtensionType.read(r).getOrThrow()
            val body = r.sub(codecUShort(r).getOrThrow().toInt()).getOrThrow()
            if (readBody(owner, typ, body).getOrThrow()) body.expectEmpty(name).getOrThrow() else unknown(typ).getOrThrow()
            typ
        }
    fun readBody(owner: S, typ: ExtensionType, r: Reader): Result<Boolean> {
        val field = fields.firstOrNull { it.typ == typ }
        if (field == null) {
            r.rest()
            return Result.success(false)
        }
        field.read(owner, r).getOrElse { return Result.failure(it) }
        return Result.success(true)
    }
    fun encodeOne(owner: S, typ: ExtensionType, output: MutableList<UByte>) {
        fields.firstOrNull { it.typ == typ }?.encode(owner, output)
    }
    fun used(owner: S): List<ExtensionType> = fields.filter { it.present(owner) }.map { it.typ }
    fun cloneOne(from: S, to: S, typ: ExtensionType) {
        fields.firstOrNull { it.typ == typ }?.clone(from, to)
    }
    fun clear(owner: S, typ: ExtensionType) {
        fields.firstOrNull { it.typ == typ }?.clear(owner)
    }
    fun onlyContains(owner: S, allowed: List<ExtensionType>): Boolean = fields.all { !it.present(owner) || it.typ in allowed }
    fun contains(owner: S, typ: ExtensionType): Boolean = fields.firstOrNull { it.typ == typ }?.present(owner) == true
}
private fun <T> listReader(element: TlsListElement<T>): CodecReader<List<T>> =
    object : CodecReader<List<T>> {
        override fun read(r: Reader): Result<List<T>> = codecVecT(r, element)
    }
private val unitReader =
    object : CodecReader<Unit> {
        override fun read(r: Reader): Result<Unit> = codec(r)
    }
private val ushortReader =
    object : CodecReader<UShort> {
        override fun read(r: Reader): Result<UShort> = codecUShort(r)
    }
private val uintReader =
    object : CodecReader<UInt> {
        override fun read(r: Reader): Result<UInt> = codecUInt(r)
    }
private val nonEmptyU16Reader =
    object : CodecReader<PayloadU16<NonEmpty>> {
        override fun read(r: Reader): Result<PayloadU16<NonEmpty>> = PayloadU16.read(r, NonEmpty)
    }

private fun structString(name: String, vararg fields: Pair<String, Any?>): String =
    StringBuilder()
        .also { f ->
            val ds = DebugStruct(f, name)
            for ((key, value) in fields) ds.field(key, value)
            ds.finish()
        }.toString()

/**
 * RFC8446: `CipherSuite cipherSuites<2 .. 2 ^ 16 - 2>;`
 */
private val cipherSuitesList = listDescriptor(ListLength.NonZeroU16(InvalidMessage.IllegalEmptyList("CipherSuites")), CipherSuite)

/**
 * RFC5246: `CompressionMethod compressionMethods<1 .. 2 ^ 8 - 1>;`
 */
private val compressions = listDescriptor(ListLength.NonZeroU8(InvalidMessage.IllegalEmptyList("Compressions")), Compression)

/**
 * draft-ietf-tls-esni-17: `ExtensionType OuterExtensions<2 .. 254>;`
 */
private val extensionTypes = listDescriptor(ListLength.NonZeroU8(InvalidMessage.IllegalEmptyList("ExtensionTypes")), ExtensionType)
private val certificateListLength = ListLength.U24(CERTIFICATE_MAX_SIZE_LIMIT, InvalidMessage.CertificatePayloadTooLarge)
private val certificateEntries = listDescriptor(certificateListLength, CertificateEntry)
private val distinguishedNames = listDescriptor(ListLength.U16, DistinguishedName)

/**
 * RFC5246: `ClientCertificateType certificateTypes<1 .. 2 ^ 8 - 1>;`
 */
private val clientCertificateTypes = listDescriptor(ListLength.NonZeroU8(InvalidMessage.IllegalEmptyList("ClientCertificateTypes")), ClientCertificateType)

private val hpkeSymmetricCipherSuites = listDescriptor(ListLength.NonZeroU16(InvalidMessage.IllegalEmptyList("HpkeSymmetricCipherSuites")), HpkeSymmetricCipherSuite)
private val echConfigPayloads = listDescriptor(ListLength.U16, EchConfigPayload)
private val echConfigExtensions = listDescriptor(ListLength.U16, EchConfigExtension)
