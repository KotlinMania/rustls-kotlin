// port-lint: source msgs/handshake.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.msgs.handshake

import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.cmp.max
import io.github.kotlinmania.rustlang.core.convert.num.from
import io.github.kotlinmania.rustlang.core.fmt.DebugStruct
import io.github.kotlinmania.rustlang.core.mem.get
import io.github.kotlinmania.rustlang.core.num.wrappingAdd
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustls.crypto.ActiveKeyExchange
import io.github.kotlinmania.rustls.enums.CertificateCompressionAlgorithm
import io.github.kotlinmania.rustls.enums.CertificateType
import io.github.kotlinmania.rustls.enums.CipherSuite
import io.github.kotlinmania.rustls.enums.EchClientHelloType
import io.github.kotlinmania.rustls.enums.HandshakeType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.enums.SignatureScheme
import io.github.kotlinmania.rustls.error.InvalidMessage
import io.github.kotlinmania.rustls.msgs.base.NonEmpty
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.base.PayloadU16
import io.github.kotlinmania.rustls.msgs.base.PayloadU24
import io.github.kotlinmania.rustls.msgs.base.PayloadU8
import io.github.kotlinmania.rustls.msgs.base.hex
import io.github.kotlinmania.rustls.msgs.codec.Codec
import io.github.kotlinmania.rustls.msgs.codec.LengthPrefixedBuffer
import io.github.kotlinmania.rustls.msgs.codec.ListLength
import io.github.kotlinmania.rustls.msgs.codec.Reader
import io.github.kotlinmania.rustls.msgs.codec.TlsListElement
import io.github.kotlinmania.rustls.msgs.codec.TlsListIter
import io.github.kotlinmania.rustls.msgs.enums.CertificateStatusType
import io.github.kotlinmania.rustls.msgs.enums.ClientCertificateType
import io.github.kotlinmania.rustls.msgs.enums.Compression
import io.github.kotlinmania.rustls.msgs.enums.ECCurveType
import io.github.kotlinmania.rustls.msgs.enums.ECPointFormat
import io.github.kotlinmania.rustls.msgs.enums.EchVersion
import io.github.kotlinmania.rustls.msgs.enums.ExtensionType
import io.github.kotlinmania.rustls.msgs.enums.HpkeAead
import io.github.kotlinmania.rustls.msgs.enums.HpkeKdf
import io.github.kotlinmania.rustls.msgs.enums.HpkeKem
import io.github.kotlinmania.rustls.msgs.enums.KeyUpdateRequest
import io.github.kotlinmania.rustls.msgs.enums.NamedGroup
import io.github.kotlinmania.rustls.msgs.enums.PskKeyExchangeMode
import io.github.kotlinmania.rustls.msgs.enums.ServerNameType
import io.github.kotlinmania.rustls.msgs.ffdhegroups.FfdheGroup
import io.github.kotlinmania.rustls.msgs.handshake.HandshakePayload.*
import io.github.kotlinmania.rustls.msgs.handshake.KeyExchangeAlgorithm.*
import io.github.kotlinmania.rustls.verify.DigitallySignedStruct
import io.github.kotlinmania.rustls.warn
import io.github.kotlinmania.rustls.x509.wrapInSequence
import kotlin.experimental.and
import kotlin.experimental.or
import kotlin.experimental.xor

// Create a newtype wrapper around a given type.
//
// This is used to create newtypes for the various TLS message types which is used to wrap
// the `PayloadU8` or `PayloadU16` types. This is typically used for types where we don't need
// anything other than access to the underlying bytes.

public open class Random(
    public var value: UByteArray,
) : Codec<Random> {
    public var field0: UByteArray
        get() = value
        set(v) {
            value = v
        }

    public open fun clone(): Random = Random(value)

    public open fun fmt(f: StringBuilder) {
        hex(f, this.value)
    }

    public override fun encode(bytes: MutableList<UByte>) {
        bytes.addAll(this.value)
    }

    public companion object {
        public fun read(r: Reader): Result<Random, InvalidMessage> {
            val bytes = r.take(32) ?: return Result.Err<Random, InvalidMessage>(InvalidMessage.MissingData("Random"))
            val opaque = MutableList(32) { 0 }
            opaque.cloneFromSlice(bytes)
            return Result.Ok<Random, InvalidMessage>(Random(opaque))
        }

        public fun from(bytes: UByteArray): Random = Random(bytes)
    }
}

public var HELLO_RETRY_REQUEST_RANDOM: Random = Random(ubyteArrayOf(0xcfu.toUByte(), 0x21u.toUByte(), 0xadu.toUByte(), 0x74u.toUByte(), 0xe5u.toUByte(), 0x9au.toUByte(), 0x61u.toUByte(), 0x11u.toUByte(), 0xbeu.toUByte(), 0x1du.toUByte(), 0x8cu.toUByte(), 0x02u.toUByte(), 0x1eu.toUByte(), 0x65u.toUByte(), 0xb8u.toUByte(), 0x91u.toUByte(), 0xc2u.toUByte(), 0xa2u.toUByte(), 0x11u.toUByte(), 0x16u.toUByte(), 0x7au.toUByte(), 0xbbu.toUByte(), 0x8cu.toUByte(), 0x5eu.toUByte(), 0x07u.toUByte(), 0x9eu.toUByte(), 0x09u.toUByte(), 0xe2u.toUByte(), 0xc8u.toUByte(), 0xa8u.toUByte(), 0x33u.toUByte(), 0x9cu.toUByte()))

public var ZERO_RANDOM: Random = Random(UByteArray(32) { 0u.toUByte() })

// Omitted quickcheck/rand property test items pending quickcheck-kotlin / rand-kotlin port (Hermes Kanban card 19971811).

public open class SessionId(
    public var len: Int,
    public var data: UByteArray,
) : Codec<SessionId>, AsRef<List<UByte>> {
    public open fun clone(): SessionId = SessionId(len, data)

    public open fun fmt(f: StringBuilder) {
        hex(f, ((this.data).sliceArray(0 until this.len)))
    }

    public open fun eq(other: SessionId): Boolean {
        if (this.len != other.len) {
            return false
        }
        var diff = 0u.toUByte()
        for (i in 0 until this.len) {
            diff = diff or (this.data[i] xor other.data[i])
        }
        return diff == 0u.toUByte()
    }

    public override fun encode(bytes: MutableList<UByte>) {
        check(this.len <= 32)
        bytes.add(this.len.toUByte())
        bytes.addAll(this.asRef())
    }

    public open fun asRef(): List<UByte> = ((this.data).sliceArray(0 until this.len))

    public companion object {
        public fun read(r: Reader): Result<SessionId, InvalidMessage> {
            val len = (when (val tryResult = UByte.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<SessionId, InvalidMessage>(tryResult.errValue()) }).toInt()
            if (len > 32) {
                return Result.Err<SessionId, InvalidMessage>(InvalidMessage.TrailingData("SessionID"))
            }
            val bytes = r.take(len) ?: return Result.Err<SessionId, InvalidMessage>(InvalidMessage.MissingData("SessionID"))
            val out = UByteArray(32) { 0u.toUByte() }
            ((out).sliceArray(0 until len)).cloneFromSlice(bytes[0 until len])
            return Result.Ok<SessionId, InvalidMessage>(SessionId(data = out, len = len))
        }
    }
}

// Omitted quickcheck/rand property test items pending quickcheck-kotlin / rand-kotlin port (Hermes Kanban card 19971811).

public open class UnknownExtension(
    public var typ: ExtensionType,
    public var payload: Payload,
) {
    public open fun clone(): UnknownExtension = UnknownExtension(typ, payload)

    public open fun encode(bytes: MutableList<UByte>) {
        this.payload.encode(bytes)
    }

    public companion object {
        public fun read(typ: ExtensionType, r: Reader): UnknownExtension {
            val payload = Payload.read(r).intoOwned()
            return UnknownExtension(typ = typ, payload = payload)
        }
    }
}

public open class SupportedEcPointFormats(
    public var uncompressed: Boolean,
) : Codec<SupportedEcPointFormats> {
    public open fun clone(): SupportedEcPointFormats = SupportedEcPointFormats(uncompressed)

    public override fun encode(bytes: MutableList<UByte>) {
        val inner = LengthPrefixedBuffer.new(ECPointFormat.SIZE_LEN, bytes)
        if (this.uncompressed) {
            ECPointFormat.Uncompressed.encode(inner.buf)
        }
    }

    public companion object {
        public fun read(r: Reader): Result<SupportedEcPointFormats, InvalidMessage> {
            var uncompressed = false
            for (pf in when (val tryResult = TlsListIter.new(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<SupportedEcPointFormats, InvalidMessage>(tryResult.errValue()) }) {
                if (when (val tryResult = pf) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<SupportedEcPointFormats, InvalidMessage>(tryResult.errValue()) } == ECPointFormat.Uncompressed) {
                    uncompressed = true
                }
            }
            return Result.Ok<SupportedEcPointFormats, InvalidMessage>(SupportedEcPointFormats(uncompressed = uncompressed))
        }

        public fun default(): SupportedEcPointFormats = SupportedEcPointFormats(uncompressed = true)
    }
}

/**
 * RFC8422: `ECPointFormat ecPointFormatList<1 .. 2 ^ 8 - 1>`
 */
public val SIZE_LEN: ListLength = ListLength.NonZeroU8(emptyError = InvalidMessage.IllegalEmptyList("ECPointFormats"))

/**
 * RFC8422: `NamedCurve namedCurveList<2 .. 2 ^ 16 - 1>`
 */
public val SIZE_LEN1: ListLength = ListLength.NonZeroU16(emptyError = InvalidMessage.IllegalEmptyList("NamedGroups"))

/**
 * RFC8446: `SignatureScheme supportedSignatureAlgorithms<2 .. 2 ^ 16 - 2>;`
 */
public val SIZE_LEN2: ListLength = ListLength.NonZeroU16(emptyError = InvalidMessage.NoSignatureSchemes)

public sealed class ServerNamePayload : Codec<ServerNamePayload> {
    /**
     * A successfully decoded value:
     */
    public data class SingleDnsName(public var value: DnsName) : ServerNamePayload()
    /**
     * A DNS name which was actually an IP address
     */
    public data object IpAddress : ServerNamePayload()
    /**
     * A successfully decoded, but syntactically-invalid value.
     */
    public data object Invalid : ServerNamePayload()

    public open fun intoOwned(): ServerNamePayload =
        when (this) {
            is SingleDnsName -> {
                val (d) = this as SingleDnsName
                ServerNamePayload.SingleDnsName(d.toOwned())
            }
            ServerNamePayload.IpAddress -> ServerNamePayload.IpAddress
            ServerNamePayload.Invalid -> ServerNamePayload.Invalid
        }

    /**
     * Simplified encoding/decoding for a `ServerName` extension payload to/from `DnsName`
     *
     * This is possible because:
     *
     * - the spec (RFC6066) disallows multiple names for a given name type
     * - name types other than ServerNameType.HostName are not defined, and they and
     *   any data that follows them cannot be skipped over.
     */
    public override fun encode(bytes: MutableList<UByte>) {
        val serverNameList = LengthPrefixedBuffer.new(ServerNamePayload.SIZE_LEN, bytes)
        val dnsName = this ?: return
        ServerNameType.HostName.encode(serverNameList.buf)
        val nameSlice = dnsName.asRef().encodeToByteArray().map { it.toUByte() }
        (nameSlice.size.toUShort()).encode(serverNameList.buf)
        serverNameList.buf.extendFromSlice(nameSlice)
    }

    public companion object {
        /**
         * RFC6066: `ServerName serverNameList<1 .. 2 ^ 16 - 1>`
         */
        public val SIZE_LEN: ListLength = ListLength.NonZeroU16(emptyError = InvalidMessage.IllegalEmptyList("ServerNames"))

        public fun read(r: Reader): Result<ServerNamePayload, InvalidMessage> {
            var found = null
            val len = when (val tryResult = ServerNamePayload.SIZE_LEN.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerNamePayload, InvalidMessage>(tryResult.errValue()) }
            val sub = when (val tryResult = r.sub(len)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerNamePayload, InvalidMessage>((tryResult.errValue() as InvalidMessage)); else -> error("Unexpected Result variant: $tryResult") }
            while (sub.anyLeft()) {
                val typ = when (val tryResult = ServerNameType.read(sub)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerNamePayload, InvalidMessage>(tryResult.errValue()) }
                val payload =
                    when (typ) {
                        ServerNameType.HostName -> when (val tryResult = HostNamePayload.read(sub)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerNamePayload, InvalidMessage>(tryResult.errValue()) }
                        else -> {
                            // Consume remainder of extension bytes.  Since the length of the item
                            // is an unknown encoding, we cannot continue.
                            sub.rest()
                            break
                        }
                    }
                // "The ServerNameList MUST NOT contain more than one name of
                // the same nameType." - RFC6066
                if (found != null) {
                    warn("Illegal SNI extension: duplicate host_name received")
                    return Result.Err<ServerNamePayload, InvalidMessage>(InvalidMessage.InvalidServerName)
                }
                found = when (payload) {
                    is HostNamePayload.HostName -> {
                        val (dnsName) = payload
                        ServerNamePayload.SingleDnsName(dnsName.toOwned())
                    }
                    is HostNamePayload.IpAddress -> {
                        warn("Illegal SNI extension: ignoring IP address presented as hostname ({_invalid:?})")
                        ServerNamePayload.IpAddress
                    }
                    is HostNamePayload.Invalid -> {
                        warn("Illegal SNI hostname received {:?}", String.fromUtf8Lossy(invalid.first))
                        ServerNamePayload.Invalid
                    }
                }
            }
            return Result.Ok<ServerNamePayload, InvalidMessage>((found ?: ServerNamePayload.Invalid))
        }

        public fun from(value: DnsName): ServerNamePayload = ServerNamePayload.SingleDnsName(trimHostnameTrailingDotForSni(value))
    }
}

public sealed class HostNamePayload {
    public data class HostName(public var value: DnsName) : HostNamePayload()
    public class IpAddress internal constructor(valueCtorArg: PayloadU16<NonEmpty>) : HostNamePayload() {
        public var value: PayloadU16<NonEmpty> = valueCtorArg
            internal set

        public operator fun component1(): PayloadU16<NonEmpty> = this.value

        public fun copy(value: PayloadU16<NonEmpty> = this.value): IpAddress = IpAddress(valueCtorArg = value)

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is IpAddress) return false
            if (this.value != other.value) return false
            return true
        }

        override fun hashCode(): Int = this.value.hashCode()

        public companion object {
            public operator fun invoke(
                value: PayloadU16<NonEmpty>,
            ): IpAddress = IpAddress(
                valueCtorArg = value,
            )
        }
    }
    public class Invalid internal constructor(valueCtorArg: PayloadU16<NonEmpty>) : HostNamePayload() {
        public var value: PayloadU16<NonEmpty> = valueCtorArg
            internal set

        public operator fun component1(): PayloadU16<NonEmpty> = this.value

        public fun copy(value: PayloadU16<NonEmpty> = this.value): Invalid = Invalid(valueCtorArg = value)

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Invalid) return false
            if (this.value != other.value) return false
            return true
        }

        override fun hashCode(): Int = this.value.hashCode()

        public companion object {
            public operator fun invoke(
                value: PayloadU16<NonEmpty>,
            ): Invalid = Invalid(
                valueCtorArg = value,
            )
        }
    }

    public companion object {
        public fun read(r: Reader): Result<HostNamePayload, InvalidMessage> {
            val raw = when (val tryResult = PayloadU16.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HostNamePayload, InvalidMessage>(tryResult.errValue()) }
            return run {
                val matchVal = ServerName.tryFrom(raw.first.asSlice())
                when {
                    matchVal is Result.Ok<*, *> && matchVal.okValue() is ServerName.DnsName -> {
                        val okValueVal = matchVal.okValue()
                        val (d) = okValueVal as ServerName.DnsName
                        Result.Ok<HostNamePayload, InvalidMessage>(HostNamePayload.HostName(d.toOwned()))
                    }
                    matchVal is Result.Ok<*, *> && matchVal.okValue() is ServerName.IpAddress -> {
                        val okValueVal1 = matchVal.okValue()
                        Result.Ok<HostNamePayload, InvalidMessage>(HostNamePayload.IpAddress(raw))
                    }
                    matchVal is Result.Ok<*, *> -> Result.Ok<HostNamePayload, InvalidMessage>(HostNamePayload.Invalid(raw))
                    else -> Result.Ok<HostNamePayload, InvalidMessage>(HostNamePayload.Invalid(raw))
                }
            }
        }
    }
}

// --- RFC6066 certificate status request ---
// -- NewSessionTicket electric boogaloo --

/**
 * RFC7301: `opaque ProtocolName<1 .. 2 ^ 8 - 1>;`
 */
public open class ProtocolName internal constructor(
    valueCtorArg: PayloadU8<NonEmpty>,
) : AsRef<List<UByte>>, Codec<ProtocolName>, TlsListElement {
    public var value: PayloadU8<NonEmpty> = valueCtorArg
        internal set

    public var field0: PayloadU8<NonEmpty>
        get() = value
        set(v) {
            value = v
        }

    public open fun clone(): ProtocolName = ProtocolName(value)

    public open fun asRef(): List<UByte> = this.value.field0.asSlice()

    public override fun encode(bytes: MutableList<UByte>) {
        this.value.encode(bytes)
    }

    public open fun eq(other: ProtocolName): Boolean = this.value == other.value

    public open fun deref(): List<UByte> = this.asRef()

    public companion object {
        public operator fun invoke(
            value: PayloadU8<NonEmpty>,
        ): ProtocolName = ProtocolName(
            valueCtorArg = value,
        )

        public fun from(v: List<UByte>): ProtocolName = ProtocolName(PayloadU8.new(v))

        public fun read(r: Reader): Result<ProtocolName, InvalidMessage> {
            return Result.Ok<ProtocolName, InvalidMessage>(ProtocolName(when (val tryResult = PayloadU8.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ProtocolName, InvalidMessage>(tryResult.errValue()) }))
        }

        /**
         * RFC7301: `ProtocolName protocolNameList<2 .. 2 ^ 16 - 1>`
         */
        public val SIZE_LEN: ListLength = ListLength.NonZeroU16(emptyError = InvalidMessage.IllegalEmptyList("ProtocolNames"))
    }
}

/**
 * RFC7301 encodes a single protocol name as `List<ProtocolName>`
 */
public open class SingleProtocolName(
    public var value: ProtocolName,
) : Codec<SingleProtocolName>, AsRef<ProtocolName> {
    public var field0: ProtocolName
        get() = value
        set(v) {
            value = v
        }

    public open fun clone(): SingleProtocolName = SingleProtocolName(value)

    public override fun encode(bytes: MutableList<UByte>) {
        val body = LengthPrefixedBuffer.new(SingleProtocolName.SIZE_LEN, bytes)
        this.value.encode(body.buf)
    }

    public open fun asRef(): ProtocolName = this.value

    public companion object {
        public fun new(single: ProtocolName): SingleProtocolName = SingleProtocolName(single)

        public val SIZE_LEN: ListLength = ListLength.NonZeroU16(emptyError = InvalidMessage.IllegalEmptyList("ProtocolNames"))

        public fun read(reader: Reader): Result<SingleProtocolName, InvalidMessage> {
            val len = when (val tryResult = SingleProtocolName.SIZE_LEN.read(reader)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<SingleProtocolName, InvalidMessage>(tryResult.errValue()) }
            val sub = when (val tryResult = reader.sub(len)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<SingleProtocolName, InvalidMessage>((tryResult.errValue() as InvalidMessage)); else -> error("Unexpected Result variant: $tryResult") }
            val item = when (val tryResult = ProtocolName.read(sub)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<SingleProtocolName, InvalidMessage>(tryResult.errValue()) }
            return if (sub.anyLeft()) {
                Result.Err<SingleProtocolName, InvalidMessage>(InvalidMessage.TrailingData("SingleProtocolName"))
            } else {
                Result.Ok<SingleProtocolName, InvalidMessage>(SingleProtocolName(item))
            }
        }
    }
}

// --- TLS 1.3 Key shares ---
public open class KeyShareEntry internal constructor(
    public var group: NamedGroup,
    payloadCtorArg: PayloadU16<NonEmpty>,
) : Codec<KeyShareEntry>, TlsListElement {
    /**
     * RFC8446: `opaque keyExchange<1 .. 2 ^ 16 - 1>;`
     */
    public var payload: PayloadU16<NonEmpty> = payloadCtorArg
        internal set

    public open fun clone(): KeyShareEntry = KeyShareEntry(group, payload)

    public override fun encode(bytes: MutableList<UByte>) {
        this.group.encode(bytes)
        this.payload.encode(bytes)
    }

    public companion object {
        public operator fun invoke(
            group: NamedGroup,
            payload: PayloadU16<NonEmpty>,
        ): KeyShareEntry = KeyShareEntry(
            group = group,
            payloadCtorArg = payload,
        )

        public fun new(group: NamedGroup, payload: Any): KeyShareEntry = KeyShareEntry(group = group, payload = PayloadU16.new(payload.into()))

        public fun read(r: Reader): Result<KeyShareEntry, InvalidMessage> {
            val group = when (val tryResult = NamedGroup.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<KeyShareEntry, InvalidMessage>(tryResult.errValue()) }
            val payload = when (val tryResult = PayloadU16.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<KeyShareEntry, InvalidMessage>(tryResult.errValue()) }
            return Result.Ok<KeyShareEntry, InvalidMessage>(KeyShareEntry(group = group, payload = payload))
        }

        /**
         * RFC8446: `KeyShareEntry clientShares<0 .. 2 ^ 16 - 1>;`
         */
        public val SIZE_LEN: ListLength = ListLength.U16
    }
}

// --- TLS 1.3 PresharedKey offers ---
public open class PresharedKeyIdentity internal constructor(
    identityCtorArg: PayloadU16<NonEmpty>,
    public var obfuscatedTicketAge: UInt,
) : Codec<PresharedKeyIdentity>, TlsListElement {
    /**
     * RFC8446: `opaque identity<1 .. 2 ^ 16 - 1>;`
     */
    public var identity: PayloadU16<NonEmpty> = identityCtorArg
        internal set

    public open fun clone(): PresharedKeyIdentity = PresharedKeyIdentity(identity, obfuscatedTicketAge)

    public override fun encode(bytes: MutableList<UByte>) {
        this.identity.encode(bytes)
        this.obfuscatedTicketAge.encode(bytes)
    }

    public companion object {
        public operator fun invoke(
            identity: PayloadU16<NonEmpty>,
            obfuscatedTicketAge: UInt,
        ): PresharedKeyIdentity = PresharedKeyIdentity(
            identityCtorArg = identity,
            obfuscatedTicketAge = obfuscatedTicketAge,
        )

        public fun new(id: List<UByte>, age: UInt): PresharedKeyIdentity = PresharedKeyIdentity(identity = PayloadU16.new(id), obfuscatedTicketAge = age)

        public fun read(r: Reader): Result<PresharedKeyIdentity, InvalidMessage> {
            return Result.Ok<PresharedKeyIdentity, InvalidMessage>(PresharedKeyIdentity(identity = when (val tryResult = PayloadU16.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<PresharedKeyIdentity, InvalidMessage>(tryResult.errValue()) }, obfuscatedTicketAge = when (val tryResult = UInt.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<PresharedKeyIdentity, InvalidMessage>(tryResult.errValue()) }))
        }

        /**
         * RFC8446: `PskIdentity identities<7 .. 2 ^ 16 - 1>;`
         */
        public val SIZE_LEN: ListLength = ListLength.NonZeroU16(emptyError = InvalidMessage.IllegalEmptyList("PskIdentities"))
    }
}

/**
 * RFC8446: `opaque PskBinderEntry<32 .. 255>;`
 */
public open class PresharedKeyBinder internal constructor(
    valueCtorArg: PayloadU8<NonEmpty>,
) : AsRef<List<UByte>>, Codec<PresharedKeyBinder>, TlsListElement {
    public var value: PayloadU8<NonEmpty> = valueCtorArg
        internal set

    public var field0: PayloadU8<NonEmpty>
        get() = value
        set(v) {
            value = v
        }

    public open fun clone(): PresharedKeyBinder = PresharedKeyBinder(value)

    public open fun asRef(): List<UByte> = this.value.field0.asSlice()

    public override fun encode(bytes: MutableList<UByte>) {
        this.value.encode(bytes)
    }

    public companion object {
        public operator fun invoke(
            value: PayloadU8<NonEmpty>,
        ): PresharedKeyBinder = PresharedKeyBinder(
            valueCtorArg = value,
        )

        public fun from(v: List<UByte>): PresharedKeyBinder = PresharedKeyBinder(PayloadU8.new(v))

        public fun read(r: Reader): Result<PresharedKeyBinder, InvalidMessage> {
            return Result.Ok<PresharedKeyBinder, InvalidMessage>(PresharedKeyBinder(when (val tryResult = PayloadU8.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<PresharedKeyBinder, InvalidMessage>(tryResult.errValue()) }))
        }

        /**
         * RFC8446: `PskBinderEntry binders<33 .. 2 ^ 16 - 1>;`
         */
        public val SIZE_LEN: ListLength = ListLength.NonZeroU16(emptyError = InvalidMessage.IllegalEmptyList("PskBinders"))
    }
}

public open class PresharedKeyOffer(
    public var identities: List<PresharedKeyIdentity>,
    public var binders: List<PresharedKeyBinder>,
) : Codec<PresharedKeyOffer> {
    public open fun clone(): PresharedKeyOffer = PresharedKeyOffer(identities, binders)

    public override fun encode(bytes: MutableList<UByte>) {
        this.identities.encode(bytes)
        this.binders.encode(bytes)
    }

    public companion object {
        /**
         * Make a new one with one entry.
         */
        public fun new(id: PresharedKeyIdentity, binder: List<UByte>): PresharedKeyOffer = PresharedKeyOffer(identities = mutableListOf(id), binders = mutableListOf(PresharedKeyBinder.from(binder)))

        public fun read(r: Reader): Result<PresharedKeyOffer, InvalidMessage> {
            return Result.Ok<PresharedKeyOffer, InvalidMessage>(PresharedKeyOffer(identities = when (val tryResult = Vec.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<PresharedKeyOffer, InvalidMessage>(tryResult.errValue()) }, binders = when (val tryResult = Vec.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<PresharedKeyOffer, InvalidMessage>(tryResult.errValue()) }))
        }
    }
}

public open class ResponderId(
    public var value: PayloadU16,
) : AsRef<List<UByte>>, Codec<ResponderId>, TlsListElement {
    public var field0: PayloadU16
        get() = value
        set(v) {
            value = v
        }

    public open fun clone(): ResponderId = ResponderId(value)

    public open fun asRef(): List<UByte> = this.value.field0.asSlice()

    public override fun encode(bytes: MutableList<UByte>) {
        this.value.encode(bytes)
    }

    public companion object {
        public fun from(v: List<UByte>): ResponderId = ResponderId(PayloadU16.new(v))

        public fun read(r: Reader): Result<ResponderId, InvalidMessage> {
            return Result.Ok<ResponderId, InvalidMessage>(ResponderId(when (val tryResult = PayloadU16.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ResponderId, InvalidMessage>(tryResult.errValue()) }))
        }

        /**
         * RFC6066: `ResponderID responderIdList<0 .. 2 ^ 16 - 1>;`
         */
        public val SIZE_LEN: ListLength = ListLength.U16
    }
}

public open class OcspCertificateStatusRequest(
    public var responderIds: List<ResponderId>,
    public var extensions: PayloadU16,
) : Codec<OcspCertificateStatusRequest> {
    public open fun clone(): OcspCertificateStatusRequest = OcspCertificateStatusRequest(responderIds, extensions)

    public override fun encode(bytes: MutableList<UByte>) {
        CertificateStatusType.Ocsp.encode(bytes)
        this.responderIds.encode(bytes)
        this.extensions.encode(bytes)
    }

    public companion object {
        public fun read(r: Reader): Result<OcspCertificateStatusRequest, InvalidMessage> {
            return Result.Ok<OcspCertificateStatusRequest, InvalidMessage>(OcspCertificateStatusRequest(responderIds = when (val tryResult = Vec.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<OcspCertificateStatusRequest, InvalidMessage>(tryResult.errValue()) }, extensions = when (val tryResult = PayloadU16.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<OcspCertificateStatusRequest, InvalidMessage>(tryResult.errValue()) }))
        }
    }
}

public sealed class CertificateStatusRequest : Codec<CertificateStatusRequest> {
    public data class Ocsp(public var value: OcspCertificateStatusRequest) : CertificateStatusRequest()
    public data class Unknown(public var value: Pair<CertificateStatusType, Payload>) : CertificateStatusRequest()

    public override fun encode(bytes: MutableList<UByte>) {
        when (this) {
            is Ocsp -> {
                val (r) = this as Ocsp
                r.encode(bytes)
            }
            is Unknown -> {
                val typ = (this as Unknown).value.first
                val payload = (this as Unknown).value.second
                typ.encode(bytes)
                payload.encode(bytes)
            }
        }
    }

    public companion object {
        public fun read(r: Reader): Result<CertificateStatusRequest, InvalidMessage> {
            val typ = when (val tryResult = CertificateStatusType.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CertificateStatusRequest, InvalidMessage>(tryResult.errValue()) }
            return when (typ) {
                CertificateStatusType.Ocsp -> {
                    val ocspReq = when (val tryResult = OcspCertificateStatusRequest.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CertificateStatusRequest, InvalidMessage>(tryResult.errValue()) }
                    Result.Ok<CertificateStatusRequest, InvalidMessage>(CertificateStatusRequest.Ocsp(ocspReq))
                }
                else -> {
                    val data = Payload.read(r).intoOwned()
                    Result.Ok<CertificateStatusRequest, InvalidMessage>(CertificateStatusRequest.Unknown(Pair(typ, data)))
                }
            }
        }

        public fun buildOcsp(): CertificateStatusRequest {
            val ocsp = OcspCertificateStatusRequest(responderIds = mutableListOf(), extensions = PayloadU16.empty())
            return CertificateStatusRequest.Ocsp(ocsp)
        }
    }
}

// ---

/**
 * RFC8446: `PskKeyExchangeMode keModes<1 .. 255>;`
 */
public open class PskKeyExchangeModes(
    public var pskDhe: Boolean,
    public var psk: Boolean,
) : Codec<PskKeyExchangeModes> {
    public open fun clone(): PskKeyExchangeModes = PskKeyExchangeModes(pskDhe, psk)

    public override fun encode(bytes: MutableList<UByte>) {
        val inner = LengthPrefixedBuffer.new(PskKeyExchangeMode.SIZE_LEN, bytes)
        if (this.pskDhe) {
            PskKeyExchangeMode.PskDheKe.encode(inner.buf)
        }
        if (this.psk) {
            PskKeyExchangeMode.PskKe.encode(inner.buf)
        }
    }

    public companion object {
        public fun read(reader: Reader): Result<PskKeyExchangeModes, InvalidMessage> {
            var pskDhe = false
            var psk = false
            for (ke in when (val tryResult = TlsListIter.new(reader)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<PskKeyExchangeModes, InvalidMessage>(tryResult.errValue()) }) {
                when (when (val tryResult = ke) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<PskKeyExchangeModes, InvalidMessage>(tryResult.errValue()) }) {
                    PskKeyExchangeMode.PskDheKe -> pskDhe = true
                    PskKeyExchangeMode.PskKe -> psk = true
                    else -> { continue }
                }
            }
            return Result.Ok<PskKeyExchangeModes, InvalidMessage>(PskKeyExchangeModes(pskDhe = pskDhe, psk = psk))
        }
    }
}

public val SIZE_LEN3: ListLength = ListLength.NonZeroU8(emptyError = InvalidMessage.IllegalEmptyList("PskKeyExchangeModes"))

/**
 * The body of the `SupportedVersions` extension when it appears in a
 * `ClientHello`
 *
 * This is documented as a preference-order vector, but we (as a server)
 * ignore the preference of the client.
 *
 * RFC8446: `ProtocolVersion versions<2 .. 254>;`
 */
public open class SupportedProtocolVersions(
    public var tls13: Boolean,
    public var tls12: Boolean,
) : Codec<SupportedProtocolVersions> {
    public open fun clone(): SupportedProtocolVersions = SupportedProtocolVersions(tls13, tls12)

    /**
     * Return true if `filter` returns true for any enabled version.
     */
    public open fun any(filter: (ProtocolVersion) -> Boolean): Boolean {
        if (this.tls13 && filter(ProtocolVersion.Tlsv13)) {
            return true
        }
        if (this.tls12 && filter(ProtocolVersion.Tlsv12)) {
            return true
        }
        return false
    }

    public override fun encode(bytes: MutableList<UByte>) {
        val inner = LengthPrefixedBuffer.new(SupportedProtocolVersions.LIST_LENGTH, bytes)
        if (this.tls13) {
            ProtocolVersion.Tlsv13.encode(inner.buf)
        }
        if (this.tls12) {
            ProtocolVersion.Tlsv12.encode(inner.buf)
        }
    }

    public companion object {
        public val LIST_LENGTH: ListLength = ListLength.NonZeroU8(emptyError = InvalidMessage.IllegalEmptyList("ProtocolVersions"))

        public fun read(reader: Reader): Result<SupportedProtocolVersions, InvalidMessage> {
            var tls12 = false
            var tls13 = false
            for (pv in when (val tryResult = TlsListIter.new(reader)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<SupportedProtocolVersions, InvalidMessage>(tryResult.errValue()) }) {
                when (when (val tryResult = pv) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<SupportedProtocolVersions, InvalidMessage>(tryResult.errValue()) }) {
                    ProtocolVersion.Tlsv13 -> tls13 = true
                    ProtocolVersion.Tlsv12 -> tls12 = true
                    else -> { continue }
                }
            }
            return Result.Ok<SupportedProtocolVersions, InvalidMessage>(SupportedProtocolVersions(tls13 = tls13, tls12 = tls12))
        }
    }
}

public val SIZE_LEN4: ListLength = ListLength.NonZeroU8(emptyError = InvalidMessage.IllegalEmptyList("ProtocolVersions"))

/**
 * RFC7250: `CertificateType clientCertificateTypes<1 .. 2 ^ 8 - 1>;`
 *
 * Ditto `CertificateType serverCertificateTypes<1 .. 2 ^ 8 - 1>;`
 */
public val SIZE_LEN5: ListLength = ListLength.NonZeroU8(emptyError = InvalidMessage.IllegalEmptyList("CertificateTypes"))

/**
 * RFC8879: `CertificateCompressionAlgorithm algorithms<2 .. 2 ^ 8 - 2>;`
 */
public val SIZE_LEN6: ListLength = ListLength.NonZeroU8(emptyError = InvalidMessage.IllegalEmptyList("CertificateCompressionAlgorithms"))

/**
 * A precursor to `ClientExtensions`, allowing customisation.
 *
 * This is smaller than `ClientExtensions`, as it only contains the extensions
 * we need to vary between different protocols (eg, TCP-TLS versus QUIC).
 */
public open class ClientExtensionsInput(
    /**
     * QUIC transport parameters
     */
    public var transportParameters: TransportParameters?,
    /**
     * ALPN protocols
     */
    public var protocols: List<ProtocolName>?,
) {
    public open fun clone(): ClientExtensionsInput = ClientExtensionsInput(transportParameters, protocols)

    public open fun intoOwned(): ClientExtensionsInput {
        val transportParameters = this.transportParameters
        val protocols = this.protocols
        return ClientExtensionsInput(transportParameters = transportParameters?.let({ x -> x.intoOwned() }), protocols = protocols)
    }

    public companion object {
        public fun fromAlpn(alpnProtocols: List<List<UByte>>): ClientExtensionsInput {
            val protocols =
                when (alpnProtocols.isEmpty()) {
                    true -> null
                    false -> alpnProtocols.map(ProtocolName::from).collect<Vec>()
                }
            return ClientExtensionsInput(transportParameters = null, protocols = protocols)
        }
    }
}

public sealed class TransportParameters {
    /**
     * QUIC transport parameters (RFC9001 prior to draft 33)
     */
    public data class QuicDraft(public var value: Payload) : TransportParameters()
    /**
     * QUIC transport parameters (RFC9001)
     */
    public data class Quic(public var value: Payload) : TransportParameters()

    public open fun intoOwned(): TransportParameters =
        when (this) {
            is QuicDraft -> {
                val (v) = this as QuicDraft
                TransportParameters.QuicDraft(v.intoOwned())
            }
            is Quic -> {
                val (v1) = this as Quic
                TransportParameters.Quic(v1.intoOwned())
            }
        }
}

/**
 * A representation of extensions present in a `ClientHello` message
 *
 * All extensions are optional (by definition) so are represented with `Option<T>`.
 *
 * Some extensions have an empty value and are represented with Option<()>.
 *
 * Unknown extensions are dropped during parsing.
 */
public open class ClientExtensions internal constructor(
    /**
     * Requested server name indication (RFC6066)
     */
    public var serverName: ServerNamePayload?,
    /**
     * Certificate status is requested (RFC6066)
     */
    public var certificateStatusRequest: CertificateStatusRequest?,
    /**
     * Supported groups (RFC4492/RFC8446)
     */
    public var namedGroups: List<NamedGroup>?,
    /**
     * Supported EC point formats (RFC4492)
     */
    public var ecPointFormats: SupportedEcPointFormats?,
    /**
     * Supported signature schemes (RFC5246/RFC8446)
     */
    public var signatureSchemes: List<SignatureScheme>?,
    /**
     * Offered ALPN protocols (RFC6066)
     */
    public var protocols: List<ProtocolName>?,
    /**
     * Available client certificate types (RFC7250)
     */
    public var clientCertificateTypes: List<CertificateType>?,
    /**
     * Acceptable server certificate types (RFC7250)
     */
    public var serverCertificateTypes: List<CertificateType>?,
    /**
     * Extended master secret is requested (RFC7627)
     */
    public var extendedMasterSecretRequest: Unit?,
    /**
     * Offered certificate compression methods (RFC8879)
     */
    public var certificateCompressionAlgorithms: List<CertificateCompressionAlgorithm>?,
    /**
     * Session ticket offer or request (RFC5077/RFC8446)
     */
    public var sessionTicket: ClientSessionTicket?,
    /**
     * Offered preshared keys (RFC8446)
     */
    public var presharedKeyOffer: PresharedKeyOffer?,
    /**
     * Early data is requested (RFC8446)
     */
    public var earlyDataRequest: Unit?,
    /**
     * Supported TLS versions (RFC8446)
     */
    public var supportedVersions: SupportedProtocolVersions?,
    cookieCtorArg: PayloadU16<NonEmpty>?,
    /**
     * Offered preshared key modes (RFC8446)
     */
    public var presharedKeyModes: PskKeyExchangeModes?,
    /**
     * Certificate authority names (RFC8446)
     */
    public var certificateAuthorityNames: List<DistinguishedName>?,
    /**
     * Offered key exchange shares (RFC8446)
     */
    public var keyShares: List<KeyShareEntry>?,
    /**
     * QUIC transport parameters (RFC9001)
     */
    public var transportParameters: Payload?,
    /**
     * Secure renegotiation (RFC5746)
     */
    public var renegotiationInfo: PayloadU8?,
    /**
     * QUIC transport parameters (RFC9001 prior to draft 33)
     */
    public var transportParametersDraft: Payload?,
    /**
     * Encrypted inner client hello (draft-ietf-tls-esni)
     */
    public var encryptedClientHello: EncryptedClientHello?,
    /**
     * Encrypted client hello outer extensions (draft-ietf-tls-esni)
     */
    public var encryptedClientHelloOuter: List<ExtensionType>?,
    /**
     * Order randomization seed.
     */
    public var orderSeed: UShort,
    /**
     * Extensions that must appear contiguously.
     */
    public var contiguousExtensions: List<ExtensionType>,
) : Codec<ClientExtensions> {
    /**
     * Stateless HelloRetryRequest cookie (RFC8446)
     */
    public var cookie: PayloadU16<NonEmpty>? = cookieCtorArg
        internal set

    public open fun clone(): ClientExtensions = ClientExtensions(serverName, certificateStatusRequest, namedGroups, ecPointFormats, signatureSchemes, protocols, clientCertificateTypes, serverCertificateTypes, extendedMasterSecretRequest, certificateCompressionAlgorithms, sessionTicket, presharedKeyOffer, earlyDataRequest, supportedVersions, cookie, presharedKeyModes, certificateAuthorityNames, keyShares, transportParameters, renegotiationInfo, transportParametersDraft, encryptedClientHello, encryptedClientHelloOuter, orderSeed, contiguousExtensions)

    /**
     * Reads one extension typ, length and body from `r`.
     *
     * Unhandled extensions (according to `readExtensionBody()` are inserted into `unknownExtensions`)
     */
    public open fun readOne(r: Reader, unknown: (ExtensionType) -> Result<Unit, InvalidMessage>): Result<ExtensionType, InvalidMessage> {
        val typ = when (val tryResult = ExtensionType.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>(tryResult.errValue()) }
        val len = Int.from(when (val tryResult = UShort.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>(tryResult.errValue()) })
        val extBody = when (val tryResult = r.sub(len)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>((tryResult.errValue() as InvalidMessage)); else -> error("Unexpected Result variant: $tryResult") }
        when (when (val tryResult = this.readExtensionBody(typ, extBody)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>(tryResult.errValue()) }) {
            true -> when (val tryResult = extBody.expectEmpty("ClientExtensions")) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>(tryResult.errValue()) }
            false -> when (val tryResult = unknown(typ)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>(tryResult.errValue()) }
        }
        return Result.Ok<ExtensionType, InvalidMessage>(typ)
    }

    /**
     * Reads one extension body for an extension named by `typ`.
     *
     * Returns `true` if handled, `false` otherwise.
     *
     * `r` is fully consumed if `typ` is unhandled.
     */
    public open fun readExtensionBody(typ: ExtensionType, r: Reader): Result<Boolean, InvalidMessage> {
        when (typ) {
            ExtensionType.ServerName -> when (val tryResult = ClientExtensions.readOnce(r, ExtensionType.ServerName, this.serverName)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.StatusRequest -> when (val tryResult = ClientExtensions.readOnce(r, ExtensionType.StatusRequest, this.certificateStatusRequest)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.EllipticCurves -> when (val tryResult = ClientExtensions.readOnce(r, ExtensionType.EllipticCurves, this.namedGroups)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.ECPointFormats -> when (val tryResult = ClientExtensions.readOnce(r, ExtensionType.ECPointFormats, this.ecPointFormats)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.SignatureAlgorithms -> when (val tryResult = ClientExtensions.readOnce(r, ExtensionType.SignatureAlgorithms, this.signatureSchemes)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.ALProtocolNegotiation -> when (val tryResult = ClientExtensions.readOnce(r, ExtensionType.ALProtocolNegotiation, this.protocols)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.ClientCertificateType -> when (val tryResult = ClientExtensions.readOnce(r, ExtensionType.ClientCertificateType, this.clientCertificateTypes)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.ServerCertificateType -> when (val tryResult = ClientExtensions.readOnce(r, ExtensionType.ServerCertificateType, this.serverCertificateTypes)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.ExtendedMasterSecret -> when (val tryResult = ClientExtensions.readOnce(r, ExtensionType.ExtendedMasterSecret, this.extendedMasterSecretRequest)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.CompressCertificate -> when (val tryResult = ClientExtensions.readOnce(r, ExtensionType.CompressCertificate, this.certificateCompressionAlgorithms)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.SessionTicket -> when (val tryResult = ClientExtensions.readOnce(r, ExtensionType.SessionTicket, this.sessionTicket)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.PreSharedKey -> when (val tryResult = ClientExtensions.readOnce(r, ExtensionType.PreSharedKey, this.presharedKeyOffer)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.EarlyData -> when (val tryResult = ClientExtensions.readOnce(r, ExtensionType.EarlyData, this.earlyDataRequest)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.SupportedVersions -> when (val tryResult = ClientExtensions.readOnce(r, ExtensionType.SupportedVersions, this.supportedVersions)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.Cookie -> when (val tryResult = ClientExtensions.readOnce(r, ExtensionType.Cookie, this.cookie)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.PSKKeyExchangeModes -> when (val tryResult = ClientExtensions.readOnce(r, ExtensionType.PSKKeyExchangeModes, this.presharedKeyModes)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.CertificateAuthorities -> when (val tryResult = ClientExtensions.readOnce(r, ExtensionType.CertificateAuthorities, this.certificateAuthorityNames)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.KeyShare -> when (val tryResult = ClientExtensions.readOnce(r, ExtensionType.KeyShare, this.keyShares)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.TransportParameters -> when (val tryResult = ClientExtensions.readOnce(r, ExtensionType.TransportParameters, this.transportParameters)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.RenegotiationInfo -> when (val tryResult = ClientExtensions.readOnce(r, ExtensionType.RenegotiationInfo, this.renegotiationInfo)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.TransportParametersDraft -> when (val tryResult = ClientExtensions.readOnce(r, ExtensionType.TransportParametersDraft, this.transportParametersDraft)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.EncryptedClientHello -> when (val tryResult = ClientExtensions.readOnce(r, ExtensionType.EncryptedClientHello, this.encryptedClientHello)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.EncryptedClientHelloOuterExtensions -> when (val tryResult = ClientExtensions.readOnce(r, ExtensionType.EncryptedClientHelloOuterExtensions, this.encryptedClientHelloOuter)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            else -> {
                r.rest()
                return Result.Ok<Boolean, InvalidMessage>(false)
            }
        }
        return Result.Ok<Boolean, InvalidMessage>(true)
    }

    /**
     * Encode one extension body for `typ` into `output`.
     *
     * Adds nothing to `output` if `typ` is absent from this
     * struct, either because it is `None` or unhandled by
     * this struct.
     */
    public open fun encodeOne(typ: ExtensionType, output: MutableList<UByte>) {
        when (typ) {
            ExtensionType.ServerName -> when (val matchVal = this.serverName) {
                null -> {}
                else -> {
                    val item = matchVal
                    typ.encode(output)
                    item.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.StatusRequest -> when (val matchVal1 = this.certificateStatusRequest) {
                null -> {}
                else -> {
                    val item1 = matchVal1
                    typ.encode(output)
                    item1.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.EllipticCurves -> when (val matchVal2 = this.namedGroups) {
                null -> {}
                else -> {
                    val item2 = matchVal2
                    typ.encode(output)
                    item2.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.ECPointFormats -> when (val matchVal3 = this.ecPointFormats) {
                null -> {}
                else -> {
                    val item3 = matchVal3
                    typ.encode(output)
                    item3.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.SignatureAlgorithms -> when (val matchVal4 = this.signatureSchemes) {
                null -> {}
                else -> {
                    val item4 = matchVal4
                    typ.encode(output)
                    item4.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.ALProtocolNegotiation -> when (val matchVal5 = this.protocols) {
                null -> {}
                else -> {
                    val item5 = matchVal5
                    typ.encode(output)
                    item5.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.ClientCertificateType -> when (val matchVal6 = this.clientCertificateTypes) {
                null -> {}
                else -> {
                    val item6 = matchVal6
                    typ.encode(output)
                    item6.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.ServerCertificateType -> when (val matchVal7 = this.serverCertificateTypes) {
                null -> {}
                else -> {
                    val item7 = matchVal7
                    typ.encode(output)
                    item7.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.ExtendedMasterSecret -> when (val matchVal8 = this.extendedMasterSecretRequest) {
                null -> {}
                else -> {
                    val item8 = matchVal8
                    typ.encode(output)
                    item8.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.CompressCertificate -> when (val matchVal9 = this.certificateCompressionAlgorithms) {
                null -> {}
                else -> {
                    val item9 = matchVal9
                    typ.encode(output)
                    item9.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.SessionTicket -> when (val matchVal10 = this.sessionTicket) {
                null -> {}
                else -> {
                    val item10 = matchVal10
                    typ.encode(output)
                    item10.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.PreSharedKey -> when (val matchVal11 = this.presharedKeyOffer) {
                null -> {}
                else -> {
                    val item11 = matchVal11
                    typ.encode(output)
                    item11.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.EarlyData -> when (val matchVal12 = this.earlyDataRequest) {
                null -> {}
                else -> {
                    val item12 = matchVal12
                    typ.encode(output)
                    item12.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.SupportedVersions -> when (val matchVal13 = this.supportedVersions) {
                null -> {}
                else -> {
                    val item13 = matchVal13
                    typ.encode(output)
                    item13.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.Cookie -> when (val matchVal14 = this.cookie) {
                null -> {}
                else -> {
                    val item14 = matchVal14
                    typ.encode(output)
                    item14.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.PSKKeyExchangeModes -> when (val matchVal15 = this.presharedKeyModes) {
                null -> {}
                else -> {
                    val item15 = matchVal15
                    typ.encode(output)
                    item15.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.CertificateAuthorities -> when (val matchVal16 = this.certificateAuthorityNames) {
                null -> {}
                else -> {
                    val item16 = matchVal16
                    typ.encode(output)
                    item16.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.KeyShare -> when (val matchVal17 = this.keyShares) {
                null -> {}
                else -> {
                    val item17 = matchVal17
                    typ.encode(output)
                    item17.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.TransportParameters -> when (val matchVal18 = this.transportParameters) {
                null -> {}
                else -> {
                    val item18 = matchVal18
                    typ.encode(output)
                    item18.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.RenegotiationInfo -> when (val matchVal19 = this.renegotiationInfo) {
                null -> {}
                else -> {
                    val item19 = matchVal19
                    typ.encode(output)
                    item19.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.TransportParametersDraft -> when (val matchVal20 = this.transportParametersDraft) {
                null -> {}
                else -> {
                    val item20 = matchVal20
                    typ.encode(output)
                    item20.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.EncryptedClientHello -> when (val matchVal21 = this.encryptedClientHello) {
                null -> {}
                else -> {
                    val item21 = matchVal21
                    typ.encode(output)
                    item21.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.EncryptedClientHelloOuterExtensions -> when (val matchVal22 = this.encryptedClientHelloOuter) {
                null -> {}
                else -> {
                    val item22 = matchVal22
                    typ.encode(output)
                    item22.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            else -> {}
        }
    }

    /**
     * Return a list of extensions whose items are `Some`
     */
    public open fun collectUsed(): List<ExtensionType> {
        val r = ArrayList<ExtensionType>(ClientExtensions.ALL_EXTENSIONS.len())
        when (val matchVal = this.serverName) {
            null -> {}
            else -> {
                r.add(ExtensionType.ServerName)
            }
        }
        when (val matchVal1 = this.certificateStatusRequest) {
            null -> {}
            else -> {
                r.add(ExtensionType.StatusRequest)
            }
        }
        when (val matchVal2 = this.namedGroups) {
            null -> {}
            else -> {
                r.add(ExtensionType.EllipticCurves)
            }
        }
        when (val matchVal3 = this.ecPointFormats) {
            null -> {}
            else -> {
                r.add(ExtensionType.ECPointFormats)
            }
        }
        when (val matchVal4 = this.signatureSchemes) {
            null -> {}
            else -> {
                r.add(ExtensionType.SignatureAlgorithms)
            }
        }
        when (val matchVal5 = this.protocols) {
            null -> {}
            else -> {
                r.add(ExtensionType.ALProtocolNegotiation)
            }
        }
        when (val matchVal6 = this.clientCertificateTypes) {
            null -> {}
            else -> {
                r.add(ExtensionType.ClientCertificateType)
            }
        }
        when (val matchVal7 = this.serverCertificateTypes) {
            null -> {}
            else -> {
                r.add(ExtensionType.ServerCertificateType)
            }
        }
        when (val matchVal8 = this.extendedMasterSecretRequest) {
            null -> {}
            else -> {
                r.add(ExtensionType.ExtendedMasterSecret)
            }
        }
        when (val matchVal9 = this.certificateCompressionAlgorithms) {
            null -> {}
            else -> {
                r.add(ExtensionType.CompressCertificate)
            }
        }
        when (val matchVal10 = this.sessionTicket) {
            null -> {}
            else -> {
                r.add(ExtensionType.SessionTicket)
            }
        }
        when (val matchVal11 = this.presharedKeyOffer) {
            null -> {}
            else -> {
                r.add(ExtensionType.PreSharedKey)
            }
        }
        when (val matchVal12 = this.earlyDataRequest) {
            null -> {}
            else -> {
                r.add(ExtensionType.EarlyData)
            }
        }
        when (val matchVal13 = this.supportedVersions) {
            null -> {}
            else -> {
                r.add(ExtensionType.SupportedVersions)
            }
        }
        when (val matchVal14 = this.cookie) {
            null -> {}
            else -> {
                r.add(ExtensionType.Cookie)
            }
        }
        when (val matchVal15 = this.presharedKeyModes) {
            null -> {}
            else -> {
                r.add(ExtensionType.PSKKeyExchangeModes)
            }
        }
        when (val matchVal16 = this.certificateAuthorityNames) {
            null -> {}
            else -> {
                r.add(ExtensionType.CertificateAuthorities)
            }
        }
        when (val matchVal17 = this.keyShares) {
            null -> {}
            else -> {
                r.add(ExtensionType.KeyShare)
            }
        }
        when (val matchVal18 = this.transportParameters) {
            null -> {}
            else -> {
                r.add(ExtensionType.TransportParameters)
            }
        }
        when (val matchVal19 = this.renegotiationInfo) {
            null -> {}
            else -> {
                r.add(ExtensionType.RenegotiationInfo)
            }
        }
        when (val matchVal20 = this.transportParametersDraft) {
            null -> {}
            else -> {
                r.add(ExtensionType.TransportParametersDraft)
            }
        }
        when (val matchVal21 = this.encryptedClientHello) {
            null -> {}
            else -> {
                r.add(ExtensionType.EncryptedClientHello)
            }
        }
        when (val matchVal22 = this.encryptedClientHelloOuter) {
            null -> {}
            else -> {
                r.add(ExtensionType.EncryptedClientHelloOuterExtensions)
            }
        }
        return r
    }

    /**
     * Clone the value of the extension identified by `typ` from `source` to `self`.
     *
     * Does nothing if `typ` is not an extension handled by this object.
     */
    public open fun cloneOne(source: ClientExtensions, typ: ExtensionType) {
        when (typ) {
            ExtensionType.ServerName -> this.serverName = source.serverName
            ExtensionType.StatusRequest -> this.certificateStatusRequest = source.certificateStatusRequest
            ExtensionType.EllipticCurves -> this.namedGroups = source.namedGroups
            ExtensionType.ECPointFormats -> this.ecPointFormats = source.ecPointFormats
            ExtensionType.SignatureAlgorithms -> this.signatureSchemes = source.signatureSchemes
            ExtensionType.ALProtocolNegotiation -> this.protocols = source.protocols
            ExtensionType.ClientCertificateType -> this.clientCertificateTypes = source.clientCertificateTypes
            ExtensionType.ServerCertificateType -> this.serverCertificateTypes = source.serverCertificateTypes
            ExtensionType.ExtendedMasterSecret -> this.extendedMasterSecretRequest = source.extendedMasterSecretRequest
            ExtensionType.CompressCertificate -> this.certificateCompressionAlgorithms = source.certificateCompressionAlgorithms
            ExtensionType.SessionTicket -> this.sessionTicket = source.sessionTicket
            ExtensionType.PreSharedKey -> this.presharedKeyOffer = source.presharedKeyOffer
            ExtensionType.EarlyData -> this.earlyDataRequest = source.earlyDataRequest
            ExtensionType.SupportedVersions -> this.supportedVersions = source.supportedVersions
            ExtensionType.Cookie -> this.cookie = source.cookie
            ExtensionType.PSKKeyExchangeModes -> this.presharedKeyModes = source.presharedKeyModes
            ExtensionType.CertificateAuthorities -> this.certificateAuthorityNames = source.certificateAuthorityNames
            ExtensionType.KeyShare -> this.keyShares = source.keyShares
            ExtensionType.TransportParameters -> this.transportParameters = source.transportParameters
            ExtensionType.RenegotiationInfo -> this.renegotiationInfo = source.renegotiationInfo
            ExtensionType.TransportParametersDraft -> this.transportParametersDraft = source.transportParametersDraft
            ExtensionType.EncryptedClientHello -> this.encryptedClientHello = source.encryptedClientHello
            ExtensionType.EncryptedClientHelloOuterExtensions -> this.encryptedClientHelloOuter = source.encryptedClientHelloOuter
            else -> {}
        }
    }

    /**
     * Remove the extension identified by `typ` from `self`.
     */
    public open fun clear(typ: ExtensionType) {
        when (typ) {
            ExtensionType.ServerName -> this.serverName = null
            ExtensionType.StatusRequest -> this.certificateStatusRequest = null
            ExtensionType.EllipticCurves -> this.namedGroups = null
            ExtensionType.ECPointFormats -> this.ecPointFormats = null
            ExtensionType.SignatureAlgorithms -> this.signatureSchemes = null
            ExtensionType.ALProtocolNegotiation -> this.protocols = null
            ExtensionType.ClientCertificateType -> this.clientCertificateTypes = null
            ExtensionType.ServerCertificateType -> this.serverCertificateTypes = null
            ExtensionType.ExtendedMasterSecret -> this.extendedMasterSecretRequest = null
            ExtensionType.CompressCertificate -> this.certificateCompressionAlgorithms = null
            ExtensionType.SessionTicket -> this.sessionTicket = null
            ExtensionType.PreSharedKey -> this.presharedKeyOffer = null
            ExtensionType.EarlyData -> this.earlyDataRequest = null
            ExtensionType.SupportedVersions -> this.supportedVersions = null
            ExtensionType.Cookie -> this.cookie = null
            ExtensionType.PSKKeyExchangeModes -> this.presharedKeyModes = null
            ExtensionType.CertificateAuthorities -> this.certificateAuthorityNames = null
            ExtensionType.KeyShare -> this.keyShares = null
            ExtensionType.TransportParameters -> this.transportParameters = null
            ExtensionType.RenegotiationInfo -> this.renegotiationInfo = null
            ExtensionType.TransportParametersDraft -> this.transportParametersDraft = null
            ExtensionType.EncryptedClientHello -> this.encryptedClientHello = null
            ExtensionType.EncryptedClientHelloOuterExtensions -> this.encryptedClientHelloOuter = null
            else -> {}
        }
    }

    /**
     * Return true if all present extensions are named in `allowed`
     */
    public open fun onlyContains(allowed: List<ExtensionType>): Boolean {
        when (val matchVal = this.serverName) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.ServerName)) {
                    return false
                }
            }
        }
        when (val matchVal1 = this.certificateStatusRequest) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.StatusRequest)) {
                    return false
                }
            }
        }
        when (val matchVal2 = this.namedGroups) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.EllipticCurves)) {
                    return false
                }
            }
        }
        when (val matchVal3 = this.ecPointFormats) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.ECPointFormats)) {
                    return false
                }
            }
        }
        when (val matchVal4 = this.signatureSchemes) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.SignatureAlgorithms)) {
                    return false
                }
            }
        }
        when (val matchVal5 = this.protocols) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.ALProtocolNegotiation)) {
                    return false
                }
            }
        }
        when (val matchVal6 = this.clientCertificateTypes) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.ClientCertificateType)) {
                    return false
                }
            }
        }
        when (val matchVal7 = this.serverCertificateTypes) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.ServerCertificateType)) {
                    return false
                }
            }
        }
        when (val matchVal8 = this.extendedMasterSecretRequest) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.ExtendedMasterSecret)) {
                    return false
                }
            }
        }
        when (val matchVal9 = this.certificateCompressionAlgorithms) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.CompressCertificate)) {
                    return false
                }
            }
        }
        when (val matchVal10 = this.sessionTicket) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.SessionTicket)) {
                    return false
                }
            }
        }
        when (val matchVal11 = this.presharedKeyOffer) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.PreSharedKey)) {
                    return false
                }
            }
        }
        when (val matchVal12 = this.earlyDataRequest) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.EarlyData)) {
                    return false
                }
            }
        }
        when (val matchVal13 = this.supportedVersions) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.SupportedVersions)) {
                    return false
                }
            }
        }
        when (val matchVal14 = this.cookie) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.Cookie)) {
                    return false
                }
            }
        }
        when (val matchVal15 = this.presharedKeyModes) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.PSKKeyExchangeModes)) {
                    return false
                }
            }
        }
        when (val matchVal16 = this.certificateAuthorityNames) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.CertificateAuthorities)) {
                    return false
                }
            }
        }
        when (val matchVal17 = this.keyShares) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.KeyShare)) {
                    return false
                }
            }
        }
        when (val matchVal18 = this.transportParameters) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.TransportParameters)) {
                    return false
                }
            }
        }
        when (val matchVal19 = this.renegotiationInfo) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.RenegotiationInfo)) {
                    return false
                }
            }
        }
        when (val matchVal20 = this.transportParametersDraft) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.TransportParametersDraft)) {
                    return false
                }
            }
        }
        when (val matchVal21 = this.encryptedClientHello) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.EncryptedClientHello)) {
                    return false
                }
            }
        }
        when (val matchVal22 = this.encryptedClientHelloOuter) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.EncryptedClientHelloOuterExtensions)) {
                    return false
                }
            }
        }
        return true
    }

    /**
     * Return true if any extension named in `exts` is present.
     */
    public open fun containsAny(exts: List<ExtensionType>): Boolean {
        for (e in exts) {
            if (this.contains(e)) {
                return true
            }
        }
        return false
    }

    public open fun contains(e: ExtensionType): Boolean =
        when (e) {
            ExtensionType.ServerName -> this.serverName != null
            ExtensionType.StatusRequest -> this.certificateStatusRequest != null
            ExtensionType.EllipticCurves -> this.namedGroups != null
            ExtensionType.ECPointFormats -> this.ecPointFormats != null
            ExtensionType.SignatureAlgorithms -> this.signatureSchemes != null
            ExtensionType.ALProtocolNegotiation -> this.protocols != null
            ExtensionType.ClientCertificateType -> this.clientCertificateTypes != null
            ExtensionType.ServerCertificateType -> this.serverCertificateTypes != null
            ExtensionType.ExtendedMasterSecret -> this.extendedMasterSecretRequest != null
            ExtensionType.CompressCertificate -> this.certificateCompressionAlgorithms != null
            ExtensionType.SessionTicket -> this.sessionTicket != null
            ExtensionType.PreSharedKey -> this.presharedKeyOffer != null
            ExtensionType.EarlyData -> this.earlyDataRequest != null
            ExtensionType.SupportedVersions -> this.supportedVersions != null
            ExtensionType.Cookie -> this.cookie != null
            ExtensionType.PSKKeyExchangeModes -> this.presharedKeyModes != null
            ExtensionType.CertificateAuthorities -> this.certificateAuthorityNames != null
            ExtensionType.KeyShare -> this.keyShares != null
            ExtensionType.TransportParameters -> this.transportParameters != null
            ExtensionType.RenegotiationInfo -> this.renegotiationInfo != null
            ExtensionType.TransportParametersDraft -> this.transportParametersDraft != null
            ExtensionType.EncryptedClientHello -> this.encryptedClientHello != null
            ExtensionType.EncryptedClientHelloOuterExtensions -> this.encryptedClientHelloOuter != null
            else -> false
        }

    public open fun fmt(f: StringBuilder) {
        val ds = DebugStruct(f, "ClientExtensions")
        when (val matchVal = this.serverName) {
            null -> {}
            else -> {
                val ext = matchVal
                ds.field("server_name", ext)
            }
        }
        when (val matchVal1 = this.certificateStatusRequest) {
            null -> {}
            else -> {
                val ext1 = matchVal1
                ds.field("certificate_status_request", ext1)
            }
        }
        when (val matchVal2 = this.namedGroups) {
            null -> {}
            else -> {
                val ext2 = matchVal2
                ds.field("named_groups", ext2)
            }
        }
        when (val matchVal3 = this.ecPointFormats) {
            null -> {}
            else -> {
                val ext3 = matchVal3
                ds.field("ec_point_formats", ext3)
            }
        }
        when (val matchVal4 = this.signatureSchemes) {
            null -> {}
            else -> {
                val ext4 = matchVal4
                ds.field("signature_schemes", ext4)
            }
        }
        when (val matchVal5 = this.protocols) {
            null -> {}
            else -> {
                val ext5 = matchVal5
                ds.field("protocols", ext5)
            }
        }
        when (val matchVal6 = this.clientCertificateTypes) {
            null -> {}
            else -> {
                val ext6 = matchVal6
                ds.field("client_certificate_types", ext6)
            }
        }
        when (val matchVal7 = this.serverCertificateTypes) {
            null -> {}
            else -> {
                val ext7 = matchVal7
                ds.field("server_certificate_types", ext7)
            }
        }
        when (val matchVal8 = this.extendedMasterSecretRequest) {
            null -> {}
            else -> {
                val ext8 = matchVal8
                ds.field("extended_master_secret_request", ext8)
            }
        }
        when (val matchVal9 = this.certificateCompressionAlgorithms) {
            null -> {}
            else -> {
                val ext9 = matchVal9
                ds.field("certificate_compression_algorithms", ext9)
            }
        }
        when (val matchVal10 = this.sessionTicket) {
            null -> {}
            else -> {
                val ext10 = matchVal10
                ds.field("session_ticket", ext10)
            }
        }
        when (val matchVal11 = this.presharedKeyOffer) {
            null -> {}
            else -> {
                val ext11 = matchVal11
                ds.field("preshared_key_offer", ext11)
            }
        }
        when (val matchVal12 = this.earlyDataRequest) {
            null -> {}
            else -> {
                val ext12 = matchVal12
                ds.field("early_data_request", ext12)
            }
        }
        when (val matchVal13 = this.supportedVersions) {
            null -> {}
            else -> {
                val ext13 = matchVal13
                ds.field("supported_versions", ext13)
            }
        }
        when (val matchVal14 = this.cookie) {
            null -> {}
            else -> {
                val ext14 = matchVal14
                ds.field("cookie", ext14)
            }
        }
        when (val matchVal15 = this.presharedKeyModes) {
            null -> {}
            else -> {
                val ext15 = matchVal15
                ds.field("preshared_key_modes", ext15)
            }
        }
        when (val matchVal16 = this.certificateAuthorityNames) {
            null -> {}
            else -> {
                val ext16 = matchVal16
                ds.field("certificate_authority_names", ext16)
            }
        }
        when (val matchVal17 = this.keyShares) {
            null -> {}
            else -> {
                val ext17 = matchVal17
                ds.field("key_shares", ext17)
            }
        }
        when (val matchVal18 = this.transportParameters) {
            null -> {}
            else -> {
                val ext18 = matchVal18
                ds.field("transport_parameters", ext18)
            }
        }
        when (val matchVal19 = this.renegotiationInfo) {
            null -> {}
            else -> {
                val ext19 = matchVal19
                ds.field("renegotiation_info", ext19)
            }
        }
        when (val matchVal20 = this.transportParametersDraft) {
            null -> {}
            else -> {
                val ext20 = matchVal20
                ds.field("transport_parameters_draft", ext20)
            }
        }
        when (val matchVal21 = this.encryptedClientHello) {
            null -> {}
            else -> {
                val ext21 = matchVal21
                ds.field("encrypted_client_hello", ext21)
            }
        }
        when (val matchVal22 = this.encryptedClientHelloOuter) {
            null -> {}
            else -> {
                val ext22 = matchVal22
                ds.field("encrypted_client_hello_outer", ext22)
            }
        }
        ds.field("order_seed", this.orderSeed)
        ds.field("contiguous_extensions", this.contiguousExtensions)
        ds.finishNonExhaustive()
    }

    public open fun intoOwned(): ClientExtensions {
        val serverName = this.serverName
        val certificateStatusRequest = this.certificateStatusRequest
        val namedGroups = this.namedGroups
        val ecPointFormats = this.ecPointFormats
        val signatureSchemes = this.signatureSchemes
        val protocols = this.protocols
        val clientCertificateTypes = this.clientCertificateTypes
        val serverCertificateTypes = this.serverCertificateTypes
        val extendedMasterSecretRequest = this.extendedMasterSecretRequest
        val certificateCompressionAlgorithms = this.certificateCompressionAlgorithms
        val sessionTicket = this.sessionTicket
        val presharedKeyOffer = this.presharedKeyOffer
        val earlyDataRequest = this.earlyDataRequest
        val supportedVersions = this.supportedVersions
        val cookie = this.cookie
        val presharedKeyModes = this.presharedKeyModes
        val certificateAuthorityNames = this.certificateAuthorityNames
        val keyShares = this.keyShares
        val transportParameters = this.transportParameters
        val renegotiationInfo = this.renegotiationInfo
        val transportParametersDraft = this.transportParametersDraft
        val encryptedClientHello = this.encryptedClientHello
        val encryptedClientHelloOuter = this.encryptedClientHelloOuter
        val orderSeed = this.orderSeed
        val contiguousExtensions = this.contiguousExtensions
        return ClientExtensions(serverName = serverName?.let({ x -> x.intoOwned() }), certificateStatusRequest = certificateStatusRequest, namedGroups = namedGroups, ecPointFormats = ecPointFormats, signatureSchemes = signatureSchemes, protocols = protocols, clientCertificateTypes = clientCertificateTypes, serverCertificateTypes = serverCertificateTypes, extendedMasterSecretRequest = extendedMasterSecretRequest, certificateCompressionAlgorithms = certificateCompressionAlgorithms, sessionTicket = sessionTicket, presharedKeyOffer = presharedKeyOffer, earlyDataRequest = earlyDataRequest, supportedVersions = supportedVersions, cookie = cookie, presharedKeyModes = presharedKeyModes, certificateAuthorityNames = certificateAuthorityNames, keyShares = keyShares, transportParameters = transportParameters?.let({ x -> x.intoOwned() }), renegotiationInfo = renegotiationInfo, transportParametersDraft = transportParametersDraft?.let({ x -> x.intoOwned() }), encryptedClientHello = encryptedClientHello, encryptedClientHelloOuter = encryptedClientHelloOuter, orderSeed = orderSeed, contiguousExtensions = contiguousExtensions)
    }

    public open fun usedExtensionsInEncodingOrder(): List<ExtensionType> {
        val exts = this.orderInsensitiveExtensionsInRandomOrder()
        exts.extend(this.contiguousExtensions)
        if (this.encryptedClientHelloOuter != null) {
            exts.push(ExtensionType.EncryptedClientHelloOuterExtensions)
        }
        if (this.encryptedClientHello != null) {
            exts.push(ExtensionType.EncryptedClientHello)
        }
        if (this.presharedKeyOffer != null) {
            exts.push(ExtensionType.PreSharedKey)
        }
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
    public open fun orderInsensitiveExtensionsInRandomOrder(): List<ExtensionType> {
        val order = this.collectUsed()
        // Remove extensions which have specific order requirements.
        order.retain({ ext ->
            !(when (ext) {
                ExtensionType.PreSharedKey, ExtensionType.EncryptedClientHello, ExtensionType.EncryptedClientHelloOuterExtensions -> true
                else -> false
            } || this.contiguousExtensions.contains(ext))
        })
        order.sortByCachedKey({ newExt ->
            val seed = ((this.orderSeed.toUInt()) shl 16) or (UShort.from(newExt).toUInt())
            lowQualityIntegerHash(seed)
        })
        return order
    }

    public override fun encode(bytes: MutableList<UByte>) {
        val order = this.usedExtensionsInEncodingOrder()
        if (order.isEmpty()) {
            return
        }
        val body = LengthPrefixedBuffer.new(ListLength.U16, bytes)
        for (item in order) {
            this.encodeOne(item, body.buf)
        }
    }

    public companion object {
        public operator fun invoke(
            serverName: ServerNamePayload?,
            certificateStatusRequest: CertificateStatusRequest?,
            namedGroups: List<NamedGroup>?,
            ecPointFormats: SupportedEcPointFormats?,
            signatureSchemes: List<SignatureScheme>?,
            protocols: List<ProtocolName>?,
            clientCertificateTypes: List<CertificateType>?,
            serverCertificateTypes: List<CertificateType>?,
            extendedMasterSecretRequest: Unit?,
            certificateCompressionAlgorithms: List<CertificateCompressionAlgorithm>?,
            sessionTicket: ClientSessionTicket?,
            presharedKeyOffer: PresharedKeyOffer?,
            earlyDataRequest: Unit?,
            supportedVersions: SupportedProtocolVersions?,
            cookie: PayloadU16<NonEmpty>?,
            presharedKeyModes: PskKeyExchangeModes?,
            certificateAuthorityNames: List<DistinguishedName>?,
            keyShares: List<KeyShareEntry>?,
            transportParameters: Payload?,
            renegotiationInfo: PayloadU8?,
            transportParametersDraft: Payload?,
            encryptedClientHello: EncryptedClientHello?,
            encryptedClientHelloOuter: List<ExtensionType>?,
            orderSeed: UShort,
            contiguousExtensions: List<ExtensionType>,
        ): ClientExtensions = ClientExtensions(
            serverName = serverName,
            certificateStatusRequest = certificateStatusRequest,
            namedGroups = namedGroups,
            ecPointFormats = ecPointFormats,
            signatureSchemes = signatureSchemes,
            protocols = protocols,
            clientCertificateTypes = clientCertificateTypes,
            serverCertificateTypes = serverCertificateTypes,
            extendedMasterSecretRequest = extendedMasterSecretRequest,
            certificateCompressionAlgorithms = certificateCompressionAlgorithms,
            sessionTicket = sessionTicket,
            presharedKeyOffer = presharedKeyOffer,
            earlyDataRequest = earlyDataRequest,
            supportedVersions = supportedVersions,
            cookieCtorArg = cookie,
            presharedKeyModes = presharedKeyModes,
            certificateAuthorityNames = certificateAuthorityNames,
            keyShares = keyShares,
            transportParameters = transportParameters,
            renegotiationInfo = renegotiationInfo,
            transportParametersDraft = transportParametersDraft,
            encryptedClientHello = encryptedClientHello,
            encryptedClientHelloOuter = encryptedClientHelloOuter,
            orderSeed = orderSeed,
            contiguousExtensions = contiguousExtensions,
        )

        /**
         * Decode `r` as `T` into `out`, only if `out` is `None`.
         */
        public fun <T> readOnce(r: Reader, id: ExtensionType, out: T?, readTFn: (Reader) -> Result<T, InvalidMessage>): Result<Unit, InvalidMessage> where T : Codec<T> {
            var out1 = out
            if (out1 != null) {
                return Result.Err<Unit, InvalidMessage>(InvalidMessage.DuplicateExtension(UShort.from(id)))
            }
            out1 = when (val tryResult = readTFn(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, InvalidMessage>(tryResult.errValue()) }
            return Result.Ok<Unit, InvalidMessage>(Unit)
        }

        /**
         * Every `ExtensionType` this structure may encode/decode.
         */
        public val ALL_EXTENSIONS: List<ExtensionType> = listOf(ExtensionType.ServerName, ExtensionType.StatusRequest, ExtensionType.EllipticCurves, ExtensionType.ECPointFormats, ExtensionType.SignatureAlgorithms, ExtensionType.ALProtocolNegotiation, ExtensionType.ClientCertificateType, ExtensionType.ServerCertificateType, ExtensionType.ExtendedMasterSecret, ExtensionType.CompressCertificate, ExtensionType.SessionTicket, ExtensionType.PreSharedKey, ExtensionType.EarlyData, ExtensionType.SupportedVersions, ExtensionType.Cookie, ExtensionType.PSKKeyExchangeModes, ExtensionType.CertificateAuthorities, ExtensionType.KeyShare, ExtensionType.TransportParameters, ExtensionType.RenegotiationInfo, ExtensionType.TransportParametersDraft, ExtensionType.EncryptedClientHello, ExtensionType.EncryptedClientHelloOuterExtensions)

        public fun read(r: Reader): Result<ClientExtensions, InvalidMessage> {
            val out = ClientExtensions.default()
            // extensions length can be absent if no extensions
            if (!r.anyLeft()) {
                return Result.Ok<ClientExtensions, InvalidMessage>(out)
            }
            val checker = DuplicateExtensionChecker.new()
            val len = Int.from(when (val tryResult = UShort.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ClientExtensions, InvalidMessage>(tryResult.errValue()) })
            val sub = when (val tryResult = r.sub(len)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ClientExtensions, InvalidMessage>((tryResult.errValue() as InvalidMessage)); else -> error("Unexpected Result variant: $tryResult") }
            while (sub.anyLeft()) {
                val typ = when (val tryResult = out.readOne(sub, { unknown -> checker.check(unknown) })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ClientExtensions, InvalidMessage>(tryResult.errValue()) }
                // PreSharedKey offer must come last
                if (typ == ExtensionType.PreSharedKey && sub.anyLeft()) {
                    return Result.Err<ClientExtensions, InvalidMessage>(InvalidMessage.PreSharedKeyIsNotFinalExtension)
                }
            }
            return Result.Ok<ClientExtensions, InvalidMessage>(out)
        }
    }
}

public fun trimHostnameTrailingDotForSni(dnsName: DnsName): DnsName {
    val dnsNameStr = dnsName.asRef()
    // RFC6066: "The hostname is represented as a byte string using
    // ASCII encoding without a trailing dot"
    return if (dnsNameStr.endsWith('.')) {
        val trimmed = dnsNameStr[0 until dnsNameStr.len() - 1]
        DnsName.tryFrom(trimmed).unwrap().toOwned()
    } else {
        dnsName.toOwned()
    }
}

public sealed class ClientSessionTicket : Codec<ClientSessionTicket> {
    public data object Request : ClientSessionTicket()
    public data class Offer(public var value: Payload) : ClientSessionTicket()

    public override fun encode(bytes: MutableList<UByte>) {
        when (this) {
            ClientSessionTicket.Request -> Unit
            is Offer -> {
                val (p) = this as Offer
                p.encode(bytes)
            }
        }
    }

    public companion object {
        public fun read(r: Reader): Result<ClientSessionTicket, InvalidMessage> =
            Result.Ok<ClientSessionTicket, InvalidMessage>(when (r.left()) {
                0 -> ClientSessionTicket.Request
                else -> ClientSessionTicket.Offer(Payload.read(r).intoOwned())
            })
    }
}

public open class ServerExtensionsInput(
    /**
     * QUIC transport parameters
     */
    public var transportParameters: TransportParameters?,
) {
    public companion object
}

public open class ServerExtensions(
    /**
     * Supported EC point formats (RFC4492)
     */
    public var ecPointFormats: SupportedEcPointFormats?,
    /**
     * Server name indication acknowledgement (RFC6066)
     */
    public var serverNameAck: Unit?,
    /**
     * Session ticket acknowledgement (RFC5077)
     */
    public var sessionTicketAck: Unit?,
    public var renegotiationInfo: PayloadU8?,
    /**
     * Selected ALPN protocol (RFC7301)
     */
    public var selectedProtocol: SingleProtocolName?,
    /**
     * Key exchange server share (RFC8446)
     */
    public var keyShare: KeyShareEntry?,
    /**
     * Selected preshared key index (RFC8446)
     */
    public var presharedKey: UShort?,
    /**
     * Required client certificate type (RFC7250)
     */
    public var clientCertificateType: CertificateType?,
    /**
     * Selected server certificate type (RFC7250)
     */
    public var serverCertificateType: CertificateType?,
    /**
     * Extended master secret is in use (RFC7627)
     */
    public var extendedMasterSecretAck: Unit?,
    /**
     * Certificate status acknowledgement (RFC6066)
     */
    public var certificateStatusRequestAck: Unit?,
    /**
     * Selected TLS version (RFC8446)
     */
    public var selectedVersion: ProtocolVersion?,
    /**
     * QUIC transport parameters (RFC9001)
     */
    public var transportParameters: Payload?,
    /**
     * QUIC transport parameters (RFC9001 prior to draft 33)
     */
    public var transportParametersDraft: Payload?,
    /**
     * Early data is accepted (RFC8446)
     */
    public var earlyDataAck: Unit?,
    /**
     * Encrypted inner client hello response (draft-ietf-tls-esni)
     */
    public var encryptedClientHelloAck: ServerEncryptedClientHello?,
    public var unknownExtensions: MutableSet<UShort>,
) : Codec<ServerExtensions> {
    public open fun clone(): ServerExtensions = ServerExtensions(ecPointFormats, serverNameAck, sessionTicketAck, renegotiationInfo, selectedProtocol, keyShare, presharedKey, clientCertificateType, serverCertificateType, extendedMasterSecretAck, certificateStatusRequestAck, selectedVersion, transportParameters, transportParametersDraft, earlyDataAck, encryptedClientHelloAck, unknownExtensions)

    /**
     * Reads one extension typ, length and body from `r`.
     *
     * Unhandled extensions (according to `readExtensionBody()` are inserted into `unknownExtensions`)
     */
    public open fun readOne(r: Reader, unknown: (ExtensionType) -> Result<Unit, InvalidMessage>): Result<ExtensionType, InvalidMessage> {
        val typ = when (val tryResult = ExtensionType.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>(tryResult.errValue()) }
        val len = Int.from(when (val tryResult = UShort.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>(tryResult.errValue()) })
        val extBody = when (val tryResult = r.sub(len)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>((tryResult.errValue() as InvalidMessage)); else -> error("Unexpected Result variant: $tryResult") }
        when (when (val tryResult = this.readExtensionBody(typ, extBody)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>(tryResult.errValue()) }) {
            true -> when (val tryResult = extBody.expectEmpty("ServerExtensions")) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>(tryResult.errValue()) }
            false -> when (val tryResult = unknown(typ)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>(tryResult.errValue()) }
        }
        return Result.Ok<ExtensionType, InvalidMessage>(typ)
    }

    /**
     * Reads one extension body for an extension named by `typ`.
     *
     * Returns `true` if handled, `false` otherwise.
     *
     * `r` is fully consumed if `typ` is unhandled.
     */
    public open fun readExtensionBody(typ: ExtensionType, r: Reader): Result<Boolean, InvalidMessage> {
        when (typ) {
            ExtensionType.ECPointFormats -> when (val tryResult = ServerExtensions.readOnce(r, ExtensionType.ECPointFormats, this.ecPointFormats)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.ServerName -> when (val tryResult = ServerExtensions.readOnce(r, ExtensionType.ServerName, this.serverNameAck)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.SessionTicket -> when (val tryResult = ServerExtensions.readOnce(r, ExtensionType.SessionTicket, this.sessionTicketAck)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.RenegotiationInfo -> when (val tryResult = ServerExtensions.readOnce(r, ExtensionType.RenegotiationInfo, this.renegotiationInfo)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.ALProtocolNegotiation -> when (val tryResult = ServerExtensions.readOnce(r, ExtensionType.ALProtocolNegotiation, this.selectedProtocol)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.KeyShare -> when (val tryResult = ServerExtensions.readOnce(r, ExtensionType.KeyShare, this.keyShare)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.PreSharedKey -> when (val tryResult = ServerExtensions.readOnce(r, ExtensionType.PreSharedKey, this.presharedKey)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.ClientCertificateType -> when (val tryResult = ServerExtensions.readOnce(r, ExtensionType.ClientCertificateType, this.clientCertificateType)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.ServerCertificateType -> when (val tryResult = ServerExtensions.readOnce(r, ExtensionType.ServerCertificateType, this.serverCertificateType)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.ExtendedMasterSecret -> when (val tryResult = ServerExtensions.readOnce(r, ExtensionType.ExtendedMasterSecret, this.extendedMasterSecretAck)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.StatusRequest -> when (val tryResult = ServerExtensions.readOnce(r, ExtensionType.StatusRequest, this.certificateStatusRequestAck)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.SupportedVersions -> when (val tryResult = ServerExtensions.readOnce(r, ExtensionType.SupportedVersions, this.selectedVersion)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.TransportParameters -> when (val tryResult = ServerExtensions.readOnce(r, ExtensionType.TransportParameters, this.transportParameters)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.TransportParametersDraft -> when (val tryResult = ServerExtensions.readOnce(r, ExtensionType.TransportParametersDraft, this.transportParametersDraft)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.EarlyData -> when (val tryResult = ServerExtensions.readOnce(r, ExtensionType.EarlyData, this.earlyDataAck)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.EncryptedClientHello -> when (val tryResult = ServerExtensions.readOnce(r, ExtensionType.EncryptedClientHello, this.encryptedClientHelloAck)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            else -> {
                r.rest()
                return Result.Ok<Boolean, InvalidMessage>(false)
            }
        }
        return Result.Ok<Boolean, InvalidMessage>(true)
    }

    /**
     * Encode one extension body for `typ` into `output`.
     *
     * Adds nothing to `output` if `typ` is absent from this
     * struct, either because it is `None` or unhandled by
     * this struct.
     */
    public open fun encodeOne(typ: ExtensionType, output: MutableList<UByte>) {
        when (typ) {
            ExtensionType.ECPointFormats -> when (val matchVal = this.ecPointFormats) {
                null -> {}
                else -> {
                    val item = matchVal
                    typ.encode(output)
                    item.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.ServerName -> when (val matchVal1 = this.serverNameAck) {
                null -> {}
                else -> {
                    val item1 = matchVal1
                    typ.encode(output)
                    item1.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.SessionTicket -> when (val matchVal2 = this.sessionTicketAck) {
                null -> {}
                else -> {
                    val item2 = matchVal2
                    typ.encode(output)
                    item2.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.RenegotiationInfo -> when (val matchVal3 = this.renegotiationInfo) {
                null -> {}
                else -> {
                    val item3 = matchVal3
                    typ.encode(output)
                    item3.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.ALProtocolNegotiation -> when (val matchVal4 = this.selectedProtocol) {
                null -> {}
                else -> {
                    val item4 = matchVal4
                    typ.encode(output)
                    item4.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.KeyShare -> when (val matchVal5 = this.keyShare) {
                null -> {}
                else -> {
                    val item5 = matchVal5
                    typ.encode(output)
                    item5.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.PreSharedKey -> when (val matchVal6 = this.presharedKey) {
                null -> {}
                else -> {
                    val item6 = matchVal6
                    typ.encode(output)
                    item6.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.ClientCertificateType -> when (val matchVal7 = this.clientCertificateType) {
                null -> {}
                else -> {
                    val item7 = matchVal7
                    typ.encode(output)
                    item7.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.ServerCertificateType -> when (val matchVal8 = this.serverCertificateType) {
                null -> {}
                else -> {
                    val item8 = matchVal8
                    typ.encode(output)
                    item8.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.ExtendedMasterSecret -> when (val matchVal9 = this.extendedMasterSecretAck) {
                null -> {}
                else -> {
                    val item9 = matchVal9
                    typ.encode(output)
                    item9.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.StatusRequest -> when (val matchVal10 = this.certificateStatusRequestAck) {
                null -> {}
                else -> {
                    val item10 = matchVal10
                    typ.encode(output)
                    item10.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.SupportedVersions -> when (val matchVal11 = this.selectedVersion) {
                null -> {}
                else -> {
                    val item11 = matchVal11
                    typ.encode(output)
                    item11.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.TransportParameters -> when (val matchVal12 = this.transportParameters) {
                null -> {}
                else -> {
                    val item12 = matchVal12
                    typ.encode(output)
                    item12.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.TransportParametersDraft -> when (val matchVal13 = this.transportParametersDraft) {
                null -> {}
                else -> {
                    val item13 = matchVal13
                    typ.encode(output)
                    item13.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.EarlyData -> when (val matchVal14 = this.earlyDataAck) {
                null -> {}
                else -> {
                    val item14 = matchVal14
                    typ.encode(output)
                    item14.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.EncryptedClientHello -> when (val matchVal15 = this.encryptedClientHelloAck) {
                null -> {}
                else -> {
                    val item15 = matchVal15
                    typ.encode(output)
                    item15.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            else -> {}
        }
    }

    /**
     * Return a list of extensions whose items are `Some`
     */
    public open fun collectUsed(): List<ExtensionType> {
        val r = ArrayList<ExtensionType>(ServerExtensions.ALL_EXTENSIONS.len())
        when (val matchVal = this.ecPointFormats) {
            null -> {}
            else -> {
                r.add(ExtensionType.ECPointFormats)
            }
        }
        when (val matchVal1 = this.serverNameAck) {
            null -> {}
            else -> {
                r.add(ExtensionType.ServerName)
            }
        }
        when (val matchVal2 = this.sessionTicketAck) {
            null -> {}
            else -> {
                r.add(ExtensionType.SessionTicket)
            }
        }
        when (val matchVal3 = this.renegotiationInfo) {
            null -> {}
            else -> {
                r.add(ExtensionType.RenegotiationInfo)
            }
        }
        when (val matchVal4 = this.selectedProtocol) {
            null -> {}
            else -> {
                r.add(ExtensionType.ALProtocolNegotiation)
            }
        }
        when (val matchVal5 = this.keyShare) {
            null -> {}
            else -> {
                r.add(ExtensionType.KeyShare)
            }
        }
        when (val matchVal6 = this.presharedKey) {
            null -> {}
            else -> {
                r.add(ExtensionType.PreSharedKey)
            }
        }
        when (val matchVal7 = this.clientCertificateType) {
            null -> {}
            else -> {
                r.add(ExtensionType.ClientCertificateType)
            }
        }
        when (val matchVal8 = this.serverCertificateType) {
            null -> {}
            else -> {
                r.add(ExtensionType.ServerCertificateType)
            }
        }
        when (val matchVal9 = this.extendedMasterSecretAck) {
            null -> {}
            else -> {
                r.add(ExtensionType.ExtendedMasterSecret)
            }
        }
        when (val matchVal10 = this.certificateStatusRequestAck) {
            null -> {}
            else -> {
                r.add(ExtensionType.StatusRequest)
            }
        }
        when (val matchVal11 = this.selectedVersion) {
            null -> {}
            else -> {
                r.add(ExtensionType.SupportedVersions)
            }
        }
        when (val matchVal12 = this.transportParameters) {
            null -> {}
            else -> {
                r.add(ExtensionType.TransportParameters)
            }
        }
        when (val matchVal13 = this.transportParametersDraft) {
            null -> {}
            else -> {
                r.add(ExtensionType.TransportParametersDraft)
            }
        }
        when (val matchVal14 = this.earlyDataAck) {
            null -> {}
            else -> {
                r.add(ExtensionType.EarlyData)
            }
        }
        when (val matchVal15 = this.encryptedClientHelloAck) {
            null -> {}
            else -> {
                r.add(ExtensionType.EncryptedClientHello)
            }
        }
        return r
    }

    /**
     * Clone the value of the extension identified by `typ` from `source` to `self`.
     *
     * Does nothing if `typ` is not an extension handled by this object.
     */
    public open fun cloneOne(source: ServerExtensions, typ: ExtensionType) {
        when (typ) {
            ExtensionType.ECPointFormats -> this.ecPointFormats = source.ecPointFormats
            ExtensionType.ServerName -> this.serverNameAck = source.serverNameAck
            ExtensionType.SessionTicket -> this.sessionTicketAck = source.sessionTicketAck
            ExtensionType.RenegotiationInfo -> this.renegotiationInfo = source.renegotiationInfo
            ExtensionType.ALProtocolNegotiation -> this.selectedProtocol = source.selectedProtocol
            ExtensionType.KeyShare -> this.keyShare = source.keyShare
            ExtensionType.PreSharedKey -> this.presharedKey = source.presharedKey
            ExtensionType.ClientCertificateType -> this.clientCertificateType = source.clientCertificateType
            ExtensionType.ServerCertificateType -> this.serverCertificateType = source.serverCertificateType
            ExtensionType.ExtendedMasterSecret -> this.extendedMasterSecretAck = source.extendedMasterSecretAck
            ExtensionType.StatusRequest -> this.certificateStatusRequestAck = source.certificateStatusRequestAck
            ExtensionType.SupportedVersions -> this.selectedVersion = source.selectedVersion
            ExtensionType.TransportParameters -> this.transportParameters = source.transportParameters
            ExtensionType.TransportParametersDraft -> this.transportParametersDraft = source.transportParametersDraft
            ExtensionType.EarlyData -> this.earlyDataAck = source.earlyDataAck
            ExtensionType.EncryptedClientHello -> this.encryptedClientHelloAck = source.encryptedClientHelloAck
            else -> {}
        }
    }

    /**
     * Remove the extension identified by `typ` from `self`.
     */
    public open fun clear(typ: ExtensionType) {
        when (typ) {
            ExtensionType.ECPointFormats -> this.ecPointFormats = null
            ExtensionType.ServerName -> this.serverNameAck = null
            ExtensionType.SessionTicket -> this.sessionTicketAck = null
            ExtensionType.RenegotiationInfo -> this.renegotiationInfo = null
            ExtensionType.ALProtocolNegotiation -> this.selectedProtocol = null
            ExtensionType.KeyShare -> this.keyShare = null
            ExtensionType.PreSharedKey -> this.presharedKey = null
            ExtensionType.ClientCertificateType -> this.clientCertificateType = null
            ExtensionType.ServerCertificateType -> this.serverCertificateType = null
            ExtensionType.ExtendedMasterSecret -> this.extendedMasterSecretAck = null
            ExtensionType.StatusRequest -> this.certificateStatusRequestAck = null
            ExtensionType.SupportedVersions -> this.selectedVersion = null
            ExtensionType.TransportParameters -> this.transportParameters = null
            ExtensionType.TransportParametersDraft -> this.transportParametersDraft = null
            ExtensionType.EarlyData -> this.earlyDataAck = null
            ExtensionType.EncryptedClientHello -> this.encryptedClientHelloAck = null
            else -> {}
        }
    }

    /**
     * Return true if all present extensions are named in `allowed`
     */
    public open fun onlyContains(allowed: List<ExtensionType>): Boolean {
        when (val matchVal = this.ecPointFormats) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.ECPointFormats)) {
                    return false
                }
            }
        }
        when (val matchVal1 = this.serverNameAck) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.ServerName)) {
                    return false
                }
            }
        }
        when (val matchVal2 = this.sessionTicketAck) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.SessionTicket)) {
                    return false
                }
            }
        }
        when (val matchVal3 = this.renegotiationInfo) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.RenegotiationInfo)) {
                    return false
                }
            }
        }
        when (val matchVal4 = this.selectedProtocol) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.ALProtocolNegotiation)) {
                    return false
                }
            }
        }
        when (val matchVal5 = this.keyShare) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.KeyShare)) {
                    return false
                }
            }
        }
        when (val matchVal6 = this.presharedKey) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.PreSharedKey)) {
                    return false
                }
            }
        }
        when (val matchVal7 = this.clientCertificateType) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.ClientCertificateType)) {
                    return false
                }
            }
        }
        when (val matchVal8 = this.serverCertificateType) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.ServerCertificateType)) {
                    return false
                }
            }
        }
        when (val matchVal9 = this.extendedMasterSecretAck) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.ExtendedMasterSecret)) {
                    return false
                }
            }
        }
        when (val matchVal10 = this.certificateStatusRequestAck) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.StatusRequest)) {
                    return false
                }
            }
        }
        when (val matchVal11 = this.selectedVersion) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.SupportedVersions)) {
                    return false
                }
            }
        }
        when (val matchVal12 = this.transportParameters) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.TransportParameters)) {
                    return false
                }
            }
        }
        when (val matchVal13 = this.transportParametersDraft) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.TransportParametersDraft)) {
                    return false
                }
            }
        }
        when (val matchVal14 = this.earlyDataAck) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.EarlyData)) {
                    return false
                }
            }
        }
        when (val matchVal15 = this.encryptedClientHelloAck) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.EncryptedClientHello)) {
                    return false
                }
            }
        }
        return true
    }

    /**
     * Return true if any extension named in `exts` is present.
     */
    public open fun containsAny(exts: List<ExtensionType>): Boolean {
        for (e in exts) {
            if (this.contains(e)) {
                return true
            }
        }
        return false
    }

    public open fun contains(e: ExtensionType): Boolean =
        when (e) {
            ExtensionType.ECPointFormats -> this.ecPointFormats != null
            ExtensionType.ServerName -> this.serverNameAck != null
            ExtensionType.SessionTicket -> this.sessionTicketAck != null
            ExtensionType.RenegotiationInfo -> this.renegotiationInfo != null
            ExtensionType.ALProtocolNegotiation -> this.selectedProtocol != null
            ExtensionType.KeyShare -> this.keyShare != null
            ExtensionType.PreSharedKey -> this.presharedKey != null
            ExtensionType.ClientCertificateType -> this.clientCertificateType != null
            ExtensionType.ServerCertificateType -> this.serverCertificateType != null
            ExtensionType.ExtendedMasterSecret -> this.extendedMasterSecretAck != null
            ExtensionType.StatusRequest -> this.certificateStatusRequestAck != null
            ExtensionType.SupportedVersions -> this.selectedVersion != null
            ExtensionType.TransportParameters -> this.transportParameters != null
            ExtensionType.TransportParametersDraft -> this.transportParametersDraft != null
            ExtensionType.EarlyData -> this.earlyDataAck != null
            ExtensionType.EncryptedClientHello -> this.encryptedClientHelloAck != null
            else -> false
        }

    public open fun fmt(f: StringBuilder) {
        val ds = DebugStruct(f, "ServerExtensions")
        when (val matchVal = this.ecPointFormats) {
            null -> {}
            else -> {
                val ext = matchVal
                ds.field("ec_point_formats", ext)
            }
        }
        when (val matchVal1 = this.serverNameAck) {
            null -> {}
            else -> {
                val ext1 = matchVal1
                ds.field("server_name_ack", ext1)
            }
        }
        when (val matchVal2 = this.sessionTicketAck) {
            null -> {}
            else -> {
                val ext2 = matchVal2
                ds.field("session_ticket_ack", ext2)
            }
        }
        when (val matchVal3 = this.renegotiationInfo) {
            null -> {}
            else -> {
                val ext3 = matchVal3
                ds.field("renegotiation_info", ext3)
            }
        }
        when (val matchVal4 = this.selectedProtocol) {
            null -> {}
            else -> {
                val ext4 = matchVal4
                ds.field("selected_protocol", ext4)
            }
        }
        when (val matchVal5 = this.keyShare) {
            null -> {}
            else -> {
                val ext5 = matchVal5
                ds.field("key_share", ext5)
            }
        }
        when (val matchVal6 = this.presharedKey) {
            null -> {}
            else -> {
                val ext6 = matchVal6
                ds.field("preshared_key", ext6)
            }
        }
        when (val matchVal7 = this.clientCertificateType) {
            null -> {}
            else -> {
                val ext7 = matchVal7
                ds.field("client_certificate_type", ext7)
            }
        }
        when (val matchVal8 = this.serverCertificateType) {
            null -> {}
            else -> {
                val ext8 = matchVal8
                ds.field("server_certificate_type", ext8)
            }
        }
        when (val matchVal9 = this.extendedMasterSecretAck) {
            null -> {}
            else -> {
                val ext9 = matchVal9
                ds.field("extended_master_secret_ack", ext9)
            }
        }
        when (val matchVal10 = this.certificateStatusRequestAck) {
            null -> {}
            else -> {
                val ext10 = matchVal10
                ds.field("certificate_status_request_ack", ext10)
            }
        }
        when (val matchVal11 = this.selectedVersion) {
            null -> {}
            else -> {
                val ext11 = matchVal11
                ds.field("selected_version", ext11)
            }
        }
        when (val matchVal12 = this.transportParameters) {
            null -> {}
            else -> {
                val ext12 = matchVal12
                ds.field("transport_parameters", ext12)
            }
        }
        when (val matchVal13 = this.transportParametersDraft) {
            null -> {}
            else -> {
                val ext13 = matchVal13
                ds.field("transport_parameters_draft", ext13)
            }
        }
        when (val matchVal14 = this.earlyDataAck) {
            null -> {}
            else -> {
                val ext14 = matchVal14
                ds.field("early_data_ack", ext14)
            }
        }
        when (val matchVal15 = this.encryptedClientHelloAck) {
            null -> {}
            else -> {
                val ext15 = matchVal15
                ds.field("encrypted_client_hello_ack", ext15)
            }
        }
        ds.field("unknown_extensions", this.unknownExtensions)
        ds.finishNonExhaustive()
    }

    public open fun intoOwned(): ServerExtensions {
        val ecPointFormats = this.ecPointFormats
        val serverNameAck = this.serverNameAck
        val sessionTicketAck = this.sessionTicketAck
        val renegotiationInfo = this.renegotiationInfo
        val selectedProtocol = this.selectedProtocol
        val keyShare = this.keyShare
        val presharedKey = this.presharedKey
        val clientCertificateType = this.clientCertificateType
        val serverCertificateType = this.serverCertificateType
        val extendedMasterSecretAck = this.extendedMasterSecretAck
        val certificateStatusRequestAck = this.certificateStatusRequestAck
        val selectedVersion = this.selectedVersion
        val transportParameters = this.transportParameters
        val transportParametersDraft = this.transportParametersDraft
        val earlyDataAck = this.earlyDataAck
        val encryptedClientHelloAck = this.encryptedClientHelloAck
        val unknownExtensions = this.unknownExtensions
        return ServerExtensions(ecPointFormats = ecPointFormats, serverNameAck = serverNameAck, sessionTicketAck = sessionTicketAck, renegotiationInfo = renegotiationInfo, selectedProtocol = selectedProtocol, keyShare = keyShare, presharedKey = presharedKey, clientCertificateType = clientCertificateType, serverCertificateType = serverCertificateType, extendedMasterSecretAck = extendedMasterSecretAck, certificateStatusRequestAck = certificateStatusRequestAck, selectedVersion = selectedVersion, transportParameters = transportParameters?.let({ x -> x.intoOwned() }), transportParametersDraft = transportParametersDraft?.let({ x -> x.intoOwned() }), earlyDataAck = earlyDataAck, encryptedClientHelloAck = encryptedClientHelloAck, unknownExtensions = unknownExtensions)
    }

    public override fun encode(bytes: MutableList<UByte>) {
        val extensions = LengthPrefixedBuffer.new(ListLength.U16, bytes)
        for (ext in ServerExtensions.ALL_EXTENSIONS) {
            this.encodeOne(ext, extensions.buf)
        }
    }

    public companion object {
        /**
         * Decode `r` as `T` into `out`, only if `out` is `None`.
         */
        public fun <T> readOnce(r: Reader, id: ExtensionType, out: T?, readTFn: (Reader) -> Result<T, InvalidMessage>): Result<Unit, InvalidMessage> where T : Codec<T> {
            var out1 = out
            if (out1 != null) {
                return Result.Err<Unit, InvalidMessage>(InvalidMessage.DuplicateExtension(UShort.from(id)))
            }
            out1 = when (val tryResult = readTFn(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, InvalidMessage>(tryResult.errValue()) }
            return Result.Ok<Unit, InvalidMessage>(Unit)
        }

        /**
         * Every `ExtensionType` this structure may encode/decode.
         */
        public val ALL_EXTENSIONS: List<ExtensionType> = listOf(ExtensionType.ECPointFormats, ExtensionType.ServerName, ExtensionType.SessionTicket, ExtensionType.RenegotiationInfo, ExtensionType.ALProtocolNegotiation, ExtensionType.KeyShare, ExtensionType.PreSharedKey, ExtensionType.ClientCertificateType, ExtensionType.ServerCertificateType, ExtensionType.ExtendedMasterSecret, ExtensionType.StatusRequest, ExtensionType.SupportedVersions, ExtensionType.TransportParameters, ExtensionType.TransportParametersDraft, ExtensionType.EarlyData, ExtensionType.EncryptedClientHello)

        public fun read(r: Reader): Result<ServerExtensions, InvalidMessage> {
            val out = ServerExtensions.default()
            val checker = DuplicateExtensionChecker.new()
            val len = Int.from(when (val tryResult = UShort.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerExtensions, InvalidMessage>(tryResult.errValue()) })
            val sub = when (val tryResult = r.sub(len)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerExtensions, InvalidMessage>((tryResult.errValue() as InvalidMessage)); else -> error("Unexpected Result variant: $tryResult") }
            while (sub.anyLeft()) {
                when (val tryResult = out.readOne(sub, { unknown -> checker.check(unknown) })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerExtensions, InvalidMessage>(tryResult.errValue()) }
            }
            out.unknownExtensions = checker.value
            return Result.Ok<ServerExtensions, InvalidMessage>(out)
        }
    }
}

public open class ClientHelloPayload(
    public var clientVersion: ProtocolVersion,
    public var random: Random,
    public var sessionId: SessionId,
    public var cipherSuites: List<CipherSuite>,
    public var compressionMethods: List<Compression>,
    public var extensions: ClientExtensions,
) : Codec<ClientHelloPayload> {
    public open fun clone(): ClientHelloPayload = ClientHelloPayload(clientVersion, random, sessionId, cipherSuites, compressionMethods, extensions)

    public open fun echInnerEncoding(toCompress: List<ExtensionType>): List<UByte> {
        val bytes = mutableListOf<UByte>()
        this.payloadEncode(bytes, Encoding.EchInnerHello(toCompress = toCompress))
        return bytes
    }

    public open fun payloadEncode(bytes: MutableList<UByte>, purpose: Encoding) {
        this.clientVersion.encode(bytes)
        this.random.encode(bytes)
        when (purpose) {
            // SessionID is required to be empty in the encoded inner client hello.
            is Encoding.EchInnerHello -> SessionId.empty().encode(bytes)
            else -> this.sessionId.encode(bytes)
        }
        this.cipherSuites.encode(bytes)
        this.compressionMethods.encode(bytes)
        val toCompress1 =
            when {
                purpose is Encoding.EchInnerHello && !purpose.toCompress.isEmpty() -> {
                    val toCompress = purpose.toCompress
                    toCompress
                }
                else -> {
                    this.extensions.encode(bytes)
                    return
                }
            }
        val compressed = this.extensions.clone()
        // First, eliminate the full-fat versions of the extensions
        for (e in toCompress1) {
            compressed.clear(e)
        }
        // Replace with the marker noting which extensions were elided.
        compressed.encryptedClientHelloOuter = toCompress1
        // And encode as normal.
        compressed.encode(bytes)
    }

    public open fun hasKeyshareExtensionWithDuplicates(): Boolean =
        this.keyShares.asRef().map({ entries ->
            hasDuplicates<UShort>(entries.iter().map({ kse -> UShort.from(kse.group) }))
        }).unwrapOrDefault()

    public open fun hasCertificateCompressionExtensionWithDuplicates(): Boolean =
        when (val matchVal = this.certificateCompressionAlgorithms) {
            null -> {
                false
            }
            else -> {
                val algs = matchVal
                hasDuplicates<UShort>(algs.iter().cloned())
            }
        }

    public override fun encode(bytes: MutableList<UByte>) {
        this.payloadEncode(bytes, Encoding.Standard)
    }

    public open fun deref(): ClientExtensions = this.extensions

    public open fun derefMut(): ClientExtensions = this.extensions

    public companion object {
        public fun read(r: Reader): Result<ClientHelloPayload, InvalidMessage> {
            val ret = ClientHelloPayload(clientVersion = when (val tryResult = ProtocolVersion.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ClientHelloPayload, InvalidMessage>(tryResult.errValue()) }, random = when (val tryResult = Random.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ClientHelloPayload, InvalidMessage>(tryResult.errValue()) }, sessionId = when (val tryResult = SessionId.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ClientHelloPayload, InvalidMessage>(tryResult.errValue()) }, cipherSuites = when (val tryResult = Vec.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ClientHelloPayload, InvalidMessage>(tryResult.errValue()) }, compressionMethods = when (val tryResult = Vec.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ClientHelloPayload, InvalidMessage>(tryResult.errValue()) }, extensions = when (val tryResult = ClientExtensions.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ClientHelloPayload, InvalidMessage>(tryResult.errValue()) }.intoOwned())
            return when (r.anyLeft()) {
                true -> Result.Err<ClientHelloPayload, InvalidMessage>(InvalidMessage.TrailingData("ClientHelloPayload"))
                false -> Result.Ok<ClientHelloPayload, InvalidMessage>(ret)
            }
        }
    }
}

/**
 * RFC8446: `CipherSuite cipherSuites<2 .. 2 ^ 16 - 2>;`
 */
public val SIZE_LEN7: ListLength = ListLength.NonZeroU16(emptyError = InvalidMessage.IllegalEmptyList("CipherSuites"))

/**
 * RFC5246: `CompressionMethod compressionMethods<1 .. 2 ^ 8 - 1>;`
 */
public val SIZE_LEN8: ListLength = ListLength.NonZeroU8(emptyError = InvalidMessage.IllegalEmptyList("Compressions"))

/**
 * draft-ietf-tls-esni-17: `ExtensionType OuterExtensions<2 .. 254>;`
 */
public val SIZE_LEN9: ListLength = ListLength.NonZeroU8(emptyError = InvalidMessage.IllegalEmptyList("ExtensionTypes"))

/**
 * A representation of extensions present in a `HelloRetryRequest` message
 */
public open class HelloRetryRequestExtensions internal constructor(
    public var keyShare: NamedGroup?,
    cookieCtorArg: PayloadU16<NonEmpty>?,
    public var supportedVersions: ProtocolVersion?,
    public var encryptedClientHello: Payload?,
    /**
     * Records decoding order of records, and controls encoding order.
     */
    public var order: List<ExtensionType>?,
) : Codec<HelloRetryRequestExtensions> {
    public var cookie: PayloadU16<NonEmpty>? = cookieCtorArg
        internal set

    public open fun clone(): HelloRetryRequestExtensions = HelloRetryRequestExtensions(keyShare, cookie, supportedVersions, encryptedClientHello, order)

    /**
     * Reads one extension typ, length and body from `r`.
     *
     * Unhandled extensions (according to `readExtensionBody()` are inserted into `unknownExtensions`)
     */
    public open fun readOne(r: Reader, unknown: (ExtensionType) -> Result<Unit, InvalidMessage>): Result<ExtensionType, InvalidMessage> {
        val typ = when (val tryResult = ExtensionType.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>(tryResult.errValue()) }
        val len = Int.from(when (val tryResult = UShort.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>(tryResult.errValue()) })
        val extBody = when (val tryResult = r.sub(len)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>((tryResult.errValue() as InvalidMessage)); else -> error("Unexpected Result variant: $tryResult") }
        when (when (val tryResult = this.readExtensionBody(typ, extBody)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>(tryResult.errValue()) }) {
            true -> when (val tryResult = extBody.expectEmpty("HelloRetryRequestExtensions")) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>(tryResult.errValue()) }
            false -> when (val tryResult = unknown(typ)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>(tryResult.errValue()) }
        }
        return Result.Ok<ExtensionType, InvalidMessage>(typ)
    }

    /**
     * Reads one extension body for an extension named by `typ`.
     *
     * Returns `true` if handled, `false` otherwise.
     *
     * `r` is fully consumed if `typ` is unhandled.
     */
    public open fun readExtensionBody(typ: ExtensionType, r: Reader): Result<Boolean, InvalidMessage> {
        when (typ) {
            ExtensionType.KeyShare -> when (val tryResult = HelloRetryRequestExtensions.readOnce(r, ExtensionType.KeyShare, this.keyShare)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.Cookie -> when (val tryResult = HelloRetryRequestExtensions.readOnce(r, ExtensionType.Cookie, this.cookie)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.SupportedVersions -> when (val tryResult = HelloRetryRequestExtensions.readOnce(r, ExtensionType.SupportedVersions, this.supportedVersions)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.EncryptedClientHello -> when (val tryResult = HelloRetryRequestExtensions.readOnce(r, ExtensionType.EncryptedClientHello, this.encryptedClientHello)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            else -> {
                r.rest()
                return Result.Ok<Boolean, InvalidMessage>(false)
            }
        }
        return Result.Ok<Boolean, InvalidMessage>(true)
    }

    /**
     * Encode one extension body for `typ` into `output`.
     *
     * Adds nothing to `output` if `typ` is absent from this
     * struct, either because it is `None` or unhandled by
     * this struct.
     */
    public open fun encodeOne(typ: ExtensionType, output: MutableList<UByte>) {
        when (typ) {
            ExtensionType.KeyShare -> when (val matchVal = this.keyShare) {
                null -> {}
                else -> {
                    val item = matchVal
                    typ.encode(output)
                    item.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.Cookie -> when (val matchVal1 = this.cookie) {
                null -> {}
                else -> {
                    val item1 = matchVal1
                    typ.encode(output)
                    item1.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.SupportedVersions -> when (val matchVal2 = this.supportedVersions) {
                null -> {}
                else -> {
                    val item2 = matchVal2
                    typ.encode(output)
                    item2.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.EncryptedClientHello -> when (val matchVal3 = this.encryptedClientHello) {
                null -> {}
                else -> {
                    val item3 = matchVal3
                    typ.encode(output)
                    item3.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            else -> {}
        }
    }

    /**
     * Return a list of extensions whose items are `Some`
     */
    public open fun collectUsed(): List<ExtensionType> {
        val r = ArrayList<ExtensionType>(HelloRetryRequestExtensions.ALL_EXTENSIONS.len())
        when (val matchVal = this.keyShare) {
            null -> {}
            else -> {
                r.add(ExtensionType.KeyShare)
            }
        }
        when (val matchVal1 = this.cookie) {
            null -> {}
            else -> {
                r.add(ExtensionType.Cookie)
            }
        }
        when (val matchVal2 = this.supportedVersions) {
            null -> {}
            else -> {
                r.add(ExtensionType.SupportedVersions)
            }
        }
        when (val matchVal3 = this.encryptedClientHello) {
            null -> {}
            else -> {
                r.add(ExtensionType.EncryptedClientHello)
            }
        }
        return r
    }

    /**
     * Clone the value of the extension identified by `typ` from `source` to `self`.
     *
     * Does nothing if `typ` is not an extension handled by this object.
     */
    public open fun cloneOne(source: HelloRetryRequestExtensions, typ: ExtensionType) {
        when (typ) {
            ExtensionType.KeyShare -> this.keyShare = source.keyShare
            ExtensionType.Cookie -> this.cookie = source.cookie
            ExtensionType.SupportedVersions -> this.supportedVersions = source.supportedVersions
            ExtensionType.EncryptedClientHello -> this.encryptedClientHello = source.encryptedClientHello
            else -> {}
        }
    }

    /**
     * Remove the extension identified by `typ` from `self`.
     */
    public open fun clear(typ: ExtensionType) {
        when (typ) {
            ExtensionType.KeyShare -> this.keyShare = null
            ExtensionType.Cookie -> this.cookie = null
            ExtensionType.SupportedVersions -> this.supportedVersions = null
            ExtensionType.EncryptedClientHello -> this.encryptedClientHello = null
            else -> {}
        }
    }

    /**
     * Return true if all present extensions are named in `allowed`
     */
    public open fun onlyContains(allowed: List<ExtensionType>): Boolean {
        when (val matchVal = this.keyShare) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.KeyShare)) {
                    return false
                }
            }
        }
        when (val matchVal1 = this.cookie) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.Cookie)) {
                    return false
                }
            }
        }
        when (val matchVal2 = this.supportedVersions) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.SupportedVersions)) {
                    return false
                }
            }
        }
        when (val matchVal3 = this.encryptedClientHello) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.EncryptedClientHello)) {
                    return false
                }
            }
        }
        return true
    }

    /**
     * Return true if any extension named in `exts` is present.
     */
    public open fun containsAny(exts: List<ExtensionType>): Boolean {
        for (e in exts) {
            if (this.contains(e)) {
                return true
            }
        }
        return false
    }

    public open fun contains(e: ExtensionType): Boolean =
        when (e) {
            ExtensionType.KeyShare -> this.keyShare != null
            ExtensionType.Cookie -> this.cookie != null
            ExtensionType.SupportedVersions -> this.supportedVersions != null
            ExtensionType.EncryptedClientHello -> this.encryptedClientHello != null
            else -> false
        }

    public open fun fmt(f: StringBuilder) {
        val ds = DebugStruct(f, "HelloRetryRequestExtensions")
        when (val matchVal = this.keyShare) {
            null -> {}
            else -> {
                val ext = matchVal
                ds.field("key_share", ext)
            }
        }
        when (val matchVal1 = this.cookie) {
            null -> {}
            else -> {
                val ext1 = matchVal1
                ds.field("cookie", ext1)
            }
        }
        when (val matchVal2 = this.supportedVersions) {
            null -> {}
            else -> {
                val ext2 = matchVal2
                ds.field("supported_versions", ext2)
            }
        }
        when (val matchVal3 = this.encryptedClientHello) {
            null -> {}
            else -> {
                val ext3 = matchVal3
                ds.field("encrypted_client_hello", ext3)
            }
        }
        ds.field("order", this.order)
        ds.finishNonExhaustive()
    }

    public open fun intoOwned(): HelloRetryRequestExtensions {
        val keyShare = this.keyShare
        val cookie = this.cookie
        val supportedVersions = this.supportedVersions
        val encryptedClientHello = this.encryptedClientHello
        val order = this.order
        return HelloRetryRequestExtensions(keyShare = keyShare, cookie = cookie, supportedVersions = supportedVersions, encryptedClientHello = encryptedClientHello?.let({ x -> x.intoOwned() }), order = order)
    }

    public override fun encode(bytes: MutableList<UByte>) {
        val extensions = LengthPrefixedBuffer.new(ListLength.U16, bytes)
        for (ext in this.order.unwrapOr(HelloRetryRequestExtensions.ALL_EXTENSIONS)) {
            this.encodeOne(ext, extensions.buf)
        }
    }

    public companion object {
        public operator fun invoke(
            keyShare: NamedGroup?,
            cookie: PayloadU16<NonEmpty>?,
            supportedVersions: ProtocolVersion?,
            encryptedClientHello: Payload?,
            order: List<ExtensionType>?,
        ): HelloRetryRequestExtensions = HelloRetryRequestExtensions(
            keyShare = keyShare,
            cookieCtorArg = cookie,
            supportedVersions = supportedVersions,
            encryptedClientHello = encryptedClientHello,
            order = order,
        )

        /**
         * Decode `r` as `T` into `out`, only if `out` is `None`.
         */
        public fun <T> readOnce(r: Reader, id: ExtensionType, out: T?, readTFn: (Reader) -> Result<T, InvalidMessage>): Result<Unit, InvalidMessage> where T : Codec<T> {
            var out1 = out
            if (out1 != null) {
                return Result.Err<Unit, InvalidMessage>(InvalidMessage.DuplicateExtension(UShort.from(id)))
            }
            out1 = when (val tryResult = readTFn(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, InvalidMessage>(tryResult.errValue()) }
            return Result.Ok<Unit, InvalidMessage>(Unit)
        }

        /**
         * Every `ExtensionType` this structure may encode/decode.
         */
        public val ALL_EXTENSIONS: List<ExtensionType> = listOf(ExtensionType.KeyShare, ExtensionType.Cookie, ExtensionType.SupportedVersions, ExtensionType.EncryptedClientHello)

        public fun read(r: Reader): Result<HelloRetryRequestExtensions, InvalidMessage> {
            val out = HelloRetryRequestExtensions.default()
            // we must record order, so re-encoding round trips.  this is needed,
            // unfortunately, for ECH HRR confirmation
            val order = mutableListOf()
            val len = Int.from(when (val tryResult = UShort.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HelloRetryRequestExtensions, InvalidMessage>(tryResult.errValue()) })
            val sub = when (val tryResult = r.sub(len)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HelloRetryRequestExtensions, InvalidMessage>((tryResult.errValue() as InvalidMessage)); else -> error("Unexpected Result variant: $tryResult") }
            while (sub.anyLeft()) {
                val typ =
                    when (val tryResult = out.readOne(sub, { unk ->
                        Result.Err(InvalidMessage.UnknownHelloRetryRequestExtension)
                    })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HelloRetryRequestExtensions, InvalidMessage>(tryResult.errValue()) }
                order.add(typ)
            }
            out.order = order
            return Result.Ok<HelloRetryRequestExtensions, InvalidMessage>(out)
        }
    }
}

public open class HelloRetryRequest(
    public var legacyVersion: ProtocolVersion,
    public var sessionId: SessionId,
    public var cipherSuite: CipherSuite,
    public var extensions: HelloRetryRequestExtensions,
) : Codec<HelloRetryRequest> {
    public open fun clone(): HelloRetryRequest = HelloRetryRequest(legacyVersion, sessionId, cipherSuite, extensions)

    public override fun encode(bytes: MutableList<UByte>) {
        this.payloadEncode(bytes, Encoding.Standard)
    }

    public open fun payloadEncode(bytes: MutableList<UByte>, purpose: Encoding) {
        this.legacyVersion.encode(bytes)
        HELLO_RETRY_REQUEST_RANDOM.encode(bytes)
        this.sessionId.encode(bytes)
        this.cipherSuite.encode(bytes)
        Compression.Null.encode(bytes)
        when {
            // For the purpose of ECH confirmation, the Encrypted Client Hello extension
            // must have its payload replaced by 8 zero bytes.
            //
            // See draft-ietf-tls-esni-18 7.2.1:
            // <https://datatracker.ietf.org/doc/html/draft-ietf-tls-esni-18#name-sending-helloretryrequest-2>
            purpose == Encoding.EchConfirmation && this.extensions.encryptedClientHello != null -> {
                val hrrConfirmation = UByteArray(8) { 0u.toUByte() }
                this.extensions.clone().copy(encryptedClientHello = Payload.Borrowed(hrrConfirmation)).encode(bytes)
            }
            else -> this.extensions.encode(bytes)
        }
    }

    public open fun deref(): HelloRetryRequestExtensions = this.extensions

    public open fun derefMut(): HelloRetryRequestExtensions = this.extensions

    public companion object {
        public fun read(r: Reader): Result<HelloRetryRequest, InvalidMessage> {
            val sessionId = when (val tryResult = SessionId.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HelloRetryRequest, InvalidMessage>(tryResult.errValue()) }
            val cipherSuite = when (val tryResult = CipherSuite.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HelloRetryRequest, InvalidMessage>(tryResult.errValue()) }
            val compression = when (val tryResult = Compression.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HelloRetryRequest, InvalidMessage>(tryResult.errValue()) }
            if (compression != Compression.Null) {
                return Result.Err<HelloRetryRequest, InvalidMessage>(InvalidMessage.UnsupportedCompression)
            }
            return Result.Ok<HelloRetryRequest, InvalidMessage>(HelloRetryRequest(legacyVersion = ProtocolVersion.Unknown(0), sessionId = sessionId, cipherSuite = cipherSuite, extensions = when (val tryResult = HelloRetryRequestExtensions.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HelloRetryRequest, InvalidMessage>(tryResult.errValue()) }.intoOwned()))
        }
    }
}

public open class ServerHelloPayload(
    public var legacyVersion: ProtocolVersion,
    public var random: Random,
    public var sessionId: SessionId,
    public var cipherSuite: CipherSuite,
    public var compressionMethod: Compression,
    public var extensions: ServerExtensions,
) : Codec<ServerHelloPayload> {
    public open fun clone(): ServerHelloPayload = ServerHelloPayload(legacyVersion, random, sessionId, cipherSuite, compressionMethod, extensions)

    public override fun encode(bytes: MutableList<UByte>) {
        this.payloadEncode(bytes, Encoding.Standard)
    }

    public open fun payloadEncode(bytes: MutableList<UByte>, encoding: Encoding) {
        check(!when (encoding) {
            Encoding.EchConfirmation -> true
            else -> false
        }) { "we cannot compute an ECH confirmation on a received ServerHello" }
        this.legacyVersion.encode(bytes)
        this.random.encode(bytes)
        this.sessionId.encode(bytes)
        this.cipherSuite.encode(bytes)
        this.compressionMethod.encode(bytes)
        this.extensions.encode(bytes)
    }

    public open fun deref(): ServerExtensions = this.extensions

    public open fun derefMut(): ServerExtensions = this.extensions

    public companion object {
        // minus version and random, which have already been read.
        public fun read(r: Reader): Result<ServerHelloPayload, InvalidMessage> {
            val sessionId = when (val tryResult = SessionId.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerHelloPayload, InvalidMessage>(tryResult.errValue()) }
            val suite = when (val tryResult = CipherSuite.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerHelloPayload, InvalidMessage>(tryResult.errValue()) }
            val compression = when (val tryResult = Compression.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerHelloPayload, InvalidMessage>(tryResult.errValue()) }
            // RFC5246:
            // "The presence of extensions can be detected by determining whether
            // there are bytes following the compressionMethod field at the end of
            // the ServerHello."
            val extensions =
                if (r.anyLeft()) {
                    when (val tryResult = ServerExtensions.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerHelloPayload, InvalidMessage>(tryResult.errValue()) }
                } else {
                    ServerExtensions.default()
                }.intoOwned()
            val ret = ServerHelloPayload(legacyVersion = ProtocolVersion.Unknown(0), random = ZERO_RANDOM, sessionId = sessionId, cipherSuite = suite, compressionMethod = compression, extensions = extensions)
            return r.expectEmpty("ServerHelloPayload").map({ ret })
        }
    }
}

public open class CertificateChain(
    public var value: List<CertificateDer>,
) : Codec<CertificateChain> {
    public var field0: List<CertificateDer>
        get() = value
        set(v) {
            value = v
        }

    public open fun clone(): CertificateChain = CertificateChain(value)

    public open fun intoOwned(): CertificateChain = CertificateChain(this.value.map({ c -> c.intoOwned() }).toMutableList())

    public override fun encode(bytes: MutableList<UByte>) {
        Vec.encode(this.value, bytes)
    }

    public open fun deref(): List<CertificateDer> = this.value

    public companion object {
        public fun read(r: Reader): Result<CertificateChain, InvalidMessage> = Vec.read(r).map({ CertificateChain(it) })
    }
}

public val SIZE_LEN10: ListLength = ListLength.U24(max = CERTIFICATE_MAX_SIZE_LIMIT, error = InvalidMessage.CertificatePayloadTooLarge)

/**
 * TLS has a 16MB size limit on any handshake message,
 * plus a 16MB limit on any given certificate.
 *
 * We contract that to 64KB to limit the amount of memory allocation
 * that is directly controllable by the peer.
 */
public val CERTIFICATE_MAX_SIZE_LIMIT: Int = 0x10000

public open class CertificateExtensions(
    public var status: CertificateStatus?,
) : Codec<CertificateExtensions> {
    public open fun clone(): CertificateExtensions = CertificateExtensions(status)

    /**
     * Reads one extension typ, length and body from `r`.
     *
     * Unhandled extensions (according to `readExtensionBody()` are inserted into `unknownExtensions`)
     */
    public open fun readOne(r: Reader, unknown: (ExtensionType) -> Result<Unit, InvalidMessage>): Result<ExtensionType, InvalidMessage> {
        val typ = when (val tryResult = ExtensionType.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>(tryResult.errValue()) }
        val len = Int.from(when (val tryResult = UShort.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>(tryResult.errValue()) })
        val extBody = when (val tryResult = r.sub(len)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>((tryResult.errValue() as InvalidMessage)); else -> error("Unexpected Result variant: $tryResult") }
        when (when (val tryResult = this.readExtensionBody(typ, extBody)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>(tryResult.errValue()) }) {
            true -> when (val tryResult = extBody.expectEmpty("CertificateExtensions")) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>(tryResult.errValue()) }
            false -> when (val tryResult = unknown(typ)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>(tryResult.errValue()) }
        }
        return Result.Ok<ExtensionType, InvalidMessage>(typ)
    }

    /**
     * Reads one extension body for an extension named by `typ`.
     *
     * Returns `true` if handled, `false` otherwise.
     *
     * `r` is fully consumed if `typ` is unhandled.
     */
    public open fun readExtensionBody(typ: ExtensionType, r: Reader): Result<Boolean, InvalidMessage> {
        when (typ) {
            ExtensionType.StatusRequest -> when (val tryResult = CertificateExtensions.readOnce(r, ExtensionType.StatusRequest, this.status)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            else -> {
                r.rest()
                return Result.Ok<Boolean, InvalidMessage>(false)
            }
        }
        return Result.Ok<Boolean, InvalidMessage>(true)
    }

    /**
     * Encode one extension body for `typ` into `output`.
     *
     * Adds nothing to `output` if `typ` is absent from this
     * struct, either because it is `None` or unhandled by
     * this struct.
     */
    public open fun encodeOne(typ: ExtensionType, output: MutableList<UByte>) {
        when (typ) {
            ExtensionType.StatusRequest -> when (val matchVal = this.status) {
                null -> {}
                else -> {
                    val item = matchVal
                    typ.encode(output)
                    item.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            else -> {}
        }
    }

    /**
     * Return a list of extensions whose items are `Some`
     */
    public open fun collectUsed(): List<ExtensionType> {
        val r = ArrayList<ExtensionType>(CertificateExtensions.ALL_EXTENSIONS.len())
        when (val matchVal = this.status) {
            null -> {}
            else -> {
                r.add(ExtensionType.StatusRequest)
            }
        }
        return r
    }

    /**
     * Clone the value of the extension identified by `typ` from `source` to `self`.
     *
     * Does nothing if `typ` is not an extension handled by this object.
     */
    public open fun cloneOne(source: CertificateExtensions, typ: ExtensionType) {
        when (typ) {
            ExtensionType.StatusRequest -> this.status = source.status
            else -> {}
        }
    }

    /**
     * Remove the extension identified by `typ` from `self`.
     */
    public open fun clear(typ: ExtensionType) {
        when (typ) {
            ExtensionType.StatusRequest -> this.status = null
            else -> {}
        }
    }

    /**
     * Return true if all present extensions are named in `allowed`
     */
    public open fun onlyContains(allowed: List<ExtensionType>): Boolean {
        when (val matchVal = this.status) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.StatusRequest)) {
                    return false
                }
            }
        }
        return true
    }

    /**
     * Return true if any extension named in `exts` is present.
     */
    public open fun containsAny(exts: List<ExtensionType>): Boolean {
        for (e in exts) {
            if (this.contains(e)) {
                return true
            }
        }
        return false
    }

    public open fun contains(e: ExtensionType): Boolean =
        when (e) {
            ExtensionType.StatusRequest -> this.status != null
            else -> false
        }

    public open fun fmt(f: StringBuilder) {
        val ds = DebugStruct(f, "CertificateExtensions")
        when (val matchVal = this.status) {
            null -> {}
            else -> {
                val ext = matchVal
                ds.field("status", ext)
            }
        }
        ds.finishNonExhaustive()
    }

    public open fun intoOwned(): CertificateExtensions = CertificateExtensions(status = this.status?.let({ s -> s.intoOwned() }))

    public override fun encode(bytes: MutableList<UByte>) {
        val extensions = LengthPrefixedBuffer.new(ListLength.U16, bytes)
        for (ext in CertificateExtensions.ALL_EXTENSIONS) {
            this.encodeOne(ext, extensions.buf)
        }
    }

    public companion object {
        /**
         * Decode `r` as `T` into `out`, only if `out` is `None`.
         */
        public fun <T> readOnce(r: Reader, id: ExtensionType, out: T?, readTFn: (Reader) -> Result<T, InvalidMessage>): Result<Unit, InvalidMessage> where T : Codec<T> {
            var out1 = out
            if (out1 != null) {
                return Result.Err<Unit, InvalidMessage>(InvalidMessage.DuplicateExtension(UShort.from(id)))
            }
            out1 = when (val tryResult = readTFn(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, InvalidMessage>(tryResult.errValue()) }
            return Result.Ok<Unit, InvalidMessage>(Unit)
        }

        /**
         * Every `ExtensionType` this structure may encode/decode.
         */
        public val ALL_EXTENSIONS: List<ExtensionType> = listOf(ExtensionType.StatusRequest)

        public fun read(r: Reader): Result<CertificateExtensions, InvalidMessage> {
            val out = CertificateExtensions.default()
            val len = Int.from(when (val tryResult = UShort.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CertificateExtensions, InvalidMessage>(tryResult.errValue()) })
            val sub = when (val tryResult = r.sub(len)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CertificateExtensions, InvalidMessage>((tryResult.errValue() as InvalidMessage)); else -> error("Unexpected Result variant: $tryResult") }
            while (sub.anyLeft()) {
                when (val tryResult = out.readOne(sub, { unk ->
                    Result.Err(InvalidMessage.UnknownCertificateExtension)
                })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CertificateExtensions, InvalidMessage>(tryResult.errValue()) }
            }
            return Result.Ok<CertificateExtensions, InvalidMessage>(out)
        }
    }
}

public open class CertificateEntry(
    public var cert: CertificateDer,
    public var extensions: CertificateExtensions,
) : Codec<CertificateEntry>, TlsListElement {
    public override fun encode(bytes: MutableList<UByte>) {
        this.cert.encode(bytes)
        this.extensions.encode(bytes)
    }

    public open fun intoOwned(): CertificateEntry = CertificateEntry(cert = this.cert.intoOwned(), extensions = this.extensions.intoOwned())

    public companion object {
        public fun read(r: Reader): Result<CertificateEntry, InvalidMessage> {
            return Result.Ok<CertificateEntry, InvalidMessage>(CertificateEntry(cert = when (val tryResult = CertificateDer.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CertificateEntry, InvalidMessage>(tryResult.errValue()) }, extensions = when (val tryResult = CertificateExtensions.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CertificateEntry, InvalidMessage>(tryResult.errValue()) }.intoOwned()))
        }

        public fun new(cert: CertificateDer): CertificateEntry = CertificateEntry(cert = cert, extensions = CertificateExtensions.default())

        public val SIZE_LEN: ListLength = ListLength.U24(max = CERTIFICATE_MAX_SIZE_LIMIT, error = InvalidMessage.CertificatePayloadTooLarge)
    }
}

public open class CertificatePayloadTls13(
    public var context: PayloadU8,
    public var entries: List<CertificateEntry>,
) : Codec<CertificatePayloadTls13> {
    public override fun encode(bytes: MutableList<UByte>) {
        this.context.encode(bytes)
        this.entries.encode(bytes)
    }

    public open fun intoOwned(): CertificatePayloadTls13 = CertificatePayloadTls13(context = this.context, entries = this.entries.map({ it.intoOwned() }).toMutableList())

    public open fun endEntityOcsp(): List<UByte> {
        val entry = this.entries.first() ?: return mutableListOf()
        return entry.extensions.status.asRef().map({ status ->
            status.ocspResponse.first.clone().intoVec()
        }).unwrapOrDefault()
    }

    public open fun intoCertificateChain(): CertificateChain = CertificateChain(this.entries.map({ e -> e.cert }).toMutableList())

    public companion object {
        public fun read(r: Reader): Result<CertificatePayloadTls13, InvalidMessage> {
            return Result.Ok<CertificatePayloadTls13, InvalidMessage>(CertificatePayloadTls13(context = when (val tryResult = PayloadU8.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CertificatePayloadTls13, InvalidMessage>(tryResult.errValue()) }, entries = when (val tryResult = Vec.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CertificatePayloadTls13, InvalidMessage>(tryResult.errValue()) }))
        }

        public fun new(certs: Any, ocspResponse: List<UByte>?): CertificatePayloadTls13 =
            CertificatePayloadTls13(context = PayloadU8.empty(), entries = (certs.zip(ocspResponse?.let({ it }).chain(Iter.repeat(null))))?.let({ (cert, ocsp) ->
                var e = CertificateEntry.new(cert.clone())
                if (ocsp != null) {
                    val ocsp1 = ocsp
                    e.extensions.status = CertificateStatus.new(ocsp1)
                }
                e
            }).toMutableList())
    }
}

/**
 * Describes supported key exchange mechanisms.
 */
public sealed class KeyExchangeAlgorithm {
    /**
     * Diffie-Hellman Key exchange (with only known parameters as defined in [RFC 7919]).
     *
     * [RFC 7919]: https://datatracker.ietf.org/doc/html/rfc7919
     */
    public data object Dhe : KeyExchangeAlgorithm()
    /**
     * Key exchange performed via elliptic curve Diffie-Hellman.
     */
    public data object Ecdhe : KeyExchangeAlgorithm()

    public fun rustEquals(other: KeyExchangeAlgorithm): Boolean = this == other

    private fun kmDiscriminant(): Int =
        when (this) {
        Dhe -> 0
        Ecdhe -> 1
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

public var ALL_KEY_EXCHANGE_ALGORITHMS: List<KeyExchangeAlgorithm> = listOf(KeyExchangeAlgorithm.Ecdhe, KeyExchangeAlgorithm.Dhe)

// We don't support arbitrary curves.  It's a terrible
// idea and unnecessary attack surface.  Please,
// get a grip.
public open class EcParameters(
    public var curveType: ECCurveType,
    public var namedGroup: NamedGroup,
) : Codec<EcParameters> {
    public override fun encode(bytes: MutableList<UByte>) {
        this.curveType.encode(bytes)
        this.namedGroup.encode(bytes)
    }

    public companion object {
        public fun read(r: Reader): Result<EcParameters, InvalidMessage> {
            val ct = when (val tryResult = ECCurveType.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<EcParameters, InvalidMessage>(tryResult.errValue()) }
            if (ct != ECCurveType.NamedCurve) {
                return Result.Err<EcParameters, InvalidMessage>(InvalidMessage.UnsupportedCurveType)
            }
            val grp = when (val tryResult = NamedGroup.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<EcParameters, InvalidMessage>(tryResult.errValue()) }
            return Result.Ok<EcParameters, InvalidMessage>(EcParameters(curveType = ct, namedGroup = grp))
        }
    }
}

public interface KxDecode<T> {
    /**
     * Decode a key exchange message given the keyExchange `algo`
     */
    public fun decode(r: Reader, algo: KeyExchangeAlgorithm): Result<T, InvalidMessage>
}

public sealed class ClientKeyExchangeParams : KxDecode<ClientKeyExchangeParams> {
    public data class Ecdh(public var value: ClientEcdhParams) : ClientKeyExchangeParams()
    public data class Dh(public var value: ClientDhParams) : ClientKeyExchangeParams()

    public open fun pubKey(): List<UByte> =
        when (this) {
            is Ecdh -> {
                val (ecdh) = this as Ecdh
                ecdh.public.field0
            }
            is Dh -> {
                val (dh) = this as Dh
                dh.public.first
            }
        }

    public open fun encode(buf: MutableList<UByte>) {
        when (this) {
            is Ecdh -> {
                val (ecdh) = this as Ecdh
                ecdh.encode(buf)
            }
            is Dh -> {
                val (dh) = this as Dh
                dh.encode(buf)
            }
        }
    }

    public companion object {
        public fun decode(r: Reader, algo: KeyExchangeAlgorithm): Result<ClientKeyExchangeParams, InvalidMessage> {
            return Result.Ok<ClientKeyExchangeParams, InvalidMessage>(when (algo) {
                ECDHE -> ClientKeyExchangeParams.Ecdh(when (val tryResult = ClientEcdhParams.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ClientKeyExchangeParams, InvalidMessage>(tryResult.errValue()) })
                DHE -> ClientKeyExchangeParams.Dh(when (val tryResult = ClientDhParams.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ClientKeyExchangeParams, InvalidMessage>(tryResult.errValue()) })
            })
        }
    }
}

public open class ClientEcdhParams internal constructor(
    publicCtorArg: PayloadU8<NonEmpty>,
) : Codec<ClientEcdhParams> {
    /**
     * RFC4492: `opaque point<1 .. 2 ^ 8 - 1>;`
     */
    public var public: PayloadU8<NonEmpty> = publicCtorArg
        internal set

    public override fun encode(bytes: MutableList<UByte>) {
        this.public.encode(bytes)
    }

    public companion object {
        public operator fun invoke(
            public: PayloadU8<NonEmpty>,
        ): ClientEcdhParams = ClientEcdhParams(
            publicCtorArg = public,
        )

        public fun read(r: Reader): Result<ClientEcdhParams, InvalidMessage> {
            val pb = when (val tryResult = PayloadU8.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ClientEcdhParams, InvalidMessage>(tryResult.errValue()) }
            return Result.Ok<ClientEcdhParams, InvalidMessage>(ClientEcdhParams(public = pb))
        }
    }
}

public open class ClientDhParams internal constructor(
    publicCtorArg: PayloadU16<NonEmpty>,
) : Codec<ClientDhParams> {
    /**
     * RFC5246: `opaque dhYc<1 .. 2 ^ 16 - 1>;`
     */
    public var public: PayloadU16<NonEmpty> = publicCtorArg
        internal set

    public override fun encode(bytes: MutableList<UByte>) {
        this.public.encode(bytes)
    }

    public companion object {
        public operator fun invoke(
            public: PayloadU16<NonEmpty>,
        ): ClientDhParams = ClientDhParams(
            publicCtorArg = public,
        )

        public fun read(r: Reader): Result<ClientDhParams, InvalidMessage> {
            return Result.Ok<ClientDhParams, InvalidMessage>(ClientDhParams(public = when (val tryResult = PayloadU16.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ClientDhParams, InvalidMessage>(tryResult.errValue()) }))
        }
    }
}

public open class ServerEcdhParams internal constructor(
    public var curveParams: EcParameters,
    publicCtorArg: PayloadU8<NonEmpty>,
) : Codec<ServerEcdhParams> {
    /**
     * RFC4492: `opaque point<1 .. 2 ^ 8 - 1>;`
     */
    public var public: PayloadU8<NonEmpty> = publicCtorArg
        internal set

    public override fun encode(bytes: MutableList<UByte>) {
        this.curveParams.encode(bytes)
        this.public.encode(bytes)
    }

    public companion object {
        public operator fun invoke(
            curveParams: EcParameters,
            public: PayloadU8<NonEmpty>,
        ): ServerEcdhParams = ServerEcdhParams(
            curveParams = curveParams,
            publicCtorArg = public,
        )

        public fun new(kx: ActiveKeyExchange): ServerEcdhParams = ServerEcdhParams(curveParams = EcParameters(curveType = ECCurveType.NamedCurve, namedGroup = kx.group()), public = PayloadU8.new(kx.pubKey().toVec()))

        public fun read(r: Reader): Result<ServerEcdhParams, InvalidMessage> {
            val cp = when (val tryResult = EcParameters.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerEcdhParams, InvalidMessage>(tryResult.errValue()) }
            val pb = when (val tryResult = PayloadU8.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerEcdhParams, InvalidMessage>(tryResult.errValue()) }
            return Result.Ok<ServerEcdhParams, InvalidMessage>(ServerEcdhParams(curveParams = cp, public = pb))
        }
    }
}

public open class ServerDhParams internal constructor(
    dhPCtorArg: PayloadU16<NonEmpty>,
    dhGCtorArg: PayloadU16<NonEmpty>,
    dhYsCtorArg: PayloadU16<NonEmpty>,
) : Codec<ServerDhParams> {
    /**
     * RFC5246: `opaque dhP<1 .. 2 ^ 16 - 1>;`
     */
    public var dhP: PayloadU16<NonEmpty> = dhPCtorArg
        internal set

    /**
     * RFC5246: `opaque dhG<1 .. 2 ^ 16 - 1>;`
     */
    public var dhG: PayloadU16<NonEmpty> = dhGCtorArg
        internal set

    /**
     * RFC5246: `opaque dhYs<1 .. 2 ^ 16 - 1>;`
     */
    public var dhYs: PayloadU16<NonEmpty> = dhYsCtorArg
        internal set

    public open fun asFfdheGroup(): FfdheGroup = FfdheGroup.fromParamsTrimmingLeadingZeros(this.dhP.field0, this.dhG.field0)

    public override fun encode(bytes: MutableList<UByte>) {
        this.dhP.encode(bytes)
        this.dhG.encode(bytes)
        this.dhYs.encode(bytes)
    }

    public companion object {
        public operator fun invoke(
            dhP: PayloadU16<NonEmpty>,
            dhG: PayloadU16<NonEmpty>,
            dhYs: PayloadU16<NonEmpty>,
        ): ServerDhParams = ServerDhParams(
            dhPCtorArg = dhP,
            dhGCtorArg = dhG,
            dhYsCtorArg = dhYs,
        )

        public fun new(kx: ActiveKeyExchange): ServerDhParams {
            val params = kx.ffdheGroup() ?: error("invalid NamedGroup for DHE key exchange: ${kx.group()}")
            return ServerDhParams(dhP = PayloadU16.new(params.p.toVec()), dhG = PayloadU16.new(params.g.toVec()), dhYs = PayloadU16.new(kx.pubKey().toVec()))
        }

        public fun read(r: Reader): Result<ServerDhParams, InvalidMessage> {
            return Result.Ok<ServerDhParams, InvalidMessage>(ServerDhParams(dhP = when (val tryResult = PayloadU16.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerDhParams, InvalidMessage>(tryResult.errValue()) }, dhG = when (val tryResult = PayloadU16.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerDhParams, InvalidMessage>(tryResult.errValue()) }, dhYs = when (val tryResult = PayloadU16.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerDhParams, InvalidMessage>(tryResult.errValue()) }))
        }
    }
}

public sealed class ServerKeyExchangeParams : KxDecode<ServerKeyExchangeParams> {
    public data class Ecdh(public var value: ServerEcdhParams) : ServerKeyExchangeParams()
    public data class Dh(public var value: ServerDhParams) : ServerKeyExchangeParams()

    public open fun pubKey(): List<UByte> =
        when (this) {
            is Ecdh -> {
                val (ecdh) = this as Ecdh
                ecdh.public.field0
            }
            is Dh -> {
                val (dh) = this as Dh
                dh.dhYs.field0
            }
        }

    public open fun encode(buf: MutableList<UByte>) {
        when (this) {
            is Ecdh -> {
                val (ecdh) = this as Ecdh
                ecdh.encode(buf)
            }
            is Dh -> {
                val (dh) = this as Dh
                dh.encode(buf)
            }
        }
    }

    public companion object {
        public fun new(kx: ActiveKeyExchange): ServerKeyExchangeParams =
            when (kx.group().keyExchangeAlgorithm()) {
                KeyExchangeAlgorithm.Dhe -> ServerKeyExchangeParams.Dh(ServerDhParams.new(kx))
                KeyExchangeAlgorithm.Ecdhe -> ServerKeyExchangeParams.Ecdh(ServerEcdhParams.new(kx))
            }

        public fun decode(r: Reader, algo: KeyExchangeAlgorithm): Result<ServerKeyExchangeParams, InvalidMessage> {
            return Result.Ok<ServerKeyExchangeParams, InvalidMessage>(when (algo) {
                ECDHE -> ServerKeyExchangeParams.Ecdh(when (val tryResult = ServerEcdhParams.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerKeyExchangeParams, InvalidMessage>(tryResult.errValue()) })
                DHE -> ServerKeyExchangeParams.Dh(when (val tryResult = ServerDhParams.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerKeyExchangeParams, InvalidMessage>(tryResult.errValue()) })
            })
        }
    }
}

public open class ServerKeyExchange(
    public var params: ServerKeyExchangeParams,
    public var dss: DigitallySignedStruct,
) {
    public open fun encode(buf: MutableList<UByte>) {
        this.params.encode(buf)
        this.dss.encode(buf)
    }

    public companion object
}

public sealed class ServerKeyExchangePayload : Codec<ServerKeyExchangePayload> {
    public data class Known(public var value: ServerKeyExchange) : ServerKeyExchangePayload()
    public data class Unknown(public var value: Payload) : ServerKeyExchangePayload()

    public override fun encode(bytes: MutableList<UByte>) {
        when (this) {
            is Known -> {
                val (x) = this as Known
                x.encode(bytes)
            }
            is Unknown -> {
                val (x1) = this as Unknown
                x1.encode(bytes)
            }
        }
    }

    public open fun unwrapGivenKxa(kxa: KeyExchangeAlgorithm): ServerKeyExchange? {
        if (this is Unknown) {
            val (unk) = this
            val rd = Reader.init(unk.bytes())
            val result = ServerKeyExchange(params = (ServerKeyExchangeParams.decode(rd, kxa).ok() ?: return null), dss = (DigitallySignedStruct.read(rd).ok() ?: return null))
            if (!rd.anyLeft()) {
                return result
            }
        }
        return null
    }

    public companion object {
        public fun from(value: ServerKeyExchange): ServerKeyExchangePayload = ServerKeyExchangePayload.Known(value)

        public fun read(r: Reader): Result<ServerKeyExchangePayload, InvalidMessage> {
            // read as Unknown, fully parse when we know the
            // KeyExchangeAlgorithm
            return Result.Ok<ServerKeyExchangePayload, InvalidMessage>(ServerKeyExchangePayload.Unknown(Payload.read(r).intoOwned()))
        }
    }
}

/**
 * RFC5246: `ClientCertificateType certificateTypes<1 .. 2 ^ 8 - 1>;`
 */
public val SIZE_LEN11: ListLength = ListLength.NonZeroU8(emptyError = InvalidMessage.IllegalEmptyList("ClientCertificateTypes"))

/**
 * A `DistinguishedName` is a `List<UByte>` wrapped in internal types.
 *
 * It contains the DER or BER encoded [`Subject` field from RFC 5280](https://datatracker.ietf.org/doc/html/rfc5280#section-4.1.2.6)
 * for a single certificate. The Subject field is [encoded as an RFC 5280 `Name`](https://datatracker.ietf.org/doc/html/rfc5280#page-116).
 * It can be decoded using [x509-parser's FromDer trait](https://docs.rs/x509-parser/latest/x509Parser/prelude/trait.FromDer.html).
 *
 * ```ignore
 * for name in distinguishedNames {
 *     use x509Parser.prelude.FromDer;
 *     println("{}", x509Parser.x509.X509Name.fromDer(&name.0)?.1);
 * }
 * ```
 *
 * The TLS encoding is defined in RFC5246: `opaque DistinguishedName<1 .. 2 ^ 16 - 1>;`
 */
public open class DistinguishedName internal constructor(
    valueCtorArg: PayloadU16<NonEmpty>,
) : AsRef<List<UByte>>, Codec<DistinguishedName>, TlsListElement {
    public var value: PayloadU16<NonEmpty> = valueCtorArg
        internal set

    public var field0: PayloadU16<NonEmpty>
        get() = value
        set(v) {
            value = v
        }

    public open fun clone(): DistinguishedName = DistinguishedName(value)

    public open fun asRef(): List<UByte> = this.value.field0.asSlice()

    public override fun encode(bytes: MutableList<UByte>) {
        this.value.encode(bytes)
    }

    public companion object {
        public operator fun invoke(
            value: PayloadU16<NonEmpty>,
        ): DistinguishedName = DistinguishedName(
            valueCtorArg = value,
        )

        public fun from(v: List<UByte>): DistinguishedName = DistinguishedName(PayloadU16.new(v))

        public fun read(r: Reader): Result<DistinguishedName, InvalidMessage> {
            return Result.Ok<DistinguishedName, InvalidMessage>(DistinguishedName(when (val tryResult = PayloadU16.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<DistinguishedName, InvalidMessage>(tryResult.errValue()) }))
        }

        /**
         * Create a [DistinguishedName] after prepending its outer SEQUENCE encoding.
         *
         * This can be decoded using [x509-parser's FromDer trait](https://docs.rs/x509-parser/latest/x509Parser/prelude/trait.FromDer.html).
         *
         * ```ignore
         * use x509Parser.prelude.FromDer;
         * println("{}", x509Parser.x509.X509Name.fromDer(dn.asRef())?.1);
         * ```
         */
        public fun inSequence(bytes: List<UByte>): DistinguishedName = DistinguishedName(PayloadU16.new(wrapInSequence(bytes)))

        /**
         * RFC8446: `DistinguishedName authorities<3 .. 2 ^ 16 - 1>;` however,
         * RFC5246: `DistinguishedName certificateAuthorities<0 .. 2 ^ 16 - 1>;`
         */
        public val SIZE_LEN: ListLength = ListLength.U16
    }
}

public open class CertificateRequestPayload(
    public var certtypes: List<ClientCertificateType>,
    public var sigschemes: List<SignatureScheme>,
    public var canames: List<DistinguishedName>,
) : Codec<CertificateRequestPayload> {
    public override fun encode(bytes: MutableList<UByte>) {
        this.certtypes.encode(bytes)
        this.sigschemes.encode(bytes)
        this.canames.encode(bytes)
    }

    public companion object {
        public fun read(r: Reader): Result<CertificateRequestPayload, InvalidMessage> {
            val certtypes = when (val tryResult = Vec.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CertificateRequestPayload, InvalidMessage>(tryResult.errValue()) }
            val sigschemes = when (val tryResult = Vec.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CertificateRequestPayload, InvalidMessage>(tryResult.errValue()) }
            val canames = when (val tryResult = Vec.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CertificateRequestPayload, InvalidMessage>(tryResult.errValue()) }
            return if (sigschemes.isEmpty()) {
                warn("meaningless CertificateRequest message")
                Result.Err<CertificateRequestPayload, InvalidMessage>(InvalidMessage.NoSignatureSchemes)
            } else {
                Result.Ok<CertificateRequestPayload, InvalidMessage>(CertificateRequestPayload(certtypes = certtypes, sigschemes = sigschemes, canames = canames))
            }
        }
    }
}

public open class CertificateRequestExtensions(
    public var signatureAlgorithms: List<SignatureScheme>?,
    public var authorityNames: List<DistinguishedName>?,
    public var certificateCompressionAlgorithms: List<CertificateCompressionAlgorithm>?,
) : Codec<CertificateRequestExtensions> {
    public open fun clone(): CertificateRequestExtensions = CertificateRequestExtensions(signatureAlgorithms, authorityNames, certificateCompressionAlgorithms)

    /**
     * Reads one extension typ, length and body from `r`.
     *
     * Unhandled extensions (according to `readExtensionBody()` are inserted into `unknownExtensions`)
     */
    public open fun readOne(r: Reader, unknown: (ExtensionType) -> Result<Unit, InvalidMessage>): Result<ExtensionType, InvalidMessage> {
        val typ = when (val tryResult = ExtensionType.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>(tryResult.errValue()) }
        val len = Int.from(when (val tryResult = UShort.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>(tryResult.errValue()) })
        val extBody = when (val tryResult = r.sub(len)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>((tryResult.errValue() as InvalidMessage)); else -> error("Unexpected Result variant: $tryResult") }
        when (when (val tryResult = this.readExtensionBody(typ, extBody)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>(tryResult.errValue()) }) {
            true -> when (val tryResult = extBody.expectEmpty("CertificateRequestExtensions")) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>(tryResult.errValue()) }
            false -> when (val tryResult = unknown(typ)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>(tryResult.errValue()) }
        }
        return Result.Ok<ExtensionType, InvalidMessage>(typ)
    }

    /**
     * Reads one extension body for an extension named by `typ`.
     *
     * Returns `true` if handled, `false` otherwise.
     *
     * `r` is fully consumed if `typ` is unhandled.
     */
    public open fun readExtensionBody(typ: ExtensionType, r: Reader): Result<Boolean, InvalidMessage> {
        when (typ) {
            ExtensionType.SignatureAlgorithms -> when (val tryResult = CertificateRequestExtensions.readOnce(r, ExtensionType.SignatureAlgorithms, this.signatureAlgorithms)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.CertificateAuthorities -> when (val tryResult = CertificateRequestExtensions.readOnce(r, ExtensionType.CertificateAuthorities, this.authorityNames)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            ExtensionType.CompressCertificate -> when (val tryResult = CertificateRequestExtensions.readOnce(r, ExtensionType.CompressCertificate, this.certificateCompressionAlgorithms)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            else -> {
                r.rest()
                return Result.Ok<Boolean, InvalidMessage>(false)
            }
        }
        return Result.Ok<Boolean, InvalidMessage>(true)
    }

    /**
     * Encode one extension body for `typ` into `output`.
     *
     * Adds nothing to `output` if `typ` is absent from this
     * struct, either because it is `None` or unhandled by
     * this struct.
     */
    public open fun encodeOne(typ: ExtensionType, output: MutableList<UByte>) {
        when (typ) {
            ExtensionType.SignatureAlgorithms -> when (val matchVal = this.signatureAlgorithms) {
                null -> {}
                else -> {
                    val item = matchVal
                    typ.encode(output)
                    item.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.CertificateAuthorities -> when (val matchVal1 = this.authorityNames) {
                null -> {}
                else -> {
                    val item1 = matchVal1
                    typ.encode(output)
                    item1.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            ExtensionType.CompressCertificate -> when (val matchVal2 = this.certificateCompressionAlgorithms) {
                null -> {}
                else -> {
                    val item2 = matchVal2
                    typ.encode(output)
                    item2.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            else -> {}
        }
    }

    /**
     * Return a list of extensions whose items are `Some`
     */
    public open fun collectUsed(): List<ExtensionType> {
        val r = ArrayList<ExtensionType>(CertificateRequestExtensions.ALL_EXTENSIONS.len())
        when (val matchVal = this.signatureAlgorithms) {
            null -> {}
            else -> {
                r.add(ExtensionType.SignatureAlgorithms)
            }
        }
        when (val matchVal1 = this.authorityNames) {
            null -> {}
            else -> {
                r.add(ExtensionType.CertificateAuthorities)
            }
        }
        when (val matchVal2 = this.certificateCompressionAlgorithms) {
            null -> {}
            else -> {
                r.add(ExtensionType.CompressCertificate)
            }
        }
        return r
    }

    /**
     * Clone the value of the extension identified by `typ` from `source` to `self`.
     *
     * Does nothing if `typ` is not an extension handled by this object.
     */
    public open fun cloneOne(source: CertificateRequestExtensions, typ: ExtensionType) {
        when (typ) {
            ExtensionType.SignatureAlgorithms -> this.signatureAlgorithms = source.signatureAlgorithms
            ExtensionType.CertificateAuthorities -> this.authorityNames = source.authorityNames
            ExtensionType.CompressCertificate -> this.certificateCompressionAlgorithms = source.certificateCompressionAlgorithms
            else -> {}
        }
    }

    /**
     * Remove the extension identified by `typ` from `self`.
     */
    public open fun clear(typ: ExtensionType) {
        when (typ) {
            ExtensionType.SignatureAlgorithms -> this.signatureAlgorithms = null
            ExtensionType.CertificateAuthorities -> this.authorityNames = null
            ExtensionType.CompressCertificate -> this.certificateCompressionAlgorithms = null
            else -> {}
        }
    }

    /**
     * Return true if all present extensions are named in `allowed`
     */
    public open fun onlyContains(allowed: List<ExtensionType>): Boolean {
        when (val matchVal = this.signatureAlgorithms) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.SignatureAlgorithms)) {
                    return false
                }
            }
        }
        when (val matchVal1 = this.authorityNames) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.CertificateAuthorities)) {
                    return false
                }
            }
        }
        when (val matchVal2 = this.certificateCompressionAlgorithms) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.CompressCertificate)) {
                    return false
                }
            }
        }
        return true
    }

    /**
     * Return true if any extension named in `exts` is present.
     */
    public open fun containsAny(exts: List<ExtensionType>): Boolean {
        for (e in exts) {
            if (this.contains(e)) {
                return true
            }
        }
        return false
    }

    public open fun contains(e: ExtensionType): Boolean =
        when (e) {
            ExtensionType.SignatureAlgorithms -> this.signatureAlgorithms != null
            ExtensionType.CertificateAuthorities -> this.authorityNames != null
            ExtensionType.CompressCertificate -> this.certificateCompressionAlgorithms != null
            else -> false
        }

    public open fun fmt(f: StringBuilder) {
        val ds = DebugStruct(f, "CertificateRequestExtensions")
        when (val matchVal = this.signatureAlgorithms) {
            null -> {}
            else -> {
                val ext = matchVal
                ds.field("signature_algorithms", ext)
            }
        }
        when (val matchVal1 = this.authorityNames) {
            null -> {}
            else -> {
                val ext1 = matchVal1
                ds.field("authority_names", ext1)
            }
        }
        when (val matchVal2 = this.certificateCompressionAlgorithms) {
            null -> {}
            else -> {
                val ext2 = matchVal2
                ds.field("certificate_compression_algorithms", ext2)
            }
        }
        ds.finishNonExhaustive()
    }

    public override fun encode(bytes: MutableList<UByte>) {
        val extensions = LengthPrefixedBuffer.new(ListLength.U16, bytes)
        for (ext in CertificateRequestExtensions.ALL_EXTENSIONS) {
            this.encodeOne(ext, extensions.buf)
        }
    }

    public companion object {
        /**
         * Decode `r` as `T` into `out`, only if `out` is `None`.
         */
        public fun <T> readOnce(r: Reader, id: ExtensionType, out: T?, readTFn: (Reader) -> Result<T, InvalidMessage>): Result<Unit, InvalidMessage> where T : Codec<T> {
            var out1 = out
            if (out1 != null) {
                return Result.Err<Unit, InvalidMessage>(InvalidMessage.DuplicateExtension(UShort.from(id)))
            }
            out1 = when (val tryResult = readTFn(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, InvalidMessage>(tryResult.errValue()) }
            return Result.Ok<Unit, InvalidMessage>(Unit)
        }

        /**
         * Every `ExtensionType` this structure may encode/decode.
         */
        public val ALL_EXTENSIONS: List<ExtensionType> = listOf(ExtensionType.SignatureAlgorithms, ExtensionType.CertificateAuthorities, ExtensionType.CompressCertificate)

        public fun read(r: Reader): Result<CertificateRequestExtensions, InvalidMessage> {
            val out = CertificateRequestExtensions.default()
            val checker = DuplicateExtensionChecker.new()
            val len = Int.from(when (val tryResult = UShort.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CertificateRequestExtensions, InvalidMessage>(tryResult.errValue()) })
            val sub = when (val tryResult = r.sub(len)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CertificateRequestExtensions, InvalidMessage>((tryResult.errValue() as InvalidMessage)); else -> error("Unexpected Result variant: $tryResult") }
            while (sub.anyLeft()) {
                when (val tryResult = out.readOne(sub, { unknown -> checker.check(unknown) })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CertificateRequestExtensions, InvalidMessage>(tryResult.errValue()) }
            }
            if (out.signatureAlgorithms.asRef().map({ algs -> algs.isEmpty() }).unwrapOrDefault()) {
                return Result.Err<CertificateRequestExtensions, InvalidMessage>(InvalidMessage.NoSignatureSchemes)
            }
            return Result.Ok<CertificateRequestExtensions, InvalidMessage>(out)
        }
    }
}

public open class CertificateRequestPayloadTls13(
    public var context: PayloadU8,
    public var extensions: CertificateRequestExtensions,
) : Codec<CertificateRequestPayloadTls13> {
    public override fun encode(bytes: MutableList<UByte>) {
        this.context.encode(bytes)
        this.extensions.encode(bytes)
    }

    public companion object {
        public fun read(r: Reader): Result<CertificateRequestPayloadTls13, InvalidMessage> {
            val context = when (val tryResult = PayloadU8.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CertificateRequestPayloadTls13, InvalidMessage>(tryResult.errValue()) }
            val extensions = when (val tryResult = CertificateRequestExtensions.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CertificateRequestPayloadTls13, InvalidMessage>(tryResult.errValue()) }
            return Result.Ok<CertificateRequestPayloadTls13, InvalidMessage>(CertificateRequestPayloadTls13(context = context, extensions = extensions))
        }
    }
}

// -- NewSessionTicket --
public open class NewSessionTicketPayload(
    public var lifetimeHint: UInt,
    // Tickets can be large (KB), so we deserialise this straight
    // into an Arc, so it can be passed directly into the client's
    // session object without copying.
    public var ticket: PayloadU16,
) : Codec<NewSessionTicketPayload> {
    public override fun encode(bytes: MutableList<UByte>) {
        this.lifetimeHint.encode(bytes)
        this.ticket.encode(bytes)
    }

    public companion object {
        public fun new(lifetimeHint: UInt, ticket: List<UByte>): NewSessionTicketPayload = NewSessionTicketPayload(lifetimeHint = lifetimeHint, ticket = PayloadU16.new(ticket))

        public fun read(r: Reader): Result<NewSessionTicketPayload, InvalidMessage> {
            val lifetime = when (val tryResult = UInt.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<NewSessionTicketPayload, InvalidMessage>(tryResult.errValue()) }
            val ticket = when (val tryResult = PayloadU16.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<NewSessionTicketPayload, InvalidMessage>(tryResult.errValue()) }
            return Result.Ok<NewSessionTicketPayload, InvalidMessage>(NewSessionTicketPayload(lifetimeHint = lifetime, ticket = ticket))
        }
    }
}

public open class NewSessionTicketExtensions(
    public var maxEarlyDataSize: UInt?,
) : Codec<NewSessionTicketExtensions> {
    public open fun clone(): NewSessionTicketExtensions = NewSessionTicketExtensions(maxEarlyDataSize)

    /**
     * Reads one extension typ, length and body from `r`.
     *
     * Unhandled extensions (according to `readExtensionBody()` are inserted into `unknownExtensions`)
     */
    public open fun readOne(r: Reader, unknown: (ExtensionType) -> Result<Unit, InvalidMessage>): Result<ExtensionType, InvalidMessage> {
        val typ = when (val tryResult = ExtensionType.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>(tryResult.errValue()) }
        val len = Int.from(when (val tryResult = UShort.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>(tryResult.errValue()) })
        val extBody = when (val tryResult = r.sub(len)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>((tryResult.errValue() as InvalidMessage)); else -> error("Unexpected Result variant: $tryResult") }
        when (when (val tryResult = this.readExtensionBody(typ, extBody)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>(tryResult.errValue()) }) {
            true -> when (val tryResult = extBody.expectEmpty("NewSessionTicketExtensions")) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>(tryResult.errValue()) }
            false -> when (val tryResult = unknown(typ)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ExtensionType, InvalidMessage>(tryResult.errValue()) }
        }
        return Result.Ok<ExtensionType, InvalidMessage>(typ)
    }

    /**
     * Reads one extension body for an extension named by `typ`.
     *
     * Returns `true` if handled, `false` otherwise.
     *
     * `r` is fully consumed if `typ` is unhandled.
     */
    public open fun readExtensionBody(typ: ExtensionType, r: Reader): Result<Boolean, InvalidMessage> {
        when (typ) {
            ExtensionType.EarlyData -> when (val tryResult = NewSessionTicketExtensions.readOnce(r, ExtensionType.EarlyData, this.maxEarlyDataSize)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, InvalidMessage>(tryResult.errValue()) }
            else -> {
                r.rest()
                return Result.Ok<Boolean, InvalidMessage>(false)
            }
        }
        return Result.Ok<Boolean, InvalidMessage>(true)
    }

    /**
     * Encode one extension body for `typ` into `output`.
     *
     * Adds nothing to `output` if `typ` is absent from this
     * struct, either because it is `None` or unhandled by
     * this struct.
     */
    public open fun encodeOne(typ: ExtensionType, output: MutableList<UByte>) {
        when (typ) {
            ExtensionType.EarlyData -> when (val matchVal = this.maxEarlyDataSize) {
                null -> {}
                else -> {
                    val item = matchVal
                    typ.encode(output)
                    item.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf)
                }
            }
            else -> {}
        }
    }

    /**
     * Return a list of extensions whose items are `Some`
     */
    public open fun collectUsed(): List<ExtensionType> {
        val r = ArrayList<ExtensionType>(NewSessionTicketExtensions.ALL_EXTENSIONS.len())
        when (val matchVal = this.maxEarlyDataSize) {
            null -> {}
            else -> {
                r.add(ExtensionType.EarlyData)
            }
        }
        return r
    }

    /**
     * Clone the value of the extension identified by `typ` from `source` to `self`.
     *
     * Does nothing if `typ` is not an extension handled by this object.
     */
    public open fun cloneOne(source: NewSessionTicketExtensions, typ: ExtensionType) {
        when (typ) {
            ExtensionType.EarlyData -> this.maxEarlyDataSize = source.maxEarlyDataSize
            else -> {}
        }
    }

    /**
     * Remove the extension identified by `typ` from `self`.
     */
    public open fun clear(typ: ExtensionType) {
        when (typ) {
            ExtensionType.EarlyData -> this.maxEarlyDataSize = null
            else -> {}
        }
    }

    /**
     * Return true if all present extensions are named in `allowed`
     */
    public open fun onlyContains(allowed: List<ExtensionType>): Boolean {
        when (val matchVal = this.maxEarlyDataSize) {
            null -> {}
            else -> {
                if (!allowed.contains(ExtensionType.EarlyData)) {
                    return false
                }
            }
        }
        return true
    }

    /**
     * Return true if any extension named in `exts` is present.
     */
    public open fun containsAny(exts: List<ExtensionType>): Boolean {
        for (e in exts) {
            if (this.contains(e)) {
                return true
            }
        }
        return false
    }

    public open fun contains(e: ExtensionType): Boolean =
        when (e) {
            ExtensionType.EarlyData -> this.maxEarlyDataSize != null
            else -> false
        }

    public open fun fmt(f: StringBuilder) {
        val ds = DebugStruct(f, "NewSessionTicketExtensions")
        when (val matchVal = this.maxEarlyDataSize) {
            null -> {}
            else -> {
                val ext = matchVal
                ds.field("max_early_data_size", ext)
            }
        }
        ds.finishNonExhaustive()
    }

    public override fun encode(bytes: MutableList<UByte>) {
        val extensions = LengthPrefixedBuffer.new(ListLength.U16, bytes)
        for (ext in NewSessionTicketExtensions.ALL_EXTENSIONS) {
            this.encodeOne(ext, extensions.buf)
        }
    }

    public companion object {
        /**
         * Decode `r` as `T` into `out`, only if `out` is `None`.
         */
        public fun <T> readOnce(r: Reader, id: ExtensionType, out: T?, readTFn: (Reader) -> Result<T, InvalidMessage>): Result<Unit, InvalidMessage> where T : Codec<T> {
            var out1 = out
            if (out1 != null) {
                return Result.Err<Unit, InvalidMessage>(InvalidMessage.DuplicateExtension(UShort.from(id)))
            }
            out1 = when (val tryResult = readTFn(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, InvalidMessage>(tryResult.errValue()) }
            return Result.Ok<Unit, InvalidMessage>(Unit)
        }

        /**
         * Every `ExtensionType` this structure may encode/decode.
         */
        public val ALL_EXTENSIONS: List<ExtensionType> = listOf(ExtensionType.EarlyData)

        public fun read(r: Reader): Result<NewSessionTicketExtensions, InvalidMessage> {
            val out = NewSessionTicketExtensions.default()
            val checker = DuplicateExtensionChecker.new()
            val len = Int.from(when (val tryResult = UShort.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<NewSessionTicketExtensions, InvalidMessage>(tryResult.errValue()) })
            val sub = when (val tryResult = r.sub(len)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<NewSessionTicketExtensions, InvalidMessage>((tryResult.errValue() as InvalidMessage)); else -> error("Unexpected Result variant: $tryResult") }
            while (sub.anyLeft()) {
                when (val tryResult = out.readOne(sub, { unknown -> checker.check(unknown) })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<NewSessionTicketExtensions, InvalidMessage>(tryResult.errValue()) }
            }
            return Result.Ok<NewSessionTicketExtensions, InvalidMessage>(out)
        }
    }
}

public open class NewSessionTicketPayloadTls13(
    public var lifetime: UInt,
    public var ageAdd: UInt,
    public var nonce: PayloadU8,
    public var ticket: PayloadU16,
    public var extensions: NewSessionTicketExtensions,
) : Codec<NewSessionTicketPayloadTls13> {
    public override fun encode(bytes: MutableList<UByte>) {
        this.lifetime.encode(bytes)
        this.ageAdd.encode(bytes)
        this.nonce.encode(bytes)
        this.ticket.encode(bytes)
        this.extensions.encode(bytes)
    }

    public companion object {
        public fun new(lifetime: UInt, ageAdd: UInt, nonce: List<UByte>, ticket: List<UByte>): NewSessionTicketPayloadTls13 = NewSessionTicketPayloadTls13(lifetime = lifetime, ageAdd = ageAdd, nonce = PayloadU8.new(nonce), ticket = PayloadU16.new(ticket), extensions = NewSessionTicketExtensions.default())

        public fun read(r: Reader): Result<NewSessionTicketPayloadTls13, InvalidMessage> {
            val lifetime = when (val tryResult = UInt.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<NewSessionTicketPayloadTls13, InvalidMessage>(tryResult.errValue()) }
            val ageAdd = when (val tryResult = UInt.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<NewSessionTicketPayloadTls13, InvalidMessage>(tryResult.errValue()) }
            val nonce = when (val tryResult = PayloadU8.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<NewSessionTicketPayloadTls13, InvalidMessage>(tryResult.errValue()) }
            // nb. RFC8446: `opaque ticket<1 .. 2 ^ 16 - 1>;`
            val ticket =
                when (val tryResult = run {
                    val matchVal = PayloadU16.read(r)
                    when {
                        matchVal is Result.Err<*, *> && matchVal.errValue() == InvalidMessage.IllegalEmptyValue -> {
                            val errValueVal = matchVal.errValue()
                            Result.Err<NewSessionTicketPayloadTls13, InvalidMessage>(InvalidMessage.EmptyTicketValue)
                        }
                        matchVal is Result.Err<*, *> -> {
                            val err = matchVal.errValue()
                            Result.Err<NewSessionTicketPayloadTls13, InvalidMessage>(err)
                        }
                        else -> {
                            val pl = matchVal.okValue()
                            Result.Ok<NewSessionTicketPayloadTls13, InvalidMessage>(PayloadU16.new(pl.first))
                        }
                    }
                }) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<NewSessionTicketPayloadTls13, InvalidMessage>(tryResult.errValue()) }
            val extensions = when (val tryResult = NewSessionTicketExtensions.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<NewSessionTicketPayloadTls13, InvalidMessage>(tryResult.errValue()) }
            return Result.Ok<NewSessionTicketPayloadTls13, InvalidMessage>(NewSessionTicketPayloadTls13(lifetime = lifetime, ageAdd = ageAdd, nonce = nonce, ticket = ticket, extensions = extensions))
        }
    }
}

// -- RFC6066 certificate status types

/**
 * Only supports OCSP
 */
public open class CertificateStatus(
    public var ocspResponse: PayloadU24,
) : Codec<CertificateStatus> {
    public open fun clone(): CertificateStatus = CertificateStatus(ocspResponse)

    public override fun encode(bytes: MutableList<UByte>) {
        CertificateStatusType.Ocsp.encode(bytes)
        this.ocspResponse.encode(bytes)
    }

    public open fun intoInner(): List<UByte> = this.ocspResponse.value.intoVec()

    public open fun intoOwned(): CertificateStatus = CertificateStatus(ocspResponse = this.ocspResponse.intoOwned())

    public companion object {
        public fun read(r: Reader): Result<CertificateStatus, InvalidMessage> {
            val typ = when (val tryResult = CertificateStatusType.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CertificateStatus, InvalidMessage>(tryResult.errValue()) }
            return when (typ) {
                CertificateStatusType.Ocsp -> Result.Ok<CertificateStatus, InvalidMessage>(CertificateStatus(ocspResponse = when (val tryResult = PayloadU24.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CertificateStatus, InvalidMessage>(tryResult.errValue()) }))
                else -> Result.Err<CertificateStatus, InvalidMessage>(InvalidMessage.InvalidCertificateStatusType)
            }
        }

        public fun new(ocsp: List<UByte>): CertificateStatus = CertificateStatus(ocspResponse = PayloadU24(Payload.Borrowed(ocsp)))
    }
}

// -- RFC8879 compressed certificates
public open class CompressedCertificatePayload(
    public var alg: CertificateCompressionAlgorithm,
    public var uncompressedLen: UInt,
    public var compressed: PayloadU24,
) : Codec<CompressedCertificatePayload> {
    public override fun encode(bytes: MutableList<UByte>) {
        this.alg.encode(bytes)
        io.github.kotlinmania.rustls.msgs.codec.U24(this.uncompressedLen).encode(bytes)
        this.compressed.encode(bytes)
    }

    public open fun intoOwned(): CompressedCertificatePayload = this.copy(compressed = this.compressed.intoOwned())

    public open fun asBorrowed(): CompressedCertificatePayload = CompressedCertificatePayload(alg = this.alg, uncompressedLen = this.uncompressedLen, compressed = PayloadU24(Payload.Borrowed(this.compressed.value.bytes())))

    public companion object {
        public fun read(r: Reader): Result<CompressedCertificatePayload, InvalidMessage> {
            return Result.Ok<CompressedCertificatePayload, InvalidMessage>(CompressedCertificatePayload(alg = when (val tryResult = CertificateCompressionAlgorithm.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CompressedCertificatePayload, InvalidMessage>(tryResult.errValue()) }, uncompressedLen = when (val tryResult = io.github.kotlinmania.rustls.msgs.codec.U24.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CompressedCertificatePayload, InvalidMessage>(tryResult.errValue()) }.first, compressed = when (val tryResult = PayloadU24.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CompressedCertificatePayload, InvalidMessage>(tryResult.errValue()) }))
        }
    }
}

public sealed class HandshakePayload {
    public data object HelloRequest : HandshakePayload()
    public data class ClientHello(public var value: ClientHelloPayload) : HandshakePayload()
    public data class ServerHello(public var value: ServerHelloPayload) : HandshakePayload()
    public data class HelloRetryRequest(public var value: io.github.kotlinmania.rustls.msgs.handshake.HelloRetryRequest) : HandshakePayload()
    public data class Certificate(public var value: CertificateChain) : HandshakePayload()
    public data class CertificateTls13(public var value: CertificatePayloadTls13) : HandshakePayload()
    public data class CompressedCertificate(public var value: CompressedCertificatePayload) : HandshakePayload()
    public data class ServerKeyExchange(public var value: ServerKeyExchangePayload) : HandshakePayload()
    public data class CertificateRequest(public var value: CertificateRequestPayload) : HandshakePayload()
    public data class CertificateRequestTls13(public var value: CertificateRequestPayloadTls13) : HandshakePayload()
    public data class CertificateVerify(public var value: DigitallySignedStruct) : HandshakePayload()
    public data object ServerHelloDone : HandshakePayload()
    public data object EndOfEarlyData : HandshakePayload()
    public data class ClientKeyExchange(public var value: Payload) : HandshakePayload()
    public data class NewSessionTicket(public var value: NewSessionTicketPayload) : HandshakePayload()
    public data class NewSessionTicketTls13(public var value: NewSessionTicketPayloadTls13) : HandshakePayload()
    public data class EncryptedExtensions(public var value: ServerExtensions) : HandshakePayload()
    public data class KeyUpdate(public var value: KeyUpdateRequest) : HandshakePayload()
    public data class Finished(public var value: Payload) : HandshakePayload()
    public data class CertificateStatus(public var value: io.github.kotlinmania.rustls.msgs.handshake.CertificateStatus) : HandshakePayload()
    public data class MessageHash(public var value: Payload) : HandshakePayload()
    public data class Unknown(public var value: Pair<HandshakeType, Payload>) : HandshakePayload()

    public open fun encode(bytes: MutableList<UByte>) {
        when (this) {
            HelloRequest, ServerHelloDone, EndOfEarlyData -> {}
            is io.github.kotlinmania.rustls.server.serverconn.ClientHello -> {
                val (x) = this as io.github.kotlinmania.rustls.server.serverconn.ClientHello
                x.encode(bytes)
            }
            is ServerHello -> {
                val (x1) = this as ServerHello
                x1.encode(bytes)
            }
            is io.github.kotlinmania.rustls.msgs.handshake.HelloRetryRequest -> {
                val (x2) = this as io.github.kotlinmania.rustls.msgs.handshake.HelloRetryRequest
                x2.encode(bytes)
            }
            is Certificate -> {
                val (x3) = this as Certificate
                x3.encode(bytes)
            }
            is CertificateTls13 -> {
                val (x4) = this as CertificateTls13
                x4.encode(bytes)
            }
            is CompressedCertificate -> {
                val (x5) = this as CompressedCertificate
                x5.encode(bytes)
            }
            is io.github.kotlinmania.rustls.msgs.handshake.ServerKeyExchange -> {
                val (x6) = this as io.github.kotlinmania.rustls.msgs.handshake.ServerKeyExchange
                x6.encode(bytes)
            }
            is ClientKeyExchange -> {
                val (x7) = this as ClientKeyExchange
                x7.encode(bytes)
            }
            is CertificateRequest -> {
                val (x8) = this as CertificateRequest
                x8.encode(bytes)
            }
            is CertificateRequestTls13 -> {
                val (x9) = this as CertificateRequestTls13
                x9.encode(bytes)
            }
            is CertificateVerify -> {
                val (x10) = this as CertificateVerify
                x10.encode(bytes)
            }
            is NewSessionTicket -> {
                val (x11) = this as NewSessionTicket
                x11.encode(bytes)
            }
            is NewSessionTicketTls13 -> {
                val (x12) = this as NewSessionTicketTls13
                x12.encode(bytes)
            }
            is EncryptedExtensions -> {
                val (x13) = this as EncryptedExtensions
                x13.encode(bytes)
            }
            is KeyUpdate -> {
                val (x14) = this as KeyUpdate
                x14.encode(bytes)
            }
            is Finished -> {
                val (x15) = this as Finished
                x15.encode(bytes)
            }
            is io.github.kotlinmania.rustls.msgs.handshake.CertificateStatus -> {
                val (x16) = this as io.github.kotlinmania.rustls.msgs.handshake.CertificateStatus
                x16.encode(bytes)
            }
            is MessageHash -> {
                val (x17) = this as MessageHash
                x17.encode(bytes)
            }
            is Unknown -> {
                val x18 = (this as Unknown).value.second
                x18.encode(bytes)
            }
        }
    }

    public open fun handshakeType(): HandshakeType =
        when (this) {
            HelloRequest -> HandshakeType.HelloRequest
            is io.github.kotlinmania.rustls.server.serverconn.ClientHello -> HandshakeType.ClientHello
            is ServerHello -> HandshakeType.ServerHello
            is io.github.kotlinmania.rustls.msgs.handshake.HelloRetryRequest -> HandshakeType.HelloRetryRequest
            is Certificate -> HandshakeType.Certificate
            is CertificateTls13 -> HandshakeType.Certificate
            is CompressedCertificate -> HandshakeType.CompressedCertificate
            is io.github.kotlinmania.rustls.msgs.handshake.ServerKeyExchange -> HandshakeType.ServerKeyExchange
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
            is io.github.kotlinmania.rustls.msgs.handshake.CertificateStatus -> HandshakeType.CertificateStatus
            is MessageHash -> HandshakeType.MessageHash
            is Unknown -> {
                val t = (this as Unknown).value.first
                t
            }
        }

    public open fun wireHandshakeType(): HandshakeType =
        when (val matchVal = this.handshakeType()) {
            // A `HelloRetryRequest` appears on the wire as a `ServerHello` with a magic `random` value.
            HandshakeType.HelloRetryRequest -> HandshakeType.ServerHello
            else -> {
                val other = matchVal
                other
            }
        }

    public open fun intoOwned(): HandshakePayload =
        when (this) {
            HelloRequest -> HelloRequest
            is io.github.kotlinmania.rustls.server.serverconn.ClientHello -> {
                val (x) = this as io.github.kotlinmania.rustls.server.serverconn.ClientHello
                ClientHello(x)
            }
            is ServerHello -> {
                val (x1) = this as ServerHello
                ServerHello(x1)
            }
            is io.github.kotlinmania.rustls.msgs.handshake.HelloRetryRequest -> {
                val (x2) = this as io.github.kotlinmania.rustls.msgs.handshake.HelloRetryRequest
                HelloRetryRequest(x2)
            }
            is Certificate -> {
                val (x3) = this as Certificate
                Certificate(x3.intoOwned())
            }
            is CertificateTls13 -> {
                val (x4) = this as CertificateTls13
                CertificateTls13(x4.intoOwned())
            }
            is CompressedCertificate -> {
                val (x5) = this as CompressedCertificate
                CompressedCertificate(x5.intoOwned())
            }
            is io.github.kotlinmania.rustls.msgs.handshake.ServerKeyExchange -> {
                val (x6) = this as io.github.kotlinmania.rustls.msgs.handshake.ServerKeyExchange
                ServerKeyExchange(x6)
            }
            is CertificateRequest -> {
                val (x7) = this as CertificateRequest
                CertificateRequest(x7)
            }
            is CertificateRequestTls13 -> {
                val (x8) = this as CertificateRequestTls13
                CertificateRequestTls13(x8)
            }
            is CertificateVerify -> {
                val (x9) = this as CertificateVerify
                CertificateVerify(x9)
            }
            ServerHelloDone -> ServerHelloDone
            EndOfEarlyData -> EndOfEarlyData
            is ClientKeyExchange -> {
                val (x10) = this as ClientKeyExchange
                ClientKeyExchange(x10.intoOwned())
            }
            is NewSessionTicket -> {
                val (x11) = this as NewSessionTicket
                NewSessionTicket(x11)
            }
            is NewSessionTicketTls13 -> {
                val (x12) = this as NewSessionTicketTls13
                NewSessionTicketTls13(x12)
            }
            is EncryptedExtensions -> {
                val (x13) = this as EncryptedExtensions
                EncryptedExtensions(x13.intoOwned())
            }
            is KeyUpdate -> {
                val (x14) = this as KeyUpdate
                KeyUpdate(x14)
            }
            is Finished -> {
                val (x15) = this as Finished
                Finished(x15.intoOwned())
            }
            is io.github.kotlinmania.rustls.msgs.handshake.CertificateStatus -> {
                val (x16) = this as io.github.kotlinmania.rustls.msgs.handshake.CertificateStatus
                CertificateStatus(x16.intoOwned())
            }
            is MessageHash -> {
                val (x17) = this as MessageHash
                MessageHash(x17.intoOwned())
            }
            is Unknown -> {
                val t = (this as Unknown).value.first
                val x18 = (this as Unknown).value.second
                Unknown(Pair(t, x18.intoOwned()))
            }
        }
}

public open class HandshakeMessagePayload(
    public var value: HandshakePayload,
) : Codec<HandshakeMessagePayload> {
    public var field0: HandshakePayload
        get() = value
        set(v) {
            value = v
        }

    public override fun encode(bytes: MutableList<UByte>) {
        this.payloadEncode(bytes, Encoding.Standard)
    }

    public open fun encodingForBinderSigning(): List<UByte> {
        val ret = this.getEncoding()
        val retLen = ret.len() - this.totalBinderLength()
        ret.truncate(retLen)
        return ret
    }

    public open fun totalBinderLength(): Int =
        when (val matchVal = this.value) {
            is HandshakePayload.ClientHello -> {
                val (ch) = matchVal
                run {
                    val matchVal1 = ch.presharedKeyOffer
                    when {
                        matchVal1 != null -> {
                            val offer = matchVal1
                            var bindersEncoding = mutableListOf()
                            offer.binders.encode(bindersEncoding)
                            bindersEncoding.size
                        }
                        else -> 0
                    }
                }
            }
            else -> 0
        }

    public open fun payloadEncode(bytes: MutableList<UByte>, encoding: Encoding) {
        // output type, length, and encoded payload
        this.value.wireHandshakeType().encode(bytes)
        val nested = LengthPrefixedBuffer.new(ListLength.U24(max = Int.MAX_VALUE, error = InvalidMessage.MessageTooLarge), bytes)
        when (val matchVal = this.value) {
            // for Server Hello and HelloRetryRequest payloads we need to encode the payload
            // differently based on the purpose of the encoding.
            is HandshakePayload.ServerHello -> {
                val (payload) = matchVal
                payload.payloadEncode(nested.buf, encoding)
            }
            is HandshakePayload.HelloRetryRequest -> {
                val (payload1) = matchVal
                payload1.payloadEncode(nested.buf, encoding)
            }
            // All other payload types are encoded the same regardless of purpose.
            else -> this.value.encode(nested.buf)
        }
    }

    public open fun intoOwned(): HandshakeMessagePayload = HandshakeMessagePayload(this.value.intoOwned())

    public companion object {
        public fun read(r: Reader): Result<HandshakeMessagePayload, InvalidMessage> = HandshakeMessagePayload.readVersion(r, ProtocolVersion.Tlsv12)

        public fun readVersion(r: Reader, vers: ProtocolVersion): Result<HandshakeMessagePayload, InvalidMessage> {
            val typ = when (val tryResult = HandshakeType.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HandshakeMessagePayload, InvalidMessage>(tryResult.errValue()) }
            val len = (when (val tryResult = io.github.kotlinmania.rustls.msgs.codec.U24.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HandshakeMessagePayload, InvalidMessage>(tryResult.errValue()) }.first).toInt()
            val sub = when (val tryResult = r.sub(len)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HandshakeMessagePayload, InvalidMessage>((tryResult.errValue() as InvalidMessage)); else -> error("Unexpected Result variant: $tryResult") }
            val payload =
                when {
                    typ == HandshakeType.HelloRequest && sub.left() == 0 -> HandshakePayload.HelloRequest
                    typ == HandshakeType.ClientHello -> {
                        HandshakePayload.ClientHello(when (val tryResult = ClientHelloPayload.read(sub)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HandshakeMessagePayload, InvalidMessage>(tryResult.errValue()) })
                    }
                    typ == HandshakeType.ServerHello -> {
                        val version = when (val tryResult = ProtocolVersion.read(sub)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HandshakeMessagePayload, InvalidMessage>(tryResult.errValue()) }
                        val random = when (val tryResult = Random.read(sub)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HandshakeMessagePayload, InvalidMessage>(tryResult.errValue()) }
                        if (random == HELLO_RETRY_REQUEST_RANDOM) {
                            val hrr = when (val tryResult = HelloRetryRequest.read(sub)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HandshakeMessagePayload, InvalidMessage>(tryResult.errValue()) }
                            hrr.legacyVersion = version
                            HandshakePayload.HelloRetryRequest(hrr)
                        } else {
                            val shp = when (val tryResult = ServerHelloPayload.read(sub)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HandshakeMessagePayload, InvalidMessage>(tryResult.errValue()) }
                            shp.legacyVersion = version
                            shp.random = random
                            HandshakePayload.ServerHello(shp)
                        }
                    }
                    typ == HandshakeType.Certificate && vers == ProtocolVersion.Tlsv13 -> {
                        val p = when (val tryResult = CertificatePayloadTls13.read(sub)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HandshakeMessagePayload, InvalidMessage>(tryResult.errValue()) }
                        HandshakePayload.CertificateTls13(p)
                    }
                    typ == HandshakeType.Certificate -> {
                        HandshakePayload.Certificate(when (val tryResult = CertificateChain.read(sub)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HandshakeMessagePayload, InvalidMessage>(tryResult.errValue()) })
                    }
                    typ == HandshakeType.ServerKeyExchange -> {
                        val p1 = when (val tryResult = ServerKeyExchangePayload.read(sub)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HandshakeMessagePayload, InvalidMessage>(tryResult.errValue()) }
                        HandshakePayload.ServerKeyExchange(p1)
                    }
                    typ == HandshakeType.ServerHelloDone -> {
                        when (val tryResult = sub.expectEmpty("ServerHelloDone")) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HandshakeMessagePayload, InvalidMessage>(tryResult.errValue()) }
                        HandshakePayload.ServerHelloDone
                    }
                    typ == HandshakeType.ClientKeyExchange -> {
                        HandshakePayload.ClientKeyExchange(Payload.read(sub))
                    }
                    typ == HandshakeType.CertificateRequest && vers == ProtocolVersion.Tlsv13 -> {
                        val p2 = when (val tryResult = CertificateRequestPayloadTls13.read(sub)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HandshakeMessagePayload, InvalidMessage>(tryResult.errValue()) }
                        HandshakePayload.CertificateRequestTls13(p2)
                    }
                    typ == HandshakeType.CertificateRequest -> {
                        val p3 = when (val tryResult = CertificateRequestPayload.read(sub)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HandshakeMessagePayload, InvalidMessage>(tryResult.errValue()) }
                        HandshakePayload.CertificateRequest(p3)
                    }
                    typ == HandshakeType.CompressedCertificate -> HandshakePayload.CompressedCertificate(when (val tryResult = CompressedCertificatePayload.read(sub)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HandshakeMessagePayload, InvalidMessage>(tryResult.errValue()) })
                    typ == HandshakeType.CertificateVerify -> {
                        HandshakePayload.CertificateVerify(when (val tryResult = DigitallySignedStruct.read(sub)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HandshakeMessagePayload, InvalidMessage>(tryResult.errValue()) })
                    }
                    typ == HandshakeType.NewSessionTicket && vers == ProtocolVersion.Tlsv13 -> {
                        val p4 = when (val tryResult = NewSessionTicketPayloadTls13.read(sub)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HandshakeMessagePayload, InvalidMessage>(tryResult.errValue()) }
                        HandshakePayload.NewSessionTicketTls13(p4)
                    }
                    typ == HandshakeType.NewSessionTicket -> {
                        val p5 = when (val tryResult = NewSessionTicketPayload.read(sub)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HandshakeMessagePayload, InvalidMessage>(tryResult.errValue()) }
                        HandshakePayload.NewSessionTicket(p5)
                    }
                    typ == HandshakeType.EncryptedExtensions -> {
                        HandshakePayload.EncryptedExtensions(when (val tryResult = ServerExtensions.read(sub)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HandshakeMessagePayload, InvalidMessage>(tryResult.errValue()) })
                    }
                    typ == HandshakeType.KeyUpdate -> {
                        HandshakePayload.KeyUpdate(when (val tryResult = KeyUpdateRequest.read(sub)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HandshakeMessagePayload, InvalidMessage>(tryResult.errValue()) })
                    }
                    typ == HandshakeType.EndOfEarlyData -> {
                        when (val tryResult = sub.expectEmpty("EndOfEarlyData")) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HandshakeMessagePayload, InvalidMessage>(tryResult.errValue()) }
                        HandshakePayload.EndOfEarlyData
                    }
                    typ == HandshakeType.Finished -> HandshakePayload.Finished(Payload.read(sub))
                    typ == HandshakeType.CertificateStatus -> {
                        HandshakePayload.CertificateStatus(when (val tryResult = CertificateStatus.read(sub)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HandshakeMessagePayload, InvalidMessage>(tryResult.errValue()) })
                    }
                    typ == HandshakeType.MessageHash -> {
                        // does not appear on the wire
                        return Result.Err<HandshakeMessagePayload, InvalidMessage>(InvalidMessage.UnexpectedMessage("MessageHash"))
                    }
                    typ == HandshakeType.HelloRetryRequest -> {
                        // not legal on wire
                        return Result.Err<HandshakeMessagePayload, InvalidMessage>(InvalidMessage.UnexpectedMessage("HelloRetryRequest"))
                    }
                    else -> HandshakePayload.Unknown(Pair(typ, Payload.read(sub)))
                }
            return sub.expectEmpty("HandshakeMessagePayload").map({ HandshakeMessagePayload(payload) })
        }

        public fun buildHandshakeHash(hash: List<UByte>): HandshakeMessagePayload = HandshakeMessagePayload(HandshakePayload.MessageHash(Payload.new(hash.toMutableList())))
    }
}

public open class HpkeSymmetricCipherSuite(
    public var kdfId: HpkeKdf,
    public var aeadId: HpkeAead,
) : Codec<HpkeSymmetricCipherSuite>, TlsListElement {
    public open fun clone(): HpkeSymmetricCipherSuite = HpkeSymmetricCipherSuite(kdfId, aeadId)

    public override fun encode(bytes: MutableList<UByte>) {
        this.kdfId.encode(bytes)
        this.aeadId.encode(bytes)
    }

    public companion object {
        public fun read(r: Reader): Result<HpkeSymmetricCipherSuite, InvalidMessage> {
            return Result.Ok<HpkeSymmetricCipherSuite, InvalidMessage>(HpkeSymmetricCipherSuite(kdfId = when (val tryResult = HpkeKdf.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HpkeSymmetricCipherSuite, InvalidMessage>(tryResult.errValue()) }, aeadId = when (val tryResult = HpkeAead.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HpkeSymmetricCipherSuite, InvalidMessage>(tryResult.errValue()) }))
        }

        /**
         * draft-ietf-tls-esni-24: `HpkeSymmetricCipherSuite cipherSuites<4 .. 2 ^ 16 - 4>;`
         */
        public val SIZE_LEN: ListLength = ListLength.NonZeroU16(emptyError = InvalidMessage.IllegalEmptyList("HpkeSymmetricCipherSuites"))
    }
}

public open class HpkeKeyConfig internal constructor(
    public var configId: UByte,
    public var kemId: HpkeKem,
    publicKeyCtorArg: PayloadU16<NonEmpty>,
    public var symmetricCipherSuites: List<HpkeSymmetricCipherSuite>,
) : Codec<HpkeKeyConfig> {
    /**
     * draft-ietf-tls-esni-24: `opaque HpkePublicKey<1 .. 2 ^ 16 - 1>;`
     */
    public var publicKey: PayloadU16<NonEmpty> = publicKeyCtorArg
        internal set

    public open fun clone(): HpkeKeyConfig = HpkeKeyConfig(configId, kemId, publicKey, symmetricCipherSuites)

    public override fun encode(bytes: MutableList<UByte>) {
        this.configId.encode(bytes)
        this.kemId.encode(bytes)
        this.publicKey.encode(bytes)
        this.symmetricCipherSuites.encode(bytes)
    }

    public companion object {
        public operator fun invoke(
            configId: UByte,
            kemId: HpkeKem,
            publicKey: PayloadU16<NonEmpty>,
            symmetricCipherSuites: List<HpkeSymmetricCipherSuite>,
        ): HpkeKeyConfig = HpkeKeyConfig(
            configId = configId,
            kemId = kemId,
            publicKeyCtorArg = publicKey,
            symmetricCipherSuites = symmetricCipherSuites,
        )

        public fun read(r: Reader): Result<HpkeKeyConfig, InvalidMessage> {
            return Result.Ok<HpkeKeyConfig, InvalidMessage>(HpkeKeyConfig(configId = when (val tryResult = UByte.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HpkeKeyConfig, InvalidMessage>(tryResult.errValue()) }, kemId = when (val tryResult = HpkeKem.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HpkeKeyConfig, InvalidMessage>(tryResult.errValue()) }, publicKey = when (val tryResult = PayloadU16.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HpkeKeyConfig, InvalidMessage>(tryResult.errValue()) }, symmetricCipherSuites = when (val tryResult = Vec.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HpkeKeyConfig, InvalidMessage>(tryResult.errValue()) }))
        }
    }
}

public open class EchConfigContents(
    public var keyConfig: HpkeKeyConfig,
    public var maximumNameLength: UByte,
    public var publicName: DnsName,
    public var extensions: List<EchConfigExtension>,
) : Codec<EchConfigContents> {
    public open fun clone(): EchConfigContents = EchConfigContents(keyConfig, maximumNameLength, publicName, extensions)

    /**
     * Returns true if there is more than one extension of a given
     * type.
     */
    public open fun hasDuplicateExtension(): Boolean = hasDuplicates<UShort>(this.extensions.map({ ext -> ext.extType() }))

    /**
     * Returns true if there is at least one mandatory unsupported extension.
     */
    public open fun hasUnknownMandatoryExtension(): Boolean =
        this.extensions.any({ ext ->
            when (val matchVal = ext.extType()) {
                is ExtensionType.Unknown -> true
                else -> false
            } && UShort.from(ext.extType()) and 0x8000 != 0
        })

    public override fun encode(bytes: MutableList<UByte>) {
        this.keyConfig.encode(bytes)
        this.maximumNameLength.encode(bytes)
        val dnsName = this.publicName.borrow()
        PayloadU8.encodeSlice(dnsName.asRef().asRef(), bytes)
        this.extensions.encode(bytes)
    }

    public companion object {
        public fun read(r: Reader): Result<EchConfigContents, InvalidMessage> {
            return Result.Ok<EchConfigContents, InvalidMessage>(EchConfigContents(keyConfig = when (val tryResult = HpkeKeyConfig.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<EchConfigContents, InvalidMessage>(tryResult.errValue()) }, maximumNameLength = when (val tryResult = UByte.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<EchConfigContents, InvalidMessage>(tryResult.errValue()) }, publicName = when (val tryResult = DnsName.tryFrom(when (val tryResult = PayloadU8.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<EchConfigContents, InvalidMessage>(tryResult.errValue()) }.first.asSlice()).mapErr({ InvalidMessage.InvalidServerName })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<EchConfigContents, InvalidMessage>(tryResult.errValue()) }.toOwned(), extensions = when (val tryResult = Vec.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<EchConfigContents, InvalidMessage>(tryResult.errValue()) }))
        }
    }
}

/**
 * An encrypted client hello (ECH) config.
 */
public sealed class EchConfigPayload : TlsListElement, Codec<EchConfigPayload> {
    /**
     * A recognized V18 ECH configuration.
     */
    public data class V18(public var value: EchConfigContents) : EchConfigPayload()
    /**
     * An unknown version ECH configuration.
     */
    public data class Unknown(public var version: EchVersion, public var contents: PayloadU16) : EchConfigPayload()

    public fun rustEquals(other: EchConfigPayload): Boolean = this == other

    public override fun encode(bytes: MutableList<UByte>) {
        when (this) {
            is V18 -> {
                val (c) = this as V18
                // Write the version, the length, and the contents.
                EchVersion.V18.encode(bytes)
                val inner = LengthPrefixedBuffer.new(ListLength.U16, bytes)
                c.encode(inner.buf)
            }
            is Unknown -> {
                val version = (this as Unknown).version
                val contents = (this as Unknown).contents
                // Unknown configuration versions are opaque.
                version.encode(bytes)
                contents.encode(bytes)
            }
        }
    }

    public companion object {
        public val SIZE_LEN: ListLength = ListLength.U16

        public fun read(r: Reader): Result<EchConfigPayload, InvalidMessage> {
            val version = when (val tryResult = EchVersion.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<EchConfigPayload, InvalidMessage>(tryResult.errValue()) }
            val length = when (val tryResult = UShort.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<EchConfigPayload, InvalidMessage>(tryResult.errValue()) }
            var contents = when (val tryResult = r.sub(length.toInt())) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<EchConfigPayload, InvalidMessage>((tryResult.errValue() as InvalidMessage)); else -> error("Unexpected Result variant: $tryResult") }
            return Result.Ok<EchConfigPayload, InvalidMessage>(when (version) {
                EchVersion.V18 -> EchConfigPayload.V18(when (val tryResult = EchConfigContents.read(contents)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<EchConfigPayload, InvalidMessage>(tryResult.errValue()) })
                else -> {
                    // Note: we don't PayloadU16.read() here because we've already read the length prefix.
                    val data = PayloadU16.new(contents.rest().into())
                    EchConfigPayload.Unknown(version = version, contents = data)
                }
            })
        }
    }
}

public sealed class EchConfigExtension : Codec<EchConfigExtension>, TlsListElement {
    public data class Unknown(public var value: UnknownExtension) : EchConfigExtension()

    public fun rustEquals(other: EchConfigExtension): Boolean = this == other

    public open fun extType(): ExtensionType =
        when (this) {
            is Unknown -> {
                val (r) = this as Unknown
                r.typ
            }
        }

    public override fun encode(bytes: MutableList<UByte>) {
        this.extType().encode(bytes)
        val nested = LengthPrefixedBuffer.new(ListLength.U16, bytes)
        when (this) {
            is Unknown -> {
                val (r) = this as Unknown
                r.encode(nested.buf)
            }
        }
    }

    public companion object {
        public fun read(r: Reader): Result<EchConfigExtension, InvalidMessage> {
            val typ = when (val tryResult = ExtensionType.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<EchConfigExtension, InvalidMessage>(tryResult.errValue()) }
            val len = (when (val tryResult = UShort.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<EchConfigExtension, InvalidMessage>(tryResult.errValue()) }).toInt()
            val sub = when (val tryResult = r.sub(len)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<EchConfigExtension, InvalidMessage>((tryResult.errValue() as InvalidMessage)); else -> error("Unexpected Result variant: $tryResult") }
            val ext =
                when (typ) {
                    else -> EchConfigExtension.Unknown(UnknownExtension.read(typ, sub))
                }
            return sub.expectEmpty("EchConfigExtension").map({ ext })
        }

        public val SIZE_LEN: ListLength = ListLength.U16
    }
}

/**
 * Representation of the `ECHClientHello` client extension specified in
 * [draft-ietf-tls-esni Section 5].
 *
 * [draft-ietf-tls-esni Section 5]: <https://www.ietf.org/archive/id/draft-ietf-tls-esni-18.html#section-5>
 */
public sealed class EncryptedClientHello : Codec<EncryptedClientHello> {
    /**
     * A `ECHClientHello` with type [EchClientHelloType.ClientHelloOuter].
     */
    public data class Outer(public var value: EncryptedClientHelloOuter) : EncryptedClientHello()
    /**
     * An empty `ECHClientHello` with type [EchClientHelloType.ClientHelloInner].
     *
     * This variant has no payload.
     */
    public data object Inner : EncryptedClientHello()

    public override fun encode(bytes: MutableList<UByte>) {
        when (this) {
            is Outer -> {
                val (payload) = this as Outer
                EchClientHelloType.ClientHelloOuter.encode(bytes)
                payload.encode(bytes)
            }
            EncryptedClientHello.Inner -> {
                EchClientHelloType.ClientHelloInner.encode(bytes)
                // Empty payload.
            }
        }
    }

    public companion object {
        public fun read(r: Reader): Result<EncryptedClientHello, InvalidMessage> {
            return when (when (val tryResult = EchClientHelloType.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<EncryptedClientHello, InvalidMessage>(tryResult.errValue()) }) {
                EchClientHelloType.ClientHelloOuter -> {
                    Result.Ok<EncryptedClientHello, InvalidMessage>(EncryptedClientHello.Outer(when (val tryResult = EncryptedClientHelloOuter.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<EncryptedClientHello, InvalidMessage>(tryResult.errValue()) }))
                }
                EchClientHelloType.ClientHelloInner -> Result.Ok<EncryptedClientHello, InvalidMessage>(EncryptedClientHello.Inner)
                else -> Result.Err<EncryptedClientHello, InvalidMessage>(InvalidMessage.InvalidContentType)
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
public open class EncryptedClientHelloOuter internal constructor(
    /**
     * The cipher suite used to encrypt ClientHelloInner. Must match a value from
     * ECHConfigContents.cipherSuites list.
     */
    public var cipherSuite: HpkeSymmetricCipherSuite,
    /**
     * The ECHConfigContents.keyConfig.configId for the chosen ECHConfig.
     */
    public var configId: UByte,
    /**
     * The HPKE encapsulated key, used by servers to decrypt the corresponding payload field.
     * This field is empty in a ClientHelloOuter sent in response to a HelloRetryRequest.
     */
    public var enc: PayloadU16,
    payloadCtorArg: PayloadU16<NonEmpty>,
) : Codec<EncryptedClientHelloOuter> {
    /**
     * The serialized and encrypted ClientHelloInner structure, encrypted using HPKE.
     */
    public var payload: PayloadU16<NonEmpty> = payloadCtorArg
        internal set

    public open fun clone(): EncryptedClientHelloOuter = EncryptedClientHelloOuter(cipherSuite, configId, enc, payload)

    public override fun encode(bytes: MutableList<UByte>) {
        this.cipherSuite.encode(bytes)
        this.configId.encode(bytes)
        this.enc.encode(bytes)
        this.payload.encode(bytes)
    }

    public companion object {
        public operator fun invoke(
            cipherSuite: HpkeSymmetricCipherSuite,
            configId: UByte,
            enc: PayloadU16,
            payload: PayloadU16<NonEmpty>,
        ): EncryptedClientHelloOuter = EncryptedClientHelloOuter(
            cipherSuite = cipherSuite,
            configId = configId,
            enc = enc,
            payloadCtorArg = payload,
        )

        public fun read(r: Reader): Result<EncryptedClientHelloOuter, InvalidMessage> {
            return Result.Ok<EncryptedClientHelloOuter, InvalidMessage>(EncryptedClientHelloOuter(cipherSuite = when (val tryResult = HpkeSymmetricCipherSuite.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<EncryptedClientHelloOuter, InvalidMessage>(tryResult.errValue()) }, configId = when (val tryResult = UByte.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<EncryptedClientHelloOuter, InvalidMessage>(tryResult.errValue()) }, enc = when (val tryResult = PayloadU16.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<EncryptedClientHelloOuter, InvalidMessage>(tryResult.errValue()) }, payload = when (val tryResult = PayloadU16.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<EncryptedClientHelloOuter, InvalidMessage>(tryResult.errValue()) }))
        }
    }
}

/**
 * Representation of the ECHEncryptedExtensions extension specified in
 * [draft-ietf-tls-esni Section 5].
 *
 * [draft-ietf-tls-esni Section 5]: <https://www.ietf.org/archive/id/draft-ietf-tls-esni-18.html#section-5>
 */
public open class ServerEncryptedClientHello(
    public var retryConfigs: List<EchConfigPayload>,
) : Codec<ServerEncryptedClientHello> {
    public open fun clone(): ServerEncryptedClientHello = ServerEncryptedClientHello(retryConfigs)

    public override fun encode(bytes: MutableList<UByte>) {
        this.retryConfigs.encode(bytes)
    }

    public companion object {
        public fun read(r: Reader): Result<ServerEncryptedClientHello, InvalidMessage> {
            return Result.Ok<ServerEncryptedClientHello, InvalidMessage>(ServerEncryptedClientHello(retryConfigs = when (val tryResult = Vec.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerEncryptedClientHello, InvalidMessage>(tryResult.errValue()) }))
        }
    }
}

/**
 * The method of encoding to use for a handshake message.
 *
 * In some cases a handshake message may be encoded differently depending on the purpose
 * the encoded message is being used for.
 */
public sealed class Encoding {
    /**
     * Standard RFC 8446 encoding.
     */
    public data object Standard : Encoding()
    /**
     * Encoding for ECH confirmation for HRR.
     */
    public data object EchConfirmation : Encoding()
    /**
     * Encoding for ECH inner client hello.
     */
    public data class EchInnerHello(public var toCompress: List<ExtensionType>) : Encoding()
}

public fun <I : Iterable<E>, E, T> hasDuplicates(iter: I): Boolean {
    val seen = mutableSetOf()
    for (x in iter) {
        if (!seen.add(x.into())) {
            return true
        }
    }
    return false
}

public open class DuplicateExtensionChecker(
    public var value: MutableSet<UShort>,
) {
    public var field0: MutableSet<UShort>
        get() = value
        set(v) {
            value = v
        }

    public open fun check(typ: ExtensionType): Result<Unit, InvalidMessage> {
        val u = UShort.from(typ)
        return when (this.value.add(u)) {
            true -> Result.Ok<Unit, InvalidMessage>(Unit)
            false -> Result.Err<Unit, InvalidMessage>(InvalidMessage.DuplicateExtension(u))
        }
    }

    public companion object {
        public fun new(): DuplicateExtensionChecker = DuplicateExtensionChecker(mutableSetOf())
    }
}

public fun lowQualityIntegerHash(x: UInt): UInt {
    var x1 = x
    x1 = x1.wrappingAdd(0x7ed55d16u).wrappingAdd(x1 shl 12)
    x1 = (x1 xor 0xc761c23cu) xor (x1 shr 19)
    x1 = x1.wrappingAdd(0x165667b1u).wrappingAdd(x1 shl 5)
    x1 = x1.wrappingAdd(0xd3a2646cu) xor (x1 shl 9)
    x1 = x1.wrappingAdd(0xfd7046c5u).wrappingAdd(x1 shl 3)
    x1 = (x1 xor 0xb55a4f09u) xor (x1 shr 16)
    return x1
}
