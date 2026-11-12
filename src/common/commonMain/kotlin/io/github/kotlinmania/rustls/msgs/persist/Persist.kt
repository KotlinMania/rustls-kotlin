// port-lint: source msgs/persist.rs
package io.github.kotlinmania.rustls.msgs.persist

import io.github.kotlinmania.rustls.InvalidMessage
import io.github.kotlinmania.rustls.enums.CipherSuite
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.base.MaybeEmpty
import io.github.kotlinmania.rustls.msgs.base.PayloadU16
import io.github.kotlinmania.rustls.msgs.base.PayloadU8
import io.github.kotlinmania.rustls.msgs.codec.ByteSlice
import io.github.kotlinmania.rustls.msgs.codec.Codec
import io.github.kotlinmania.rustls.msgs.codec.CodecReader
import io.github.kotlinmania.rustls.msgs.codec.Reader
import io.github.kotlinmania.rustls.msgs.codec.codecUByte
import io.github.kotlinmania.rustls.msgs.codec.codecUInt
import io.github.kotlinmania.rustls.msgs.codec.codecULong
import io.github.kotlinmania.rustls.msgs.codec.encode
import io.github.kotlinmania.rustls.msgs.handshake.CertificateChain
import io.github.kotlinmania.rustls.msgs.handshake.ProtocolName
import io.github.kotlinmania.rustlspkitypes.DnsName
import io.github.kotlinmania.rustlspkitypes.UnixTime
import io.github.kotlinmania.zeroize.Zeroizing

/**
 * This is the maximum allowed skew between server and client clocks, over
 * the maximum ticket lifetime period.  This encompasses TCP retransmission
 * times in case packet loss occurs when the client sends the ClientHello
 * or receives the NewSessionTicket, _and_ actual clock skew over this period.
 */
private const val MAX_FRESHNESS_SKEW_MS: UInt = 60_000u

public class ServerSessionValue private constructor(
    initial: Fields,
) : Codec,
    AutoCloseable {
    private class Fields(
        var sni: DnsName?,
        var version: ProtocolVersion,
        var cipherSuite: CipherSuite,
        var masterSecret: Zeroizing<PayloadU8<MaybeEmpty>>,
        var extendedMs: Boolean,
        var clientCertChain: CertificateChain?,
        var alpn: PayloadU8<MaybeEmpty>?,
        var applicationData: PayloadU16<MaybeEmpty>,
        var creationTimeSec: ULong,
        var ageObfuscationOffset: UInt,
        var freshness: Boolean?,
    )
    private var owned: Fields? = initial
    private fun active(): Fields = checkNotNull(owned) { "server session has been consumed or closed" }
    internal var sni: DnsName?
        get() = active().sni
        set(value) {
            active().sni = value
        }
    internal var version: ProtocolVersion
        get() = active().version
        set(value) {
            active().version = value
        }
    internal var cipherSuite: CipherSuite
        get() = active().cipherSuite
        set(value) {
            active().cipherSuite = value
        }
    internal var masterSecret: Zeroizing<PayloadU8<MaybeEmpty>>
        get() = active().masterSecret
        set(value) {
            val fields = active()
            if (fields.masterSecret !== value) {
                fields.masterSecret.close()
                fields.masterSecret = value
            }
        }
    internal var extendedMs: Boolean
        get() = active().extendedMs
        set(value) {
            active().extendedMs = value
        }
    internal var clientCertChain: CertificateChain?
        get() = active().clientCertChain
        set(value) {
            active().clientCertChain = value
        }
    internal var alpn: PayloadU8<MaybeEmpty>?
        get() = active().alpn
        set(value) {
            active().alpn = value
        }
    internal var applicationData: PayloadU16<MaybeEmpty>
        get() = active().applicationData
        set(value) {
            active().applicationData = value
        }
    public var creationTimeSec: ULong
        get() = active().creationTimeSec
        set(value) {
            active().creationTimeSec = value
        }
    internal var ageObfuscationOffset: UInt
        get() = active().ageObfuscationOffset
        set(value) {
            active().ageObfuscationOffset = value
        }
    private var freshness: Boolean?
        get() = active().freshness
        set(value) {
            active().freshness = value
        }

    public override fun encode(bytes: MutableList<UByte>) {
        val value = active()
        val sni = value.sni
        (if (sni == null) 0u.toUByte() else 1u.toUByte()).encode(bytes)
        if (sni != null) PayloadU8.encodeSlice(sni.asRef().encodeToByteArray().map { it.toUByte() }, bytes)
        value.version.encode(bytes)
        value.cipherSuite.encode(bytes)
        value.masterSecret.value.encode(bytes)
        (if (value.extendedMs) 1u.toUByte() else 0u.toUByte()).encode(bytes)
        val chain = value.clientCertChain
        (if (chain == null) 0u.toUByte() else 1u.toUByte()).encode(bytes)
        chain?.encode(bytes)
        val alpn = value.alpn
        (if (alpn == null) 0u.toUByte() else 1u.toUByte()).encode(bytes)
        alpn?.encode(bytes)
        value.applicationData.encode(bytes)
        value.creationTimeSec.encode(bytes)
        value.ageObfuscationOffset.encode(bytes)
    }

    internal fun setExtendedMsUsed() {
        this.extendedMs = true
    }

    internal fun setFreshness(obfuscatedClientAgeMs: UInt, timeNow: UnixTime): ServerSessionValue {
        val value = active()
        val clientAgeMs = obfuscatedClientAgeMs - value.ageObfuscationOffset
        val now = timeNow.asSecs()
        val seconds = if (now < value.creationTimeSec) 0uL else now - value.creationTimeSec
        val narrowed = seconds.toUInt()
        val serverAgeMs = if (narrowed > UInt.MAX_VALUE / 1000u) UInt.MAX_VALUE else narrowed * 1000u
        val difference = if (serverAgeMs >= clientAgeMs) serverAgeMs - clientAgeMs else clientAgeMs - serverAgeMs
        value.freshness = difference <= MAX_FRESHNESS_SKEW_MS
        owned = null
        return ServerSessionValue(value)
    }

    internal fun isFresh(): Boolean = active().freshness ?: false

    public companion object : CodecReader<ServerSessionValue> {
        public override fun readBytes(bytes: ByteArray): Result<ServerSessionValue> = readBytes(ByteSlice.from(bytes))

        public override fun readBytes(bytes: List<UByte>): Result<ServerSessionValue> {
            val reader = Reader.init(bytes)
            val session = read(reader).getOrElse { return Result.failure(it) }
            val failure = reader.expectEmpty("read_bytes").exceptionOrNull()
            if (failure != null) {
                session.close()
                return Result.failure(failure)
            }
            return Result.success(session)
        }

        public override fun read(r: Reader): Result<ServerSessionValue> {
            var pendingSecret: Zeroizing<PayloadU8<MaybeEmpty>>? = null
            try {
                val hasSni = codecUByte(r).getOrThrow()
                val sni =
                    if (hasSni == 1u.toUByte()) {
                        val encoded = PayloadU8.read(r).getOrThrow().value
                        DnsName.tryFrom(encoded.map { it.toByte() }.toByteArray()).getOrElse { return Result.failure(InvalidMessage.InvalidServerName) }.toOwned()
                    } else {
                        null
                    }
                val version = ProtocolVersion.read(r).getOrThrow()
                val suite = CipherSuite.read(r).getOrThrow()
                val secret = Zeroizing.new(PayloadU8.read(r).getOrThrow())
                pendingSecret = secret
                val ems = codecUByte(r).getOrThrow()
                val chain = if (codecUByte(r).getOrThrow() == 1u.toUByte()) CertificateChain.read(r).getOrThrow().intoOwned() else null
                val alpn = if (codecUByte(r).getOrThrow() == 1u.toUByte()) PayloadU8.read(r).getOrThrow() else null
                val applicationData = PayloadU16.read(r).getOrThrow()
                val creation = codecULong(r).getOrThrow()
                val offset = codecUInt(r).getOrThrow()
                val result = ServerSessionValue(Fields(sni, version, suite, secret, ems == 1u.toUByte(), chain, alpn, applicationData, creation, offset, null))
                pendingSecret = null
                return Result.success(result)
            } catch (failure: InvalidMessage) {
                return Result.failure(failure)
            } finally {
                pendingSecret?.close()
            }
        }

        internal fun new(sni: DnsName?, v: ProtocolVersion, cs: CipherSuite, ms: List<UByte>, clientCertChain: CertificateChain?, alpn: ProtocolName?, applicationData: List<UByte>, creationTime: UnixTime, ageObfuscationOffset: UInt): ServerSessionValue {
            val secret = Zeroizing.new(PayloadU8.new(ms))
            var transferred = false
            try {
                val value = ServerSessionValue(Fields(sni?.toOwned(), v, cs, secret, false, clientCertChain, alpn?.let { PayloadU8.new(it.asRef()) }, PayloadU16.new(applicationData), creationTime.asSecs(), ageObfuscationOffset, null))
                transferred = true
                return value
            } finally {
                if (!transferred) secret.close()
            }
        }
    }

    public override fun close() {
        val value = owned ?: return
        owned = null
        value.masterSecret.close()
    }
    public override fun toString(): String {
        val value = active()
        return "ServerSessionValue { sni: ${option(value.sni)}, version: ${value.version}, cipher_suite: ${value.cipherSuite}, master_secret: ${value.masterSecret}, extended_ms: ${value.extendedMs}, client_cert_chain: ${option(value.clientCertChain)}, alpn: ${option(value.alpn)}, application_data: ${value.applicationData}, creation_time_sec: ${value.creationTimeSec}, age_obfuscation_offset: ${value.ageObfuscationOffset}, freshness: ${option(value.freshness)} }"
    }
}

private fun <T> option(value: T?): String = value?.let { "Some($it)" } ?: "None"
