// port-lint: source msgs/persist.rs
package io.github.kotlinmania.rustls.msgs.persist

import io.github.kotlinmania.rustlang.alloc.alloc.Global
import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.convert.num.from
import io.github.kotlinmania.rustlang.core.num.absDiff
import io.github.kotlinmania.rustlang.core.num.saturatingAdd
import io.github.kotlinmania.rustlang.core.num.saturatingMul
import io.github.kotlinmania.rustlang.core.num.saturatingSub
import io.github.kotlinmania.rustlang.core.num.wrappingAdd
import io.github.kotlinmania.rustlang.core.num.wrappingSub
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.Arc
import io.github.kotlinmania.rustls.Weak
import io.github.kotlinmania.rustls.client.clientconn.ResolvesClientCert
import io.github.kotlinmania.rustls.enums.CipherSuite
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.error.InvalidMessage
import io.github.kotlinmania.rustls.msgs.base.PayloadU16
import io.github.kotlinmania.rustls.msgs.base.PayloadU8
import io.github.kotlinmania.rustls.msgs.codec.Codec
import io.github.kotlinmania.rustls.msgs.codec.Reader
import io.github.kotlinmania.rustls.msgs.handshake.CertificateChain
import io.github.kotlinmania.rustls.msgs.handshake.ProtocolName
import io.github.kotlinmania.rustls.msgs.handshake.SessionId
import io.github.kotlinmania.rustls.tls12.Tls12CipherSuite
import io.github.kotlinmania.rustls.tls13.Tls13CipherSuite
import io.github.kotlinmania.rustls.verify.ServerCertVerifier

public open class Retrieved<T>(
    public var value: T,
    public var retrievedAt: UnixTime,
) {
    public open fun <M> map(f: (T) -> M?): Retrieved<M>? {
        return Retrieved(value = (f(this.value) ?: return null), retrievedAt = this.retrievedAt)
    }

    public open fun hasExpired(): Boolean {
        val common = this.value
        return common.lifetimeSecs != 0 && common.epoch.saturatingAdd(ULong.from(common.lifetimeSecs)) < this.retrievedAt.asSecs()
    }

    public open fun deref(): T = this.value

    public companion object {
        public fun <T> new(value: T, retrievedAt: UnixTime): Retrieved<T> = Retrieved(value = value, retrievedAt = retrievedAt)
    }
}

public fun Retrieved<Tls13ClientSessionValue>.obfuscatedTicketAge(): UInt {
    val ageSecs = this.retrievedAt.asSecs().saturatingSub(this.value.common.epoch)
    val ageMillis = ageSecs.toUInt() * 1000u
    return ageMillis.wrappingAdd(this.value.ageAdd.toUInt())
}

public open class Tls13ClientSessionValue(
    public var suite: Tls13CipherSuite,
    public var ageAdd: UInt,
    public var maxEarlyDataSize: UInt,
    public var common: ClientSessionCommon,
    public var quicParams: PayloadU16,
) {
    public open fun maxEarlyDataSize(): UInt = this.maxEarlyDataSize

    public open fun suite(): Tls13CipherSuite = this.suite

    /**
     * Test only: rewind epoch by `delta` seconds.
     */
    public open fun rewindEpoch(delta: UInt) {
        this.common.epoch -= delta.toULong()
    }

    /**
     * Test only: replace `maxEarlyDataSize` with `new`
     */
    public open fun privateSetMaxEarlyDataSize(new: UInt) {
        this.maxEarlyDataSize = new
    }

    public open fun setQuicParams(quicParams: List<UByte>) {
        this.quicParams = PayloadU16.new(quicParams.toMutableList())
    }

    public open fun quicParams(): List<UByte> = this.quicParams.field0.clone()

    public open fun deref(): ClientSessionCommon = this.common

    public companion object {
        public fun new(suite: Tls13CipherSuite, ticket: PayloadU16, secret: List<UByte>, serverCertChain: CertificateChain, serverCertVerifier: ServerCertVerifier, clientCreds: ResolvesClientCert, timeNow: UnixTime, lifetimeSecs: UInt, ageAdd: UInt, maxEarlyDataSize: UInt): Tls13ClientSessionValue = Tls13ClientSessionValue(suite = suite, ageAdd = ageAdd, maxEarlyDataSize = maxEarlyDataSize, common = ClientSessionCommon.new(ticket, secret, timeNow, lifetimeSecs, serverCertChain, serverCertVerifier, clientCreds), quicParams = PayloadU16.new(mutableListOf()))
    }
}

public open class Tls12ClientSessionValue(
    public var suite: Tls12CipherSuite,
    public var sessionId: SessionId,
    public var extendedMs: Boolean,
    public var common: ClientSessionCommon,
) {
    public open fun clone(): Tls12ClientSessionValue = Tls12ClientSessionValue(suite, sessionId, extendedMs, common)

    public open fun ticket(): PayloadU16 = this.common.ticket.clone()

    public open fun extendedMs(): Boolean = this.extendedMs

    public open fun suite(): Tls12CipherSuite = this.suite

    /**
     * Test only: rewind epoch by `delta` seconds.
     */
    public open fun rewindEpoch(delta: UInt) {
        this.common.epoch -= delta.toULong()
    }

    public open fun deref(): ClientSessionCommon = this.common

    public companion object {
        public fun new(suite: Tls12CipherSuite, sessionId: SessionId, ticket: PayloadU16, masterSecret: List<UByte>, serverCertChain: CertificateChain, serverCertVerifier: ServerCertVerifier, clientCreds: ResolvesClientCert, timeNow: UnixTime, lifetimeSecs: UInt, extendedMs: Boolean): Tls12ClientSessionValue = Tls12ClientSessionValue(suite = suite, sessionId = sessionId, extendedMs = extendedMs, common = ClientSessionCommon.new(ticket, masterSecret, timeNow, lifetimeSecs, serverCertChain, serverCertVerifier, clientCreds))
    }
}

public open class ClientSessionCommon internal constructor(
    public var ticket: PayloadU16,
    secretCtorArg: Zeroizing<PayloadU8>,
    public var epoch: ULong,
    public var lifetimeSecs: UInt,
    public var serverCertChain: CertificateChain,
    serverCertVerifierCtorArg: Weak<ServerCertVerifier, Global>,
    clientCredsCtorArg: Weak<ResolvesClientCert, Global>,
) {
    public var secret: Zeroizing<PayloadU8> = secretCtorArg
        internal set

    public var serverCertVerifier: Weak<ServerCertVerifier, Global> = serverCertVerifierCtorArg
        internal set

    public var clientCreds: Weak<ResolvesClientCert, Global> = clientCredsCtorArg
        internal set

    public open fun clone(): ClientSessionCommon = ClientSessionCommon(ticket, secret, epoch, lifetimeSecs, serverCertChain, serverCertVerifier, clientCreds)

    public open fun compatibleConfig(serverCertVerifier: ServerCertVerifier, clientCreds: ResolvesClientCert): Boolean {
        val sameVerifier = Weak.ptrEq(Arc.downgrade(serverCertVerifier), this.serverCertVerifier)
        val sameCreds = Weak.ptrEq(Arc.downgrade(clientCreds), this.clientCreds)
        return run {
            val matchVal = Pair(sameVerifier, sameCreds)
            when {
                matchVal.first == true && matchVal.second == true -> true
                matchVal.first == false -> {
                    false
                }
                else -> {
                    false
                }
            }
        }
    }

    public open fun serverCertChain(): CertificateChain = this.serverCertChain

    public open fun secret(): List<UByte> = this.secret.first.asRef()

    public open fun ticket(): List<UByte> = this.ticket.field0.asRef()

    public companion object {
        public operator fun invoke(
            ticket: PayloadU16,
            secret: Zeroizing<PayloadU8>,
            epoch: ULong,
            lifetimeSecs: UInt,
            serverCertChain: CertificateChain,
            serverCertVerifier: Weak<ServerCertVerifier, Global>,
            clientCreds: Weak<ResolvesClientCert, Global>,
        ): ClientSessionCommon = ClientSessionCommon(
            ticket = ticket,
            secretCtorArg = secret,
            epoch = epoch,
            lifetimeSecs = lifetimeSecs,
            serverCertChain = serverCertChain,
            serverCertVerifierCtorArg = serverCertVerifier,
            clientCredsCtorArg = clientCreds,
        )

        public fun new(ticket: PayloadU16, secret: List<UByte>, timeNow: UnixTime, lifetimeSecs: UInt, serverCertChain: CertificateChain, serverCertVerifier: ServerCertVerifier, clientCreds: ResolvesClientCert): ClientSessionCommon = ClientSessionCommon(ticket = ticket, secret = Zeroizing.new(PayloadU8.new(secret.toMutableList())), epoch = timeNow.asSecs(), lifetimeSecs = minOf(lifetimeSecs, MAX_TICKET_LIFETIME), serverCertChain = serverCertChain, serverCertVerifier = Arc.downgrade(serverCertVerifier), clientCreds = Arc.downgrade(clientCreds))
    }
}

public var MAX_TICKET_LIFETIME: UInt = 7u * 24u * 60u * 60u

/**
 * This is the maximum allowed skew between server and client clocks, over
 * the maximum ticket scope period.  This encompasses TCP retransmission
 * times in case packet loss occurs when the client sends the ClientHello
 * or receives the NewSessionTicket, _and_ actual clock skew over this period.
 */
public var MAX_FRESHNESS_SKEW_MS: UInt = 60u * 1000u

// --- Server types ---
public open class ServerSessionValue internal constructor(
    public var sni: DnsName?,
    public var version: ProtocolVersion,
    public var cipherSuite: CipherSuite,
    masterSecretCtorArg: Zeroizing<PayloadU8>,
    public var extendedMs: Boolean,
    public var clientCertChain: CertificateChain?,
    public var alpn: PayloadU8?,
    public var applicationData: PayloadU16,
    public var creationTimeSec: ULong,
    public var ageObfuscationOffset: UInt,
    public var freshness: Boolean?,
) : Codec<ServerSessionValue> {
    public var masterSecret: Zeroizing<PayloadU8> = masterSecretCtorArg
        internal set

    public override fun encode(bytes: MutableList<UByte>) {
        when (val matchVal = this.sni) {
            null -> {
                0u.toUByte().encode(bytes)
            }
            else -> {
                val sni = matchVal
                1u.toUByte().encode(bytes)
                val sniBytes: String = sni.asRef()
                PayloadU8.encodeSlice(sniBytes.encodeToByteArray().map { it.toUByte() }, bytes)
            }
        }
        this.version.encode(bytes)
        this.cipherSuite.encode(bytes)
        this.masterSecret.encode(bytes)
        (UByte.from(this.extendedMs)).encode(bytes)
        when (val matchVal1 = this.clientCertChain) {
            null -> {
                0u.toUByte().encode(bytes)
            }
            else -> {
                val chain = matchVal1
                1u.toUByte().encode(bytes)
                chain.encode(bytes)
            }
        }
        when (val matchVal2 = this.alpn) {
            null -> {
                0u.toUByte().encode(bytes)
            }
            else -> {
                val alpn = matchVal2
                1u.toUByte().encode(bytes)
                alpn.encode(bytes)
            }
        }
        this.applicationData.encode(bytes)
        this.creationTimeSec.encode(bytes)
        this.ageObfuscationOffset.encode(bytes)
    }

    public open fun setExtendedMsUsed() {
        this.extendedMs = true
    }

    public open fun setFreshness(obfuscatedClientAgeMs: UInt, timeNow: UnixTime): ServerSessionValue {
        val clientAgeMs = obfuscatedClientAgeMs.wrappingSub(this.ageObfuscationOffset)
        val serverAgeMs = (timeNow.asSecs().saturatingSub(this.creationTimeSec).toUInt()).saturatingMul(1000u)
        val ageDifference = serverAgeMs.absDiff(clientAgeMs)
        this.freshness = ageDifference <= MAX_FRESHNESS_SKEW_MS
        return this
    }

    public open fun isFresh(): Boolean = this.freshness.unwrapOrDefault()

    public companion object {
        public operator fun invoke(
            sni: DnsName?,
            version: ProtocolVersion,
            cipherSuite: CipherSuite,
            masterSecret: Zeroizing<PayloadU8>,
            extendedMs: Boolean,
            clientCertChain: CertificateChain?,
            alpn: PayloadU8?,
            applicationData: PayloadU16,
            creationTimeSec: ULong,
            ageObfuscationOffset: UInt,
            freshness: Boolean?,
        ): ServerSessionValue = ServerSessionValue(
            sni = sni,
            version = version,
            cipherSuite = cipherSuite,
            masterSecretCtorArg = masterSecret,
            extendedMs = extendedMs,
            clientCertChain = clientCertChain,
            alpn = alpn,
            applicationData = applicationData,
            creationTimeSec = creationTimeSec,
            ageObfuscationOffset = ageObfuscationOffset,
            freshness = freshness,
        )

        public fun read(r: Reader): Result<ServerSessionValue, InvalidMessage> {
            val hasSni = when (val tryResult = UByte.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerSessionValue, InvalidMessage>(tryResult.errValue()) }
            val sni =
                if (hasSni == 1) {
                    val dnsName = when (val tryResult = PayloadU8.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerSessionValue, InvalidMessage>(tryResult.errValue()) }
                    val dnsName2 =
                        run {
                            val matchVal = DnsName.tryFrom(dnsName.first.asSlice())
                            when (matchVal) { is Result.Ok<*, *> -> {
                                val dnsName1 = matchVal.okValue()
                                dnsName1.toOwned()
                            }; is Result.Err<*, *> -> {
                                return Result.Err<ServerSessionValue, InvalidMessage>(InvalidMessage.InvalidServerName)
                            } }
                        }
                    dnsName2
                } else {
                    null
                }
            val v = when (val tryResult = ProtocolVersion.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerSessionValue, InvalidMessage>(tryResult.errValue()) }
            val cs = when (val tryResult = CipherSuite.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerSessionValue, InvalidMessage>(tryResult.errValue()) }
            val ms = Zeroizing.new(when (val tryResult = PayloadU8.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerSessionValue, InvalidMessage>(tryResult.errValue()) })
            val ems = when (val tryResult = UByte.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerSessionValue, InvalidMessage>(tryResult.errValue()) }
            val hasCcert = when (val tryResult = UByte.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerSessionValue, InvalidMessage>(tryResult.errValue()) } == 1
            val ccert =
                if (hasCcert) {
                    when (val tryResult = CertificateChain.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerSessionValue, InvalidMessage>(tryResult.errValue()) }.intoOwned()
                } else {
                    null
                }
            val hasAlpn = when (val tryResult = UByte.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerSessionValue, InvalidMessage>(tryResult.errValue()) } == 1
            val alpn =
                if (hasAlpn) {
                    when (val tryResult = PayloadU8.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerSessionValue, InvalidMessage>(tryResult.errValue()) }
                } else {
                    null
                }
            val applicationData = when (val tryResult = PayloadU16.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerSessionValue, InvalidMessage>(tryResult.errValue()) }
            val creationTimeSec = when (val tryResult = ULong.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerSessionValue, InvalidMessage>(tryResult.errValue()) }
            val ageObfuscationOffset = when (val tryResult = UInt.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerSessionValue, InvalidMessage>(tryResult.errValue()) }
            return Result.Ok<ServerSessionValue, InvalidMessage>(ServerSessionValue(sni = sni, version = v, cipherSuite = cs, masterSecret = ms, extendedMs = ems == 1u.toUByte(), clientCertChain = ccert, alpn = alpn, applicationData = applicationData, creationTimeSec = creationTimeSec, ageObfuscationOffset = ageObfuscationOffset, freshness = null))
        }

        public fun new(sni: DnsName?, v: ProtocolVersion, cs: CipherSuite, ms: List<UByte>, clientCertChain: CertificateChain?, alpn: ProtocolName?, applicationData: List<UByte>, creationTime: UnixTime, ageObfuscationOffset: UInt): ServerSessionValue = ServerSessionValue(sni = sni?.let({ dns -> dns.toOwned() }), version = v, cipherSuite = cs, masterSecret = Zeroizing.new(PayloadU8.new(ms.toMutableList())), extendedMs = false, clientCertChain = clientCertChain, alpn = alpn?.let({ p -> PayloadU8.new(p.asRef().toVec()) }), applicationData = PayloadU16.new(applicationData), creationTimeSec = creationTime.asSecs(), ageObfuscationOffset = ageObfuscationOffset, freshness = null)
    }
}
