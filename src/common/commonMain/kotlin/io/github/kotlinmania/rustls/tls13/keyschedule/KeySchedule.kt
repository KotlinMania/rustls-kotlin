// port-lint: source tls13/key_schedule.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.tls13.keyschedule

import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.commonstate.CommonState
import io.github.kotlinmania.rustls.commonstate.Side
import io.github.kotlinmania.rustls.crypto.SharedSecret
import io.github.kotlinmania.rustls.crypto.cipher.AeadKey
import io.github.kotlinmania.rustls.crypto.cipher.Iv
import io.github.kotlinmania.rustls.crypto.cipher.MessageDecrypter
import io.github.kotlinmania.rustls.crypto.cipher.NONCE_LEN
import io.github.kotlinmania.rustls.crypto.cipher.Tls13AeadAlgorithm
import io.github.kotlinmania.rustls.crypto.cipher.UnsupportedOperationError
import io.github.kotlinmania.rustls.crypto.cipher.fromError
import io.github.kotlinmania.rustls.crypto.hash.Output
import io.github.kotlinmania.rustls.crypto.hmac.Tag
import io.github.kotlinmania.rustls.crypto.tls13.Hkdf
import io.github.kotlinmania.rustls.crypto.tls13.HkdfExpander
import io.github.kotlinmania.rustls.crypto.tls13.OkmBlock
import io.github.kotlinmania.rustls.crypto.tls13.expand
import io.github.kotlinmania.rustls.keylog.KeyLog
import io.github.kotlinmania.rustls.msgs.message.Message
import io.github.kotlinmania.rustls.msgs.message.PlainMessage
import io.github.kotlinmania.rustls.quic.Secrets
import io.github.kotlinmania.rustls.suites.ConnectionTrafficSecrets
import io.github.kotlinmania.rustls.suites.PartiallyExtractedSecrets
import io.github.kotlinmania.rustls.tls13.Tls13CipherSuite
import io.github.kotlinmania.zeroize.zeroize

// Key schedule maintenance for TLS1.3.
// Typestates prevent deriving application keys from an early or trivial secret.

/**
 * The "early secret" stage of the key schedule WITH a PSK.
 *
 * This is only useful when you need to use one of the binder
 * keys, the "clientEarlyTrafficSecret", or
 * "earlyExporterMasterSecret".
 *
 * See [KeySchedulePreHandshake] for more information.
 */
internal class KeyScheduleEarly private constructor(
    ks: KeySchedule,
) : AutoCloseable {
    private val ks = OwnedValue(ks)
    internal fun takeSchedule(): KeySchedule = ks.take()
    override fun close() = ks.close()

    /**
     * Computes the `clientEarlyTrafficSecret` and writes it
     * to `common`.
     *
     * `hsHash` is `Transcript - Hash(ClientHello)`.
     *
     * ```text
     * Derive-Secret(., "c e traffic", ClientHello)
     *               = clientEarlyTrafficSecret
     * ```
     */

    internal fun clientEarlyTrafficSecret(hsHash: Output, keyLog: KeyLog, clientRandom: UByteArray, common: CommonState) {
        val secret = ks.get().deriveLoggedSecret(SecretKind.ClientEarlyTrafficSecret, hsHash, keyLog, clientRandom)
        transfer(secret) {
            when (common.side) {
                Side.Client -> ks.get().inner.setEncrypter(secret, common)
                Side.Server -> ks.get().inner.setDecrypter(secret, common)
            }
            if (common.isQuic()) common.quic.earlySecret = secret else secret.close()
        }
    }

    internal fun resumptionPskBinderKeyAndSignVerifyData(hsHash: Output): Tag = ks.get().deriveForEmptyHash(SecretKind.ResumptionPskBinderKey).use { ks.get().inner.signVerifyData(it, hsHash) }

    public companion object {
        internal fun new(suite: Tls13CipherSuite, secret: List<UByte>): KeyScheduleEarly = KeyScheduleEarly(KeySchedule.new(suite, secret))
    }
}

/**
 * The "early secret" stage of the key schedule.
 *
 * Call [KeySchedulePreHandshake.new] to create it without
 * a PSK, or use [From.KeyScheduleEarly] to create it with
 * a PSK.
 *
 * ```text
 *          0
 *          |
 *          v
 * PSK -> HKDF-Extract = Early Secret
 *          |
 *          +-----> Derive-Secret(., "ext binder" | "res binder", "")
 *          |                     = binderKey
 *          |
 *          +-----> Derive-Secret(., "c e traffic", ClientHello)
 *          |                     = clientEarlyTrafficSecret
 *          |
 *          +-----> Derive-Secret(., "e exp master", ClientHello)
 *          |                     = earlyExporterMasterSecret
 *          v
 *    Derive-Secret(., "derived", "")
 * ```
 */
internal class KeySchedulePreHandshake private constructor(
    ks: KeySchedule,
) : AutoCloseable {
    private val ks = OwnedValue(ks)
    override fun close() = ks.close()

    /**
     * `sharedSecret` is the "(EC)DHE" secret input to
     * "HKDF-Extract":
     *
     * ```text
     * (EC)DHE -> HKDF-Extract = Handshake Secret
     * ```
     */

    internal fun intoHandshake(sharedSecret: SharedSecret): KeyScheduleHandshakeStart =
        use {
            sharedSecret.use { secret ->
                transfer(ks.take()) { schedule ->
                    schedule.inputSecret(secret.secretBytes())
                    KeyScheduleHandshakeStart(schedule)
                }
            }
        }

    public companion object {
        /**
         * Creates a key schedule without a PSK.
         */

        internal fun new(suite: Tls13CipherSuite): KeySchedulePreHandshake = KeySchedulePreHandshake(KeySchedule.newWithEmptySecret(suite))

        /**
         * Creates a key schedule with a PSK.
         */

        internal fun from(early: KeyScheduleEarly): KeySchedulePreHandshake = early.use { KeySchedulePreHandshake(it.takeSchedule()) }
    }
}

/**
 * KeySchedule during handshake.
 *
 * Created by [KeySchedulePreHandshake].
 */
internal class KeyScheduleHandshakeStart internal constructor(
    ks: KeySchedule,
) : AutoCloseable {
    private val ks = OwnedValue(ks)
    override fun close() = ks.close()

    internal fun deriveClientHandshakeSecrets(earlyDataEnabled: Boolean, hsHash: Output, suite: Tls13CipherSuite, keyLog: KeyLog, clientRandom: UByteArray, common: CommonState): KeyScheduleHandshake {
        check(common.side == Side.Client)
        // Suite might have changed due to resumption.
        ks.get().inner = KeyScheduleSuite(suite)
        return transfer(intoHandshake(hsHash, keyLog, clientRandom, common)) { next ->
            next.schedule.inner.setDecrypter(next.serverHandshakeTrafficSecret, common)
            if (!earlyDataEnabled) next.schedule.inner.setEncrypter(next.clientHandshakeTrafficSecret, common)
            next
        }
    }

    internal fun deriveServerHandshakeSecrets(hsHash: Output, keyLog: KeyLog, clientRandom: UByteArray, common: CommonState): KeyScheduleHandshake {
        check(common.side == Side.Server)
        return transfer(intoHandshake(hsHash, keyLog, clientRandom, common)) { next ->
            next.schedule.inner.setEncrypter(next.serverHandshakeTrafficSecret, common)
            next
        }
    }

    internal fun serverEchConfirmationSecret(clientHelloInnerRandom: List<UByte>, hsHash: Output): UByteArray =
        hkdfExpandLabel(
            ks
                .get()
                .inner.suite.hkdfProvider
                .extractFromSecret(null, clientHelloInnerRandom),
            SecretKind.ServerEchConfirmationSecret.toBytes(),
            hsHash.asRef(),
            8,
        ).asUByteArray()

    private fun intoHandshake(hsHash: Output, keyLog: KeyLog, clientRandom: UByteArray, common: CommonState): KeyScheduleHandshake =
        use {
            transfer(ks.take()) { schedule ->
                transfer(schedule.deriveLoggedSecret(SecretKind.ClientHandshakeTrafficSecret, hsHash, keyLog, clientRandom)) { client ->
                    transfer(schedule.deriveLoggedSecret(SecretKind.ServerHandshakeTrafficSecret, hsHash, keyLog, clientRandom)) { server ->
                        if (common.isQuic()) common.quic.hsSecrets = quicSecrets(client, server, schedule.inner, common)
                        KeyScheduleHandshake(schedule, client, server)
                    }
                }
            }
        }
}

internal class KeyScheduleHandshake internal constructor(
    ks: KeySchedule,
    client: OkmBlock,
    server: OkmBlock,
) : AutoCloseable {
    private val ownedSchedule = OwnedValue(ks)
    private val client = OwnedValue(client)
    private val server = OwnedValue(server)
    internal val schedule get() = ownedSchedule.get()
    internal val clientHandshakeTrafficSecret get() = client.get()
    internal val serverHandshakeTrafficSecret get() = server.get()
    override fun close() = closeAll(ownedSchedule, client, server)

    internal fun signServerFinish(hsHash: Output): Tag = schedule.inner.signFinish(serverHandshakeTrafficSecret, hsHash)

    internal fun setHandshakeEncrypter(common: CommonState) {
        check(common.side == Side.Client)
        schedule.inner.setEncrypter(clientHandshakeTrafficSecret, common)
    }

    internal fun setHandshakeDecrypter(skipRequested: Int?, common: CommonState) {
        check(common.side == Side.Server)
        if (skipRequested == null) {
            schedule.inner.setDecrypter(clientHandshakeTrafficSecret, common)
        } else {
            common.recordLayer.setMessageDecrypterWithTrialDecryption(schedule.inner.deriveDecrypter(clientHandshakeTrafficSecret), skipRequested)
        }
    }

    internal fun intoTrafficWithClientFinishedPending(hsHash: Output, keyLog: KeyLog, clientRandom: UByteArray, common: CommonState): KeyScheduleTrafficWithClientFinishedPending =
        use {
            check(common.side == Side.Server)
            transfer(KeyScheduleBeforeFinished.new(ownedSchedule.take(), hsHash, keyLog, clientRandom)) { next ->
                next.schedule.inner.setEncrypter(next.serverSecret, common)
                if (common.isQuic()) common.quic.trafficSecrets = quicSecrets(next.clientSecret, next.serverSecret, next.schedule.inner, common)
                KeyScheduleTrafficWithClientFinishedPending(client.take(), next)
            }
        }

    internal fun intoPreFinishedClientTraffic(preFinishedHash: Output, handshakeHash: Output, keyLog: KeyLog, clientRandom: UByteArray): ClientBeforeFinishedAndTag =
        use {
            transfer(KeyScheduleBeforeFinished.new(ownedSchedule.take(), preFinishedHash, keyLog, clientRandom)) { next ->
                val tag = next.schedule.inner.signFinish(clientHandshakeTrafficSecret, handshakeHash)
                ClientBeforeFinishedAndTag(KeyScheduleClientBeforeFinished(next), tag)
            }
        }
}

/**
 * Keys derived (but not installed) before client's Finished message.
 */
internal class KeyScheduleBeforeFinished private constructor(
    ks: KeySchedule,
    client: OkmBlock,
    server: OkmBlock,
    exporter: OkmBlock,
) : AutoCloseable {
    private val ks = OwnedValue(ks)
    private val client = OwnedValue(client)
    private val server = OwnedValue(server)
    private val exporter = OwnedValue(exporter)
    internal val schedule get() = ks.get()
    internal val clientSecret get() = client.get()
    internal val serverSecret get() = server.get()
    override fun close() = closeAll(ks, client, server, exporter)

    internal fun intoTraffic(hsHash: Output): TrafficAndResumption =
        use {
            transfer(schedule.derive(SecretKind.ResumptionMasterSecret, hsHash.asRef())) { rms ->
                val inner = schedule.inner
                TrafficAndResumption(KeyScheduleTraffic(inner, client.take(), server.take(), exporter.take()), KeyScheduleResumption(inner, rms))
            }
        }

    public companion object {
        internal fun new(ks: KeySchedule, hsHash: Output, keyLog: KeyLog, clientRandom: UByteArray): KeyScheduleBeforeFinished =
            transfer(ks) { schedule ->
                schedule.inputEmpty()
                transfer(schedule.deriveLoggedSecret(SecretKind.ClientApplicationTrafficSecret, hsHash, keyLog, clientRandom)) { client ->
                    transfer(schedule.deriveLoggedSecret(SecretKind.ServerApplicationTrafficSecret, hsHash, keyLog, clientRandom)) { server ->
                        transfer(schedule.deriveLoggedSecret(SecretKind.ExporterMasterSecret, hsHash, keyLog, clientRandom)) { exporter -> KeyScheduleBeforeFinished(schedule, client, server, exporter) }
                    }
                }
            }
    }
}

/**
 * Client-side key schedule before the finished message is sent.
 *
 * This differs from `KeyScheduleTrafficWithClientFinishedPending` because
 * none of the final traffic secrets are installed yet.  After the finished
 * message is sent, `intoTraffic()` does that.
 */
internal class KeyScheduleClientBeforeFinished internal constructor(
    value: KeyScheduleBeforeFinished,
) : AutoCloseable {
    private val owned = OwnedValue(value)
    override fun close() = owned.close()
    internal fun intoTraffic(common: CommonState, hsHash: Output): TrafficAndResumption =
        use {
            check(common.side == Side.Client)
            val next = owned.get()
            next.schedule.inner.setDecrypter(next.serverSecret, common)
            next.schedule.inner.setEncrypter(next.clientSecret, common)
            if (common.isQuic()) common.quic.trafficSecrets = quicSecrets(next.clientSecret, next.serverSecret, next.schedule.inner, common)
            next.intoTraffic(hsHash)
        }
}

/**
 * KeySchedule during traffic stage, retaining the ability to calculate the client's
 * finished verifyData. The traffic stage key schedule can be extracted from it
 * through signing the client finished hash.
 */
internal class KeyScheduleTrafficWithClientFinishedPending internal constructor(
    handshakeClientTrafficSecret: OkmBlock,
    beforeFinished: KeyScheduleBeforeFinished,
) : AutoCloseable {
    private val handshake = OwnedValue(handshakeClientTrafficSecret)
    private val before = OwnedValue(beforeFinished)
    override fun close() = closeAll(handshake, before)

    internal fun updateDecrypter(common: CommonState) {
        check(common.side == Side.Server)
        before
            .get()
            .schedule.inner
            .setDecrypter(handshake.get(), common)
    }

    internal fun signClientFinish(hsHash: Output, common: CommonState): BeforeFinishedAndTag =
        use {
            check(common.side == Side.Server)
            val next = before.get()
            transfer(next.schedule.inner.signFinish(handshake.get(), hsHash)) { tag ->
                // Install keying to read future messages, after signing with the handshake key.
                next.schedule.inner.setDecrypter(next.clientSecret, common)
                BeforeFinishedAndTag(before.take(), tag)
            }
        }
}

/**
 * KeySchedule during traffic stage.  All traffic & exporter keys are guaranteed
 * to be available.
 */
internal class KeyScheduleTraffic internal constructor(
    internal val ks: KeyScheduleSuite,
    client: OkmBlock,
    server: OkmBlock,
    exporter: OkmBlock,
) : AutoCloseable {
    private val client = OwnedValue(client)
    private val server = OwnedValue(server)
    private val exporter = OwnedValue(exporter)
    override fun close() = closeAll(client, server, exporter)

    internal fun updateEncrypterAndNotify(common: CommonState) {
        nextApplicationTrafficSecret(common.side).use { secret ->
            common.enqueueKeyUpdateNotification()
            ks.setEncrypter(secret, common)
        }
    }

    internal fun requestKeyUpdateAndUpdateEncrypter(common: CommonState): Result<Unit> {
        client.get()
        server.get()
        exporter.get()
        common.checkAlignedHandshake().getOrElse { return Result.failure(it) }
        common.sendMsgEncrypt(PlainMessage.from(Message.buildKeyUpdateRequest()))
        nextApplicationTrafficSecret(common.side).use { ks.setEncrypter(it, common) }
        return Result.success(Unit)
    }

    internal fun updateDecrypter(common: CommonState) {
        nextApplicationTrafficSecret(common.side.peer()).use { ks.setDecrypter(it, common) }
    }

    internal fun nextApplicationTrafficSecret(side: Side): OkmBlock {
        val slot = if (side == Side.Client) client else server
        return transfer(ks.deriveNext(slot.get())) { secret ->
            slot.replace(secret.clone())
            secret
        }
    }

    internal fun exportKeyingMaterial(out: ByteArray, label: List<UByte>, context: List<UByte>?): Result<Unit> = ks.exportKeyingMaterial(exporter.get(), out, label, context)

    internal fun refreshTrafficSecret(side: Side): Result<ConnectionTrafficSecrets> = nextApplicationTrafficSecret(side).use { secret -> ks.extract(secret) }

    internal fun extractSecrets(side: Side): Result<PartiallyExtractedSecrets> {
        val clientSecrets = ks.extract(client.get()).getOrElse { return Result.failure(it) }
        return transfer(clientSecrets) { clientSecret ->
            val serverSecrets =
                ks.extract(server.get()).getOrElse {
                    clientSecret.close()
                    return Result.failure(it)
                }
            Result.success(if (side == Side.Client) PartiallyExtractedSecrets(clientSecret, serverSecrets) else PartiallyExtractedSecrets(serverSecrets, clientSecret))
        }
    }
}

internal class KeyScheduleResumption internal constructor(
    private val ks: KeyScheduleSuite,
    resumptionMasterSecret: OkmBlock,
) : AutoCloseable {
    private val secret = OwnedValue(resumptionMasterSecret)
    override fun close() = secret.close()

    internal fun deriveTicketPsk(nonce: List<UByte>): OkmBlock = ks.deriveTicketPsk(secret.get(), nonce)
}

/**
 * This is the TLS1.3 key schedule.  It stores the current secret and
 * the type of hash.  This isn't used directly; but only through the
 * typestates.
 */
internal class KeySchedule private constructor(
    current: HkdfExpander,
    internal var inner: KeyScheduleSuite,
) : AutoCloseable {
    private var current: HkdfExpander? = current
    override fun close() {
        current = null
    }

    /**
     * Input the empty secret.
     *
     * RFC 8446: "If a given secret is not available, then the
     * 0-value consisting of a string of Hash.length bytes set
     * to zeros is used."
     */

    internal fun inputEmpty() {
        deriveForEmptyHash(SecretKind.DerivedSecret).use { salt -> current = inner.suite.hkdfProvider.extractFromZeroIkm(salt.asRef()) }
    }

    /**
     * Input the given secret.
     */

    internal fun inputSecret(secret: List<UByte>) {
        deriveForEmptyHash(SecretKind.DerivedSecret).use { salt -> current = inner.suite.hkdfProvider.extractFromSecret(salt.asRef(), secret) }
    }

    /**
     * Derive a secret of given `kind`, using current handshake hash `hsHash`.
     *
     * More specifically
     * ```text
     *    Derive-Secret(., "derived", Messages)
     * ```
     * where `hsHash` is `Messages`.
     */

    internal fun derive(kind: SecretKind, hsHash: List<UByte>): OkmBlock = hkdfExpandLabelBlock(checkNotNull(current) { "key schedule has been closed" }, kind.toBytes(), hsHash)

    internal fun deriveLoggedSecret(kind: SecretKind, hsHash: Output, keyLog: KeyLog, clientRandom: UByteArray): OkmBlock {
        require(clientRandom.size == 32)
        return transfer(derive(kind, hsHash.asRef())) { output ->
            val label = checkNotNull(kind.logLabel()) { "not a loggable secret" }
            if (keyLog.willLog(label)) keyLog.log(label, clientRandom.asList(), output.asRef())
            output
        }
    }

    /**
     * Derive a secret of given `kind` using the hash of the empty string
     * for the handshake hash.
     *
     * More specifically:
     * ```text
     * Derive-Secret(., Label, "")
     * ```
     * where `kind` is `Label`.
     *
     * Useful only for the following `SecretKind`s:
     * - `SecretKind.ExternalPskBinderKey`
     * - `SecretKind.ResumptionPSKBinderKey`
     * - `SecretKind.DerivedSecret`
     */

    internal fun deriveForEmptyHash(kind: SecretKind): OkmBlock {
        val hp = inner.suite.common.hashProvider
        val emptyHash = hp.algorithm().hashForEmptyInput() ?: hp.start().finish()
        return derive(kind, emptyHash.asRef())
    }

    internal fun suite(): Tls13CipherSuite {
        check(current != null)
        return inner.suite
    }

    public companion object {
        internal fun new(suite: Tls13CipherSuite, secret: List<UByte>): KeySchedule = KeySchedule(suite.hkdfProvider.extractFromSecret(null, secret), KeyScheduleSuite(suite))

        /**
         * Creates a key schedule without a PSK.
         */

        internal fun newWithEmptySecret(suite: Tls13CipherSuite): KeySchedule = KeySchedule(suite.hkdfProvider.extractFromZeroIkm(null), KeyScheduleSuite(suite))
    }
}

/**
 * This is a component part of `KeySchedule`, and groups operations
 * that do not depend on the root key schedule secret.
 */
internal class KeyScheduleSuite internal constructor(
    internal val suite: Tls13CipherSuite,
) {
    internal fun setEncrypter(secret: OkmBlock, common: CommonState) {
        val expander = suite.hkdfProvider.expanderForOkm(secret)
        val key = deriveTrafficKey(expander, suite.aeadAlg)
        val encrypter =
            try {
                suite.aeadAlg.encrypter(key, deriveTrafficIv(expander))
            } catch (error: Throwable) {
                key.close()
                throw error
            }
        transfer(encrypter) { common.recordLayer.setMessageEncrypter(it, suite.common.confidentialityLimit) }
    }

    internal fun setDecrypter(secret: OkmBlock, common: CommonState) {
        transfer(deriveDecrypter(secret)) { common.recordLayer.setMessageDecrypter(it) }
    }

    internal fun deriveDecrypter(secret: OkmBlock): MessageDecrypter {
        val expander = suite.hkdfProvider.expanderForOkm(secret)
        val key = deriveTrafficKey(expander, suite.aeadAlg)
        return try {
            suite.aeadAlg.decrypter(key, deriveTrafficIv(expander))
        } catch (error: Throwable) {
            key.close()
            throw error
        }
    }

    /**
     * Sign the finished message consisting of `hsHash` using a current
     * traffic secret.
     *
     * See RFC 8446 section 4.4.4.
     */

    internal fun signFinish(baseKey: OkmBlock, hsHash: Output): Tag = signVerifyData(baseKey, hsHash)

    /**
     * Sign the finished message consisting of `hsHash` using the key material
     * `baseKey`.
     *
     * See RFC 8446 section 4.4.4.
     */

    internal fun signVerifyData(baseKey: OkmBlock, hsHash: Output): Tag {
        val expander = suite.hkdfProvider.expanderForOkm(baseKey)
        return hkdfExpandLabelBlock(expander, ascii("finished"), emptyList()).use { suite.hkdfProvider.hmacSign(it, hsHash.asRef()) }
    }

    /**
     * Derive the next application traffic secret, returning it.
     */

    internal fun deriveNext(baseKey: OkmBlock): OkmBlock = hkdfExpandLabelBlock(suite.hkdfProvider.expanderForOkm(baseKey), ascii("traffic upd"), emptyList())

    /**
     * Derive the PSK to use given a resumptionMasterSecret and
     * ticketNonce.
     */

    internal fun deriveTicketPsk(rms: OkmBlock, nonce: List<UByte>): OkmBlock = hkdfExpandLabelBlock(suite.hkdfProvider.expanderForOkm(rms), ascii("resumption"), nonce)

    internal fun exportKeyingMaterial(currentExporterSecret: OkmBlock, out: ByteArray, label: List<UByte>, context: List<UByte>?): Result<Unit> {
        val hEmpty = suite.common.hashProvider.hash(emptyList())
        val expander = suite.hkdfProvider.expanderForOkm(currentExporterSecret)
        return hkdfExpandLabelBlock(expander, label, hEmpty.asRef()).use { secret ->
            val hContext = suite.common.hashProvider.hash(context ?: emptyList())
            hkdfExpandLabelSlice(suite.hkdfProvider.expanderForOkm(secret), ascii("exporter"), hContext.asRef(), out).fold({ Result.success(Unit) }, { Result.failure(Error.General("exporting too much")) })
        }
    }

    internal fun extract(secret: OkmBlock): Result<ConnectionTrafficSecrets> =
        expandSecret(secret, suite.hkdfProvider, suite.aeadAlg.keyLen()).use { material ->
            val key = material.takeKey()
            val result =
                try {
                    suite.aeadAlg.extractKeys(key, material.iv)
                } catch (error: Throwable) {
                    key.close()
                    throw error
                }
            result.fold({ Result.success(it) }, { error ->
                key.close()
                Result.failure(if (error is UnsupportedOperationError) fromError(error) else error)
            })
        }
    public companion object {
        internal fun from(suite: Tls13CipherSuite): KeyScheduleSuite = KeyScheduleSuite(suite)
    }
}

/**
 * The kinds of secret we can extract from `KeySchedule`.
 */
internal enum class SecretKind {
    ResumptionPskBinderKey,
    ClientEarlyTrafficSecret,
    ClientHandshakeTrafficSecret,
    ServerHandshakeTrafficSecret,
    ClientApplicationTrafficSecret,
    ServerApplicationTrafficSecret,
    ExporterMasterSecret,
    ResumptionMasterSecret,
    DerivedSecret,
    ServerEchConfirmationSecret,
    ServerEchHrrConfirmationSecret,
    ;

    public fun toBytes(): List<UByte> =
        when (this) {
            ResumptionPskBinderKey -> "res binder".map { it.code.toUByte() }
            ClientEarlyTrafficSecret -> "c e traffic".map { it.code.toUByte() }
            ClientHandshakeTrafficSecret -> "c hs traffic".map { it.code.toUByte() }
            ServerHandshakeTrafficSecret -> "s hs traffic".map { it.code.toUByte() }
            ClientApplicationTrafficSecret -> "c ap traffic".map { it.code.toUByte() }
            ServerApplicationTrafficSecret -> "s ap traffic".map { it.code.toUByte() }
            ExporterMasterSecret -> "exp master".map { it.code.toUByte() }
            ResumptionMasterSecret -> "res master".map { it.code.toUByte() }
            DerivedSecret -> "derived".map { it.code.toUByte() }
            // https://datatracker.ietf.org/doc/html/draft-ietf-tls-esni-18#section-7.2
            ServerEchConfirmationSecret -> "ech accept confirmation".map { it.code.toUByte() }
            // https://datatracker.ietf.org/doc/html/draft-ietf-tls-esni-18#section-7.2.1
            ServerEchHrrConfirmationSecret -> "hrr ech accept confirmation".map { it.code.toUByte() }
        }

    public fun logLabel(): String? {
        return when (this) {
            ClientEarlyTrafficSecret -> "CLIENT_EARLY_TRAFFIC_SECRET"
            ClientHandshakeTrafficSecret -> "CLIENT_HANDSHAKE_TRAFFIC_SECRET"
            ServerHandshakeTrafficSecret -> "SERVER_HANDSHAKE_TRAFFIC_SECRET"
            ClientApplicationTrafficSecret -> "CLIENT_TRAFFIC_SECRET_0"
            ServerApplicationTrafficSecret -> "SERVER_TRAFFIC_SECRET_0"
            ExporterMasterSecret -> "EXPORTER_SECRET"
            else -> {
                return null
            }
        }
    }
}

/** Keys expanded from one traffic secret; the key has a single owner. */
internal class TrafficKeyMaterial(
    key: AeadKey,
    internal val iv: Iv,
) : AutoCloseable {
    private val ownedKey = OwnedValue(key)
    internal fun takeKey(): AeadKey = ownedKey.take()
    override fun close() = ownedKey.close()
}
internal fun expandSecret(secret: OkmBlock, hkdf: Hkdf, aeadKeyLen: Int): TrafficKeyMaterial {
    val expander = hkdf.expanderForOkm(secret)
    return transfer(hkdfExpandLabelAeadKey(expander, aeadKeyLen, ascii("key"), emptyList())) { key -> TrafficKeyMaterial(key, deriveTrafficIv(expander)) }
}

/** Ownership-bearing return values for consuming typestate transitions. */
internal class TrafficAndResumption(
    traffic: KeyScheduleTraffic,
    resumption: KeyScheduleResumption,
) : AutoCloseable {
    private val traffic = OwnedValue(traffic)
    private val resumption = OwnedValue(resumption)
    internal fun takeTraffic(): KeyScheduleTraffic = traffic.take()
    internal fun takeResumption(): KeyScheduleResumption = resumption.take()
    override fun close() = closeAll(traffic, resumption)
}
internal class ClientBeforeFinishedAndTag(
    state: KeyScheduleClientBeforeFinished,
    tag: Tag,
) : AutoCloseable {
    private val state = OwnedValue(state)
    private val tag = OwnedValue(tag)
    internal fun takeState(): KeyScheduleClientBeforeFinished = state.take()
    internal fun takeTag(): Tag = tag.take()
    override fun close() = closeAll(state, tag)
}
internal class BeforeFinishedAndTag(
    state: KeyScheduleBeforeFinished,
    tag: Tag,
) : AutoCloseable {
    private val state = OwnedValue(state)
    private val tag = OwnedValue(tag)
    internal fun takeState(): KeyScheduleBeforeFinished = state.take()
    internal fun takeTag(): Tag = tag.take()
    override fun close() = closeAll(state, tag)
}
private class OwnedValue<T : AutoCloseable>(
    value: T,
) : AutoCloseable {
    private var value: T? = value
    private var closed = false
    fun get(): T {
        check(!closed)
        return checkNotNull(value) { "value was already consumed" }
    }
    fun take(): T {
        val result = get()
        value = null
        return result
    }
    fun replace(next: T) {
        check(!closed)
        val old = value
        value = next
        old?.close()
    }
    override fun close() {
        if (!closed) {
            closed = true
            val old = value
            value = null
            old?.close()
        }
    }
}
private inline fun <T : AutoCloseable, R> transfer(value: T, block: (T) -> R): R {
    var success = false
    try {
        val result = block(value)
        success = true
        return result
    } finally {
        if (!success) value.close()
    }
}
private fun closeAll(vararg values: AutoCloseable) {
    var failure: Throwable? = null
    for (value in values) {
        try {
            value.close()
        } catch (error: Throwable) {
            val previous = failure
            if (previous == null) failure = error else previous.addSuppressed(error)
        }
    }
    failure?.let { throw it }
}
private fun quicSecrets(client: OkmBlock, server: OkmBlock, ks: KeyScheduleSuite, common: CommonState): Secrets =
    transfer(client.clone()) { c -> transfer(server.clone()) { s -> Secrets.new(c, s, ks.suite, checkNotNull(ks.suite.quic), common.side, common.quic.version) } }
private fun ascii(value: String): List<UByte> = value.map { it.code.toUByte() }

/**
 * [HKDF-Expand-Label] where the output is an AEAD key.
 *
 * [HKDF-Expand-Label]: <https://www.rfc-editor.org/rfc/rfc8446#section-7.1>
 */
public fun deriveTrafficKey(expander: HkdfExpander, aeadAlg: Tls13AeadAlgorithm): AeadKey = hkdfExpandLabelAeadKey(expander, aeadAlg.keyLen(), "key".map { it.code.toUByte() }, emptyList())

/**
 * [HKDF-Expand-Label] where the output is an IV.
 *
 * [HKDF-Expand-Label]: <https://www.rfc-editor.org/rfc/rfc8446#section-7.1>
 */
public fun deriveTrafficIv(expander: HkdfExpander): Iv = Iv.copy(hkdfExpandLabel(expander, "iv".map { it.code.toUByte() }, emptyList(), NONCE_LEN).map { it.toUByte() })

/**
 * [HKDF-Expand-Label] where the output length is a compile-time constant, and therefore
 * it is infallible.
 *
 * [HKDF-Expand-Label]: <https://www.rfc-editor.org/rfc/rfc8446#section-7.1>
 */

internal fun hkdfExpandLabel(expander: HkdfExpander, label: List<UByte>, context: List<UByte>, length: Int): ByteArray {
    require(length >= 0)
    return hkdfExpandLabelInner(expander, label, context, length) { e, info -> expand(e, info, length) }
}

/**
 * [HKDF-Expand-Label] where the output is one block in size.
 */
internal fun hkdfExpandLabelBlock(expander: HkdfExpander, label: List<UByte>, context: List<UByte>): OkmBlock =
    hkdfExpandLabelInner(expander, label, context, expander.hashLen(), { e, info ->
        e.expandBlock(info)
    })

/**
 * [HKDF-Expand-Label] where the output is an AEAD key.
 */
internal fun hkdfExpandLabelAeadKey(expander: HkdfExpander, keyLen: Int, label: List<UByte>, context: List<UByte>): AeadKey {
    require(keyLen in 0..AeadKey.MAX_LEN)
    return hkdfExpandLabelInner(expander, label, context, keyLen) { e, info ->
        val bytes = expand(e, info, AeadKey.MAX_LEN)
        try {
            val key = AeadKey.from(bytes.asUByteArray())
            try {
                key.withLength(keyLen)
            } finally {
                key.close()
            }
        } finally {
            bytes.zeroize()
        }
    }
}

/**
 * [HKDF-Expand-Label] where the output is a slice.
 *
 * This can fail because HKDF-Expand is limited in its maximum output length.
 */
internal fun hkdfExpandLabelSlice(expander: HkdfExpander, label: List<UByte>, context: List<UByte>, output: ByteArray): Result<Unit> =
    hkdfExpandLabelInner(expander, label, context, output.size, { e, info ->
        e.expandSlice(info, output)
    })

internal fun serverEchHrrConfirmationSecret(hkdfProvider: Hkdf, clientHelloInnerRandom: List<UByte>, hsHash: Output): UByteArray {
// Per ietf-tls-esni-17 section7.2.1:
    // https://datatracker.ietf.org/doc/html/draft-ietf-tls-esni-17#section-7.2.1
    // hrrAcceptConfirmation = HKDF-Expand-Label(
    // HKDF-Extract(0, ClientHelloInner1.random),
    // "hrr ech accept confirmation", transcriptHrrEchConf,8)
    return hkdfExpandLabel(hkdfProvider.extractFromSecret(null, clientHelloInnerRandom), "hrr ech accept confirmation".map { it.code.toUByte() }, hsHash.asRef(), 8).asUByteArray()
}

private fun <T> hkdfExpandLabelInner(expander: HkdfExpander, label: List<UByte>, context: List<UByte>, n: Int, f: (HkdfExpander, List<List<UByte>>) -> T): T {
    require(n >= 0)
    val labelPrefix = "tls13 ".map { it.code.toUByte() }
    val outputLen = listOf((n ushr 8).toUByte(), n.toUByte())
    val labelLen = listOf((labelPrefix.size + label.size).toUByte())
    val contextLen = listOf(context.size.toUByte())
    val info = listOf(outputLen, labelLen, labelPrefix, label, contextLen, context)
    return f(expander, info)
}
