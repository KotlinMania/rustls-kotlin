// port-lint: source quic.rs
package io.github.kotlinmania.rustls.quic

import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.commonstate.Side
import io.github.kotlinmania.rustls.crypto.cipher.AeadKey
import io.github.kotlinmania.rustls.crypto.cipher.Iv
import io.github.kotlinmania.rustls.crypto.cipher.NONCE_LEN
import io.github.kotlinmania.rustls.crypto.tls13.Hkdf
import io.github.kotlinmania.rustls.crypto.tls13.HkdfExpander
import io.github.kotlinmania.rustls.crypto.tls13.OkmBlock
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.msgs.codec.ByteSlice
import io.github.kotlinmania.rustls.msgs.codec.MutableByteSlice
import io.github.kotlinmania.rustls.tls13.Tls13CipherSuite
import io.github.kotlinmania.rustls.tls13.keyschedule.hkdfExpandLabel
import io.github.kotlinmania.rustls.tls13.keyschedule.hkdfExpandLabelAeadKey
import io.github.kotlinmania.rustls.tls13.keyschedule.hkdfExpandLabelBlock

internal class Quic private constructor() : AutoCloseable {
    /** QUIC transport parameters received from the peer during the handshake. */
    internal var params: List<UByte>? = null
    internal var alert: AlertDescription? = null
    internal val hsQueue: ArrayDeque<QueuedHandshake> = ArrayDeque()
    private var ownedEarly: OkmBlock? = null
    private var ownedHandshake: Secrets? = null
    private var ownedTraffic: Secrets? = null
    private var closed = false
    internal var earlySecret: OkmBlock?
        get() = ownedEarly
        set(value) {
            check(!closed)
            val previous = ownedEarly
            ownedEarly = value
            if (previous !== value) previous?.close()
        }
    internal var hsSecrets: Secrets?
        get() = ownedHandshake
        set(value) {
            check(!closed)
            val previous = ownedHandshake
            ownedHandshake = value
            if (previous !== value) previous?.close()
        }
    internal var trafficSecrets: Secrets?
        get() = ownedTraffic
        set(value) {
            check(!closed)
            val previous = ownedTraffic
            ownedTraffic = value
            if (previous !== value) previous?.close()
        }

    /** Whether traffic keys have been passed to the QUIC implementation. */
    internal var returnedTrafficKeys: Boolean = false
    internal var version: Version = Version.default()
    internal fun writeHs(buf: MutableList<UByte>): KeyChange? {
        check(!closed)
        while (hsQueue.isNotEmpty()) {
            buf.addAll(hsQueue.removeFirst().bytes)
            if (hsQueue.firstOrNull()?.mustEncrypt == true && hsSecrets != null) break
        }
        val handshake = ownedHandshake
        ownedHandshake = null
        if (handshake != null) return handshake.use { KeyChange.Handshake(Keys.new(it)) }
        val traffic = ownedTraffic
        ownedTraffic = null
        if (traffic != null) {
            var transferred = false
            try {
                if (!returnedTrafficKeys) {
                    returnedTrafficKeys = true
                    val keys = Keys.new(traffic)
                    try {
                        traffic.update()
                        val change = KeyChange.OneRtt(keys, traffic)
                        transferred = true
                        return change
                    } catch (error: Throwable) {
                        keys.close()
                        throw error
                    }
                }
            } finally {
                if (!transferred) traffic.close()
            }
        }
        return null
    }
    override fun close() {
        if (!closed) {
            closed = true
            val early = ownedEarly
            val handshake = ownedHandshake
            val traffic = ownedTraffic
            ownedEarly = null
            ownedHandshake = null
            ownedTraffic = null
            hsQueue.clear()
            try {
                early?.close()
            } finally {
                try {
                    handshake?.close()
                } finally {
                    traffic?.close()
                }
            }
        }
    }
    internal companion object {
        internal fun default(): Quic = Quic()
    }
}

internal data class QueuedHandshake(
    internal val mustEncrypt: Boolean,
    internal val bytes: List<UByte>,
)

/**
 * Secrets used to encrypt/decrypt traffic
 */
public class Secrets private constructor(
    client: OkmBlock,
    server: OkmBlock,
    internal val suite: Tls13CipherSuite,
    internal val quic: Algorithm,
    private val side: Side,
    internal val version: Version,
) : AutoCloseable {
    private val ownedClient = OwnedValue(client)
    private val ownedServer = OwnedValue(server)

    /** Secret used to encrypt packets transmitted by the client. */
    internal var client: OkmBlock get() = ownedClient.value
        set(value) {
            ownedClient.value = value
        }

    /** Secret used to encrypt packets transmitted by the server. */
    internal var server: OkmBlock get() = ownedServer.value
        set(value) {
            ownedServer.value = value
        }
    public fun clone(): Secrets {
        val nextClient = client.clone()
        val nextServer =
            try {
                server.clone()
            } catch (error: Throwable) {
                nextClient.close()
                throw error
            }
        return new(nextClient, nextServer, suite, quic, side, version)
    }

    /** Derive the next set of packet keys. */
    public fun nextPacketKeys(): PacketKeySet {
        val keys = PacketKeySet.new(this)
        try {
            update()
            return keys
        } catch (error: Throwable) {
            keys.close()
            throw error
        }
    }
    internal fun update() {
        client = hkdfExpandLabelBlock(suite.hkdfProvider.expanderForOkm(client), version.keyUpdateLabel(), emptyList())
        server = hkdfExpandLabelBlock(suite.hkdfProvider.expanderForOkm(server), version.keyUpdateLabel(), emptyList())
    }
    internal fun localRemote(): Pair<OkmBlock, OkmBlock> =
        when (side) {
            Side.Client -> Pair(client, server)
            Side.Server -> Pair(server, client)
        }
    public override fun close() {
        try {
            ownedClient.close()
        } finally {
            ownedServer.close()
        }
    }
    public companion object {
        internal fun new(client: OkmBlock, server: OkmBlock, suite: Tls13CipherSuite, quic: Algorithm, side: Side, version: Version): Secrets = Secrets(client, server, suite, quic, side, version)
    }
}

/**
 * Keys used to communicate in a single direction
 */
public class DirectionalKeys(
    header: HeaderProtectionKey,
    packet: PacketKey,
) : AutoCloseable {
    private val ownedHeader = OwnedValue(header)
    private val ownedPacket = OwnedValue(packet)

    /** Encrypts or decrypts a packet's headers. */
    public var header: HeaderProtectionKey get() = ownedHeader.value
        set(value) {
            ownedHeader.value = value
        }

    /** Encrypts or decrypts the payload of a packet. */
    public var packet: PacketKey get() = ownedPacket.value
        set(value) {
            ownedPacket.value = value
        }
    public fun takeHeader(): HeaderProtectionKey = ownedHeader.take()
    public fun takePacket(): PacketKey = ownedPacket.take()
    public override fun close() {
        try {
            ownedHeader.close()
        } finally {
            ownedPacket.close()
        }
    }
    public companion object {
        internal fun new(suite: Tls13CipherSuite, quic: Algorithm, secret: OkmBlock, version: Version): DirectionalKeys {
            val builder = KeyBuilder.new(secret, version, quic, suite.hkdfProvider)
            val header = builder.headerProtectionKey()
            val packet =
                try {
                    builder.packetKey()
                } catch (error: Throwable) {
                    header.close()
                    throw error
                }
            return DirectionalKeys(header, packet)
        }
    }
}

/**
 * All AEADs we support have 16-byte tags.
 */
private const val TAG_LEN: Int = 16

/**
 * Authentication tag from an AEAD seal operation.
 */
public class Tag private constructor(
    private val bytes: ByteArray,
) {
    public fun asRef(): ByteSlice = ByteSlice.from(bytes)
    public companion object {
        public fun from(value: List<UByte>): Tag {
            require(value.size == TAG_LEN)
            return Tag(value.map { it.toByte() }.toByteArray())
        }
    }
}

/**
 * How a `Tls13CipherSuite` generates `PacketKey`s and `HeaderProtectionKey`s.
 */
public interface Algorithm {
    /**
     * Produce a `PacketKey` encrypter/decrypter for this suite.
     *
     * `suite` is the entire suite this `Algorithm` appeared in.
     * `key` and `iv` is the key material to use.
     */
    public fun packetKey(key: AeadKey, iv: Iv): PacketKey

    /**
     * Produce a `HeaderProtectionKey` encrypter/decrypter for this suite.
     *
     * `key` is the key material, which is `aeadKeyLen()` bytes in length.
     */
    public fun headerProtectionKey(key: AeadKey): HeaderProtectionKey

    /**
     * The length in bytes of keys for this Algorithm.
     *
     * This controls the size of `AeadKey`s presented to `packetKey()` and `headerProtectionKey()`.
     */
    public fun aeadKeyLen(): Int

    /**
     * Whether this algorithm is FIPS-approved.
     */
    public fun fips(): Boolean = false
}

/**
 * A QUIC header protection key
 */
public interface HeaderProtectionKey : AutoCloseable {
    /** Release owned key material. Closing must be idempotent and later operations rejected. */
    public override fun close()

    /**
     * Adds QUIC Header Protection.
     *
     * `sample` must contain the sample of encrypted payload; see
     * [Header Protection Sample].
     *
     * `first` must be a one-byte writable view referencing the first byte of the header, referred to as
     * `packet[0]` in [Header Protection Application].
     *
     * `packetNumber` must reference the Packet Number field; this is
     * `packet[pnOffset: pnOffset + pnLength]` in [Header Protection Application].
     *
     * Returns an error without modifying anything if `sample` is not
     * the correct length (see [Header Protection Sample] and [Self.sampleLen]),
     * or `packetNumber` is longer than allowed (see [Packet Number Encoding and Decoding]).
     *
     * Otherwise, `first` and `packetNumber` will have the header protection added.
     *
     * [Header Protection Application]: https://datatracker.ietf.org/doc/html/rfc9001#section-5.4.1
     * [Header Protection Sample]: https://datatracker.ietf.org/doc/html/rfc9001#section-5.4.2
     * [Packet Number Encoding and Decoding]: https://datatracker.ietf.org/doc/html/rfc9000#section-17.1
     */
    public fun encryptInPlace(sample: List<UByte>, first: MutableByteSlice, packetNumber: MutableByteSlice): Result<Unit>

    /**
     * Removes QUIC Header Protection.
     *
     * `sample` must contain the sample of encrypted payload; see
     * [Header Protection Sample].
     *
     * `first` must be a one-byte writable view referencing the first byte of the header, referred to as
     * `packet[0]` in [Header Protection Application].
     *
     * `packetNumber` must reference the Packet Number field; this is
     * `packet[pnOffset: pnOffset + pnLength]` in [Header Protection Application].
     *
     * Returns an error without modifying anything if `sample` is not
     * the correct length (see [Header Protection Sample] and [Self.sampleLen]),
     * or `packetNumber` is longer than allowed (see
     * [Packet Number Encoding and Decoding]).
     *
     * Otherwise, `first` and `packetNumber` will have the header protection removed.
     *
     * [Header Protection Application]: https://datatracker.ietf.org/doc/html/rfc9001#section-5.4.1
     * [Header Protection Sample]: https://datatracker.ietf.org/doc/html/rfc9001#section-5.4.2
     * [Packet Number Encoding and Decoding]: https://datatracker.ietf.org/doc/html/rfc9000#section-17.1
     */
    public fun decryptInPlace(sample: List<UByte>, first: MutableByteSlice, packetNumber: MutableByteSlice): Result<Unit>

    /**
     * Expected sample length for the key's algorithm
     */
    public fun sampleLen(): Int
}

/**
 * Keys to encrypt or decrypt the payload of a packet
 */
public interface PacketKey : AutoCloseable {
    /** Release owned key material. Closing must be idempotent and later operations rejected. */
    public override fun close()

    /**
     * Encrypt a QUIC packet
     *
     * Takes a `packetNumber`, used to derive the nonce; the packet `header`, which is used as
     * the additional authenticated data; and the `payload`. The authentication tag is returned if
     * encryption succeeds.
     *
     * Fails if and only if the payload is longer than allowed by the cipher suite's AEAD algorithm.
     */
    public fun encryptInPlace(packetNumber: ULong, header: List<UByte>, payload: MutableByteSlice): Result<Tag>

    /**
     * Encrypts a multipath QUIC packet
     *
     * Takes a `pathId` and `packetNumber`, used to derive the nonce; the packet `header`, which is used as
     * the additional authenticated data; and the `payload`. The authentication tag is returned if
     * encryption succeeds.
     *
     * Fails if and only if the payload is longer than allowed by the cipher suite's AEAD algorithm.
     *
     * See <https://www.ietf.org/archive/id/draft-ietf-quic-multipath-11.html#name-nonce-calculation>.
     */
    public fun encryptInPlaceForPath(pathId: UInt, packetNumber: ULong, header: List<UByte>, payload: MutableByteSlice): Result<Tag> = Result.failure(Error.EncryptError)

    /**
     * Decrypt a QUIC packet
     *
     * Takes the packet `header`, which is used as the additional authenticated data, and the
     * `payload`, which includes the authentication tag.
     *
     * If the result is successful, the decrypted payload can be found in `payload`, up to the
     * length found in the return value.
     */
    public fun decryptInPlace(packetNumber: ULong, header: List<UByte>, payload: MutableByteSlice): Result<ByteSlice>

    /**
     * Decrypt a multipath QUIC packet
     *
     * Takes a `pathId` and `packetNumber`, used to derive the nonce; the packet `header`, which is used as
     * the additional authenticated data; and the `payload`. The authentication tag is returned if
     * encryption succeeds.
     *
     * If the result is successful, the decrypted payload can be found in `payload`, up to the
     * length found in the return value.
     *
     * See <https://www.ietf.org/archive/id/draft-ietf-quic-multipath-11.html#name-nonce-calculation>.
     */
    public fun decryptInPlaceForPath(pathId: UInt, packetNumber: ULong, header: List<UByte>, payload: MutableByteSlice): Result<ByteSlice> = Result.failure(Error.DecryptError)

    /**
     * Tag length for the underlying AEAD algorithm
     */
    public fun tagLen(): Int

    /**
     * Number of QUIC messages that can be safely encrypted with a single key of this type.
     *
     * Once a `MessageEncrypter` produced for this suite has encrypted more than
     * `confidentialityLimit` messages, an attacker gains an advantage in distinguishing it
     * from an ideal pseudorandom permutation (PRP).
     *
     * This is to be set on the assumption that messages are maximally sized --
     * 2 ** 16. For non-QUIC TCP connections see [`CipherSuiteCommon.confidentialityLimit`][csc-limit].
     */
    public fun confidentialityLimit(): ULong

    /**
     * Number of QUIC messages that can be safely decrypted with a single key of this type
     *
     * Once a `MessageDecrypter` produced for this suite has failed to decrypt `integrityLimit`
     * messages, an attacker gains an advantage in forging messages.
     *
     * This is not relevant for TLS over TCP (which is also implemented in this crate)
     * because a single failed decryption is fatal to the connection.
     * However, this quantity is used by QUIC.
     */
    public fun integrityLimit(): ULong
}

/**
 * Packet protection keys for bidirectional 1-RTT communication
 */
public class PacketKeySet(
    local: PacketKey,
    remote: PacketKey,
) : AutoCloseable {
    private val ownedLocal = OwnedValue(local)
    private val ownedRemote = OwnedValue(remote)

    /** Encrypts outgoing packets. */
    public var local: PacketKey get() = ownedLocal.value
        set(value) {
            ownedLocal.value = value
        }

    /** Decrypts incoming packets. */
    public var remote: PacketKey get() = ownedRemote.value
        set(value) {
            ownedRemote.value = value
        }
    public fun takeLocal(): PacketKey = ownedLocal.take()
    public fun takeRemote(): PacketKey = ownedRemote.take()
    public override fun close() {
        try {
            ownedLocal.close()
        } finally {
            ownedRemote.close()
        }
    }
    public companion object {
        internal fun new(secrets: Secrets): PacketKeySet {
            val (local, remote) = secrets.localRemote()
            val localKey = KeyBuilder.new(local, secrets.version, secrets.quic, secrets.suite.hkdfProvider).packetKey()
            val remoteKey =
                try {
                    KeyBuilder.new(remote, secrets.version, secrets.quic, secrets.suite.hkdfProvider).packetKey()
                } catch (error: Throwable) {
                    localKey.close()
                    throw error
                }
            return PacketKeySet(localKey, remoteKey)
        }
    }
}

internal class KeyBuilder private constructor(
    private val expander: HkdfExpander,
    private val version: Version,
    private val alg: Algorithm,
) {
    /** Derive packet keys. */
    internal fun packetKey(): PacketKey {
        val key = hkdfExpandLabelAeadKey(expander, alg.aeadKeyLen(), version.packetKeyLabel(), emptyList())
        try {
            val iv = Iv.copy(hkdfExpandLabel(expander, version.packetIvLabel(), emptyList(), NONCE_LEN).map { it.toUByte() })
            return alg.packetKey(key, iv)
        } catch (error: Throwable) {
            key.close()
            throw error
        }
    }

    /** Derive header protection keys. */
    internal fun headerProtectionKey(): HeaderProtectionKey {
        val key = hkdfExpandLabelAeadKey(expander, alg.aeadKeyLen(), version.headerKeyLabel(), emptyList())
        try {
            return alg.headerProtectionKey(key)
        } catch (error: Throwable) {
            key.close()
            throw error
        }
    }
    internal companion object {
        internal fun new(secret: OkmBlock, version: Version, alg: Algorithm, hkdf: Hkdf): KeyBuilder = KeyBuilder(hkdf.expanderForOkm(secret), version, alg)
    }
}

/**
 * Produces QUIC initial keys from a TLS 1.3 ciphersuite and a QUIC key generation algorithm.
 */
public data class Suite(
    /**
     * The TLS 1.3 ciphersuite used to derive keys.
     */
    public var suite: Tls13CipherSuite,
    /**
     * The QUIC key generation algorithm used to derive keys.
     */
    public var quic: Algorithm,
) {
    /**
     * Produce a set of initial keys given the connection ID, side and version
     */
    public fun keys(clientDstConnectionId: List<UByte>, side: Side, version: Version): Keys = Keys.initial(version, this.suite, this.quic, clientDstConnectionId, side)
}

/**
 * Complete set of keys used to communicate with the peer
 */
public class Keys(
    local: DirectionalKeys,
    remote: DirectionalKeys,
) : AutoCloseable {
    private val ownedLocal = OwnedValue(local)
    private val ownedRemote = OwnedValue(remote)

    /** Encrypts outgoing packets. */
    public var local: DirectionalKeys get() = ownedLocal.value
        set(value) {
            ownedLocal.value = value
        }

    /** Decrypts incoming packets. */
    public var remote: DirectionalKeys get() = ownedRemote.value
        set(value) {
            ownedRemote.value = value
        }
    public fun takeLocal(): DirectionalKeys = ownedLocal.take()
    public fun takeRemote(): DirectionalKeys = ownedRemote.take()
    public override fun close() {
        try {
            ownedLocal.close()
        } finally {
            ownedRemote.close()
        }
    }
    public companion object {
        /** Construct keys for use with initial packets. */
        public fun initial(version: Version, suite: Tls13CipherSuite, quic: Algorithm, clientDstConnectionId: List<UByte>, side: Side): Keys {
            val hsSecret = suite.hkdfProvider.extractFromSecret(version.initialSalt(), clientDstConnectionId)
            val client = hkdfExpandLabelBlock(hsSecret, "client in".map { it.code.toUByte() }, emptyList())
            val server =
                try {
                    hkdfExpandLabelBlock(hsSecret, "server in".map { it.code.toUByte() }, emptyList())
                } catch (error: Throwable) {
                    client.close()
                    throw error
                }
            return Secrets.new(client, server, suite, quic, side, version).use { new(it) }
        }
        internal fun new(secrets: Secrets): Keys {
            val (local, remote) = secrets.localRemote()
            val localKeys = DirectionalKeys.new(secrets.suite, secrets.quic, local, secrets.version)
            val remoteKeys =
                try {
                    DirectionalKeys.new(secrets.suite, secrets.quic, remote, secrets.version)
                } catch (error: Throwable) {
                    localKeys.close()
                    throw error
                }
            return Keys(localKeys, remoteKeys)
        }
    }
}

/**
 * Key material for use in QUIC packet spaces
 *
 * QUIC uses 4 different sets of keys (and progressive key updates for long-running connections):
 *
 * * Initial: these can be created from [Keys.initial]
 * * 0-RTT keys: can be retrieved from [ConnectionCommon.zeroRttKeys]
 * * Handshake: these are returned from [ConnectionCommon.writeHs] after `ClientHello` and
 *   `ServerHello` messages have been exchanged
 * * 1-RTT keys: these are returned from [ConnectionCommon.writeHs] after the handshake is done
 *
 * Once the 1-RTT keys have been exchanged, either side may initiate a key update. Progressive
 * update keys can be obtained from the [Secrets] returned in [KeyChange.OneRtt]. Note that
 * only packet keys are updated by key updates; header protection keys remain the same.
 */
public sealed class KeyChange : AutoCloseable {
    public abstract override fun close()

    /** Keys for the handshake space. */
    public class Handshake(
        keys: Keys,
    ) : KeyChange() {
        private val ownedKeys = OwnedValue(keys)
        public var keys: Keys get() = ownedKeys.value
            set(value) {
                ownedKeys.value = value
            }
        public fun takeKeys(): Keys = ownedKeys.take()
        public override fun close() {
            ownedKeys.close()
        }
    }

    /** Keys for 1-RTT data. */
    public class OneRtt(
        keys: Keys,
        next: Secrets,
    ) : KeyChange() {
        private val ownedKeys = OwnedValue(keys)
        private val ownedNext = OwnedValue(next)
        public var keys: Keys get() = ownedKeys.value
            set(value) {
                ownedKeys.value = value
            }
        public var next: Secrets get() = ownedNext.value
            set(value) {
                ownedNext.value = value
            }
        public fun takeKeys(): Keys = ownedKeys.take()
        public fun takeNext(): Secrets = ownedNext.take()
        public override fun close() {
            try {
                ownedKeys.close()
            } finally {
                ownedNext.close()
            }
        }
    }
}

/**
 * QUIC protocol version
 *
 * Governs version-specific behavior in the TLS layer
 */
public enum class Version {
    /**
     * Draft versions 29, 30, 31 and 32
     */
    V1Draft,

    /**
     * First stable RFC
     */
    V1,

    /**
     * Anti-ossification variant of V1
     */
    V2,

    ;

    public companion object {
        public fun default(): Version = V1
    }

    internal fun initialSalt(): List<UByte> =
        when (this) {
            Version.V1Draft -> listOf<UByte>(0xafu, 0xbfu, 0xecu, 0x28u, 0x99u, 0x93u, 0xd2u, 0x4cu, 0x9eu, 0x97u, 0x86u, 0xf1u, 0x9cu, 0x61u, 0x11u, 0xe0u, 0x43u, 0x90u, 0xa8u, 0x99u)
            Version.V1 -> listOf<UByte>(0x38u, 0x76u, 0x2cu, 0xf7u, 0xf5u, 0x59u, 0x34u, 0xb3u, 0x4du, 0x17u, 0x9au, 0xe6u, 0xa4u, 0xc8u, 0x0cu, 0xadu, 0xccu, 0xbbu, 0x7fu, 0x0au)
            Version.V2 -> listOf<UByte>(0x0du, 0xedu, 0xe3u, 0xdeu, 0xf7u, 0x00u, 0xa6u, 0xdbu, 0x81u, 0x93u, 0x81u, 0xbeu, 0x6eu, 0x26u, 0x9du, 0xcbu, 0xf9u, 0xbdu, 0x2eu, 0xd9u)
        }

    /**
     * Key derivation label for packet keys.
     */
    internal fun packetKeyLabel(): List<UByte> =
        when (this) {
            Version.V1Draft, Version.V1 -> "quic key".map { it.code.toUByte() }
            Version.V2 -> "quicv2 key".map { it.code.toUByte() }
        }

    /**
     * Key derivation label for packet "IV"s.
     */
    internal fun packetIvLabel(): List<UByte> =
        when (this) {
            Version.V1Draft, Version.V1 -> "quic iv".map { it.code.toUByte() }
            Version.V2 -> "quicv2 iv".map { it.code.toUByte() }
        }

    /**
     * Key derivation for header keys.
     */
    internal fun headerKeyLabel(): List<UByte> =
        when (this) {
            Version.V1Draft, Version.V1 -> "quic hp".map { it.code.toUByte() }
            Version.V2 -> "quicv2 hp".map { it.code.toUByte() }
        }

    internal fun keyUpdateLabel(): List<UByte> =
        when (this) {
            Version.V1Draft, Version.V1 -> "quic ku".map { it.code.toUByte() }
            Version.V2 -> "quicv2 ku".map { it.code.toUByte() }
        }
}

private class OwnedValue<T : AutoCloseable>(
    value: T,
) : AutoCloseable {
    private var owned: T? = value
    private var closed = false
    var value: T
        get() {
            check(!closed) { "owned key has been closed" }
            return checkNotNull(owned) { "owned key has been moved" }
        }
        set(value) {
            check(!closed) { "owned key has been closed" }
            val previous = owned
            owned = value
            if (previous !== value) previous?.close()
        }
    fun take(): T {
        val value = this.value
        owned = null
        return value
    }
    override fun close() {
        if (!closed) {
            closed = true
            val value = owned
            owned = null
            value?.close()
        }
    }
}
