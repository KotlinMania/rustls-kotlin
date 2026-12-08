// port-lint: source crypto/ring/kx.rs
package io.github.kotlinmania.rustls.crypto.ring.kx

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustls.crypto.ActiveKeyExchange
import io.github.kotlinmania.rustls.crypto.SharedSecret
import io.github.kotlinmania.rustls.crypto.SupportedKxGroup
import io.github.kotlinmania.rustls.crypto.ring.Algorithm
import io.github.kotlinmania.rustls.crypto.ring.ECDH_P256
import io.github.kotlinmania.rustls.crypto.ring.ECDH_P384
import io.github.kotlinmania.rustls.crypto.ring.EphemeralPrivateKey
import io.github.kotlinmania.rustls.crypto.ring.PublicKey
import io.github.kotlinmania.rustls.crypto.ring.UnparsedPublicKey
import io.github.kotlinmania.rustls.crypto.ring.agreeEphemeral
import io.github.kotlinmania.rustls.crypto.ring.ringlike.rand.SystemRandom
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.error.PeerMisbehaved
import io.github.kotlinmania.rustls.msgs.enums.NamedGroup
import io.github.kotlinmania.rustls.msgs.ffdhegroups.FfdheGroup
import io.github.kotlinmania.rustls.rand.GetRandomFailed
import io.github.kotlinmania.rustls.test.Bencher

public fun interface KxGroupPubKeyValidatorCallback {
    public operator fun invoke(arg0: List<UByte>): Boolean
}

/**
 * A key-exchange group supported by *ring*.
 */
public open class KxGroup(
    /**
     * The IANA "TLS Supported Groups" name of the group
     */
    public var name: NamedGroup,
    /**
     * The corresponding ring agreement.Algorithm
     */
    public var agreementAlgorithm: Algorithm,
    /**
     * Whether the algorithm is allowed by FIPS
     *
     * `SupportedKxGroup.fips()` is true if and only if the algorithm is allowed,
     * _and_ the implementation is FIPS-validated.
     */
    public var fipsAllowed: Boolean,
    /**
     * aws-lc-rs 1.9 and later accepts more formats of public keys than
     * just uncompressed.
     *
     * That is not compatible with TLS:
     * - TLS1.3 outlaws other encodings,
     * - TLS1.2 negotiates other encodings (we only offer uncompressed), and
     *   defaults to uncompressed if negotiation is not done.
     *
     * This function should return `true` if the basic shape of its argument
     * is consistent with an uncompressed point encoding.  It does not need
     * to verify that the point is on the curve (if the curve requires that
     * for security); aws-lc-rs/ring must do that.
     */
    public var pubKeyValidator: KxGroupPubKeyValidatorCallback,
) : SupportedKxGroup {
    public override fun start(): Result<ActiveKeyExchange, Error> {
        val rng = SystemRandom.new()
        val privKey = when (val tryResult = EphemeralPrivateKey.generate(this.agreementAlgorithm, rng).mapErr({ GetRandomFailed })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ActiveKeyExchange, Error>(tryResult.errValue()) }
        val pubKey = when (val tryResult = privKey.computePublicKey().mapErr({ GetRandomFailed })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ActiveKeyExchange, Error>(tryResult.errValue()) }
        return Result.Ok<ActiveKeyExchange, Error>(KeyExchange(name = this.name, agreementAlgorithm = this.agreementAlgorithm, privKey = privKey, pubKey = pubKey, pubKeyValidator = this.pubKeyValidator))
    }

    public override fun ffdheGroup(): FfdheGroup? = null

    public override fun name(): NamedGroup = this.name

    public override fun fips(): Boolean = this.fipsAllowed && io.github.kotlinmania.rustls.crypto.ring.fips()

    public open fun fmt(f: StringBuilder) {
        this.name.fmt(f)
    }

    public companion object
}

/**
 * Ephemeral ECDH on curve25519 (see RFC7748)
 */
public var X25519: SupportedKxGroup = KxGroup(name = NamedGroup.X25519, agreementAlgorithm = X25519, fipsAllowed = false, pubKeyValidator = { point: List<UByte> -> point.len() == 32 })

/**
 * Ephemeral ECDH on secp256r1 (aka NIST-P256)
 */
public var SECP256R1: SupportedKxGroup = KxGroup(name = NamedGroup.Secp256r1, agreementAlgorithm = ECDH_P256, fipsAllowed = true, pubKeyValidator = ::uncompressedPoint)

/**
 * Ephemeral ECDH on secp384r1 (aka NIST-P384)
 */
public var SECP384R1: SupportedKxGroup = KxGroup(name = NamedGroup.Secp384r1, agreementAlgorithm = ECDH_P384, fipsAllowed = true, pubKeyValidator = ::uncompressedPoint)

public fun uncompressedPoint(point: List<UByte>): Boolean {
    // See `UncompressedPointRepresentation`, which is a retelling of
    // SEC1 section 2.3.3 "Elliptic-Curve-Point-to-Octet-String Conversion"
    // <https://datatracker.ietf.org/doc/html/rfc8446#section-4.2.8.2>
    return when (val matchVal = point.first()) {
        0x04 -> true
        else -> false
    }
}

/**
 * An in-progress key exchange.  This has the algorithm,
 * our private key, and our public key.
 */
public open class KeyExchange(
    public var name: NamedGroup,
    public var agreementAlgorithm: Algorithm,
    public var privKey: EphemeralPrivateKey,
    public var pubKey: PublicKey,
    public var pubKeyValidator: KxGroupPubKeyValidatorCallback,
) : ActiveKeyExchange {
    /**
     * Completes the key exchange, given the peer's public key.
     */
    public override fun complete(peer: List<UByte>): Result<SharedSecret, Error> {
        if (!(this.pubKeyValidator)(peer)) {
            return Result.Err<SharedSecret, Error>(PeerMisbehaved.InvalidKeyShare.into())
        }
        val peerKey = UnparsedPublicKey.new(this.agreementAlgorithm, peer)
        return agreeEphemeral(this.privKey, peerKey).mapErr({ PeerMisbehaved.InvalidKeyShare.into() })
    }

    public override fun ffdheGroup(): FfdheGroup? = null

    /**
     * Return the group being used.
     */
    public override fun group(): NamedGroup = this.name

    /**
     * Return the public key being used.
     */
    public override fun pubKey(): List<UByte> = this.pubKey.asRef()

    public companion object
}

public fun benchX25519(b: Bencher) {
    benchAny(b, X25519)
}

public fun benchEcdhP256(b: Bencher) {
    benchAny(b, SECP256R1)
}

public fun benchEcdhP384(b: Bencher) {
    benchAny(b, SECP384R1)
}

public fun benchAny(b: Bencher, kxg: SupportedKxGroup) {
    b.iter({
        val akx = kxg.start().unwrap()
        val pubKey = akx.pubKey().toVec()
        blackBox(akx.complete(pubKey).unwrap())
    })
}
