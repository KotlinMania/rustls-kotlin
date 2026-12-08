// port-lint: source crypto/aws_lc_rs/pq/hybrid.rs
package io.github.kotlinmania.rustls.crypto.awslcrs.pq.hybrid

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.splitAt
import io.github.kotlinmania.rustlang.core.str.splitAt
import io.github.kotlinmania.rustls.crypto.ActiveKeyExchange
import io.github.kotlinmania.rustls.crypto.CompletedKeyExchange
import io.github.kotlinmania.rustls.crypto.SharedSecret
import io.github.kotlinmania.rustls.crypto.SupportedKxGroup
import io.github.kotlinmania.rustls.crypto.awslcrs.pq.INVALID_KEY_SHARE
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.msgs.enums.NamedGroup
import io.github.kotlinmania.rustls.msgs.ffdhegroups.FfdheGroup

/**
 * A generalization of hybrid key exchange.
 */
public open class Hybrid(
    public var classical: SupportedKxGroup,
    public var postQuantum: SupportedKxGroup,
    public var name: NamedGroup,
    public var layout: Layout,
) : SupportedKxGroup {
    public override fun start(): Result<ActiveKeyExchange, Error> {
        val classical = when (val tryResult = this.classical.start()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ActiveKeyExchange, Error>(tryResult.errValue()) }
        val postQuantum = when (val tryResult = this.postQuantum.start()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ActiveKeyExchange, Error>(tryResult.errValue()) }
        val combinedPubKey = this.layout.concat(postQuantum.pubKey(), classical.pubKey())
        return Result.Ok<ActiveKeyExchange, Error>(ActiveHybrid(classical = classical, postQuantum = postQuantum, name = this.name, layout = this.layout, combinedPubKey = combinedPubKey))
    }

    public override fun startAndComplete(clientShare: List<UByte>): Result<CompletedKeyExchange, Error> {
        val (postQuantumShare, classicalShare) = when (val tryResult = (this.layout.splitReceivedClientShare(clientShare)?.let { Result.Ok<Pair<List<UByte>, List<UByte>>, Error>(it) } ?: Result.Err<Pair<List<UByte>, List<UByte>>, Error>(INVALID_KEY_SHARE))) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CompletedKeyExchange, Error>(tryResult.errValue()) }
        val cl = when (val tryResult = this.classical.startAndComplete(classicalShare)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CompletedKeyExchange, Error>(tryResult.errValue()) }
        val pq = when (val tryResult = this.postQuantum.startAndComplete(postQuantumShare)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CompletedKeyExchange, Error>(tryResult.errValue()) }
        val combinedPubKey = this.layout.concat(pq.pubKey, cl.pubKey)
        val secret = this.layout.concat(pq.secret.secretBytes(), cl.secret.secretBytes())
        return Result.Ok<CompletedKeyExchange, Error>(CompletedKeyExchange(group = this.name, pubKey = combinedPubKey, secret = SharedSecret.from(secret)))
    }

    public override fun ffdheGroup(): FfdheGroup? = null

    public override fun name(): NamedGroup = this.name

    public override fun fips(): Boolean {
        // Behold! The Night Mare: SP800-56C rev 2:
        //
        // "In addition to the currently approved techniques for the generation of the
        // shared secret Z as specified in SP 800-56A and SP 800-56B, this Recommendation
        // permits the use of a "hybrid" shared secret of the form Z′ = Z || T, a
        // concatenation consisting of a "standard" shared secret Z that was generated
        // during the execution of a key-establishment scheme (as currently specified in
        // [SP 800-56A] or [SP 800-56B])"
        //
        // NIST plan to adjust this and allow both orders: see
        // <https://csrc.nist.gov/pubs/sp/800/227/ipd> (Jan 2025) lines 1070-1080.
        //
        // But, for now, we follow the SP800-56C logic: the element appearing first is the
        // one that controls approval.
        return when (this.layout.postQuantumFirst) {
            true -> this.postQuantum.fips()
            false -> this.classical.fips()
        }
    }

    public override fun usableForVersion(version: ProtocolVersion): Boolean = version == ProtocolVersion.Tlsv13

    public companion object
}

public open class ActiveHybrid(
    public var classical: ActiveKeyExchange,
    public var postQuantum: ActiveKeyExchange,
    public var name: NamedGroup,
    public var layout: Layout,
    public var combinedPubKey: List<UByte>,
) : ActiveKeyExchange {
    public override fun complete(peerPubKey: List<UByte>): Result<SharedSecret, Error> {
        val (postQuantumShare, classicalShare) = when (val tryResult = (this.layout.splitReceivedServerShare(peerPubKey)?.let { Result.Ok<Pair<List<UByte>, List<UByte>>, Error>(it) } ?: Result.Err<Pair<List<UByte>, List<UByte>>, Error>(INVALID_KEY_SHARE))) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<SharedSecret, Error>(tryResult.errValue()) }
        val cl = when (val tryResult = this.classical.complete(classicalShare)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<SharedSecret, Error>(tryResult.errValue()) }
        val pq = when (val tryResult = this.postQuantum.complete(postQuantumShare)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<SharedSecret, Error>(tryResult.errValue()) }
        val secret = this.layout.concat(pq.secretBytes(), cl.secretBytes())
        return Result.Ok<SharedSecret, Error>(SharedSecret.from(secret))
    }

    /**
     * Allow the classical computation to be offered and selected separately.
     */
    public override fun hybridComponent(): Pair<NamedGroup, List<UByte>>? = Pair(this.classical.group(), this.classical.pubKey())

    public override fun completeHybridComponent(peerPubKey: List<UByte>): Result<SharedSecret, Error> = this.classical.complete(peerPubKey)

    public override fun pubKey(): List<UByte> = this.combinedPubKey

    public override fun ffdheGroup(): FfdheGroup? = null

    public override fun group(): NamedGroup = this.name

    public companion object
}

public open class Layout(
    /**
     * Length of classical key share.
     */
    public var classicalShareLen: Int,
    /**
     * Length of post-quantum key share sent by client
     */
    public var postQuantumClientShareLen: Int,
    /**
     * Length of post-quantum key share sent by server
     */
    public var postQuantumServerShareLen: Int,
    /**
     * Whether the post-quantum element comes first in shares and secrets.
     *
     * For dismal and unprincipled reasons, SECP256R1MLKEM768 has the
     * classical element first, while X25519MLKEM768 has it second.
     */
    public var postQuantumFirst: Boolean,
) {
    public open fun clone(): Layout = Layout(classicalShareLen, postQuantumClientShareLen, postQuantumServerShareLen, postQuantumFirst)

    public open fun splitReceivedClientShare(share: List<UByte>): Pair<List<UByte>, List<UByte>>? = this.split(share, this.postQuantumClientShareLen)

    public open fun splitReceivedServerShare(share: List<UByte>): Pair<List<UByte>, List<UByte>>? = this.split(share, this.postQuantumServerShareLen)

    /**
     * Return the PQ and classical component of a key share.
     */
    public open fun split(share: List<UByte>, postQuantumShareLen: Int): Pair<List<UByte>, List<UByte>>? {
        if (share.size != this.classicalShareLen + postQuantumShareLen) {
            return null
        }
        return when (this.postQuantumFirst) {
            true -> {
                val (firstShare, secondShare) = share.splitAt(postQuantumShareLen)
                Pair(firstShare, secondShare)
            }
            false -> {
                val (firstShare1, secondShare1) = share.splitAt(this.classicalShareLen)
                Pair(secondShare1, firstShare1)
            }
        }
    }

    public open fun concat(postQuantum: List<UByte>, classical: List<UByte>): List<UByte> =
        when (this.postQuantumFirst) {
            true -> listOf(postQuantum, classical).concat()
            false -> listOf(classical, postQuantum).concat()
        }

    public companion object
}
