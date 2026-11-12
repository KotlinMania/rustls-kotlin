// port-lint: source crypto/aws_lc_rs/pq/hybrid.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.crypto.awslcrs.pq.hybrid

import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.PeerMisbehaved
import io.github.kotlinmania.rustls.crypto.ActiveKeyExchange
import io.github.kotlinmania.rustls.crypto.CompletedKeyExchange
import io.github.kotlinmania.rustls.crypto.SharedSecret
import io.github.kotlinmania.rustls.crypto.SupportedKxGroup
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.enums.NamedGroup
import io.github.kotlinmania.rustls.msgs.ffdhegroups.FfdheGroup

/**
 * A generalization of hybrid key exchange.
 */
internal class Hybrid(
    internal val classical: SupportedKxGroup,
    internal val postQuantum: SupportedKxGroup,
    internal val name: NamedGroup,
    internal val layout: Layout,
) : SupportedKxGroup {
    override fun start(): Result<ActiveKeyExchange> {
        val classical = this.classical.start().getOrElse { return Result.failure(it) }
        var postQuantum: ActiveKeyExchange? = null
        var transferred = false
        try {
            val pq = this.postQuantum.start().getOrElse { return Result.failure(it) }
            postQuantum = pq
            val combinedPubKey = layout.concat(pq.pubKey(), classical.pubKey())
            val active = ActiveHybrid(classical, pq, name, layout, combinedPubKey.asUByteArray().asList())
            transferred = true
            return Result.success(active)
        } finally {
            if (!transferred) {
                try {
                    classical.close()
                } finally {
                    postQuantum?.close()
                }
            }
        }
    }

    override fun startAndComplete(peerPubKey: List<UByte>): Result<CompletedKeyExchange> {
        val (postQuantumShare, classicalShare) =
            layout.splitReceivedClientShare(peerPubKey)
                ?: return Result.failure(Error.PeerMisbehaved(PeerMisbehaved.InvalidKeyShare))
        val cl = classical.startAndComplete(classicalShare).getOrElse { return Result.failure(it) }
        try {
            val pq = postQuantum.startAndComplete(postQuantumShare).getOrElse { return Result.failure(it) }
            try {
                val combinedPubKey = layout.concat(pq.pubKey, cl.pubKey)
                val secret = layout.concat(pq.secret.secretBytes(), cl.secret.secretBytes())
                return Result.success(CompletedKeyExchange(name, combinedPubKey.asUByteArray().asList(), SharedSecret.fromVecUByte(secret)))
            } finally {
                pq.secret.close()
            }
        } finally {
            cl.secret.close()
        }
    }

    override fun ffdheGroup(): FfdheGroup? = null
    override fun name(): NamedGroup = name
    override fun fips(): Boolean {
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

        return if (layout.postQuantumFirst) postQuantum.fips() else classical.fips()
    }
    override fun usableForVersion(version: ProtocolVersion): Boolean = version == ProtocolVersion.Tlsv13
}

private class ActiveHybrid(
    classical: ActiveKeyExchange,
    postQuantum: ActiveKeyExchange,
    private val name: NamedGroup,
    private val layout: Layout,
    private val combinedPubKey: List<UByte>,
) : ActiveKeyExchange {
    private var classical: ActiveKeyExchange? = classical
    private var postQuantum: ActiveKeyExchange? = postQuantum
    private var consumed: Boolean = false

    private fun takeComponents(): Pair<ActiveKeyExchange, ActiveKeyExchange> {
        check(!consumed) { "key exchange already completed" }
        consumed = true
        val cl = checkNotNull(classical)
        val pq = checkNotNull(postQuantum)
        classical = null
        postQuantum = null
        return cl to pq
    }

    override fun complete(peerPubKey: List<UByte>): Result<SharedSecret> {
        val (classical, postQuantum) = takeComponents()
        try {
            val (postQuantumShare, classicalShare) =
                layout.splitReceivedServerShare(peerPubKey)
                    ?: return Result.failure(Error.PeerMisbehaved(PeerMisbehaved.InvalidKeyShare))
            val cl = classical.complete(classicalShare).getOrElse { return Result.failure(it) }
            try {
                val pq = postQuantum.complete(postQuantumShare).getOrElse { return Result.failure(it) }
                try {
                    val secret = layout.concat(pq.secretBytes(), cl.secretBytes())
                    return Result.success(SharedSecret.fromVecUByte(secret))
                } finally {
                    pq.close()
                }
            } finally {
                cl.close()
            }
        } finally {
            try {
                classical.close()
            } finally {
                postQuantum.close()
            }
        }
    }

    /** Allow the classical computation to be offered and selected separately. */
    override fun hybridComponent(): Pair<NamedGroup, List<UByte>>? {
        check(!consumed) { "key exchange already completed" }
        val cl = checkNotNull(classical)
        return cl.group() to cl.pubKey()
    }

    override fun completeHybridComponent(peerPubKey: List<UByte>): Result<SharedSecret> {
        val (classical, postQuantum) = takeComponents()
        try {
            return classical.complete(peerPubKey)
        } finally {
            try {
                classical.close()
            } finally {
                postQuantum.close()
            }
        }
    }

    override fun pubKey(): List<UByte> {
        check(!consumed) { "key exchange already completed" }
        return combinedPubKey
    }
    override fun ffdheGroup(): FfdheGroup? = null
    override fun group(): NamedGroup = name
    override fun close() {
        consumed = true
        val cl = classical
        val pq = postQuantum
        classical = null
        postQuantum = null
        try {
            cl?.close()
        } finally {
            pq?.close()
        }
    }
}

internal data class Layout(
/**
     * Length of classical key share.
     */
    internal val classicalShareLen: Int,
/**
     * Length of post-quantum key share sent by client
     */
    internal val postQuantumClientShareLen: Int,
/**
     * Length of post-quantum key share sent by server
     */
    internal val postQuantumServerShareLen: Int,
/**
     * Whether the post-quantum element comes first in shares and secrets.
     *
     * For dismal and unprincipled reasons, SECP256R1MLKEM768 has the
     * classical element first, while X25519MLKEM768 has it second.
     */
    internal val postQuantumFirst: Boolean,
) {
    init {
        require(classicalShareLen >= 0 && postQuantumClientShareLen >= 0 && postQuantumServerShareLen >= 0)
    }

    internal fun splitReceivedClientShare(share: List<UByte>): Pair<List<UByte>, List<UByte>>? = split(share, postQuantumClientShareLen)
    internal fun splitReceivedServerShare(share: List<UByte>): Pair<List<UByte>, List<UByte>>? = split(share, postQuantumServerShareLen)

/**
     * Return the PQ and classical component of a key share.
     */
    private fun split(share: List<UByte>, postQuantumShareLen: Int): Pair<List<UByte>, List<UByte>>? {
        if (postQuantumShareLen > Int.MAX_VALUE - classicalShareLen || share.size != classicalShareLen + postQuantumShareLen) return null
        return if (postQuantumFirst) {
            share.subList(0, postQuantumShareLen) to share.subList(postQuantumShareLen, share.size)
        } else {
            share.subList(classicalShareLen, share.size) to share.subList(0, classicalShareLen)
        }
    }

    internal fun concat(postQuantum: List<UByte>, classical: List<UByte>): ByteArray {
        require(classical.size <= Int.MAX_VALUE - postQuantum.size)
        val first = if (postQuantumFirst) postQuantum else classical
        val second = if (postQuantumFirst) classical else postQuantum
        val result = ByteArray(first.size + second.size)
        for (i in first.indices) result[i] = first[i].toByte()
        for (i in second.indices) result[first.size + i] = second[i].toByte()
        return result
    }
}
