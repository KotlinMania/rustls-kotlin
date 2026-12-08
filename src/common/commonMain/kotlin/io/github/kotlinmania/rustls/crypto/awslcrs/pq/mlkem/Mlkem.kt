// port-lint: source crypto/aws_lc_rs/pq/mlkem.rs
package io.github.kotlinmania.rustls.crypto.awslcrs.pq.mlkem

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.AlgorithmId
import io.github.kotlinmania.rustls.DecapsulationKey
import io.github.kotlinmania.rustls.EncapsulationKey
import io.github.kotlinmania.rustls.crypto.ActiveKeyExchange
import io.github.kotlinmania.rustls.crypto.CompletedKeyExchange
import io.github.kotlinmania.rustls.crypto.SharedSecret
import io.github.kotlinmania.rustls.crypto.SupportedKxGroup
import io.github.kotlinmania.rustls.crypto.awslcrs.pq.INVALID_KEY_SHARE
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.msgs.enums.NamedGroup
import io.github.kotlinmania.rustls.msgs.ffdhegroups.FfdheGroup

public open class MlKem768 : SupportedKxGroup {
    public override fun start(): Result<ActiveKeyExchange, Error> {
        val decapsKey = when (val tryResult = DecapsulationKey.generate(MlKem768).mapErr({ Error.General("key generation failed".into()) })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ActiveKeyExchange, Error>(tryResult.errValue()) }
        val pubKeyBytes = when (val tryResult = decapsKey.encapsulationKey().andThen({ encapsKey -> encapsKey.keyBytes() }).mapErr({ Error.General("encaps failed".into()) })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ActiveKeyExchange, Error>(tryResult.errValue()) }
        return Result.Ok<ActiveKeyExchange, Error>(Active(decapsKey = decapsKey, encapsKeyBytes = pubKeyBytes.asRef().toMutableList()))
    }

    public override fun startAndComplete(clientShare: List<UByte>): Result<CompletedKeyExchange, Error> {
        val encapsKey = when (val tryResult = EncapsulationKey.new(MlKem768, clientShare).mapErr({ INVALID_KEY_SHARE })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CompletedKeyExchange, Error>(tryResult.errValue()) }
        val (ciphertext, sharedSecret) = when (val tryResult = encapsKey.encapsulate().mapErr({ INVALID_KEY_SHARE })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CompletedKeyExchange, Error>(tryResult.errValue()) }
        return Result.Ok<CompletedKeyExchange, Error>(CompletedKeyExchange(group = this.name(), pubKey = ciphertext.asRef().toMutableList(), secret = SharedSecret.from(sharedSecret.asRef())))
    }

    public override fun ffdheGroup(): FfdheGroup? = null

    public override fun name(): NamedGroup = NamedGroup.Mlkem768

    public override fun fips(): Boolean {
        // AUDITORS:
        // At the time of writing, the ML-KEM implementation in AWS-LC-FIPS module 3.0
        // is FIPS-pending.  Some regulatory regimes (eg, FedRAMP rev 5 SC-13) allow
        // use of implementations in this state, as if they are already approved.
        //
        // We follow this liberal interpretation, and say MlKem768 is FIPS-compliant
        // if the underlying library is in FIPS mode.
        //
        // Note: adjust the `fips()` function return type to allow more policies to
        // be expressed, perhaps following something like
        // <https://github.com/golang/go/issues/70200#issuecomment-2490017956> --
        // see <https://github.com/rustls/rustls/issues/2309>
        return io.github.kotlinmania.rustls.crypto.awslcrs.fips()
    }

    public override fun usableForVersion(version: ProtocolVersion): Boolean = version == ProtocolVersion.Tlsv13

    public companion object
}

public open class Active internal constructor(
    decapsKeyCtorArg: DecapsulationKey<AlgorithmId>,
    public var encapsKeyBytes: List<UByte>,
) : ActiveKeyExchange {
    public var decapsKey: DecapsulationKey<AlgorithmId> = decapsKeyCtorArg
        internal set

    // The received `peerPubKey` is actually the ML-KEM ciphertext,
    // which when decapsulated with our `decapsKey` produces the shared
    // secret.
    public override fun complete(peerPubKey: List<UByte>): Result<SharedSecret, Error> {
        val sharedSecret = when (val tryResult = this.decapsKey.decapsulate(peerPubKey.into()).mapErr({ INVALID_KEY_SHARE })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<SharedSecret, Error>(tryResult.errValue()) }
        return Result.Ok<SharedSecret, Error>(SharedSecret.from(sharedSecret.asRef()))
    }

    public override fun pubKey(): List<UByte> = this.encapsKeyBytes

    public override fun ffdheGroup(): FfdheGroup? = null

    public override fun group(): NamedGroup = NamedGroup.Mlkem768

    public companion object {
        public operator fun invoke(
            decapsKey: DecapsulationKey<AlgorithmId>,
            encapsKeyBytes: List<UByte>,
        ): Active = Active(
            decapsKeyCtorArg = decapsKey,
            encapsKeyBytes = encapsKeyBytes,
        )
    }
}
