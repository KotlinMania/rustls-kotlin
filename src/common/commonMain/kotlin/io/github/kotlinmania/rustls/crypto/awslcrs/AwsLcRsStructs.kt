package io.github.kotlinmania.rustls.crypto.awslcrs

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.crypto.KeyProvider
import io.github.kotlinmania.rustls.crypto.awslcrs.sign.anySupportedType
import io.github.kotlinmania.rustls.crypto.signer.SigningKey
import io.github.kotlinmania.rustls.error.Error

public open class AwsLcRs : KeyProvider {
    public override fun loadPrivateKey(keyDer: PrivateKeyDer): Result<SigningKey, Error> = anySupportedType(keyDer)

    public override fun fips(): Boolean = fips()

    public companion object
}

// Omitted quickcheck/rand property test items pending quickcheck-kotlin / rand-kotlin port (Hermes Kanban card 19971811).
