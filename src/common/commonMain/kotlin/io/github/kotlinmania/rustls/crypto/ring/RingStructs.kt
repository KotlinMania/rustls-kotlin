package io.github.kotlinmania.rustls.crypto.ring

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.crypto.KeyProvider
import io.github.kotlinmania.rustls.crypto.ring.sign.anySupportedType
import io.github.kotlinmania.rustls.crypto.signer.SigningKey
import io.github.kotlinmania.rustls.error.Error

/**
 * Default crypto provider.
 */
public open class Ring : KeyProvider {
    public override fun loadPrivateKey(keyDer: PrivateKeyDer): Result<SigningKey, Error> = anySupportedType(keyDer)

    public companion object
}

// Omitted quickcheck/rand property test items pending quickcheck-kotlin / rand-kotlin port (Hermes Kanban card 19971811).
