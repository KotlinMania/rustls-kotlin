package io.github.kotlinmania.rustls.crypto.awslcrs

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.crypto.Agreement
import io.github.kotlinmania.rustls.crypto.SharedSecret

public fun agreeEphemeral(privKey: Agreement.EphemeralPrivateKey, peerKey: Agreement.UnparsedPublicKey<List<UByte>>): Result<SharedSecret, Unit> =
    Agreement.agreeEphemeral(privKey, peerKey, Unit, { secret ->
        Result.Ok(SharedSecret.from(secret))
    })
