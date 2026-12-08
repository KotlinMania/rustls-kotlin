package io.github.kotlinmania.rustls.crypto.ring

import io.github.kotlinmania.rustls.crypto.CryptoProvider

/**
 * A `CryptoProvider` backed by the [*ring*] crate.
 *
 * [*ring*]: https://github.com/briansmith/ring
 */
public fun defaultProvider(): CryptoProvider = CryptoProvider(cipherSuites = DEFAULT_CIPHER_SUITES.toMutableList(), kxGroups = DEFAULT_KX_GROUPS.toMutableList(), signatureVerificationAlgorithms = SUPPORTED_SIG_ALGS, secureRandom = Ring(), keyProvider = Ring())

public fun fips(): Boolean = false
