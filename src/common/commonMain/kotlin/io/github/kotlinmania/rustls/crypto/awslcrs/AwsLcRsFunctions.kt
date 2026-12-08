package io.github.kotlinmania.rustls.crypto.awslcrs

import io.github.kotlinmania.rustls.crypto.CryptoProvider
import io.github.kotlinmania.rustls.crypto.SupportedKxGroup
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.error.OtherError

/**
 * A `CryptoProvider` backed by aws-lc-rs.
 */
public fun defaultProvider(): CryptoProvider = CryptoProvider(cipherSuites = DEFAULT_CIPHER_SUITES.toMutableList(), kxGroups = defaultKxGroups(), signatureVerificationAlgorithms = SUPPORTED_SIG_ALGS, secureRandom = AwsLcRs(), keyProvider = AwsLcRs())

public fun defaultKxGroups(): List<SupportedKxGroup> = DEFAULT_KX_GROUPS.filter({ cs -> cs.fips() }).copied().toMutableList()

/**
 * Are we in FIPS mode?
 */
public fun fips(): Boolean = AwsLcRs.tryFipsMode().isOk()

public fun unspecifiedErr(e: Unspecified): Error = Error.Other(OtherError(e))
