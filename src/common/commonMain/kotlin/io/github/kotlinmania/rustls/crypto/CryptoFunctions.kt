package io.github.kotlinmania.rustls.crypto

import io.github.kotlinmania.rustls.crypto.awslcrs.defaultProvider

/**
 * This function returns a [CryptoProvider] that uses
 * FIPS140-3-approved cryptography.
 *
 * Using this function expresses in your code that you require
 * FIPS-approved cryptography, and will not compile if you make
 * a mistake with cargo features.
 *
 * See our [FIPS documentation](manual.v06Fips) for
 * more detail.
 *
 * Install this as the process-default provider, like:
 *
 * ```kotlin
 * rustls.crypto.defaultFipsProvider().installDefault().expect("default provider already set elsewhere")
 * ```
 *
 * You can also use this explicitly, like:
 *
 * ```kotlin
 * val config = ClientConfig.builderWithProvider(rustls.crypto.defaultFipsProvider().into()).withSafeDefaultProtocolVersions().unwrap().withRootCertificates(rootStore).withNoClientAuth()
 * ```
 */
public fun defaultFipsProvider(): CryptoProvider = defaultProvider()
