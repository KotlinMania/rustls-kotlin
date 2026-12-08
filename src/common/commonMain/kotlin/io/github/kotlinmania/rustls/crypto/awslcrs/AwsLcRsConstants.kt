package io.github.kotlinmania.rustls.crypto.awslcrs

import io.github.kotlinmania.rustls.crypto.SupportedKxGroup
import io.github.kotlinmania.rustls.crypto.kx.SECP256R1
import io.github.kotlinmania.rustls.crypto.kx.SECP384R1
import io.github.kotlinmania.rustls.crypto.kx.X25519
import io.github.kotlinmania.rustls.crypto.pq.MLKEM768
import io.github.kotlinmania.rustls.crypto.pq.SECP256R1MLKEM768
import io.github.kotlinmania.rustls.crypto.pq.X25519MLKEM768
import io.github.kotlinmania.rustls.crypto.ring.kx.KxGroup
import io.github.kotlinmania.rustls.crypto.tls12.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
import io.github.kotlinmania.rustls.crypto.tls12.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
import io.github.kotlinmania.rustls.crypto.tls12.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
import io.github.kotlinmania.rustls.crypto.tls12.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
import io.github.kotlinmania.rustls.crypto.tls12.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
import io.github.kotlinmania.rustls.crypto.tls12.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
import io.github.kotlinmania.rustls.crypto.tls13.TLS13_AES_128_GCM_SHA256
import io.github.kotlinmania.rustls.crypto.tls13.TLS13_AES_256_GCM_SHA384
import io.github.kotlinmania.rustls.crypto.tls13.TLS13_CHACHA20_POLY1305_SHA256
import io.github.kotlinmania.rustls.enums.SignatureScheme
import io.github.kotlinmania.rustls.suites.SupportedCipherSuite
import io.github.kotlinmania.rustls.webpki.ECDSA_P256_SHA256
import io.github.kotlinmania.rustls.webpki.ECDSA_P256_SHA384
import io.github.kotlinmania.rustls.webpki.ECDSA_P256_SHA512
import io.github.kotlinmania.rustls.webpki.ECDSA_P384_SHA256
import io.github.kotlinmania.rustls.webpki.ECDSA_P384_SHA384
import io.github.kotlinmania.rustls.webpki.ECDSA_P384_SHA512
import io.github.kotlinmania.rustls.webpki.ECDSA_P521_SHA256
import io.github.kotlinmania.rustls.webpki.ECDSA_P521_SHA384
import io.github.kotlinmania.rustls.webpki.ECDSA_P521_SHA512
import io.github.kotlinmania.rustls.webpki.ED25519
import io.github.kotlinmania.rustls.webpki.RSA_PKCS1_2048_8192_SHA256
import io.github.kotlinmania.rustls.webpki.RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS
import io.github.kotlinmania.rustls.webpki.RSA_PKCS1_2048_8192_SHA384
import io.github.kotlinmania.rustls.webpki.RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS
import io.github.kotlinmania.rustls.webpki.RSA_PKCS1_2048_8192_SHA512
import io.github.kotlinmania.rustls.webpki.RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS
import io.github.kotlinmania.rustls.webpki.RSA_PSS_2048_8192_SHA256_LEGACY_KEY
import io.github.kotlinmania.rustls.webpki.RSA_PSS_2048_8192_SHA384_LEGACY_KEY
import io.github.kotlinmania.rustls.webpki.RSA_PSS_2048_8192_SHA512_LEGACY_KEY
import io.github.kotlinmania.rustls.webpki.verify.WebPkiSupportedAlgorithms

/**
 * The cipher suite configuration that an application should use by default.
 *
 * This will be [AllCipherSuites] sans any supported cipher suites that
 * shouldn't be enabled by most applications.
 */
public var DEFAULT_CIPHER_SUITES: List<SupportedCipherSuite> = listOf(TLS13_AES_256_GCM_SHA384, TLS13_AES_128_GCM_SHA256, TLS13_CHACHA20_POLY1305_SHA256, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256)

/**
 * A list of all the cipher suites supported by the rustls aws-lc-rs provider.
 */
public var ALL_CIPHER_SUITES: List<SupportedCipherSuite> = listOf(TLS13_AES_256_GCM_SHA384, TLS13_AES_128_GCM_SHA256, TLS13_CHACHA20_POLY1305_SHA256, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256)

/**
 * A `WebPkiSupportedAlgorithms` value that reflects webpki's capabilities when
 * compiled against aws-lc-rs.
 */
public var SUPPORTED_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms(all = listOf(ECDSA_P256_SHA256, ECDSA_P256_SHA384, ECDSA_P256_SHA512, ECDSA_P384_SHA256, ECDSA_P384_SHA384, ECDSA_P384_SHA512, ECDSA_P521_SHA256, ECDSA_P521_SHA384, ECDSA_P521_SHA512, ED25519, RSA_PSS_2048_8192_SHA256_LEGACY_KEY, RSA_PSS_2048_8192_SHA384_LEGACY_KEY, RSA_PSS_2048_8192_SHA512_LEGACY_KEY, RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512, RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS, RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS, RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS), mapping = listOf(Pair(SignatureScheme.EcdsaNistp384Sha384, listOf(ECDSA_P384_SHA384, ECDSA_P256_SHA384, ECDSA_P521_SHA384)), Pair(SignatureScheme.EcdsaNistp256Sha256, listOf(ECDSA_P256_SHA256, ECDSA_P384_SHA256, ECDSA_P521_SHA256)), Pair(SignatureScheme.EcdsaNistp521Sha512, listOf(ECDSA_P521_SHA512, ECDSA_P384_SHA512, ECDSA_P256_SHA512)), Pair(SignatureScheme.Ed25519, listOf(ED25519)), Pair(SignatureScheme.RsaPssSha512, listOf(RSA_PSS_2048_8192_SHA512_LEGACY_KEY)), Pair(SignatureScheme.RsaPssSha384, listOf(RSA_PSS_2048_8192_SHA384_LEGACY_KEY)), Pair(SignatureScheme.RsaPssSha256, listOf(RSA_PSS_2048_8192_SHA256_LEGACY_KEY)), Pair(SignatureScheme.RsaPkcs1Sha512, listOf(RSA_PKCS1_2048_8192_SHA512)), Pair(SignatureScheme.RsaPkcs1Sha384, listOf(RSA_PKCS1_2048_8192_SHA384)), Pair(SignatureScheme.RsaPkcs1Sha256, listOf(RSA_PKCS1_2048_8192_SHA256))))

/**
 * A list of the default key exchange groups supported by this provider.
 *
 * This does not contain MLKEM768; by default MLKEM768 is only offered
 * in hybrid with X25519.
 */
public var DEFAULT_KX_GROUPS: List<SupportedKxGroup> = listOf(KxGroup.X25519MLKEM768, KxGroup.X25519, KxGroup.SECP256R1, KxGroup.SECP384R1, KxGroup.X25519MLKEM768)

/**
 * A list of all the key exchange groups supported by this provider.
 */
public var ALL_KX_GROUPS: List<SupportedKxGroup> = listOf(KxGroup.X25519MLKEM768, KxGroup.SECP256R1MLKEM768, KxGroup.X25519, KxGroup.SECP256R1, KxGroup.SECP384R1, KxGroup.X25519MLKEM768, KxGroup.SECP256R1MLKEM768, KxGroup.MLKEM768)
