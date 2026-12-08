package io.github.kotlinmania.rustls.crypto.awslcrs.pq

import io.github.kotlinmania.rustls.crypto.SupportedKxGroup
import io.github.kotlinmania.rustls.crypto.awslcrs.pq.hybrid.Hybrid
import io.github.kotlinmania.rustls.crypto.awslcrs.pq.hybrid.Layout
import io.github.kotlinmania.rustls.crypto.awslcrs.pq.mlkem.MlKem768
import io.github.kotlinmania.rustls.crypto.ring.kx.KxGroup
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.error.PeerMisbehaved
import io.github.kotlinmania.rustls.msgs.enums.NamedGroup

/**
 * This is the [X25519MLKEM768] key exchange.
 *
 * [X25519MLKEM768]: <https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/>
 */
public var X25519MLKEM768: SupportedKxGroup = Hybrid(classical = KxGroup.X25519, postQuantum = MLKEM768, name = NamedGroup.X25519mlkem768, layout = Layout(classicalShareLen = X25519_LEN, postQuantumClientShareLen = MLKEM768_ENCAP_LEN, postQuantumServerShareLen = MLKEM768_CIPHERTEXT_LEN, postQuantumFirst = true))

/**
 * This is the [SECP256R1MLKEM768] key exchange.
 *
 * [SECP256R1MLKEM768]: <https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/>
 */
public var SECP256R1MLKEM768: SupportedKxGroup = Hybrid(classical = KxGroup.SECP256R1, postQuantum = MLKEM768, name = NamedGroup.Secp256r1Mlkem768, layout = Layout(classicalShareLen = SECP256R1_LEN, postQuantumClientShareLen = MLKEM768_ENCAP_LEN, postQuantumServerShareLen = MLKEM768_CIPHERTEXT_LEN, postQuantumFirst = false))

/**
 * This is the [MLKEM] key exchange.
 *
 * [MLKEM]: https://datatracker.ietf.org/doc/draft-connolly-tls-mlkem-key-agreement
 */
public var MLKEM768: SupportedKxGroup = MlKem768

public val X25519_LEN: Int = 32

public val SECP256R1_LEN: Int = 65

public val MLKEM768_CIPHERTEXT_LEN: Int = 1088

public val MLKEM768_ENCAP_LEN: Int = 1184

public val INVALID_KEY_SHARE: Error = Error.PeerMisbehaved(PeerMisbehaved.InvalidKeyShare)
