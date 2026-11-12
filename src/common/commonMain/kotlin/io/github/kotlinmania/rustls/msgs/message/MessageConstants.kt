package io.github.kotlinmania.rustls.msgs.message

/** Content type, version and size. */
internal const val headerSize: Int = 1 + 2 + 2

/** Maximum message payload size: 2^14 payload bytes and a 2KB allowance for ciphertext overheads. */
internal const val maxPayload: Int = 16384 + 2048

/** Maximum on-the-wire message size. */
internal const val maxWireSize: Int = maxPayload + headerSize
