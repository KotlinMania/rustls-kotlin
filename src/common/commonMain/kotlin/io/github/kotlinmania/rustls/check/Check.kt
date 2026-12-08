// port-lint: source check.rs
package io.github.kotlinmania.rustls.check

import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.HandshakeType
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.msgs.message.MessagePayload
import io.github.kotlinmania.rustls.warn

// For a Message $m, and a HandshakePayload enum member $payloadType,
// return Ok(payload) if $m is both a handshake message and one that
// has the given $payloadType.  If not, return Err(rustls.Error) quoting
// $handshakeType as the expected handshake type.
//
// Like requireHandshakeMsg, but moves the payload out of $m.

public fun inappropriateMessage(payload: MessagePayload, contentTypes: List<ContentType>): Error {
    warn("Received a {:?} message while expecting {content_types:?}", payload.contentType())
    return Error.InappropriateMessage(expectTypes = contentTypes.toMutableList(), gotType = payload.contentType())
}

public fun inappropriateHandshakeMessage(payload: MessagePayload, contentTypes: List<ContentType>, handshakeTypes: List<HandshakeType>): Error =
    when (payload) {
        is MessagePayload.Handshake -> {
            val parsed = payload.parsed
            val gotType = parsed.first.handshakeType()
            warn("Received a {got_type:?} handshake message while expecting {handshake_types:?}")
            Error.InappropriateHandshakeMessage(expectTypes = handshakeTypes.toMutableList(), gotType = gotType)
        }
        else -> {
            val payload1 = payload
            inappropriateMessage(payload1, contentTypes)
        }
    }
