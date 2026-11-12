package io.github.kotlinmania.rustls.msgs.message

// The source module root's cfg(test) helper belongs in commonTest.
internal fun Message.intoWireBytes(): List<UByte> = PlainMessage.from(this).intoUnencryptedOpaque().encode()
