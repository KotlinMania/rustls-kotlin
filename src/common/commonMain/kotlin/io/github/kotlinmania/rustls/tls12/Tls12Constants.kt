@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.tls12

public val DOWNGRADE_SENTINEL: UByteArray = ubyteArrayOf(0x44u.toUByte(), 0x4fu.toUByte(), 0x57u.toUByte(), 0x4eu.toUByte(), 0x47u.toUByte(), 0x52u.toUByte(), 0x44u.toUByte(), 0x01u.toUByte())
