// port-lint: source server/handy.rs
package io.github.kotlinmania.rustls.server.handy

import io.github.kotlinmania.rustls.server.serverconn.ProducesTickets
import io.github.kotlinmania.rustls.server.serverconn.StoresServerSessions

/**
 * Something which never stores sessions.
 */
public class NoServerSessionStorage : StoresServerSessions {
    public override fun toString(): String = "NoServerSessionStorage"

    public override fun put(key: List<UByte>, value: List<UByte>): Boolean = false

    public override fun get(key: List<UByte>): List<UByte>? = null

    public override fun take(key: List<UByte>): List<UByte>? = null

    public override fun canCache(): Boolean = false
}

/**
 * Something which never produces tickets.
 */
internal class NeverProducesTickets : ProducesTickets {
    public override fun toString(): String = "NeverProducesTickets"

    public override fun enabled(): Boolean = false

    public override fun lifetime(): UInt = 0u

    public override fun encrypt(plain: List<UByte>): List<UByte>? = null

    public override fun decrypt(cipher: List<UByte>): List<UByte>? = null
}
