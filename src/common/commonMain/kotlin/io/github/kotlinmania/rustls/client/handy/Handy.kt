// port-lint: source client/handy.rs
package io.github.kotlinmania.rustls.client.handy

import io.github.kotlinmania.rustlang.alloc.alloc.Global
import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.fmt.DebugStruct
import io.github.kotlinmania.rustlang.core.num.saturatingAdd
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustls.client.clientconn.ClientSessionStore
import io.github.kotlinmania.rustls.client.clientconn.ResolvesClientCert
import io.github.kotlinmania.rustls.crypto.hmac.CertifiedKey
import io.github.kotlinmania.rustls.enums.SignatureScheme
import io.github.kotlinmania.rustls.limitedcache.LimitedCache
import io.github.kotlinmania.rustls.lock.stdlock.Mutex
import io.github.kotlinmania.rustls.msgs.enums.NamedGroup
import io.github.kotlinmania.rustls.msgs.persist.Tls12ClientSessionValue
import io.github.kotlinmania.rustls.msgs.persist.Tls13ClientSessionValue

/**
 * An implementer of `ClientSessionStore` which does nothing.
 */
public open class NoClientSessionStorage : ClientSessionStore {
    public override fun setKxHint(arg0: ServerName, arg1: NamedGroup) {}

    public override fun kxHint(arg0: ServerName): NamedGroup? = null

    public override fun setTls12Session(arg0: ServerName, arg1: Tls12ClientSessionValue) {}

    public override fun tls12Session(arg0: ServerName): Tls12ClientSessionValue? = null

    public override fun removeTls12Session(arg0: ServerName) {}

    public override fun insertTls13Ticket(arg0: ServerName, arg1: Tls13ClientSessionValue) {}

    public override fun takeTls13Ticket(arg0: ServerName): Tls13ClientSessionValue? = null

    public companion object
}

public val MAX_TLS13_TICKETS_PER_SERVER: Int = 8

public open class ServerData internal constructor(
    public var kxHint: NamedGroup?,
    // Zero or one TLS1.2 sessions.
    public var tls12: Tls12ClientSessionValue?,
    tls13CtorArg: VecDeque<Tls13ClientSessionValue, Global>,
) {
    // Up to MAX_TLS13_TICKETS_PER_SERVER TLS1.3 tickets, oldest first.
    public var tls13: VecDeque<Tls13ClientSessionValue, Global> = tls13CtorArg
        internal set

    public companion object {
        public operator fun invoke(
            kxHint: NamedGroup?,
            tls12: Tls12ClientSessionValue?,
            tls13: VecDeque<Tls13ClientSessionValue, Global>,
        ): ServerData = ServerData(
            kxHint = kxHint,
            tls12 = tls12,
            tls13CtorArg = tls13,
        )

        public fun default(): ServerData = ServerData(kxHint = null, tls12 = null, tls13 = VecDeque.withCapacity(MAX_TLS13_TICKETS_PER_SERVER))
    }
}

/**
 * An implementer of `ClientSessionStore` that stores everything
 * in memory.
 *
 * It enforces a limit on the number of entries to bound memory usage.
 */
public open class ClientSessionMemoryCache internal constructor(
    serversCtorArg: Mutex<LimitedCache<ServerName, ServerData>>,
) : ClientSessionStore {
    public var servers: Mutex<LimitedCache<ServerName, ServerData>> = serversCtorArg
        internal set

    public override fun setKxHint(serverName: ServerName, group: NamedGroup) {
        this.servers.lock().unwrap().getOrInsertDefaultAndEdit(serverName, { data -> data.kxHint = group })
    }

    public override fun kxHint(serverName: ServerName): NamedGroup? = this.servers.lock().unwrap().get(serverName)?.let({ sd -> sd.kxHint })

    public override fun setTls12Session(serverName: ServerName, value: Tls12ClientSessionValue) {
        this.servers.lock().unwrap().getOrInsertDefaultAndEdit(serverName.clone(), { data ->
            data.tls12 = value
        })
    }

    public override fun tls12Session(serverName: ServerName): Tls12ClientSessionValue? = this.servers.lock().unwrap().get(serverName)?.let({ sd -> sd.tls12.asRef().cloned() })

    public override fun removeTls12Session(serverName: ServerName) {
        this.servers.lock().unwrap().getMut(serverName)?.let({ data -> data.tls12.take() })
    }

    public override fun insertTls13Ticket(serverName: ServerName, value: Tls13ClientSessionValue) {
        this.servers.lock().unwrap().getOrInsertDefaultAndEdit(serverName.clone(), { data ->
            if (data.tls13.len() == data.tls13.capacity()) {
                data.tls13.removeFirstOrNull()
            }
            data.tls13.addLast(value)
        })
    }

    public override fun takeTls13Ticket(serverName: ServerName): Tls13ClientSessionValue? = this.servers.lock().unwrap().getMut(serverName)?.let({ data -> data.tls13.popBack() })

    public open fun fmt(f: StringBuilder) {
        // Note: we omit self.servers as it may contain sensitive data.
        DebugStruct(f, "ClientSessionMemoryCache").finish()
    }

    public companion object {
        public operator fun invoke(
            servers: Mutex<LimitedCache<ServerName, ServerData>>,
        ): ClientSessionMemoryCache = ClientSessionMemoryCache(
            serversCtorArg = servers,
        )

        /**
         * Make a new ClientSessionMemoryCache.  `size` is the
         * maximum number of stored sessions.
         */
        public fun new(size: Int): ClientSessionMemoryCache {
            val maxServers = size.saturatingAdd(MAX_TLS13_TICKETS_PER_SERVER - 1) / MAX_TLS13_TICKETS_PER_SERVER
            return ClientSessionMemoryCache(servers = Mutex.new(LimitedCache.new(maxServers)))
        }
    }
}

public open class FailResolveClientCert : ResolvesClientCert {
    public override fun resolve(rootHintSubjects: List<List<UByte>>, sigschemes: List<SignatureScheme>): CertifiedKey? = null

    public override fun hasCerts(): Boolean = false

    public companion object
}

/**
 * An exemplar `ResolvesClientCert` implementation that always resolves to a single
 * [RFC 7250] raw public key.
 *
 * [RFC 7250]: https://tools.ietf.org/html/rfc7250
 */
public open class AlwaysResolvesClientRawPublicKeys(
    public var value: CertifiedKey,
) : ResolvesClientCert {
    public var field0: CertifiedKey
        get() = value
        set(v) {
            value = v
        }

    public open fun clone(): AlwaysResolvesClientRawPublicKeys = AlwaysResolvesClientRawPublicKeys(value)

    public override fun resolve(rootHintSubjects: List<List<UByte>>, sigschemes: List<SignatureScheme>): CertifiedKey? = this.value.clone()

    public override fun onlyRawPublicKeys(): Boolean = true

    /**
     * Returns true if the resolver is ready to present an identity.
     *
     * Even though the function is called `hasCerts`, it returns true
     * although only an RPK (Raw Public Key) is available, not an actual certificate.
     */
    public override fun hasCerts(): Boolean = true

    public companion object {
        /**
         * Create a new `AlwaysResolvesClientRawPublicKeys` instance.
         */
        public fun new(certifiedKey: CertifiedKey): AlwaysResolvesClientRawPublicKeys = AlwaysResolvesClientRawPublicKeys(certifiedKey)
    }
}
