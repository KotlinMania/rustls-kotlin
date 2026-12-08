// port-lint: source server/handy.rs
package io.github.kotlinmania.rustls.server.handy

import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.fmt.DebugStruct
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.crypto.hmac.CertifiedKey
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.limitedcache.LimitedCache
import io.github.kotlinmania.rustls.lock.stdlock.Mutex
import io.github.kotlinmania.rustls.server.serverconn.ClientHello
import io.github.kotlinmania.rustls.server.serverconn.ProducesTickets
import io.github.kotlinmania.rustls.server.serverconn.ResolvesServerCert
import io.github.kotlinmania.rustls.server.serverconn.StoresServerSessions
import io.github.kotlinmania.rustls.webpki.verify.ParsedCertificate
import io.github.kotlinmania.rustls.webpki.verify.verifyServerName

/**
 * Something which never stores sessions.
 */
public open class NoServerSessionStorage : StoresServerSessions {
    public override fun put(id: List<UByte>, sec: List<UByte>): Boolean = false

    public override fun get(id: List<UByte>): List<UByte>? = null

    public override fun take(id: List<UByte>): List<UByte>? = null

    public override fun canCache(): Boolean = false

    public companion object
}

/**
 * An implementer of `StoresServerSessions` that stores everything
 * in memory.  If enforces a limit on the number of stored sessions
 * to bound memory usage.
 */
public open class ServerSessionMemoryCache internal constructor(
    cacheCtorArg: Mutex<LimitedCache<List<UByte>, List<UByte>>>,
) : StoresServerSessions {
    public var cache: Mutex<LimitedCache<List<UByte>, List<UByte>>> = cacheCtorArg
        internal set

    public override fun put(key: List<UByte>, value: List<UByte>): Boolean {
        this.cache.lock().unwrap().insert(key, value)
        return true
    }

    public override fun get(key: List<UByte>): List<UByte>? = this.cache.lock().unwrap().get(key)

    public override fun take(key: List<UByte>): List<UByte>? = this.cache.lock().unwrap().remove(key)

    public override fun canCache(): Boolean = true

    public open fun fmt(f: Formatter) {
        DebugStruct(f, "ServerSessionMemoryCache").finish()
    }

    public companion object {
        public operator fun invoke(
            cache: Mutex<LimitedCache<List<UByte>, List<UByte>>>,
        ): ServerSessionMemoryCache = ServerSessionMemoryCache(
            cacheCtorArg = cache,
        )

        /**
         * Make a new ServerSessionMemoryCache.  `size` is the maximum
         * number of stored sessions, and may be rounded-up for
         * efficiency.
         */
        public fun new(size: Int): ServerSessionMemoryCache = ServerSessionMemoryCache(cache = Mutex.new(LimitedCache.new(size)))
    }
}

/**
 * Something which never produces tickets.
 */
public open class NeverProducesTickets : ProducesTickets {
    public override fun enabled(): Boolean = false

    public override fun lifetime(): UInt = 0u

    public override fun encrypt(bytes: List<UByte>): List<UByte>? = null

    public override fun decrypt(bytes: List<UByte>): List<UByte>? = null

    public companion object
}

/**
 * An exemplar `ResolvesServerCert` implementation that always resolves to a single
 * [RFC 7250] raw public key.
 *
 * [RFC 7250]: https://tools.ietf.org/html/rfc7250
 */
public open class AlwaysResolvesServerRawPublicKeys(
    public var value: CertifiedKey,
) : ResolvesServerCert {
    public var field0: CertifiedKey
        get() = value
        set(v) {
            value = v
        }

    public open fun clone(): AlwaysResolvesServerRawPublicKeys = AlwaysResolvesServerRawPublicKeys(value)

    public override fun resolve(clientHello: ClientHello): CertifiedKey? = this.value.clone()

    public override fun onlyRawPublicKeys(): Boolean = true

    public companion object {
        /**
         * Create a new `AlwaysResolvesServerRawPublicKeys` instance.
         */
        public fun new(certifiedKey: CertifiedKey): AlwaysResolvesServerRawPublicKeys = AlwaysResolvesServerRawPublicKeys(certifiedKey)
    }
}

/**
 * Something that resolves do different cert chains/keys based
 * on client-supplied server name (via SNI).
 */
public open class ResolvesServerCertUsingSni(
    public var byName: MutableMap<String, CertifiedKey>,
) : ResolvesServerCert {
    /**
     * Add a new `sign.CertifiedKey` to be used for the given SNI `name`.
     *
     * This function fails if `name` is not a valid DNS name, or if
     * it's not valid for the supplied certificate, or if the certificate
     * chain is syntactically faulty.
     */
    public open fun add(name: String, ck: CertifiedKey): Result<Unit, Error> {
        val serverName = run {
            val checkedName = when (val tryResult = DnsName.tryFrom(name).mapErr({ Error.General("Bad DNS name".into()) }).map({ name1 -> name1.toLowercaseOwned() })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
            ServerName.DnsName(checkedName)
        }
        // Check the certificate chain for validity:
        // - it should be non-empty list
        // - the first certificate should be parsable as a x509v3,
        // - the first certificate should quote the given server name
        // (if provided)
        //
        // These checks are not security-sensitive.  They are the
        // *server* attempting to detect accidental misconfiguration.
        when (val tryResult = ck.endEntityCert().andThen(ParsedCertificate::tryFrom).andThen({ cert -> verifyServerName(cert, serverName) })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
        if (serverName is ServerName.DnsName) {
            val (name1) = serverName
            this.byName.put(name1.asRef().toString(), ck)
        }
        return Result.Ok<Unit, Error>(Unit)
    }

    public override fun resolve(clientHello: ClientHello): CertifiedKey? =
        when (val matchVal = clientHello.serverName()) {
            null -> {
                // This kind of resolver requires SNI
                null
            }
            else -> {
                val name = matchVal
                this.byName.get(name)
            }
        }

    public companion object {
        /**
         * Create a new and empty (i.e., knows no certificates) resolver.
         */
        public fun new(): ResolvesServerCertUsingSni = ResolvesServerCertUsingSni(byName = mutableMapOf())
    }
}
