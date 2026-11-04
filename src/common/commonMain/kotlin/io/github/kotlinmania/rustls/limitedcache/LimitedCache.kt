// port-lint: source limited_cache.rs
package io.github.kotlinmania.rustls.limitedcache

/**
 * A HashMap-alike, which never gets larger than a specified
 * capacity, and evicts the oldest insertion to maintain this.
 *
 * The requested capacity may be rounded up by the underlying
 * collections.  This implementation uses all the allocated
 * storage.
 *
 * This is inefficient: it stores keys twice.
 */
internal class LimitedCache<K, V> private constructor(
    capacityOrderOfMagnitude: Int,
    private val defaultVFn: () -> V,
    private val cloneKey: (K) -> K,
) {
    private val map: MutableMap<K, MutableValueRef<V>> = HashMap(capacityOrderOfMagnitude)

    // first item is the oldest key
    private var oldest: ArrayDeque<K> = ArrayDeque(capacityOrderOfMagnitude)
    private var capacity: Int = capacityOrderOfMagnitude

    internal fun getOrInsertDefaultAndEdit(k: K, edit: (MutableValueRef<V>) -> Unit) {
        val present = map[k]
        val insertedNewItem =
            if (present != null) {
                edit(present)
                false
            } else {
                pushKey(cloneKey(k))
                val value = MutableValueRef(defaultVFn())
                map[k] = value
                edit(value)
                true
            }
        // ensure next insertion does not require a realloc
        if (insertedNewItem && capacity == oldest.size && oldest.isNotEmpty()) {
            map.remove(oldest.removeFirst())
        }
    }

    internal fun getMut(k: K): MutableValueRef<V>? = map[k]

    internal fun insert(k: K, v: V) {
        val present = map[k]
        val insertedNewItem =
            if (present != null) {
                // Note: does not freshen entry in `oldest`
                present.value = v
                false
            } else {
                pushKey(cloneKey(k))
                map[k] = MutableValueRef(v)
                true
            }
        // ensure next insertion does not require a realloc
        if (insertedNewItem && capacity == oldest.size && oldest.isNotEmpty()) {
            map.remove(oldest.removeFirst())
        }
    }

    internal fun get(k: K): ValueRef<V>? = map[k]

    internal fun remove(k: K): ValueRef<V>? {
        val value = map.remove(k) ?: return null
        // O(N) search, followed by O(N) removal
        val index = oldest.indexOf(k)
        if (index >= 0) oldest.removeAt(index)
        return value
    }

    private fun pushKey(k: K) {
        // Kotlin stores generic keys as references. Model the deque's growth,
        // including recovery after an edit callback throws before eviction.
        // The Rust API promises a rough capacity; allocator-specific rounding
        // and physical element layout are not Kotlin collection contracts.
        if (oldest.size == capacity) {
            capacity = maxOf(4L, capacity.toLong() * 2L).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
            val grown = ArrayDeque<K>(capacity)
            grown.addAll(oldest)
            oldest = grown
        }
        oldest.addLast(k)
    }

    public companion object {
        /**
         * Create a new LimitedCache with the given rough capacity.
         *
         * The Rust Default and Clone bounds are explicit factories in Kotlin.
         * Keys transferred into the cache must not be mutated by their former owner.
         */
        internal fun <K, V> new(
            capacityOrderOfMagnitude: Int,
            defaultVFn: () -> V,
            cloneKey: (K) -> K,
        ): LimitedCache<K, V> {
            require(capacityOrderOfMagnitude >= 0)
            return LimitedCache(capacityOrderOfMagnitude, defaultVFn, cloneKey)
        }
    }
}

/** A typed borrowed-value view; a present null value remains distinct from absence. */
internal interface ValueRef<out V> {
    val value: V
}

/** Kotlin's explicit mutable-place representation for the Rust edit callback. */
internal class MutableValueRef<V>(
    override var value: V,
) : ValueRef<V>
