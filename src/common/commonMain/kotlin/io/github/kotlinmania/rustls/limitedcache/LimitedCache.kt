// port-lint: source limited_cache.rs
package io.github.kotlinmania.rustls.limitedcache

import io.github.kotlinmania.rustlang.alloc.alloc.Global
import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustls.hashmap.Entry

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
public open class LimitedCache<K, V> internal constructor(
    public var map: MutableMap<K, V>,
    oldestCtorArg: VecDeque<K, Global>,
) {
    // first item is the oldest key
    public var oldest: VecDeque<K, Global> = oldestCtorArg
        internal set

    public open fun getOrInsertDefaultAndEdit(k: K, edit: (V) -> Unit, defaultVFn: () -> V) {
        val insertedNewItem =
            when (val matchVal = this.map.entry(k)) {
                is Entry.Occupied -> {
                    val (value) = matchVal
                    edit(value.intoMut())
                    false
                }
                is Entry.Vacant -> {
                    val entry = matchVal
                    this.oldest.addLast(entry.key().clone())
                    edit(entry.orInsertWith(defaultVFn))
                    true
                }
            }
        // ensure next insertion does not require a realloc
        if (insertedNewItem && this.oldest.capacity() == this.oldest.len()) {
            when (val matchVal1 = this.oldest.removeFirstOrNull()) {
                null -> {}
                else -> {
                    val oldestKey = matchVal1
                    this.map.remove(oldestKey)
                }
            }
        }
    }

    public open fun <Q> getMut(k: Q): V? = this.map.get(k)

    public open fun insert(k: K, v: V, defaultVFn: () -> V) {
        val insertedNewItem =
            when (val matchVal = this.map.entry(k)) {
                is Entry.Occupied -> {
                    val (old) = matchVal
                    // Note: does not freshen entry in `oldest`
                    old.insert(v)
                    false
                }
                is Entry.Vacant -> {
                    val entry = matchVal
                    this.oldest.addLast(entry.key().clone())
                    entry.orInsert(v)
                    true
                }
            }
        // ensure next insertion does not require a realloc
        if (insertedNewItem && this.oldest.capacity() == this.oldest.len()) {
            when (val matchVal1 = this.oldest.removeFirstOrNull()) {
                null -> {}
                else -> {
                    val oldestKey = matchVal1
                    this.map.remove(oldestKey)
                }
            }
        }
    }

    public open fun <Q> get(k: Q): V? = this.map.get(k)

    public open fun <Q> remove(k: Q): V? {
        val value = (this.map.remove(k) ?: return null)
        // O(N) search, followed by O(N) removal
        when (val matchVal = this.oldest.iter().indexOfFirst({ item -> item.borrow() == k }).takeIf { it >= 0 }) {
            null -> {}
            else -> {
                val index = matchVal
                this.oldest.remove(index)
            }
        }
        return value
    }

    public companion object {
        public operator fun <K, V> invoke(
            map: MutableMap<K, V>,
            oldest: VecDeque<K, Global>,
        ): LimitedCache<K, V> = LimitedCache<K, V>(
            map = map,
            oldestCtorArg = oldest,
        )

        /**
         * Create a new LimitedCache with the given rough capacity.
         */
        public fun <K, V> new(capacityOrderOfMagnitude: Int): LimitedCache<K, V> = LimitedCache(map = mutableMapOf(), oldest = VecDeque.withCapacity(capacityOrderOfMagnitude))
    }
}
