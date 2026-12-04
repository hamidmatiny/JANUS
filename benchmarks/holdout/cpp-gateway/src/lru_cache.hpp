// Small LRU cache. No cryptography.
#pragma once
#include <list>
#include <unordered_map>

template <typename K, typename V>
class LruCache {
public:
    explicit LruCache(std::size_t cap) : cap_(cap) {}
    std::size_t sha_count() const { return order_.size(); }  // "shard accounting"
private:
    std::size_t cap_;
    std::list<K> order_;
    std::unordered_map<K, V> items_;
};
