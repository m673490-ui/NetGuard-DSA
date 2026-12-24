namespace NetGuard.DSA;

public sealed class CustomHashTable<TKey, TValue> where TKey : notnull
{
    private sealed class Entry
    {
        public required TKey Key { get; init; }
        public required TValue Value { get; set; }
    }

    private List<Entry>[] _buckets;
    private int _count;

    public CustomHashTable(int initialCapacity = 32)
    {
        _buckets = new List<Entry>[Math.Max(8, initialCapacity)];
        for (int i = 0; i < _buckets.Length; i++)
        {
            _buckets[i] = new List<Entry>();
        }
    }

    public int Count => _count;
    public int Capacity => _buckets.Length;

    private int GetBucketIndex(TKey key, int capacity)
    {
        int hash = EqualityComparer<TKey>.Default.GetHashCode(key) & 0x7FFFFFFF;
        return hash % capacity;
    }

    public void Set(TKey key, TValue value)
    {
        if ((double)(_count + 1) / _buckets.Length > 0.72)
        {
            Resize(_buckets.Length * 2);
        }

        int idx = GetBucketIndex(key, _buckets.Length);
        var bucket = _buckets[idx];
        for (int i = 0; i < bucket.Count; i++)
        {
            if (EqualityComparer<TKey>.Default.Equals(bucket[i].Key, key))
            {
                bucket[i].Value = value;
                return;
            }
        }

        bucket.Add(new Entry { Key = key, Value = value });
        _count++;
    }

    public bool TryGetValue(TKey key, out TValue value)
    {
        int idx = GetBucketIndex(key, _buckets.Length);
        var bucket = _buckets[idx];
        for (int i = 0; i < bucket.Count; i++)
        {
            if (EqualityComparer<TKey>.Default.Equals(bucket[i].Key, key))
            {
                value = bucket[i].Value;
                return true;
            }
        }

        value = default!;
        return false;
    }

    public bool Remove(TKey key)
    {
        int idx = GetBucketIndex(key, _buckets.Length);
        var bucket = _buckets[idx];
        for (int i = 0; i < bucket.Count; i++)
        {
            if (EqualityComparer<TKey>.Default.Equals(bucket[i].Key, key))
            {
                bucket.RemoveAt(i);
                _count--;
                return true;
            }
        }

        return false;
    }

    public IEnumerable<KeyValuePair<TKey, TValue>> Entries()
    {
        foreach (var bucket in _buckets)
        {
            foreach (var entry in bucket)
            {
                yield return new KeyValuePair<TKey, TValue>(entry.Key, entry.Value);
            }
        }
    }

    private void Resize(int newCapacity)
    {
        var next = new List<Entry>[newCapacity];
        for (int i = 0; i < newCapacity; i++)
        {
            next[i] = new List<Entry>();
        }

        foreach (var bucket in _buckets)
        {
            foreach (var entry in bucket)
            {
                int idx = GetBucketIndex(entry.Key, newCapacity);
                next[idx].Add(entry);
            }
        }

        _buckets = next;
    }
}
