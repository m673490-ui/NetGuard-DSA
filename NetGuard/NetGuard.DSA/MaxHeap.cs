namespace NetGuard.DSA;

public sealed class MaxHeap<T>
{
    private readonly List<T> _heap = new();
    private readonly Comparison<T> _compare;

    public MaxHeap(Comparison<T>? comparison = null)
    {
        _compare = comparison ?? Comparer<T>.Default.Compare;
    }

    public int Count => _heap.Count;

    public void Push(T item)
    {
        _heap.Add(item);
        SiftUp(_heap.Count - 1);
    }

    public T? Peek() => _heap.Count == 0 ? default : _heap[0];

    public bool TryPop(out T item)
    {
        if (_heap.Count == 0)
        {
            item = default!;
            return false;
        }

        item = _heap[0];
        int last = _heap.Count - 1;
        _heap[0] = _heap[last];
        _heap.RemoveAt(last);
        if (_heap.Count > 0)
        {
            SiftDown(0);
        }
        return true;
    }

    public List<T> GetTopK(int k)
    {
        var copy = new MaxHeap<T>(_compare);
        copy._heap.AddRange(_heap);
        var result = new List<T>(Math.Min(k, _heap.Count));
        while (result.Count < k && copy.TryPop(out var top))
        {
            result.Add(top);
        }
        return result;
    }

    private void SiftUp(int idx)
    {
        while (idx > 0)
        {
            int parent = (idx - 1) / 2;
            if (_compare(_heap[idx], _heap[parent]) <= 0) break;
            (_heap[idx], _heap[parent]) = (_heap[parent], _heap[idx]);
            idx = parent;
        }
    }

    private void SiftDown(int idx)
    {
        while (true)
        {
            int left = 2 * idx + 1;
            int right = 2 * idx + 2;
            int largest = idx;

            if (left < _heap.Count && _compare(_heap[left], _heap[largest]) > 0) largest = left;
            if (right < _heap.Count && _compare(_heap[right], _heap[largest]) > 0) largest = right;
            if (largest == idx) break;

            (_heap[idx], _heap[largest]) = (_heap[largest], _heap[idx]);
            idx = largest;
        }
    }
}
