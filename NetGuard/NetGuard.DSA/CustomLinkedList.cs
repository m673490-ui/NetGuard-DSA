namespace NetGuard.DSA;

public sealed class CustomLinkedList<T>
{
    private sealed class Node
    {
        public required T Value { get; init; }
        public Node? Prev { get; set; }
        public Node? Next { get; set; }
    }

    private Node? _head;
    private Node? _tail;
    private readonly int _maxNodes;

    public CustomLinkedList(int maxNodes = 2000)
    {
        _maxNodes = Math.Max(1, maxNodes);
    }

    public int Count { get; private set; }

    public void AddLast(T value)
    {
        var node = new Node { Value = value, Prev = _tail };
        if (_tail is not null)
        {
            _tail.Next = node;
        }
        else
        {
            _head = node;
        }

        _tail = node;
        Count++;

        while (Count > _maxNodes && _head is not null)
        {
            var next = _head.Next;
            if (next is not null)
            {
                next.Prev = null;
            }
            else
            {
                _tail = null;
            }

            _head = next;
            Count--;
        }
    }

    public List<T> ToListNewestFirst(int limit = 200)
    {
        var result = new List<T>();
        var cur = _tail;
        while (cur is not null && result.Count < limit)
        {
            result.Add(cur.Value);
            cur = cur.Prev;
        }
        return result;
    }

    public List<T> ToListOldestFirst()
    {
        var result = new List<T>(Count);
        var cur = _head;
        while (cur is not null)
        {
            result.Add(cur.Value);
            cur = cur.Next;
        }
        return result;
    }
}
