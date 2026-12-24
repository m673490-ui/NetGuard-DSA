namespace NetGuard.DSA;

public sealed record GraphEdge(string To, double Weight, long Bytes);
public sealed record ShortestPathResult(bool Reachable, IReadOnlyList<string> Path, double TotalCost, int VisitedCount);

public sealed class AdjacencyListGraph
{
    private readonly Dictionary<string, Dictionary<string, GraphEdge>> _adjacency = new(StringComparer.OrdinalIgnoreCase);

    public void AddVertex(string vertex)
    {
        if (!_adjacency.ContainsKey(vertex))
        {
            _adjacency[vertex] = new Dictionary<string, GraphEdge>(StringComparer.OrdinalIgnoreCase);
        }
    }

    public void AddEdge(string from, string to, double cost, long bytes = 0, bool bidirectional = true)
    {
        if (cost < 0 || double.IsNaN(cost) || double.IsInfinity(cost))
        {
            throw new ArgumentOutOfRangeException(nameof(cost), "Dijkstra requires finite non-negative edge costs.");
        }

        AddVertex(from);
        AddVertex(to);

        UpsertDirected(from, to, cost, bytes);
        if (bidirectional)
        {
            UpsertDirected(to, from, cost, bytes);
        }
    }

    private void UpsertDirected(string from, string to, double cost, long bytes)
    {
        var edges = _adjacency[from];
        if (edges.TryGetValue(to, out var existing))
        {
            edges[to] = new GraphEdge(to, Math.Min(existing.Weight, cost), existing.Bytes + bytes);
        }
        else
        {
            edges[to] = new GraphEdge(to, cost, bytes);
        }
    }

    public IReadOnlyCollection<string> GetVertices() => _adjacency.Keys;

    public IReadOnlyCollection<GraphEdge> GetNeighbors(string vertex)
        => _adjacency.TryGetValue(vertex, out var map) ? map.Values : Array.Empty<GraphEdge>();

    public List<string> BreadthFirstSearch(string startVertex)
    {
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var order = new List<string>();
        if (!_adjacency.ContainsKey(startVertex)) return order;

        var queue = new Queue<string>();
        visited.Add(startVertex);
        queue.Enqueue(startVertex);

        while (queue.Count > 0)
        {
            var cur = queue.Dequeue();
            order.Add(cur);
            foreach (var edge in _adjacency[cur].Values)
            {
                if (visited.Add(edge.To))
                {
                    queue.Enqueue(edge.To);
                }
            }
        }

        return order;
    }

    public List<string> DepthFirstSearch(string startVertex)
    {
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var order = new List<string>();
        if (!_adjacency.ContainsKey(startVertex)) return order;

        void Walk(string u)
        {
            visited.Add(u);
            order.Add(u);
            foreach (var edge in _adjacency[u].Values)
            {
                if (!visited.Contains(edge.To))
                {
                    Walk(edge.To);
                }
            }
        }

        Walk(startVertex);
        return order;
    }

    public ShortestPathResult DijkstraShortestPath(string source, string target)
    {
        if (!_adjacency.ContainsKey(source) || !_adjacency.ContainsKey(target))
        {
            return new ShortestPathResult(false, Array.Empty<string>(), 0, 0);
        }

        var dist = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
        var prev = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var pq = new PriorityQueue<string, double>();
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var v in _adjacency.Keys)
        {
            dist[v] = double.PositiveInfinity;
        }

        dist[source] = 0;
        pq.Enqueue(source, 0);

        while (pq.Count > 0)
        {
            var u = pq.Dequeue();
            if (!visited.Add(u)) continue;
            if (string.Equals(u, target, StringComparison.OrdinalIgnoreCase)) break;

            foreach (var edge in _adjacency[u].Values)
            {
                double alt = dist[u] + edge.Weight;
                if (alt < dist[edge.To])
                {
                    dist[edge.To] = alt;
                    prev[edge.To] = u;
                    pq.Enqueue(edge.To, alt);
                }
            }
        }

        if (double.IsPositiveInfinity(dist[target]))
        {
            return new ShortestPathResult(false, Array.Empty<string>(), 0, visited.Count);
        }

        var path = new List<string>();
        string? cur = target;
        while (cur is not null)
        {
            path.Add(cur);
            cur = prev.TryGetValue(cur, out var p) ? p : null;
        }

        path.Reverse();
        return new ShortestPathResult(true, path, Math.Round(dist[target], 3), visited.Count);
    }
}
