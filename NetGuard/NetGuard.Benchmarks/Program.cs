using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Running;
using NetGuard.DSA;

namespace NetGuard.Benchmarks;

[MemoryDiagnoser]
public class DsaBenchmarks
{
    private CustomHashTable<int, int> _table = null!;
    private AdjacencyListGraph _graph = null!;

    [GlobalSetup]
    public void Setup()
    {
        _table = new CustomHashTable<int, int>(1024);
        for (int i = 0; i < 10_000; i++) _table.Set(i, i);

        _graph = new AdjacencyListGraph();
        for (int i = 0; i < 100; i++)
        {
            _graph.AddEdge($"10.0.1.{i}", $"10.0.1.{(i + 1) % 100}", 1.5);
        }
    }

    [Benchmark]
    public bool HashTableLookup() => _table.TryGetValue(7777, out _);

    [Benchmark]
    public ShortestPathResult DijkstraTraversal() => _graph.DijkstraShortestPath("10.0.1.0", "10.0.1.50");
}

public static class Program
{
    public static void Main(string[] args) => BenchmarkSwitcher.FromAssembly(typeof(Program).Assembly).Run(args);
}
