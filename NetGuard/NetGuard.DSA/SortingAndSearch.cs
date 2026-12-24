namespace NetGuard.DSA;

public static class SortingAndSearch
{
    public static List<T> MergeSort<T>(IReadOnlyList<T> items, Comparison<T> comparison)
    {
        if (items.Count <= 1)
        {
            return items.ToList();
        }

        int mid = items.Count / 2;
        var left = MergeSort(items.Take(mid).ToList(), comparison);
        var right = MergeSort(items.Skip(mid).ToList(), comparison);
        return Merge(left, right, comparison);
    }

    private static List<T> Merge<T>(List<T> left, List<T> right, Comparison<T> comparison)
    {
        var result = new List<T>(left.Count + right.Count);
        int i = 0, j = 0;
        while (i < left.Count && j < right.Count)
        {
            if (comparison(left[i], right[j]) <= 0)
            {
                result.Add(left[i++]);
            }
            else
            {
                result.Add(right[j++]);
            }
        }

        while (i < left.Count) result.Add(left[i++]);
        while (j < right.Count) result.Add(right[j++]);
        return result;
    }

    public static int BinarySearch<T, TKey>(IReadOnlyList<T> sortedItems, TKey targetKey, Func<T, TKey> keySelector)
        where TKey : IComparable<TKey>
    {
        int low = 0;
        int high = sortedItems.Count - 1;
        while (low <= high)
        {
            int mid = low + ((high - low) / 2);
            int cmp = keySelector(sortedItems[mid]).CompareTo(targetKey);
            if (cmp == 0) return mid;
            if (cmp < 0) low = mid + 1;
            else high = mid - 1;
        }
        return -1;
    }
}
