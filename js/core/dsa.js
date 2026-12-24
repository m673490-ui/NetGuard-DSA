/**
 * NetGuard Custom Data Structures & Algorithms (DSA) — Pure JavaScript
 */

export class CustomHashTable {
  constructor(initialCapacity = 64) {
    const cap = Math.max(8, initialCapacity);
    this.buckets = Array.from({ length: cap }, () => []);
    this.count = 0;
    this.collisions = 0;
  }

  _hash(key) {
    const str = String(key);
    let h = 2166136261;
    for (let i = 0; i < str.length; i++) {
      h ^= str.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return (h >>> 0) % this.buckets.length;
  }

  _rehash() {
    const oldBuckets = this.buckets;
    this.buckets = Array.from({ length: oldBuckets.length * 2 }, () => []);
    this.count = 0;
    this.collisions = 0;
    for (const bucket of oldBuckets) {
      for (const entry of bucket) {
        this.set(entry.key, entry.value);
      }
    }
  }

  set(key, value) {
    if (this.count / this.buckets.length >= 0.75) {
      this._rehash();
    }
    const idx = this._hash(key);
    const bucket = this.buckets[idx];
    for (let i = 0; i < bucket.length; i++) {
      if (bucket[i].key === key) {
        bucket[i].value = value;
        return;
      }
    }
    if (bucket.length > 0) this.collisions++;
    bucket.push({ key, value });
    this.count++;
  }

  get(key) {
    const idx = this._hash(key);
    const bucket = this.buckets[idx];
    for (let i = 0; i < bucket.length; i++) {
      if (bucket[i].key === key) return bucket[i].value;
    }
    return undefined;
  }

  has(key) {
    return this.get(key) !== undefined;
  }

  delete(key) {
    const idx = this._hash(key);
    const bucket = this.buckets[idx];
    for (let i = 0; i < bucket.length; i++) {
      if (bucket[i].key === key) {
        bucket.splice(i, 1);
        this.count--;
        return true;
      }
    }
    return false;
  }

  values() {
    const out = [];
    for (const bucket of this.buckets) {
      for (const entry of bucket) out.push(entry.value);
    }
    return out;
  }

  entries() {
    const out = [];
    for (const bucket of this.buckets) {
      for (const entry of bucket) out.push([entry.key, entry.value]);
    }
    return out;
  }

  get size() { return this.count; }
  get capacity() { return this.buckets.length; }
  get collisionCount() { return this.collisions; }
  get loadFactor() { return this.count / this.buckets.length; }
}

export class CircularQueue {
  constructor(capacity) {
    if (capacity < 1) throw new Error('CircularQueue capacity must be >= 1');
    this.capacity = capacity;
    this.buffer = new Array(capacity);
    this.head = 0;
    this.tail = 0;
    this.count = 0;
    this.overwrittenCount = 0;
  }

  enqueue(item) {
    if (this.count === this.capacity) {
      this.buffer[this.tail] = item;
      this.head = (this.head + 1) % this.capacity;
      this.tail = (this.tail + 1) % this.capacity;
      this.overwrittenCount++;
      return;
    }
    this.buffer[this.tail] = item;
    this.tail = (this.tail + 1) % this.capacity;
    this.count++;
  }

  dequeue() {
    if (this.count === 0) return undefined;
    const item = this.buffer[this.head];
    this.buffer[this.head] = undefined;
    this.head = (this.head + 1) % this.capacity;
    this.count--;
    return item;
  }

  peek() {
    return this.count === 0 ? undefined : this.buffer[this.head];
  }

  toArray() {
    const result = [];
    for (let i = 0; i < this.count; i++) {
      const idx = (this.head + i) % this.capacity;
      const val = this.buffer[idx];
      if (val !== undefined) result.push(val);
    }
    return result;
  }

  get size() { return this.count; }
  get isFull() { return this.count === this.capacity; }
  get totalOverwritten() { return this.overwrittenCount; }

  clear() {
    this.buffer = new Array(this.capacity);
    this.head = 0;
    this.tail = 0;
    this.count = 0;
  }
}

export class MaxHeap {
  constructor(compare) {
    this.heap = [];
    this.compare = compare;
  }

  insert(item) {
    this.heap.push(item);
    this._siftUp(this.heap.length - 1);
  }

  peek() {
    return this.heap[0];
  }

  extractMax() {
    if (this.heap.length === 0) return undefined;
    const top = this.heap[0];
    const last = this.heap.pop();
    if (this.heap.length > 0) {
      this.heap[0] = last;
      this._siftDown(0);
    }
    return top;
  }

  topK(k) {
    if (k <= 0 || this.heap.length === 0) return [];
    const copy = new MaxHeap(this.compare);
    copy.heap = [...this.heap];
    const out = [];
    const limit = Math.min(k, copy.heap.length);
    for (let i = 0; i < limit; i++) {
      const item = copy.extractMax();
      if (item !== undefined) out.push(item);
    }
    return out;
  }

  toArray() { return [...this.heap]; }
  get size() { return this.heap.length; }

  _siftUp(index) {
    let idx = index;
    while (idx > 0) {
      const parent = Math.floor((idx - 1) / 2);
      if (this.compare(this.heap[idx], this.heap[parent]) > 0) {
        [this.heap[idx], this.heap[parent]] = [this.heap[parent], this.heap[idx]];
        idx = parent;
      } else {
        break;
      }
    }
  }

  _siftDown(index) {
    let idx = index;
    const len = this.heap.length;
    while (true) {
      const left = 2 * idx + 1;
      const right = 2 * idx + 2;
      let largest = idx;
      if (left < len && this.compare(this.heap[left], this.heap[largest]) > 0) {
        largest = left;
      }
      if (right < len && this.compare(this.heap[right], this.heap[largest]) > 0) {
        largest = right;
      }
      if (largest === idx) break;
      [this.heap[idx], this.heap[largest]] = [this.heap[largest], this.heap[idx]];
      idx = largest;
    }
  }
}

export class CustomLinkedList {
  constructor(maxNodes = 2000) {
    this.head = null;
    this.tail = null;
    this.count = 0;
    this.maxNodes = Math.max(1, maxNodes);
  }

  prepend(value) {
    const node = { value, prev: null, next: this.head };
    if (this.head) this.head.prev = node;
    else this.tail = node;
    this.head = node;
    this.count++;
    if (this.count > this.maxNodes) this.removeTail();
  }

  append(value) {
    const node = { value, prev: this.tail, next: null };
    if (this.tail) this.tail.next = node;
    else this.head = node;
    this.tail = node;
    this.count++;
    if (this.count > this.maxNodes) this.removeHead();
  }

  removeHead() {
    if (!this.head) return undefined;
    const val = this.head.value;
    this.head = this.head.next;
    if (this.head) this.head.prev = null;
    else this.tail = null;
    this.count--;
    return val;
  }

  removeTail() {
    if (!this.tail) return undefined;
    const val = this.tail.value;
    this.tail = this.tail.prev;
    if (this.tail) this.tail.next = null;
    else this.head = null;
    this.count--;
    return val;
  }

  toArray(limit) {
    const result = [];
    let cur = this.head;
    while (cur && (limit === undefined || result.length < limit)) {
      result.push(cur.value);
      cur = cur.next;
    }
    return result;
  }

  get size() { return this.count; }
}

export class AdjacencyListGraph {
  constructor() {
    this.adjacency = new Map();
  }

  addNode(id) {
    if (!this.adjacency.has(id)) {
      this.adjacency.set(id, new Map());
    }
  }

  addEdge(from, to, weight, packets = 1, bytes = 64, protocol = 'TCP', bidirectional = true) {
    if (weight < 0 || Number.isNaN(weight)) {
      throw new Error(`Dijkstra requires non-negative edge weights (received ${weight})`);
    }
    this.addNode(from);
    this.addNode(to);
    this._upsertDirectedEdge(from, to, weight, packets, bytes, protocol);
    if (bidirectional && from !== to) {
      this._upsertDirectedEdge(to, from, weight, packets, bytes, protocol);
    }
  }

  _upsertDirectedEdge(from, to, weight, packets, bytes, protocol) {
    const map = this.adjacency.get(from);
    const existing = map.get(to);
    if (existing) {
      existing.packets += packets;
      existing.bytes += bytes;
      existing.weight = Math.max(0.01, weight);
      existing.protocols.add(protocol);
    } else {
      map.set(to, {
        to,
        weight: Math.max(0.01, weight),
        packets,
        bytes,
        protocols: new Set([protocol]),
      });
    }
  }

  getNodes() {
    return Array.from(this.adjacency.keys());
  }

  getNeighbors(nodeId) {
    const map = this.adjacency.get(nodeId);
    return map ? Array.from(map.values()) : [];
  }

  getDegree(nodeId) {
    return this.adjacency.get(nodeId)?.size ?? 0;
  }

  bfs(startId) {
    if (!this.adjacency.has(startId)) return [];
    const visited = new Set([startId]);
    const queue = [startId];
    const order = [];
    while (queue.length > 0) {
      const current = queue.shift();
      order.push(current);
      for (const edge of this.getNeighbors(current)) {
        if (!visited.has(edge.to)) {
          visited.add(edge.to);
          queue.push(edge.to);
        }
      }
    }
    return order;
  }

  dfs(startId) {
    if (!this.adjacency.has(startId)) return [];
    const visited = new Set();
    const order = [];
    const walk = (node) => {
      visited.add(node);
      order.push(node);
      for (const edge of this.getNeighbors(node)) {
        if (!visited.has(edge.to)) walk(edge.to);
      }
    };
    walk(startId);
    return order;
  }

  dijkstra(sourceId, targetId) {
    if (!this.adjacency.has(sourceId) || !this.adjacency.has(targetId)) {
      return { reachable: false, path: [], totalCost: Infinity, visitedCount: 0 };
    }
    const dist = new Map();
    const prev = new Map();
    const visited = new Set();
    for (const node of this.adjacency.keys()) {
      dist.set(node, Infinity);
      prev.set(node, null);
    }
    dist.set(sourceId, 0);

    const pq = new MaxHeap((a, b) => b.cost - a.cost);
    pq.insert({ node: sourceId, cost: 0 });

    while (pq.size > 0) {
      const top = pq.extractMax();
      if (visited.has(top.node)) continue;
      visited.add(top.node);
      if (top.node === targetId) break;

      const currentDist = dist.get(top.node) ?? Infinity;
      for (const edge of this.getNeighbors(top.node)) {
        if (edge.weight < 0) {
          throw new Error('Negative edge weight detected during Dijkstra traversal');
        }
        const candidate = currentDist + edge.weight;
        if (candidate < (dist.get(edge.to) ?? Infinity)) {
          dist.set(edge.to, candidate);
          prev.set(edge.to, top.node);
          pq.insert({ node: edge.to, cost: candidate });
        }
      }
    }

    const finalCost = dist.get(targetId) ?? Infinity;
    if (!Number.isFinite(finalCost)) {
      return { reachable: false, path: [], totalCost: Infinity, visitedCount: visited.size };
    }
    const path = [];
    let cur = targetId;
    while (cur !== null) {
      path.unshift(cur);
      cur = prev.get(cur) ?? null;
    }
    return {
      reachable: true,
      path,
      totalCost: Number(finalCost.toFixed(3)),
      visitedCount: visited.size,
    };
  }

  get edgeCount() {
    let total = 0;
    for (const m of this.adjacency.values()) total += m.size;
    return total;
  }
}

export function mergeSort(items, compare) {
  if (items.length <= 1) return [...items];
  const mid = Math.floor(items.length / 2);
  const left = mergeSort(items.slice(0, mid), compare);
  const right = mergeSort(items.slice(mid), compare);
  const merged = [];
  let i = 0;
  let j = 0;
  while (i < left.length && j < right.length) {
    if (compare(left[i], right[j]) <= 0) merged.push(left[i++]);
    else merged.push(right[j++]);
  }
  while (i < left.length) merged.push(left[i++]);
  while (j < right.length) merged.push(right[j++]);
  return merged;
}

export function binarySearch(sortedItems, targetCompare) {
  let lo = 0;
  let hi = sortedItems.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const cmp = targetCompare(sortedItems[mid]);
    if (cmp === 0) return mid;
    if (cmp < 0) lo = mid + 1;
    else hi = mid - 1;
  }
  return -1;
}

export function runDsaMicroBenchmarks(itemCount = 5000) {
  const keys = Array.from({ length: itemCount }, (_, i) => `10.0.${(i >> 8) & 255}.${i & 255}`);

  const t1Start = performance.now();
  const ht = new CustomHashTable(64);
  for (let i = 0; i < itemCount; i++) ht.set(keys[i], i);
  for (let i = 0; i < itemCount; i++) ht.get(keys[i]);
  const t1Custom = performance.now() - t1Start;

  const t1bStart = performance.now();
  const jsMap = new Map();
  for (let i = 0; i < itemCount; i++) jsMap.set(keys[i], i);
  for (let i = 0; i < itemCount; i++) jsMap.get(keys[i]);
  const t1Builtin = performance.now() - t1bStart;

  const cap = 512;
  const t2Start = performance.now();
  const cq = new CircularQueue(cap);
  for (let i = 0; i < itemCount; i++) cq.enqueue(i);
  const t2Custom = performance.now() - t2Start;

  const t2bStart = performance.now();
  const arr = [];
  for (let i = 0; i < itemCount; i++) {
    if (arr.length >= cap) arr.shift();
    arr.push(i);
  }
  const t2Builtin = performance.now() - t2bStart;

  const values = Array.from({ length: itemCount }, (_, i) => (i * 7919) % 10000);
  const t3Start = performance.now();
  const heap = new MaxHeap((a, b) => a - b);
  for (const v of values) heap.insert(v);
  heap.topK(10);
  const t3Custom = performance.now() - t3Start;

  const t3bStart = performance.now();
  [...values].sort((a, b) => b - a).slice(0, 10);
  const t3Builtin = performance.now() - t3bStart;

  const t4Start = performance.now();
  mergeSort(values, (a, b) => a - b);
  const t4Custom = performance.now() - t4Start;

  const t4bStart = performance.now();
  [...values].sort((a, b) => a - b);
  const t4Builtin = performance.now() - t4bStart;

  return [
    {
      name: 'CustomHashTable vs JS Map',
      itemCount,
      customMs: Number(t1Custom.toFixed(3)),
      builtinMs: Number(t1Builtin.toFixed(3)),
      complexity: 'O(1) avg insert/lookup',
      notes: `Collisions: ${ht.collisionCount}, Load factor: ${ht.loadFactor.toFixed(2)}`,
    },
    {
      name: 'CircularQueue vs Array.shift()',
      itemCount,
      customMs: Number(t2Custom.toFixed(3)),
      builtinMs: Number(t2Builtin.toFixed(3)),
      complexity: 'O(1) bounded ring write vs O(k) shift',
      notes: `Capacity ${cap}, overwritten: ${cq.totalOverwritten}`,
    },
    {
      name: 'MaxHeap Top-10 vs Full Sort',
      itemCount,
      customMs: Number(t3Custom.toFixed(3)),
      builtinMs: Number(t3Builtin.toFixed(3)),
      complexity: 'O(n + k log n) vs O(n log n)',
      notes: 'Used for priority alert queue & top talkers',
    },
    {
      name: 'MergeSort vs Native V8 Timsort',
      itemCount,
      customMs: Number(t4Custom.toFixed(3)),
      builtinMs: Number(t4Builtin.toFixed(3)),
      complexity: 'O(n log n) worst-case guaranteed',
      notes: 'Deterministic stable sort for evidence & telemetry tables',
    },
  ];
}
