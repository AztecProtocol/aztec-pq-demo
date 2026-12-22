import { Buffer } from 'buffer';
import { SerialQueue } from '@aztec-labs/foundation/queue';
import type {
  AztecAsyncArray,
  AztecAsyncCounter,
  AztecAsyncKVStore,
  AztecAsyncMap,
  AztecAsyncMultiMap,
  AztecAsyncSet,
  AztecAsyncSingleton,
  Key,
  Range,
  StoreSize,
} from '@aztec-labs/kv-store/interfaces';

type Value = NonNullable<any>;

type NormalizedPart = string | number;
type NormalizedKey = NormalizedPart[];

function normalizeKey(key: Key): NormalizedKey {
  if (Array.isArray(key)) {
    return key;
  }
  if (key instanceof Uint8Array) {
    return [Buffer.from(key).toString('hex')];
  }
  return [key];
}

function denormalizeKey<K extends Key>(key: NormalizedKey): K {
  return (key.length > 1 ? key.slice() : key[0]) as K;
}

function encodeKey(key: Key): string {
  const norm = normalizeKey(key);
  return JSON.stringify(norm.map((p) => (typeof p === 'number' ? ['n', p] : ['s', p])));
}

function compareNormalizedKeys(a: NormalizedKey, b: NormalizedKey): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const x = a[i];
    const y = b[i];
    if (x === y) continue;
    const xNum = typeof x === 'number';
    const yNum = typeof y === 'number';
    if (xNum && !yNum) return -1;
    if (!xNum && yNum) return 1;
    if (xNum && yNum) {
      return x < y ? -1 : 1;
    }
    return (x as string) < (y as string) ? -1 : 1;
  }
  if (a.length === b.length) return 0;
  return a.length < b.length ? -1 : 1;
}

function cloneVal<T>(val: T): T {
  if (val instanceof Uint8Array) {
    return Buffer.from(val) as unknown as T;
  }
  return val;
}

function valueFingerprint(val: unknown): string {
  if (val === null) return 'null';
  if (val instanceof Uint8Array) {
    return 'buf:' + Buffer.from(val).toString('hex');
  }
  if (Array.isArray(val)) {
    return 'arr:[' + val.map(valueFingerprint).join(',') + ']';
  }
  if (typeof val === 'object') {
    const rec = val as Record<string, unknown>;
    const keys = Object.keys(rec).sort();
    return (
      'obj:{' +
      keys.map((k) => JSON.stringify(k) + ':' + valueFingerprint(rec[k])).join(',') +
      '}'
    );
  }
  return `${typeof val}:${String(val)}`;
}

function filterAndSortEntries<E extends { key: NormalizedKey }>(
  entries: Iterable<E>,
  range: Range<any> = {},
): E[] {
  const reverse = Boolean(range.reverse);
  const startNorm = range.start !== undefined ? normalizeKey(range.start) : undefined;
  const endNorm = range.end !== undefined ? normalizeKey(range.end) : undefined;

  const filtered: E[] = [];
  for (const entry of entries) {
    if (!reverse) {
      if (startNorm !== undefined && compareNormalizedKeys(entry.key, startNorm) < 0) continue;
      if (endNorm !== undefined && compareNormalizedKeys(entry.key, endNorm) >= 0) continue;
    } else {
      if (startNorm !== undefined && compareNormalizedKeys(entry.key, startNorm) <= 0) continue;
      if (endNorm !== undefined && compareNormalizedKeys(entry.key, endNorm) > 0) continue;
    }
    filtered.push(entry);
  }

  filtered.sort((a, b) =>
    reverse ? compareNormalizedKeys(b.key, a.key) : compareNormalizedKeys(a.key, b.key),
  );
  return filtered;
}

class MemoryAztecMap<K extends Key, V extends Value> implements AztecAsyncMap<K, V> {
  readonly #entries = new Map<string, { key: NormalizedKey; value: V }>();

  async getAsync(key: K): Promise<V | undefined> {
    const hit = this.#entries.get(encodeKey(key));
    return hit ? cloneVal(hit.value) : undefined;
  }

  async getManyAsync(keys: K[]): Promise<(V | undefined)[]> {
    return keys.map((k) => {
      const hit = this.#entries.get(encodeKey(k));
      return hit ? cloneVal(hit.value) : undefined;
    });
  }

  async hasAsync(key: K): Promise<boolean> {
    return this.#entries.has(encodeKey(key));
  }

  async sizeAsync(): Promise<number> {
    return this.#entries.size;
  }

  async set(key: K, val: V): Promise<void> {
    this.#entries.set(encodeKey(key), {
      key: normalizeKey(key).slice(),
      value: cloneVal(val),
    });
  }

  async setMany(entries: { key: K; value: V }[]): Promise<void> {
    for (const { key, value } of entries) {
      await this.set(key, value);
    }
  }

  swap(_key: K, _fn: (val?: V) => V): Promise<void> {
    throw new Error('Not implemented');
  }

  async setIfNotExists(key: K, val: V): Promise<boolean> {
    const encoded = encodeKey(key);
    if (this.#entries.has(encoded)) {
      return false;
    }
    this.#entries.set(encoded, {
      key: normalizeKey(key).slice(),
      value: cloneVal(val),
    });
    return true;
  }

  async delete(key: K): Promise<void> {
    this.#entries.delete(encodeKey(key));
  }

  async *entriesAsync(range: Range<K> = {}): AsyncIterableIterator<[K, V]> {
    const sorted = filterAndSortEntries(this.#entries.values(), range);
    let count = 0;
    for (const entry of sorted) {
      if (range.limit !== undefined && count >= range.limit) {
        return;
      }
      yield [denormalizeKey<K>(entry.key), cloneVal(entry.value)];
      count++;
    }
  }

  async *valuesAsync(range: Range<K> = {}): AsyncIterableIterator<V> {
    for await (const [, value] of this.entriesAsync(range)) {
      yield value;
    }
  }

  async *keysAsync(range: Range<K> = {}): AsyncIterableIterator<K> {
    for await (const [key] of this.entriesAsync(range)) {
      yield key;
    }
  }

  clear(): void {
    this.#entries.clear();
  }

  itemCount(): number {
    return this.#entries.size;
  }
}

class MemoryAztecMultiMap<K extends Key, V extends Value> implements AztecAsyncMultiMap<K, V> {
  readonly #buckets = new Map<
    string,
    { key: NormalizedKey; items: Array<{ fp: string; value: V }> }
  >();

  async set(key: K, val: V): Promise<void> {
    const encoded = encodeKey(key);
    const fp = valueFingerprint(val);
    let bucket = this.#buckets.get(encoded);
    if (!bucket) {
      bucket = { key: normalizeKey(key).slice(), items: [] };
      this.#buckets.set(encoded, bucket);
    }
    if (bucket.items.some((item) => item.fp === fp)) {
      return;
    }
    bucket.items.push({ fp, value: cloneVal(val) });
  }

  async setMany(entries: { key: K; value: V }[]): Promise<void> {
    for (const { key, value } of entries) {
      await this.set(key, value);
    }
  }

  swap(_key: K, _fn: (val?: V) => V): Promise<void> {
    throw new Error('Not implemented');
  }

  async setIfNotExists(key: K, val: V): Promise<boolean> {
    const encoded = encodeKey(key);
    if (this.#buckets.has(encoded)) {
      return false;
    }
    await this.set(key, val);
    return true;
  }

  async getAsync(key: K): Promise<V | undefined> {
    const bucket = this.#buckets.get(encodeKey(key));
    if (!bucket || bucket.items.length === 0) return undefined;
    return cloneVal(bucket.items[0].value);
  }

  async getManyAsync(keys: K[]): Promise<(V | undefined)[]> {
    return keys.map((k) => {
      const bucket = this.#buckets.get(encodeKey(k));
      if (!bucket || bucket.items.length === 0) return undefined;
      return cloneVal(bucket.items[0].value);
    });
  }

  async hasAsync(key: K): Promise<boolean> {
    const bucket = this.#buckets.get(encodeKey(key));
    return Boolean(bucket && bucket.items.length > 0);
  }

  async sizeAsync(): Promise<number> {
    let total = 0;
    for (const bucket of this.#buckets.values()) {
      total += bucket.items.length;
    }
    return total;
  }

  async *getValuesAsync(key: K): AsyncIterableIterator<V> {
    const bucket = this.#buckets.get(encodeKey(key));
    if (!bucket) return;
    for (const item of bucket.items) {
      yield cloneVal(item.value);
    }
  }

  async getValueCountAsync(key: K): Promise<number> {
    const bucket = this.#buckets.get(encodeKey(key));
    return bucket ? bucket.items.length : 0;
  }

  async deleteValue(key: K, val: V): Promise<void> {
    const encoded = encodeKey(key);
    const bucket = this.#buckets.get(encoded);
    if (!bucket) return;
    const fp = valueFingerprint(val);
    const idx = bucket.items.findIndex((item) => item.fp === fp);
    if (idx !== -1) {
      bucket.items.splice(idx, 1);
    }
    if (bucket.items.length === 0) {
      this.#buckets.delete(encoded);
    }
  }

  async delete(key: K): Promise<void> {
    this.#buckets.delete(encodeKey(key));
  }

  async *entriesAsync(range: Range<K> = {}): AsyncIterableIterator<[K, V]> {
    const sorted = filterAndSortEntries(this.#buckets.values(), range);
    let count = 0;
    for (const bucket of sorted) {
      for (const item of bucket.items) {
        if (range.limit !== undefined && count >= range.limit) {
          return;
        }
        yield [denormalizeKey<K>(bucket.key), cloneVal(item.value)];
        count++;
      }
    }
  }

  async *valuesAsync(range: Range<K> = {}): AsyncIterableIterator<V> {
    for await (const [, value] of this.entriesAsync(range)) {
      yield value;
    }
  }

  async *keysAsync(range: Range<K> = {}): AsyncIterableIterator<K> {
    for await (const [key] of this.entriesAsync(range)) {
      yield key;
    }
  }

  clear(): void {
    this.#buckets.clear();
  }

  itemCount(): number {
    let total = 0;
    for (const bucket of this.#buckets.values()) {
      total += bucket.items.length;
    }
    return total;
  }
}

class MemoryAztecSet<K extends Key> implements AztecAsyncSet<K> {
  readonly #map = new MemoryAztecMap<K, true>();

  hasAsync(key: K): Promise<boolean> {
    return this.#map.hasAsync(key);
  }

  add(key: K): Promise<void> {
    return this.#map.set(key, true);
  }

  delete(key: K): Promise<void> {
    return this.#map.delete(key);
  }

  entriesAsync(range: Range<K> = {}): AsyncIterableIterator<K> {
    return this.#map.keysAsync(range);
  }

  clear(): void {
    this.#map.clear();
  }

  itemCount(): number {
    return this.#map.itemCount();
  }
}

class MemoryAztecArray<T extends Value> implements AztecAsyncArray<T> {
  readonly #items: T[] = [];

  async lengthAsync(): Promise<number> {
    return this.#items.length;
  }

  async push(...vals: T[]): Promise<number> {
    for (const v of vals) {
      this.#items.push(cloneVal(v));
    }
    return this.#items.length;
  }

  async pop(): Promise<T | undefined> {
    const val = this.#items.pop();
    return val !== undefined ? cloneVal(val) : undefined;
  }

  async atAsync(index: number): Promise<T | undefined> {
    const resolved = index < 0 ? this.#items.length + index : index;
    if (resolved < 0 || resolved >= this.#items.length) return undefined;
    return cloneVal(this.#items[resolved]);
  }

  async setAt(index: number, val: T): Promise<boolean> {
    const resolved = index < 0 ? this.#items.length + index : index;
    if (resolved < 0 || resolved >= this.#items.length) return false;
    this.#items[resolved] = cloneVal(val);
    return true;
  }

  async *entriesAsync(): AsyncIterableIterator<[number, T]> {
    for (let i = 0; i < this.#items.length; i++) {
      yield [i, cloneVal(this.#items[i])];
    }
  }

  async *valuesAsync(): AsyncIterableIterator<T> {
    for (let i = 0; i < this.#items.length; i++) {
      yield cloneVal(this.#items[i]);
    }
  }

  [Symbol.asyncIterator](): AsyncIterableIterator<T> {
    return this.valuesAsync();
  }

  clear(): void {
    this.#items.length = 0;
  }

  itemCount(): number {
    return this.#items.length;
  }
}

class MemoryAztecSingleton<T extends Value> implements AztecAsyncSingleton<T> {
  #hasValue = false;
  #value: T | undefined = undefined;

  async getAsync(): Promise<T | undefined> {
    return this.#hasValue ? cloneVal(this.#value as T) : undefined;
  }

  async set(val: T): Promise<boolean> {
    this.#value = cloneVal(val);
    this.#hasValue = true;
    return true;
  }

  async delete(): Promise<boolean> {
    this.#value = undefined;
    this.#hasValue = false;
    return true;
  }

  clear(): void {
    this.#value = undefined;
    this.#hasValue = false;
  }

  itemCount(): number {
    return this.#hasValue ? 1 : 0;
  }
}

/**
 * Pure in-memory `AztecAsyncKVStore` for the offline browser demo.
 *
 * Avoids `AztecIndexedDBStore` entirely: in Firefox, concurrent Barretenberg WASM init/CRS
 * decompression on the same worker stalls the event loop long enough to auto-commit active
 * IndexedDB `readwrite` transactions, throwing `TransactionInactiveError` and hanging warmup.
 */
export class MemoryAztecKVStore implements AztecAsyncKVStore {
  readonly #maps = new Map<string, MemoryAztecMap<any, any>>();
  readonly #sets = new Map<string, MemoryAztecSet<any>>();
  readonly #multiMaps = new Map<string, MemoryAztecMultiMap<any, any>>();
  readonly #arrays = new Map<string, MemoryAztecArray<any>>();
  readonly #singletons = new Map<string, MemoryAztecSingleton<any>>();
  readonly #txQueue = new SerialQueue();

  constructor() {
    this.#txQueue.start();
  }

  openMap<K extends Key, V extends Value>(name: string): AztecAsyncMap<K, V> {
    let map = this.#maps.get(name);
    if (!map) {
      map = new MemoryAztecMap<K, V>();
      this.#maps.set(name, map);
    }
    return map;
  }

  openSet<K extends Key>(name: string): AztecAsyncSet<K> {
    let set = this.#sets.get(name);
    if (!set) {
      set = new MemoryAztecSet<K>();
      this.#sets.set(name, set);
    }
    return set;
  }

  openMultiMap<K extends Key, V extends Value>(name: string): AztecAsyncMultiMap<K, V> {
    let multiMap = this.#multiMaps.get(name);
    if (!multiMap) {
      multiMap = new MemoryAztecMultiMap<K, V>();
      this.#multiMaps.set(name, multiMap);
    }
    return multiMap;
  }

  openArray<T extends Value>(name: string): AztecAsyncArray<T> {
    let array = this.#arrays.get(name);
    if (!array) {
      array = new MemoryAztecArray<T>();
      this.#arrays.set(name, array);
    }
    return array;
  }

  openSingleton<T extends Value>(name: string): AztecAsyncSingleton<T> {
    let singleton = this.#singletons.get(name);
    if (!singleton) {
      singleton = new MemoryAztecSingleton<T>();
      this.#singletons.set(name, singleton);
    }
    return singleton;
  }

  openCounter<K extends Key>(_name: string): AztecAsyncCounter<K> {
    throw new Error('Method not implemented.');
  }

  transactionAsync<T extends Exclude<any, Promise<any>>>(callback: () => Promise<T>): Promise<T> {
    return this.#txQueue.put(() => callback());
  }

  async clear(): Promise<void> {
    for (const m of this.#maps.values()) m.clear();
    for (const s of this.#sets.values()) s.clear();
    for (const mm of this.#multiMaps.values()) mm.clear();
    for (const a of this.#arrays.values()) a.clear();
    for (const sg of this.#singletons.values()) sg.clear();
  }

  async delete(): Promise<void> {
    await this.clear();
    await this.#txQueue.end();
  }

  async estimateSize(): Promise<StoreSize> {
    let numItems = 0;
    for (const m of this.#maps.values()) numItems += m.itemCount();
    for (const s of this.#sets.values()) numItems += s.itemCount();
    for (const mm of this.#multiMaps.values()) numItems += mm.itemCount();
    for (const a of this.#arrays.values()) numItems += a.itemCount();
    for (const sg of this.#singletons.values()) numItems += sg.itemCount();
    return {
      mappingSize: 0,
      physicalFileSize: 0,
      actualSize: 0,
      numItems,
    };
  }

  async close(): Promise<void> {
    await this.#txQueue.end();
  }

  backupTo(_dstPath: string, _compact?: boolean): Promise<void> {
    throw new Error('Method not implemented.');
  }
}
