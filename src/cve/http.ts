import { createHash } from 'node:crypto';
import type { IronbarkStore } from '../db/database.js';
import { APP_VERSION } from '../types.js';

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

interface CachedFetchOptions {
  store?: IronbarkStore;
  fetchFn?: FetchLike;
  method?: 'GET' | 'POST';
  headers?: Record<string, string>;
  body?: string;
  ttlMs?: number;
  timeoutMs?: number;
  retryDelayMs?: number;
}

interface FetchJsonResult<T> {
  ok: boolean;
  status: number;
  data: T | null;
  fromCache: boolean;
  error?: string;
}

const RETRYABLE_STATUSES = new Set([429, 502, 503, 504]);
const inFlightByFetch = new WeakMap<FetchLike, Map<string, Promise<FetchJsonResult<unknown>>>>();

function getInFlightMap(fn: FetchLike): Map<string, Promise<FetchJsonResult<unknown>>> {
  let map = inFlightByFetch.get(fn);
  if (!map) {
    map = new Map();
    inFlightByFetch.set(fn, map);
  }
  return map;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function parseRetryAfterMs(headerVal: string | null, fallbackMs: number): number {
  if (!headerVal) return fallbackMs;
  const seconds = Number.parseFloat(headerVal);
  if (Number.isFinite(seconds) && seconds >= 0) return Math.min(seconds * 1000, 2000);
  const dateMs = Date.parse(headerVal);
  if (!Number.isNaN(dateMs)) return Math.min(Math.max(dateMs - Date.now(), 0), 2000);
  return fallbackMs;
}

function hashBody(s: string): string {
  return createHash('sha256').update(s).digest('hex').slice(0, 16);
}

export async function fetchJsonWithCache<T = unknown>(
  url: string,
  opts: CachedFetchOptions = {},
): Promise<FetchJsonResult<T>> {
  const method = opts.method ?? 'GET';
  const ttlMs = opts.ttlMs ?? 60 * 60 * 1000;
  const cacheKey = `${method}:${url}${opts.body ? `:${hashBody(opts.body)}` : ''}`;

  let staleEntry: { body: string; statusCode: number; etag: string | null } | null = null;
  if (opts.store && ttlMs > 0) {
    const entry = opts.store.getHttpCacheEntry(cacheKey, ttlMs);
    if (entry && entry.statusCode >= 200 && entry.statusCode < 300) {
      if (!entry.expired) {
        try {
          return { ok: true, status: entry.statusCode, data: JSON.parse(entry.body) as T, fromCache: true };
        } catch {
          // Ignore corrupt cache entry and fetch fresh
        }
      } else if (method === 'GET' && entry.etag) {
        staleEntry = entry;
      }
    }
  }

  const doFetch = opts.fetchFn ?? fetch;
  const inFlightMap = getInFlightMap(doFetch);
  const existingPromise = inFlightMap.get(cacheKey);
  if (existingPromise) return existingPromise as Promise<FetchJsonResult<T>>;

  const exec = (async (): Promise<FetchJsonResult<T>> => {
    const maxRetries = 2;
    const baseDelayMs = Math.max(0, opts.retryDelayMs ?? 150);
    const reqHeaders: Record<string, string> = {
      'User-Agent': `ironbark/${APP_VERSION} (https://github.com/jusso-dev/ironbark)`,
      Accept: 'application/json',
      ...opts.headers,
    };
    if (staleEntry?.etag && !reqHeaders['If-None-Match']) {
      reqHeaders['If-None-Match'] = staleEntry.etag;
    }

    let lastError: FetchJsonResult<T> = { ok: false, status: 0, data: null, fromCache: false, error: 'Request failed' };

    for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
      try {
        const res = await doFetch(url, {
          method,
          headers: reqHeaders,
          body: opts.body,
          signal: AbortSignal.timeout(opts.timeoutMs ?? 8500),
        });

        if (res.status === 304 && staleEntry) {
          try {
            const parsed = JSON.parse(staleEntry.body) as T;
            if (opts.store && ttlMs > 0) {
              opts.store.touchHttpCache(cacheKey, res.headers.get('etag') ?? staleEntry.etag);
            }
            return { ok: true, status: 200, data: parsed, fromCache: true };
          } catch {
            delete reqHeaders['If-None-Match'];
            staleEntry = null;
            continue;
          }
        }

        if (RETRYABLE_STATUSES.has(res.status) && attempt < maxRetries) {
          await res.body?.cancel().catch(() => {});
          const delay = parseRetryAfterMs(res.headers.get('retry-after'), baseDelayMs * (attempt + 1));
          if (delay > 0) await sleep(delay);
          continue;
        }

        const text = await res.text();
        if (!res.ok) {
          return { ok: false, status: res.status, data: null, fromCache: false, error: `HTTP ${res.status}` };
        }

        let parsed: T | null;
        try {
          parsed = text ? (JSON.parse(text) as T) : null;
        } catch (parseErr) {
          return {
            ok: false,
            status: res.status,
            data: null,
            fromCache: false,
            error: parseErr instanceof Error ? parseErr.message : 'Invalid JSON response',
          };
        }
        if (opts.store && ttlMs > 0 && text.length < 4_000_000) {
          opts.store.setHttpCache(cacheKey, text, res.status, res.headers.get('etag'));
        }
        return { ok: true, status: res.status, data: parsed, fromCache: false };
      } catch (err) {
        lastError = {
          ok: false,
          status: 0,
          data: null,
          fromCache: false,
          error: err instanceof Error ? err.message : String(err),
        };
        if (attempt < maxRetries) {
          const delay = baseDelayMs * (attempt + 1);
          if (delay > 0) await sleep(delay);
        }
      }
    }

    return lastError;
  })();

  inFlightMap.set(cacheKey, exec as Promise<FetchJsonResult<unknown>>);
  try {
    return await exec;
  } finally {
    inFlightMap.delete(cacheKey);
  }
}
