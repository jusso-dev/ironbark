import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, vi } from 'vitest';
import { IronbarkStore } from '../src/db/database.js';
import { seedEnterpriseDemo } from '../src/db/seed.js';
import { createApp } from '../src/server/app.js';

export function jsonRes(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
}

export function authenticatedApp(store: IronbarkStore, opts?: Parameters<typeof createApp>[1]) {
  const app = createApp(store, { ...opts, access: { adminToken: 'test-admin' } });
  return {
    request(path: string, init?: RequestInit) {
      const headers = new Headers(init?.headers);
      headers.set('Authorization', 'Bearer test-admin');
      return app.request(path, { ...init, headers });
    },
  };
}

export function useTestResources() {
  const stores: IronbarkStore[] = [];
  const tempDirs: string[] = [];

  afterEach(() => {
    for (const s of stores.splice(0)) s.close();
    for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
    vi.unstubAllEnvs();
  });

  return {
    openStore(dbPath = ':memory:', seed = false): IronbarkStore {
      const s = new IronbarkStore(dbPath);
      if (seed) seedEnterpriseDemo(s);
      stores.push(s);
      return s;
    },
    tempDir(prefix = 'ironbark-test-'): string {
      const dir = mkdtempSync(join(tmpdir(), prefix));
      tempDirs.push(dir);
      return dir;
    },
  };
}
