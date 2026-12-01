import { createApp } from '../src/server/app.js';
import type { IronbarkStore } from '../src/db/database.js';

export function authenticatedApp(store: IronbarkStore, opts: Parameters<typeof createApp>[1]) {
  const app = createApp(store, { ...opts, access: { adminToken: 'test-admin' } });
  return {
    request(path: string, init?: RequestInit) {
      const headers = new Headers(init?.headers);
      headers.set('Authorization', 'Bearer test-admin');
      return app.request(path, { ...init, headers });
    },
  };
}
