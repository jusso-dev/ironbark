import { createHash, timingSafeEqual } from 'node:crypto';
import type { MiddlewareHandler } from 'hono';

export type AccessRole = 'read' | 'admin';
export type HttpEnv = { Variables: { role: AccessRole } };
export interface HttpAccess {
  adminToken: string;
  readToken?: string;
  publicOrigin?: string;
}

function digest(value: string): Buffer {
  return createHash('sha256').update(value).digest();
}

export function requireAccess(config: HttpAccess): MiddlewareHandler<HttpEnv> {
  if (!config.adminToken.trim() || config.adminToken === config.readToken) {
    throw new Error('Set IRONBARK_ADMIN_TOKEN and use a distinct optional IRONBARK_READ_TOKEN.');
  }
  const admin = digest(config.adminToken);
  const reader = config.readToken ? digest(config.readToken) : null;
  const publicOrigin = config.publicOrigin && new URL(config.publicOrigin).origin;
  return async (c, next) => {
    const origin = c.req.header('Origin');
    if ((origin && origin !== (publicOrigin || new URL(c.req.url).origin)) ||
        c.req.header('Sec-Fetch-Site') === 'cross-site') {
      return c.json({ error: 'forbidden_origin' }, 403);
    }
    const header = c.req.header('Authorization') ?? '';
    let credential = '';
    if (/^Bearer /i.test(header)) credential = header.slice(7);
    if (/^Basic /i.test(header)) {
      const pair = Buffer.from(header.slice(6), 'base64').toString();
      if (pair.startsWith('ironbark:')) credential = pair.slice(9);
    }
    const candidate = digest(credential);
    const role = timingSafeEqual(candidate, admin) ? 'admin' :
      reader && timingSafeEqual(candidate, reader) ? 'read' : null;
    if (!role) {
      c.header('WWW-Authenticate', 'Basic realm="Ironbark", charset="UTF-8"');
      return c.json({ error: 'authentication_required' }, 401);
    }
    const readMethod = c.req.method === 'GET' || c.req.method === 'HEAD' ||
      (c.req.method === 'POST' && (c.req.path === '/mcp' || c.req.path === '/v1/stack'));
    if (role === 'read' && (!readMethod || c.req.query('live') === 'true')) {
      return c.json({ error: 'admin_required' }, 403);
    }
    c.set('role', role);
    await next();
    if (!c.res.headers.has('Cache-Control')) c.header('Cache-Control', 'private, no-store');
  };
}
