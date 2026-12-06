import { z } from 'zod';

export * from './shared/types.js';

const SbomBaseBodySchema = z.object({
  filename: z.string().max(512).optional(),
  live: z.boolean().optional().default(false),
  repository: z.string().max(256).optional(),
  platform: z.enum(['github', 'azure-devops', 'upload']).optional().default('upload'),
});

export const StackEvaluateBodySchema = SbomBaseBodySchema.extend({
  packages: z.array(z.string()).max(1000).optional(),
  content: z.string().max(15_000_000).optional(),
  ingest: z.boolean().optional().default(false),
});

export const SbomIngestBodySchema = SbomBaseBodySchema.extend({
  content: z.string().min(1).max(15_000_000),
  filename: z.string().max(512).optional().default(''),
});

export const ConnectorSyncBodySchema = z.object({
  target: z.string().max(256).optional(),
  org: z.string().max(256).optional(),
});

export const SentinelPushBodySchema = z.object({
  target: z.enum(['logs', 'watchlist', 'ti', 'all']).optional().default('all'),
  watchlistAlias: z.string().regex(/^[A-Za-z0-9_-]{1,64}$/).optional(),
  streamName: z.string().regex(/^[A-Za-z0-9_.-]{1,128}$/).optional(),
});
