import { mkdirSync } from 'node:fs';
import { createClient } from '@libsql/client';
import { config } from '../config.js';

let client;
let ephemeral = false;

export function getDb() {
  if (client) return client;
  let url = config.db.url;
  if (url.startsWith('file:')) {
    if (config.isVercel) {
      if (process.env.ALLOW_EPHEMERAL_DB === 'false') {
        throw new Error('TURSO_DATABASE_URL (or LIBSQL_URL) must be configured on Vercel for durable no-loss storage');
      }
      url = 'file:/tmp/sentinelops.db';
      ephemeral = true;
      console.warn('[sentinelops] WARNING: no TURSO_DATABASE_URL set; using ephemeral /tmp storage. Add Turso env vars for durable production storage.');
    } else {
      mkdirSync('data', { recursive: true });
    }
  }
  client = createClient({ url, authToken: config.db.authToken });
  return client;
}

export function storageKind() {
  if (ephemeral) return 'ephemeral-vercel-sqlite';
  return config.db.url.startsWith('file:') ? 'sqlite-file' : 'libsql-remote';
}
