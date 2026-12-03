import { readFileSync, writeFileSync } from 'node:fs';

const { WORKER_NAME, D1_DATABASE_NAME, D1_DATABASE_ID, ISSUER, KEY_ID, RESEND_FROM } = process.env;
if (!/^[a-z0-9][a-z0-9-]*$/.test(WORKER_NAME ?? '') || !D1_DATABASE_NAME?.trim()) throw new Error('Set WORKER_NAME and D1_DATABASE_NAME');
if (!/^[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}$/i.test(D1_DATABASE_ID ?? '') || /^0{8}-0{4}-0{4}-0{4}-0{12}$/.test(D1_DATABASE_ID)) throw new Error('Set the production D1_DATABASE_ID');
const origin = new URL(ISSUER);
if (origin.protocol !== 'https:' || origin.origin !== ISSUER) throw new Error('ISSUER must be a canonical HTTPS origin');
const config = JSON.parse(readFileSync('wrangler.example.jsonc', 'utf8'));
config.name = WORKER_NAME;
Object.assign(config.d1_databases[0], { database_name: D1_DATABASE_NAME, database_id: D1_DATABASE_ID });
config.vars.ISSUER = ISSUER;
if (KEY_ID) config.vars.KEY_ID = KEY_ID;
if (RESEND_FROM) config.vars.RESEND_FROM = RESEND_FROM;
writeFileSync('wrangler.jsonc', JSON.stringify(config, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
