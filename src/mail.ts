import {decryptSecret} from './providers/config';

export interface MailEnv {
  DB: D1Database;
  ISSUER: string;
  RESEND_API_KEY?: string;
  RESEND_FROM?: string;
  CONFIG_ENCRYPTION_KEY?: string;
}

export type MailMessage = { to: string; subject: string } & (
  { text: string; html?: string } | { text?: string; html: string }
);

export async function sendMail(env: MailEnv, { to, subject, text, html }: MailMessage, fetcher: typeof fetch = fetch): Promise<void> {
  let stage='configuration';
  try {
    const issuer = new URL(env.ISSUER);
    const local = issuer.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(issuer.hostname);
    if (issuer.origin !== env.ISSUER || (issuer.protocol !== 'https:' && !local)) throw new Error('mail_failed');

    const row = await env.DB.prepare('SELECT from_address,api_key_encrypted FROM mail_settings WHERE id=1').first<{from_address:string;api_key_encrypted:string}>();
    const configuredKey = row ? await decryptSecret(env, row.api_key_encrypted, 'resend') : env.RESEND_API_KEY;
    const key = configuredKey?.trim();
    const from = (row?.from_address || env.RESEND_FROM)?.trim();
    if (!key || !from || /[\r\n]/.test(from) || !subject.trim() || /[\r\n]/.test(subject) ||
        !/^[^\s@,;<>]+@[^\s@,;<>]+\.[^\s@,;<>]+$/.test(to) || (!text && !html)) throw new Error('mail_failed');

    stage='request';
    const response = await fetcher('https://api.resend.com/emails', {
      method: 'POST', redirect: 'manual', signal: AbortSignal.timeout(10000),
      headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ from, to: [to], subject, text, html }),
    });
    if (!response.ok) {
      stage='http';
      const detail = await response.json().catch(() => null) as {name?:unknown}|null;
      const kind = typeof detail?.name === 'string' ? detail.name.slice(0,80) : 'unknown';
      console.error('Mail delivery failed',JSON.stringify({stage,status:response.status,kind}));
      throw new Error('mail_failed');
    }
  } catch (error) {
    if (stage !== 'http') console.error('Mail delivery failed',JSON.stringify({stage,error:error instanceof Error ? error.name : 'unknown'}));
    throw new Error('mail_failed');
  }
}
