import { afterEach, expect, it, vi } from 'vitest';
import { createInterface } from 'node:readline/promises';
import { writeFileSync } from 'node:fs';
import { pbkdf2Sync, randomBytes } from 'node:crypto';
import { isStrongPassword, PASSWORD_RULE } from '../src/password-policy.mjs';

vi.mock('node:crypto', async importOriginal => {
  const crypto = await importOriginal();
  return { ...crypto, randomBytes: vi.fn(crypto.randomBytes) };
});

vi.mock('node:readline/promises', () => ({ createInterface: vi.fn() }));
vi.mock('node:fs', () => ({ writeFileSync: vi.fn(), existsSync: () => false }));

afterEach(() => { vi.resetModules(); vi.clearAllMocks(); vi.restoreAllMocks(); });

it.each(['', 'owner', 'admin', 'user', 'guest', 'root'])('local setup role input %j', async input => {
  const answers = ['test@example.test', 'Test', 'tester', input, 'Test1!ab', 'client', 'https://example.test/callback'];
  createInterface.mockReturnValue({ question: async () => answers.shift(), close() {} });
  vi.spyOn(console, 'log').mockImplementation(() => {});
  if (input === 'root') {
    await expect(import('../scripts/setup.mjs')).rejects.toThrow(/角色无效/);
    expect(writeFileSync).not.toHaveBeenCalled();
  } else {
    await import('../scripts/setup.mjs');
    const seed = writeFileSync.mock.calls.find(([file]) => file === 'bootstrap.sql')[1];
    expect(seed).toContain(`'tester','Test','${input || 'owner'}');`);
  }
});

it.each(['Test1!a', 'no-uppercase-123', 'NO-LOWERCASE-123', 'No-Digits-At-All', 'NoSymbolsHere123', 'Aa1!' + 'a'.repeat(253)])('rejects invalid setup passwords before writing files: %#', async password => {
  const answers = ['test@example.test', 'Test', 'tester', 'owner', password];
  createInterface.mockReturnValue({ question: async () => answers.shift(), close() {} });
  vi.spyOn(console, 'log').mockImplementation(() => {});
  await expect(import('../scripts/setup.mjs')).rejects.toThrow(PASSWORD_RULE);
  expect(writeFileSync).not.toHaveBeenCalled();
});

it('local demo retries a weak candidate and prints the password seeded for its owner', async () => {
  randomBytes.mockReturnValueOnce(Buffer.alloc(18)); // Encodes to uppercase A characters only.
  const log = vi.spyOn(console, 'log').mockImplementation(() => {});
  await import('../scripts/demo.mjs');
  const seed = writeFileSync.mock.calls.find(([file]) => file === 'bootstrap.sql')[1];
  expect(seed).toMatch(/'demo-admin'[^;]+,'owner'\);/);
  expect(seed.match(/INSERT INTO users/g)).toHaveLength(1);
  const password = log.mock.calls.find(([message]) => message.startsWith('Demo password: '))[0].slice('Demo password: '.length);
  expect(isStrongPassword(password)).toBe(true);
  const [, salt, digest] = seed.match(/pbkdf2\$100000\$([\w-]+)\$([\w-]+)/);
  expect(pbkdf2Sync(password, salt, 100000, 32, 'sha256').toString('base64url')).toBe(digest);
});
