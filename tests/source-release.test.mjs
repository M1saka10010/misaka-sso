import { afterEach, expect, test } from 'vitest';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createSourceRelease } from '../scripts/source-release.mjs';

let temp;
afterEach(() => { if (temp) rmSync(temp, { recursive: true, force: true }); });
function fixture(failScan = '') {
  temp = mkdtempSync(join(tmpdir(), 'misaka-release-test-'));
  const repo = join(temp, 'repo'), output = join(temp, 'source.tar.gz'), scanner = join(temp, 'scanner');
  mkdirSync(repo);
  const git = (...args) => execFileSync('git', ['-c', 'user.name=Fixture', '-c', 'user.email=test@example.test', '-c', 'commit.gpgsign=false', ...args], { cwd: repo, encoding: 'utf8' }).trim();
  git('init', '-q');
  for (const name of ['LICENSE', 'README.md', 'SECURITY.md', 'AGENTS.md', '.gitignore', 'package.json', 'package-lock.json', 'tsconfig.json', '.wrangler.env.example', 'wrangler.example.jsonc']) writeFileSync(join(repo, name), 'fixture');
  mkdirSync(join(repo, 'src'));
  writeFileSync(join(repo, 'src/index.ts'), 'export {};');
  writeFileSync(join(repo, 'src/local.private.jwk'), 'not for release');
  writeFileSync(join(repo, 'bootstrap.sql'), 'not for release');
  git('add', '.'); git('commit', '-qm', 'fixture');
  const commit = git('rev-parse', 'HEAD');
  writeFileSync(scanner, `#!/bin/sh\nprintf '%s\\n' "$1" >> "$0.log"\n[ "$1" != "${failScan}" ]\n`, { mode: 0o700 });
  const release = (overrides = {}) => createSourceRelease({ repo, commit, output, gitleaks: scanner, ...overrides });
  return { repo, commit, git, scanner, output, release };
}

test('exports selected commit blobs and scans both history and the final contents before publishing', () => {
  const f = fixture();
  writeFileSync(join(f.repo, 'src/index.ts'), 'later revision');
  f.git('add', '.'); f.git('commit', '-qm', 'later commit');
  f.release();
  const entries = execFileSync('tar', ['-tzf', f.output], { encoding: 'utf8' }).split('\n');
  expect(entries).toContain('package-lock.json');
  expect(entries).toContain('.wrangler.env.example');
  expect(entries).not.toContain('bootstrap.sql');
  expect(entries).not.toContain('src/local.private.jwk');
  expect(execFileSync('tar', ['-xOzf', f.output, 'src/index.ts'], { encoding: 'utf8' })).toBe('export {};');
  expect(readFileSync(f.scanner + '.log', 'utf8')).toBe('git\ndir\n');
  const before = readFileSync(f.output);
  expect(() => f.release()).toThrow();
  expect(readFileSync(f.output)).toEqual(before);
});

test.each(['git', 'dir', 'missing'])('withholds output on %s scanner failure', kind => {
  const f = fixture(kind);
  expect(() => f.release(kind === 'missing' ? { gitleaks: join(temp, 'missing') } : {})).toThrow(/Secret scan failed/);
  expect(existsSync(f.output)).toBe(false);
});

test('refuses uncommitted changes and committed symlinks', () => {
  const f = fixture();
  symlinkSync('index.ts', join(f.repo, 'src/link.ts'));
  expect(() => f.release()).toThrow(/dirty worktree/);
  f.git('add', '.'); f.git('commit', '-qm', 'link');
  expect(() => f.release({ commit: f.git('rev-parse', 'HEAD') })).toThrow(/Unsafe file type/);
  expect(existsSync(f.output)).toBe(false);
});
