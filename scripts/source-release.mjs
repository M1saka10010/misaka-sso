import { execFileSync } from 'node:child_process';
import { constants, copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const rootFiles = ['.gitignore', '.wrangler.env.example', 'AGENTS.md', 'LICENSE', 'README.md', 'SECURITY.md', 'package.json', 'package-lock.json', 'tsconfig.json', 'wrangler.example.jsonc'];
const sourceFile = /^(?:src\/(?:[\w-]+\/)*[\w-]+\.(?:ts|mjs)|tests\/[\w-]+\.test\.(?:ts|mjs)|scripts\/[\w-]+\.mjs|migrations\/\d{4}_[\w-]+\.sql|\.github\/workflows\/[\w-]+\.ya?ml)$/;

function run(bin, args, cwd, env = process.env) {
  try {
    return execFileSync(bin, args, { cwd, env, stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 64 * 1024 * 1024 });
  } catch {
    // Scanner output and Git errors can contain the very data we're checking for.
    throw new Error(`${bin === 'git' || bin === 'tar' ? bin : 'Secret scan'} failed; no archive released`);
  }
}

export function createSourceRelease({ repo = process.cwd(), commit, output, gitleaks = 'gitleaks' }) {
  if (!/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(commit ?? '') || !output) throw new Error('A full commit hash and output path are required');
  repo = run('git', ['rev-parse', '--show-toplevel'], repo).toString().trim();
  const git = (...args) => run('git', args, repo).toString();
  if (git('rev-parse', '--is-shallow-repository').trim() !== 'false') throw new Error('A full clone is required');
  if (git('status', '--porcelain=v1', '--untracked-files=all')) throw new Error('Refusing to release from a dirty worktree');
  if (git('rev-parse', '--verify', `${commit}^{commit}`).trim() !== commit) throw new Error('Expected a commit object');

  const files = [];
  for (const entry of git('ls-tree', '-rz', '--full-tree', commit).split('\0').filter(Boolean)) {
    const index = entry.indexOf('\t'), path = entry.slice(index + 1);
    if (!rootFiles.includes(path) && !sourceFile.test(path)) continue;
    if (!/^100(?:644|755) blob /.test(entry)) throw new Error('Unsafe file type in release tree');
    files.push(path);
  }
  if (!rootFiles.every(f => files.includes(f)) || !files.includes('src/index.ts')) throw new Error('Missing required release files');

  const temp = mkdtempSync(join(tmpdir(), 'misaka-source-release-'));
  try {
    const archive = join(temp, 'source.tar.gz'), unpacked = join(temp, 'source');
    writeFileSync(archive, run('git', ['archive', '--format=tar.gz', commit, '--', ...files], repo), { mode: 0o600 });
    const entries = run('tar', ['-tzf', archive], temp).toString().trimEnd().split('\n');
    const actual = entries.filter(name => !name.endsWith('/')).sort();
    if (actual.join('\n') !== files.sort().join('\n')) throw new Error('Archive does not match the release manifest');
    mkdirSync(unpacked);
    run('tar', ['-xzf', archive, '-C', unpacked, '--no-same-owner', '--no-same-permissions'], temp);

    const config = join(temp, 'gitleaks.toml'), ignore = join(temp, 'empty.ignore');
    writeFileSync(config, '[extend]\nuseDefault = true\n');
    writeFileSync(ignore, '');
    const flags = ['--redact', '--config', config, '--gitleaks-ignore-path', ignore, '--ignore-gitleaks-allow'];
    const env = { ...process.env };
    delete env.GITLEAKS_CONFIG;
    delete env.GITLEAKS_CONFIG_TOML;
    run(gitleaks, ['git', ...flags, `--log-opts=--all --full-history -m ${commit}`, repo], temp, env);
    run(gitleaks, ['dir', ...flags, unpacked], temp, env);
    copyFileSync(archive, output, constants.COPYFILE_EXCL);
    return output;
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const [, , c, commit, o, output] = process.argv;
    if (process.argv.length !== 6 || c !== '--commit' || o !== '--output') throw new Error('Usage: node scripts/source-release.mjs --commit <full hash> --output <new archive.tar.gz>');
    createSourceRelease({ commit, output });
    console.log('Source archive created after history and content scans.');
  } catch (error) {
    console.error(error.code === 'EEXIST' ? 'Refusing to overwrite existing archive' : error.message);
    process.exitCode = 1;
  }
}
