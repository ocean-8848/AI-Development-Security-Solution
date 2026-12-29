// The files that the checks read: where the repository is, what Git knows, and the position of a text in a file.
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { place } from '../build/commands.mjs';

export const HB = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
export const ROOT = resolve(HB, '..');
export const TOOLS = join(ROOT, 'products');
export const src = f => join(TOOLS, place(TOOLS, f));
// The three modules that share the list of instruction files
export const LIST_USERS = [
  'component-trust/src/component_trust/component_scan',
  'development-review/src/development_review/change_checks',
  'coding-agent-hooks/src/coding_agent_hooks/client_events',
].map(m => `products/packages/${m}.py`);

export const read = p => readFileSync(p, 'utf8');
export const here = f => existsSync(join(ROOT, f));
export const rel = p => p.slice(ROOT.length + 1);
const SKIP = /^(node_modules|dist|\.venv|__pycache__|\.git|\.claude|\.pytest_cache)$/;
export const walk = (d, ext) =>
  readdirSync(d, { withFileTypes: true }).flatMap(e => {
    if (SKIP.test(e.name)) return [];
    if (e.isDirectory()) return walk(join(d, e.name), ext);
    return ext.test(e.name) ? [join(d, e.name)] : [];
  });

// path:line of a position in a file, and of the first line that holds a text.
// Text that a rule does not look at is blanked, not removed, so that positions stay right
export const at = (p, i) => `${rel(p)}:${read(p).slice(0, i).split('\n').length}`;
export const near = (p, ...texts) => {
  const lines = read(p).split('\n');
  for (const t of texts.filter(Boolean)) {
    const i = lines.findIndex(l => l.includes(t));
    if (i >= 0) return `${rel(p)}:${i + 1}`;
  }
  return rel(p);
};
export const blank = s => s.replace(/[^\n]/g, ' ');

// Git decides what exists, so that a local file outside Git gives the same result here and in CI.
// Only the .gitignore files of the repository. --exclude-standard would also read the ignore file of the user,
// and the result would differ per computer
export const GIT_RULES = ['--exclude-per-directory=.gitignore'];
export const git = (...a) =>
  execFileSync('git', ['ls-files', '-z', ...a], { cwd: ROOT, encoding: 'utf8' })
    .split('\0')
    .filter(Boolean);
const LOCAL_ONLY = new Set(['docs/research/scenario-gaps-2026-12-25.md']);
export const tracked = git().filter(here);
export const present = [...tracked, ...git('-o', ...GIT_RULES).filter(here)].filter(f => !LOCAL_ONLY.has(f));
