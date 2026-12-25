// Hash of everything that goes into dist. build.mjs stores it, check.mjs compares it.
import { readFileSync, readdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join } from 'node:path';

// A script and every local module that it imports, directly or through another one. Nobody keeps this list by hand.
export function modules(dir, file, seen = new Set()) {
  if (seen.has(file)) return seen;
  seen.add(file);
  for (const m of readFileSync(join(dir, file), 'utf8').matchAll(/(?:\bfrom|\bimport)\s*\(?\s*['"](\.[^'"]+)['"]/g)) modules(dir, join(file, '..', m[1]), seen);
  return seen;
}

export function sourcesHash(root) {
  const tools = join(root, 'tools');
  const list = ['README.md', ...[...modules(tools, 'build.mjs'), ...readdirSync(tools).filter(f => /^shell-.*\.html$/.test(f))].map(f => join('tools', f)), ...['chapters', 'industries', 'products', 'templates', 'docs', 'interactive', 'figures', 'radar'].flatMap(d =>
    readdirSync(join(root, d), { recursive: true, withFileTypes: true }).filter(e => e.isFile() && !e.name.startsWith('.'))
      .map(e => join(e.parentPath, e.name).slice(root.length + 1)))].sort();
  const h = createHash('sha256');
  for (const f of list) h.update(f + '\0').update(readFileSync(join(root, f))).update('\0');
  return h.digest('hex');
}
