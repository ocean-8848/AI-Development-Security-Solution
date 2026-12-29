// Hash of everything that goes into dist. build.mjs stores it, check.mjs compares it.
import { readFileSync, readdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

// A script and every local module that it imports, directly or through another one. Nobody keeps this list by hand.
export function modules(dir, file, seen = new Set()) {
  if (seen.has(file)) return seen;
  seen.add(file);
  for (const m of readFileSync(join(dir, file), 'utf8').matchAll(/(?:\bfrom|\bimport)\s*\(?\s*['"](\.[^'"]+)['"]/g))
    modules(dir, join(file, '..', m[1]), seen);
  return seen;
}

/**
 * The files of the installed packages that these scripts load, as [package, file]. The lock file says which version
 * belongs here; this says what is really used.
 */
export function packages(dir, files) {
  const names = new Set(
    [...files].flatMap(f =>
      [...readFileSync(join(dir, f), 'utf8').matchAll(/^import .*from '([^'.][^']*)';$/gm)]
        .map(m => m[1])
        .filter(n => !n.startsWith('node:')),
    ),
  );
  return [...names].sort().map(n => [n, fileURLToPath(import.meta.resolve(n))]);
}

export function sourcesHash(root) {
  const site = join(root, 'site');
  const own = modules(site, 'build/build.mjs');
  const list = [
    'README.md',
    ...[
      ...own,
      'package.json',
      'package-lock.json',
      ...readdirSync(join(site, 'render'))
        .filter(f => /^shell-.*\.html$/.test(f))
        .map(f => join('render', f)),
    ].map(f => join('site', f)),
    ...['content', 'docs', 'interactive', 'generated', 'data'].flatMap(d =>
      readdirSync(join(root, d), { recursive: true, withFileTypes: true })
        .filter(e => e.isFile() && !e.name.startsWith('.'))
        .map(e => join(e.parentPath, e.name).slice(root.length + 1)),
    ),
  ].sort();
  const h = createHash('sha256');
  for (const f of list)
    h.update(f + '\0')
      .update(readFileSync(join(root, f)))
      .update('\0');
  for (const [name, file] of packages(site, own))
    h.update(name + '\0')
      .update(readFileSync(file))
      .update('\0');
  return h.digest('hex');
}
