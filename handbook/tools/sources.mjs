// Hash of everything that goes into dist. build.mjs stores it, check.mjs compares it.
import { readFileSync, readdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join } from 'node:path';

export function sourcesHash(root) {
  const list = ['README.md', 'tools/build.mjs', 'tools/md2data.mjs', 'tools/radar.mjs', 'tools/objects.mjs', 'tools/shell-head.html', 'tools/shell-tail.html', ...['chapters', 'industries', 'products', 'templates', 'docs', 'interactive', 'figures', 'radar'].flatMap(d =>
    readdirSync(join(root, d), { recursive: true, withFileTypes: true }).filter(e => e.isFile() && !e.name.startsWith('.'))
      .map(e => join(e.parentPath, e.name).slice(root.length + 1)))].sort();
  const h = createHash('sha256');
  for (const f of list) h.update(f + '\0').update(readFileSync(join(root, f))).update('\0');
  return h.digest('hex');
}
