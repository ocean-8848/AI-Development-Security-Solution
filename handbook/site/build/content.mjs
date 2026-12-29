import { readdirSync } from 'node:fs';
import { join, relative } from 'node:path';

export function contentFiles(root, group) {
  return readdirSync(join(root, 'content', group), { recursive: true, withFileTypes: true })
    .filter(entry => entry.isFile() && entry.name.endsWith('.md'))
    .sort((left, right) => left.name.localeCompare(right.name, 'en'))
    .map(entry => relative(root, join(entry.parentPath, entry.name)).replaceAll('\\', '/'));
}
