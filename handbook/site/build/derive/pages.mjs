// What every step of sync.mjs needs: the pages by their number, the facts of the product pages, and ways to write a
// table.
import { readFileSync } from 'node:fs';
import { join, dirname, resolve, basename, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadCatalog } from '../catalog.mjs';
import { contentFiles } from '../content.mjs';

export const HB = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');
export const ROOT = resolve(HB, '..');
export const CATALOG = loadCatalog(ROOT);
export const read = p => readFileSync(p, 'utf8');
export const list = name => contentFiles(HB, name).map(file => join(HB, file));
const fail = text => {
  throw new Error(text);
};
export const pageOf = (name, n) =>
  list(name).find(p => basename(p).startsWith(n + '-')) ?? fail(`缺少 handbook/content/${name}/ 下的 ${n}-….md`);
export const chapter = n => pageOf('solution', n);
/** The chapters that define controls. Chapter 17 repeats them. */
export const definingChapters = () => list('solution').filter(p => !basename(p).startsWith('17-'));
export const nameOf = k => CATALOG.components[k] ?? fail(`catalog/components.yaml 没有 ${k}`);

export const href = (source, target) => relative(dirname(source), target).split(sep).join('/');
/** A link from a page to the section of a component. */
export const link = (source, product, label = product.name) =>
  `[${label}](${href(source, product.file)}#${product.k.toLowerCase()})`;
/** Replace one place in a page. It is an error when the place is not there. */
export const swap = (s, re, text, what) => {
  if (!re.test(s)) fail(`找不到要更新的位置：${what}`);
  return s.replace(re, () => text);
};
/** The lines of a Markdown table. Each row is a list of cells. */
export const table = (head, rows) => [head, head.map(() => '---'), ...rows].map(cells => row(cells));
const row = cells => (cells[0] === '---' ? `|${cells.join('|')}|` : `| ${cells.join(' | ')} |`);

/**
 * One entry per component section. `full` and `part` hold control numbers. The note on a partial control stays on the
 * product page.
 */
export function readProducts() {
  return list('products').flatMap(p =>
    read(p)
      .split(/^(?=##? |### )/m)
      .map(section => readComponent(p, section))
      .filter(Boolean),
  );
}

function readComponent(file, section) {
  const [, , k] = section.match(/^### <a id="(k\d\d)"><\/a>(K\d\d) (.+)$/m) ?? [];
  if (!k) return null;
  const cell = n => section.match(new RegExp(`^\\| ${n} \\| (.*) \\|$`, 'm'))?.[1] ?? fail(`${k} 缺少"${n}"`);
  const lead = n => cell(n).match(/^\*\*(.+?)。\*\*/)?.[1] ?? fail(`${k} 的"${n}"要以一句加粗的概括开头`);
  const partial = x =>
    x.match(/^\[([A-Z]{3}-\d{2})\]\([^)]+\)：\S/)?.[1] ??
    fail(`${k} 的"部分做到的控制"要写成"[编号](链接)：做到什么；没有什么"：${x}`);
  return {
    k,
    name: nameOf(k),
    file,
    group: read(file).match(/^# P\d\d (.+)$/m)[1],
    one: section.match(/^\*\*(.+?)。\*\*$/m)[1],
    risk: lead('引入的风险'),
    hard: lead('实现难点'),
    full: [...cell('完全做到的控制').matchAll(/\[([A-Z]{3}-\d{2})\]/g)].map(m => m[1]),
    part: cell('部分做到的控制')
      .split('<br>')
      .filter(x => x !== '没有')
      .map(partial),
  };
}

/**
 * The table of controls without a product in P00: class → who → control numbers. Written by hand; check.mjs compares it
 * with the product pages.
 */
export function uncovered(p00) {
  const section = p00.match(/^### 1\.2 [^\n]+\n[\s\S]*?(?=^##)/m)?.[0] ?? '';
  const rows = [...section.matchAll(/^\| ([^|]+) \| ([^|]+) \| ([^|]+) \| ([^|]+) \|$/gm)].slice(1);
  return rows
    .filter(m => !/^-+$/.test(m[1]))
    .map(m => ({ kind: m[1].trim(), controls: m[4].match(/[A-Z]{3}-\d\d/g) ?? [] }));
}
