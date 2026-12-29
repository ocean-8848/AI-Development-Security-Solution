// Build the published solution: dist/index.html and dist/interactive/. Both are complete pages.
// Usage: node handbook/site/build/build.mjs [--out <new or empty folder>]   (run from anywhere; needs `npm ci` in
// handbook/site once)
// dist/ is emptied first, so that a page that is no longer built does not stay published. check.mjs builds into a
// temporary folder and compares.
import { iconSheet } from '../render/objects.mjs';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { convert, titleOf } from '../render/md2data.mjs';
import { contentFiles } from './content.mjs';
import { sourcesHash } from './sources.mjs';
import { readTerms, annotate, targets } from '../render/terms.mjs';
import { LABS, cards } from '../render/labs.mjs';
import * as checklist from '../render/checklist.mjs';
import { load as loadRadar, page as radarPage, chapterSection, FILE as RADAR_FILE } from './radar.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const outArg = process.argv.indexOf('--out');
const DIST = path.join(ROOT, 'dist');
const OUT = outArg < 0 ? DIST : path.resolve(process.argv[outArg + 1] ?? '');
if (OUT !== DIST && fs.existsSync(OUT) && fs.readdirSync(OUT).length) throw new Error(`--out 要指向空目录：${OUT}`);
const rd = p => fs.readFileSync(path.join(ROOT, p), 'utf8');

// [key, group name, files | chapter numbers | directory]
const NAV = [
  ['start', '开始', ['README.md', 'docs/WRITING-GUIDE.md']],
  ['p1', '第一篇 · 全景与治理', ['01', '02', '03']],
  ['p2', '第二篇 · 使用场景', ['04', '05', '06', '07', '08']],
  ['p3', '第三篇 · 横切安全域', ['09', '10', '11', '12', '13', '14', '15', '16']],
  ['p4', '第四篇 · 落地与评估', ['17', '18', '19']],
  ['p5', '第五篇 · 产研全流程与外部边界', ['20', '21']],
  ['p6', '第六篇 · AI 赋能安全', ['22', '23', '24', '25', '26', '27', '28', '29']],
  ['industry', '行业专项解决方案', 'industries'],
  ['d1', '产品总览', ['P00']],
  ['d2', '分类介绍', ['P01', 'P02', 'P03', 'P04', 'P05', 'P06']],
  ['d3', '设计、验证、选型与风险', ['P07', 'P08', 'P09', 'P10']],
  ['tpl', '附录 · 模板', 'templates'],
];
const NAV_PARTS = { sol: '第一部分 · 安全方案', prod: '第二部分 · 安全产品', app: '附录' };
const partOf = key => (key === 'start' ? null : key === 'tpl' ? 'app' : key[0] === 'd' ? 'prod' : 'sol');

const idOf = file => {
  if (file === 'README.md') return 'home';
  if (file === 'docs/WRITING-GUIDE.md') return 'guide';
  let m;
  if ((m = file.match(/(?:^|\/)I(\d\d)-/))) return 'i' + m[1];
  if ((m = file.match(/(?:^|\/)(\d\d)-/))) return 'c' + m[1];
  if ((m = file.match(/(?:^|\/)P(\d\d)-/))) return 'p' + m[1];
  if ((m = file.match(/(?:^|\/)T(\d\d)-/))) return 't' + m[1];
  throw new Error('no id for ' + file);
};
const top = ['solution', 'products'].flatMap(group => contentFiles(ROOT, group));
const filesFor = spec =>
  typeof spec === 'string'
    ? contentFiles(ROOT, spec)
    : spec.map(x => (/^P?\d\d$/.test(x) ? top.find(f => path.basename(f).startsWith(x + '-')) : x)).filter(Boolean);

const nav = [];
const order = [];
for (const [key, name, spec] of NAV) {
  const files = filesFor(spec).filter(f => fs.existsSync(path.join(ROOT, f)));
  if (!files.length) continue;
  const part = partOf(key);
  nav.push({ key, name, part, full: part ? `${NAV_PARTS[part]} · ${name}` : name, items: files.map(idOf) });
  for (const f of files) order.push([f, key]);
}
// A number names one file, and every numbered file is published. Taking the first match would leave the other one out
// without a word.
{
  const numbered = [...top, ...filesFor('industries'), ...filesFor('templates')];
  const seen = new Map();
  const published = new Set(order.map(([f]) => f));
  for (const f of numbered) {
    const id = idOf(f);
    if (seen.has(id)) throw new Error(`编号重复：${seen.get(id)} 和 ${f}`);
    seen.set(id, f);
    if (!published.has(f)) throw new Error(`${f} 不在 NAV 中，不会发布`);
  }
}
// Outside links, code, headings and diagrams. A product's own section does not link to itself.
const linkProducts = html =>
  html
    .split(/(?=<h[23]>)/)
    .map(sec => {
      const own = sec.match(/^<h3><a id="(k\d\d)">/)?.[1].toUpperCase();
      return sec
        .split(/(<(a|pre|code|h[1-6])\b[\s\S]*?<\/\2>|<[^>]+>)/)
        .map((s, i) =>
          i % 3 === 2
            ? ''
            : i % 3
              ? s
              : s.replace(/(?<![\w-])K\d\d(?!\w)/g, k =>
                  products[k] && k !== own
                    ? `<a class="kref" href="#${products[k].join('/')}" data-nav="${products[k].join('/')}">${k}</a>`
                    : k,
                ),
        )
        .join('');
    })
    .join('');
const radarPath = 'data/radar/README.md';
const mdMap = { [radarPath]: 'radar' };
for (const [f] of order) mdMap[f] = idOf(f);
// The 研究动态 page comes right after the home page; it is built from data/radar/items.json, not from a Markdown file.
nav.find(g => g.key === 'start').items.splice(1, 0, 'radar');
const radar = loadRadar(ROOT);
const linkFrom = (from, to) => path.posix.relative(path.posix.dirname(from), to);
const chapterLink = nn =>
  linkFrom(
    radarPath,
    top.find(file => idOf(file) === `c${nn}`),
  );

// Product pages define each component once: K07 in any text links to its section.
const products = {};
for (const [f] of order)
  if (f.includes('/content/products/'))
    for (const m of rd(f).matchAll(/^### <a id="(k\d\d)">/gm)) products[m[1].toUpperCase()] = [idOf(f), m[1]];

const pictures = Object.fromEntries(
  fs
    .readdirSync(path.join(ROOT, 'generated/figures'))
    .map(f => ['generated/figures/' + f, rd('generated/figures/' + f)]),
);
const docs = {};
const TERMS = readTerms(ROOT, idOf);
for (const [file, group] of order) {
  const id = idOf(file);
  const latest = /^c\d\d$/.test(id) ? chapterSection(radar, id.slice(1), linkFrom(file, radarPath)) : '';
  const md = rd(file) + (latest ? '\n\n' + latest : '');
  docs[id] = {
    id,
    file,
    title: titleOf(md),
    group,
    html: annotate(linkProducts(convert(md, file, mdMap, { pictures })), id, TERMS),
  };
}
docs.radar = {
  id: 'radar',
  file: RADAR_FILE,
  title: '研究动态',
  group: 'start',
  html: annotate(linkProducts(convert(radarPage(radar, chapterLink), radarPath, mdMap, { pictures })), 'radar', TERMS),
};

// Tool cards: group, chapter, description and tags come from interactive/index.html. A tool without a card would be
// published without them.
const labCards = new Map(cards(rd('interactive/index.html')).map(({ name, title, ...meta }) => [name, meta]));
const labs = LABS.map(([f, title]) => {
  if (!labCards.get(f)?.desc) throw new Error(`interactive/index.html 没有 ${f} 的卡片，或者卡片没有描述`);
  return { id: 'lab-' + f, file: f + '.html', title, ...labCards.get(f) };
});
const terms = targets(docs, TERMS);
const DATA = {
  parts: NAV_PARTS,
  docs,
  nav,
  terms,
  labs,
  mdMap: Object.fromEntries(Object.entries(mdMap).map(([k, v]) => ['../' + k, v])),
};
const json = JSON.stringify(DATA)
  .replace(/<\/(script)/gi, '<\\/$1')
  .replace(/<!--/g, '<\\!--');
const page =
  rd('site/render/shell-head.html').replace('<!--ICONS-->', () => iconSheet()) +
  'const DATA = ' +
  json +
  rd('site/render/shell-tail.html').replace('/* checklist.mjs */', () =>
    Object.entries(checklist)
      .map(([k, f]) => `const ${k} = ${f};`)
      .join('\n'),
  );
if (OUT === DIST) fs.rmSync(DIST, { recursive: true, force: true });
fs.mkdirSync(path.join(OUT, 'interactive'), { recursive: true });
// Tool pages are published as standalone files: put the shared style and script into each page, so that it needs no
// other file.
// interactive/index.html is not published. The list of tools is a page of the handbook.
const inline = html =>
  html
    .replaceAll('href="index.html"', 'href="../index.html#labs"')
    .replace(
      '<link rel="stylesheet" href="assets/common.css">',
      () => `<style>\n${rd('interactive/assets/common.css')}\n</style>`,
    )
    .replace(
      '<script src="assets/chapter-links.js"></script>',
      () => `<script>\n${rd('interactive/assets/chapter-links.js')}</script>`,
    );
for (const [f] of LABS)
  fs.writeFileSync(path.join(OUT, 'interactive', f + '.html'), inline(rd(`interactive/${f}.html`)));
const skel =
  '<!doctype html><html><head><meta charset=utf8><meta name=viewport content="width=device-width,initial-scale=1,viewport-fit=cover"><style>:root{color-scheme:light;box-sizing:border-box;padding-top:env(safe-area-inset-top,0px);padding-bottom:env(safe-area-inset-bottom,0px)}html{scroll-padding-top:env(safe-area-inset-top,0px)}body{margin:0;padding:0;font:14px -apple-system,BlinkMacSystemFont,sans-serif;background:#fff;color:#000}img{max-width:100%}[hidden]:not([hidden=until-found i]){display:none!important}</style></head><body>\n';
fs.writeFileSync(path.join(OUT, 'index.html'), skel + page);
fs.writeFileSync(path.join(OUT, 'sources.sha256'), sourcesHash(path.resolve(ROOT)) + '\n');
console.log(`docs ${Object.keys(docs).length}, tools ${DATA.labs.length}, ${(page.length / 1024).toFixed(0)} KB`);
