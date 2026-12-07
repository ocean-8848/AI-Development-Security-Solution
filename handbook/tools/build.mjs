// Build the published solution: dist/index.html (+ preview.html for local viewing).
// Usage: node tools/build.mjs   (run from anywhere; needs `npm i` in tools/ once)
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { convert, titleOf } from './md2data.mjs';
import { sourcesHash } from './sources.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const rd = p => fs.readFileSync(path.join(ROOT, p), 'utf8');

// [key, group name, files | chapter numbers | directory]
const NAV = [
  ['start', '开始', ['README.md', 'docs/WRITING-GUIDE.md']],
  ['p1', '第一篇 · 全景与治理', ['01', '02', '03']],
  ['p2', '第二篇 · 使用场景', ['04', '05', '06', '07', '08']],
  ['p3', '第三篇 · 横切安全域', ['09', '10', '11', '12', '13', '14', '15', '16']],
  ['p4', '第四篇 · 落地与评估', ['17', '18', '19', '20']],
  ['p5', '第五篇 · 产研全流程与外部边界', ['21', '22', '23']],
  ['tpl', '附录 · 模板', 'templates'],
];
const NAV_PARTS = { sol: 'ADSS 方案正文', app: '附录' };
const partOf = key => key === 'start' ? null : key === 'tpl' ? 'app' : 'sol';

// Interactive tools: [file stem, title]. Missing files are skipped.
const LABS = [
  ['defense-architecture', '防御架构探索器'],
  ['attack-path-simulator', '攻击路径模拟器'],
  ['trust-risk-matrix', '信任 × 风险决策矩阵'],
  ['maturity-assessment', '成熟度自评'],
  ['scenario-scoping', '使用场景定级与控制选取'],
].filter(([f]) => fs.existsSync(path.join(ROOT, 'interactive', f + '.html')));

const idOf = file => {
  if (file === 'README.md') return 'home';
  if (file === 'docs/WRITING-GUIDE.md') return 'guide';
  let m;
  if ((m = file.match(/^chapters\/(\d\d)-/))) return 'c' + m[1];
  if ((m = file.match(/^templates\/T(\d\d)-/))) return 't' + m[1];
  throw new Error('no id for ' + file);
};
const top = fs.readdirSync(path.join(ROOT, 'chapters')).filter(f => /^\d\d-.*\.md$/.test(f)).map(f => 'chapters/' + f);
const filesFor = spec => typeof spec === 'string'
  ? fs.readdirSync(path.join(ROOT, spec)).filter(f => f.endsWith('.md')).sort().map(f => spec + '/' + f)
  : spec.map(x => /^\d\d$/.test(x) ? top.find(f => f.startsWith('chapters/' + x + '-')) : x).filter(Boolean);

const nav = [], order = [];
for (const [key, name, spec] of NAV) {
  const files = filesFor(spec).filter(f => fs.existsSync(path.join(ROOT, f)));
  if (!files.length) continue;
  const part = partOf(key);
  nav.push({ key, name, part, full: part ? `${NAV_PARTS[part]} · ${name}` : name, items: files.map(idOf) });
  for (const f of files) order.push([f, key]);
}
const mdMap = {};
for (const [f] of order) mdMap[f] = idOf(f);

const docs = {};
for (const [file, group] of order) {
  const md = rd(file);
  const id = idOf(file);
  docs[id] = { id, file, title: titleOf(md), group, html: convert(md, file, mdMap) };
}

// Tool cards: read groups, numbers, descriptions and tags from interactive/index.html.
const LAB_META = new Map();
{
  const idxPath = path.join(ROOT, 'interactive/index.html');
  if (fs.existsSync(idxPath)) {
    const html = fs.readFileSync(idxPath, 'utf8');
    const strip = s => s.replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim();
    for (const sm of html.matchAll(/<section class="layer">([\s\S]*?)<\/section>/g)) {
      const sec = sm[1];
      const hm = sec.match(/<h2>([\s\S]*?)<\/h2>/);
      const subM = hm && hm[1].match(/<small>([\s\S]*?)<\/small>/);
      const group = hm ? strip(hm[1].replace(/<small>[\s\S]*?<\/small>/, '')) : '其他工具';
      const groupSub = subM ? strip(subM[1]) : '';
      for (const cm of sec.matchAll(/<a class="card lab" href="([^"]+\.html)">([\s\S]*?)<\/a>/g)) {
        const key = cm[1].replace(/\.html$/, '');
        const body = cm[2];
        const num = (body.match(/<span class="num">([\s\S]*?)<\/span>/) || [])[1];
        const desc = (body.match(/<span class="d">([\s\S]*?)<\/span>/) || [])[1];
        const tags = [...body.matchAll(/<span class="pill[^"]*">([\s\S]*?)<\/span>/g)].map(m => strip(m[1]));
        LAB_META.set(key, { group, groupSub, num: num ? strip(num) : '', desc: desc ? strip(desc) : '', tags });
      }
    }
  }
}
const DATA = {
  parts: NAV_PARTS, docs, nav,
  labs: LABS.map(([f, title]) => ({ id: 'lab-' + f, file: f + '.html', title, ...(LAB_META.get(f) || { group: '其他工具', groupSub: '', num: '', desc: '', tags: [] }) })),
  mdMap: Object.fromEntries(Object.entries(mdMap).map(([k, v]) => ['../' + k, v])),
  aliases: {}, decks: [],
};
const json = JSON.stringify(DATA).replace(/<\/(script)/gi, '<\\/$1').replace(/<!--/g, '<\\!--');
const page = rd('tools/shell-head.html') + 'const DATA = ' + json + rd('tools/shell-tail.html');
fs.mkdirSync(path.join(ROOT, 'dist/interactive'), { recursive: true });
fs.writeFileSync(path.join(ROOT, 'dist/index.html'), page);
// Tool pages are published as standalone files: inline the shared stylesheet so each page is self-contained.
const commonCss = fs.existsSync(path.join(ROOT, 'interactive/assets/common.css')) ? rd('interactive/assets/common.css') : '';
for (const [f] of LABS) fs.writeFileSync(path.join(ROOT, 'dist/interactive', f + '.html'),
  rd('interactive/' + f + '.html').replace('<link rel="stylesheet" href="assets/common.css">', () => '<style>\n' + commonCss + '\n</style>'));
const skel = '<!doctype html><html><head><meta charset=utf8><meta name=viewport content="width=device-width,initial-scale=1,viewport-fit=cover"><style>:root{color-scheme:light;box-sizing:border-box}body{margin:0;padding:0;font:14px -apple-system,BlinkMacSystemFont,sans-serif;background:#fff;color:#000}img{max-width:100%}[hidden]:not([hidden=until-found i]){display:none!important}</style></head><body>\n';
fs.writeFileSync(path.join(ROOT, 'dist/preview.html'), skel + page);
fs.writeFileSync(path.join(ROOT, 'dist/sources.sha256'), sourcesHash(path.resolve(ROOT)) + '\n');
console.log(`docs ${Object.keys(docs).length}, tools ${DATA.labs.length}, ${(page.length / 1024).toFixed(0)} KB`);
