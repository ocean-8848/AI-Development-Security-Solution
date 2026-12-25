// Build the published solution: dist/index.html and dist/interactive/. Both are complete pages.
// Usage: node handbook/tools/build.mjs [--out <new or empty folder>]   (run from anywhere; needs `npm ci` in handbook/tools once)
// dist/ is emptied first, so that a page that is no longer built does not stay published. check.mjs builds into a temporary folder and compares.
import { iconSheet } from './objects.mjs';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { convert, titleOf } from './md2data.mjs';
import { sourcesHash } from './sources.mjs';
import { readTerms, annotate, targets } from './terms.mjs';
import { load as loadRadar, page as radarPage, chapterSection, FILE as RADAR_FILE } from './radar.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const outArg = process.argv.indexOf('--out'), DIST = path.join(ROOT, 'dist'), OUT = outArg < 0 ? DIST : path.resolve(process.argv[outArg + 1] ?? '');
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
  ['d1', '产品总览', ['products/P00-overview.md']],
  ['d2', '分类介绍', ['P01', 'P02', 'P03', 'P04', 'P05', 'P06']],
  ['d3', '设计、验证、选型与风险', ['P07', 'P08', 'P09', 'P10']],
  ['tpl', '附录 · 模板', 'templates'],
];
const NAV_PARTS = { sol: '第一部分 · 安全方案', prod: '第二部分 · 安全产品', app: '附录' };
const partOf = key => key === 'start' ? null : key === 'tpl' ? 'app' : key[0] === 'd' ? 'prod' : 'sol';

// Interactive tools: [file stem, title]. Missing files are skipped.
const LABS = [
  ['governance-map', '分层治理地图'],
  ['defense-architecture', '防御架构探索器'],
  ['attack-path-simulator', '攻击路径模拟器'],
  ['trust-risk-matrix', '信任 × 风险决策矩阵'],
  ['maturity-assessment', '成熟度自评'],
  ['financial-review', '金融 Agent 安全评估中心'],
  ['scenario-scoping', '使用场景定级与控制选取'],
].filter(([f]) => fs.existsSync(path.join(ROOT, 'interactive', f + '.html')));

const idOf = file => {
  if (file === 'README.md') return 'home';
  if (file === 'docs/WRITING-GUIDE.md') return 'guide';
  let m;
  if ((m = file.match(/^industries\/I(\d\d)-/))) return 'i' + m[1];
  if ((m = file.match(/^chapters\/(\d\d)-/))) return 'c' + m[1];
  if ((m = file.match(/^products\/P(\d\d)-/))) return 'p' + m[1];
  if ((m = file.match(/^templates\/T(\d\d)-/))) return 't' + m[1];
  throw new Error('no id for ' + file);
};
const top = ['chapters', 'products'].flatMap(d => fs.readdirSync(path.join(ROOT, d)).filter(f => /^P?\d\d-.*\.md$/.test(f)).map(f => d + '/' + f));
const filesFor = spec => typeof spec === 'string'
  ? fs.readdirSync(path.join(ROOT, spec)).filter(f => f.endsWith('.md')).sort().map(f => spec + '/' + f)
  : spec.map(x => /^P?\d\d$/.test(x) ? top.find(f => f.split('/')[1].startsWith(x + '-')) : x).filter(Boolean);

const nav = [], order = [];
for (const [key, name, spec] of NAV) {
  const files = filesFor(spec).filter(f => fs.existsSync(path.join(ROOT, f)));
  if (!files.length) continue;
  const part = partOf(key);
  nav.push({ key, name, part, full: part ? `${NAV_PARTS[part]} · ${name}` : name, items: files.map(idOf) });
  for (const f of files) order.push([f, key]);
}
// A number names one file, and every numbered file is published. Taking the first match would leave the other one out without a word.
{
  const numbered = [...top, ...filesFor('industries'), ...filesFor('templates')], seen = new Map(), published = new Set(order.map(([f]) => f));
  for (const f of numbered) {
    const id = idOf(f);
    if (seen.has(id)) throw new Error(`编号重复：${seen.get(id)} 和 ${f}`);
    seen.set(id, f);
    if (!published.has(f)) throw new Error(`${f} 不在 NAV 中，不会发布`);
  }
}
// Outside links, code, headings and diagrams. A product's own section does not link to itself.
const linkProducts = html => html.split(/(?=<h[23]>)/).map(sec => {
  const own = sec.match(/^<h3><a id="(k\d\d)">/)?.[1].toUpperCase();
  return sec.split(/(<(a|pre|code|h[1-6])\b[\s\S]*?<\/\2>|<[^>]+>)/).map((s, i) => i % 3 === 2 ? '' : i % 3 ? s :
    s.replace(/(?<![\w-])K\d\d(?!\w)/g, k => products[k] && k !== own ? `<a class="kref" href="#${products[k].join('/')}" data-nav="${products[k].join('/')}">${k}</a>` : k)).join('');
}).join('');
const mdMap = { 'radar/README.md': 'radar' };
for (const [f] of order) mdMap[f] = idOf(f);
// The 研究动态 page comes right after the home page; it is built from radar/items.json, not from a Markdown file.
nav.find(g => g.key === 'start').items.splice(1, 0, 'radar');
const radar = loadRadar(ROOT), chapterFile = nn => path.basename(top.find(f => f.startsWith(`chapters/${nn}-`)));

// Product pages define each component once: K07 in any text links to its section.
const products = {};
for (const [f] of order) if (f.startsWith('products/')) for (const m of rd(f).matchAll(/^### <a id="(k\d\d)">/gm)) products[m[1].toUpperCase()] = [idOf(f), m[1]];

const pictures = Object.fromEntries(fs.readdirSync(path.join(ROOT, 'figures')).map(f => ['figures/' + f, rd('figures/' + f)]));
const docs = {}, TERMS = readTerms(ROOT, idOf);
for (const [file, group] of order) {
  const id = idOf(file);
  const latest = /^c\d\d$/.test(id) ? chapterSection(radar, id.slice(1)) : '';
  const md = rd(file) + (latest ? '\n\n' + latest : '');
  docs[id] = { id, file, title: titleOf(md), group, html: annotate(linkProducts(convert(md, file, mdMap, { pictures })), id, TERMS) };
}
docs.radar = { id: 'radar', file: RADAR_FILE, title: '研究动态', group: 'start',
  html: annotate(linkProducts(convert(radarPage(radar, chapterFile), 'radar/README.md', mdMap, { pictures })), 'radar', TERMS) };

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
const terms = targets(docs, TERMS);
const DATA = {
  parts: NAV_PARTS, docs, nav, terms,
  labs: LABS.map(([f, title]) => ({ id: 'lab-' + f, file: f + '.html', title, ...(LAB_META.get(f) || { group: '其他工具', groupSub: '', num: '', desc: '', tags: [] }) })),
  mdMap: Object.fromEntries(Object.entries(mdMap).map(([k, v]) => ['../' + k, v])),
};
const json = JSON.stringify(DATA).replace(/<\/(script)/gi, '<\\/$1').replace(/<!--/g, '<\\!--');
const page = rd('tools/shell-head.html').replace('<!--ICONS-->', () => iconSheet()) + 'const DATA = ' + json + rd('tools/shell-tail.html');
if (OUT === DIST) fs.rmSync(DIST, { recursive: true, force: true });
fs.mkdirSync(path.join(OUT, 'interactive'), { recursive: true });
// Tool pages are published as standalone files: inline the shared stylesheet so each page is self-contained.
const commonCss = fs.existsSync(path.join(ROOT, 'interactive/assets/common.css')) ? rd('interactive/assets/common.css') : '';
for (const [f] of LABS) fs.writeFileSync(path.join(OUT, 'interactive', f + '.html'),
  rd('interactive/' + f + '.html').replace('<link rel="stylesheet" href="assets/common.css">', () => '<style>\n' + commonCss + '\n</style>'));
const skel = '<!doctype html><html><head><meta charset=utf8><meta name=viewport content="width=device-width,initial-scale=1,viewport-fit=cover"><style>:root{color-scheme:light;box-sizing:border-box;padding-top:env(safe-area-inset-top,0px);padding-bottom:env(safe-area-inset-bottom,0px)}html{scroll-padding-top:env(safe-area-inset-top,0px)}body{margin:0;padding:0;font:14px -apple-system,BlinkMacSystemFont,sans-serif;background:#fff;color:#000}img{max-width:100%}[hidden]:not([hidden=until-found i]){display:none!important}</style></head><body>\n';
fs.writeFileSync(path.join(OUT, 'index.html'), skel + page);
fs.writeFileSync(path.join(OUT, 'sources.sha256'), sourcesHash(path.resolve(ROOT)) + '\n');
console.log(`docs ${Object.keys(docs).length}, tools ${DATA.labs.length}, ${(page.length / 1024).toFixed(0)} KB`);
