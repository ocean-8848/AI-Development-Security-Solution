// Codes such as APP-12, USE-R9, K06, T4 and SEV2 mean nothing to a reader by themselves.
// The page turns each one into a link to its definition, and shows what it means on hover or on the first tap.
// Every meaning is read from the place that defines it; this file holds no definitions of its own.
import { readFileSync } from 'node:fs';
import { contentFiles } from '../build/content.mjs';
import { join, basename } from 'node:path';

const cut = (s, n = 90) => {
  s = s
    .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
    .replace(/[*`]/g, '')
    .trim();
  return s.length > n ? s.slice(0, n - 1) + '…' : s;
};
const sentence = s => {
  const i = s.indexOf('。');
  return i >= 12 ? s.slice(0, i) : s.replace(/。$/, '');
};
const cells = l =>
  l
    .split('|')
    .slice(1, -1)
    .map(x => x.trim());

/** term → [what it means, document id of its definition, section to fall back on] */
export function readTerms(HB, idOf) {
  const T = {};
  const read = p => readFileSync(join(HB, p), 'utf8');
  const chapters = contentFiles(HB, 'solution');
  // Controls: the definition line in the chapter that owns the control
  for (const f of chapters)
    if (!basename(f).startsWith('17-'))
      for (const m of read(f).matchAll(/^(?:- )?\*\*([A-Z]{3}-\d{2})\*\*（(必须|应该)）(.+?)(?=理由：|$)/gm))
        T[m[1]] = [`（${m[2]}）${cut(sentence(m[3].trim()))}`, idOf(f)];
  // A control prefix on its own names the domain: the chapter that defines its controls
  for (const c of Object.keys(T)) {
    const k = c.slice(0, 3);
    const f = chapters.find(f => idOf(f) === T[c][1]);
    T[k] ??= [`${read(f).match(/^# \d\d (.+)$/m)[1]}的控制（第 ${basename(f).slice(0, 2)} 章）`, T[c][1]];
  }
  // Risks: the first column of a table whose header has a column 风险
  for (const f of chapters) {
    const lines = read(f).split('\n');
    lines.forEach((l, i) => {
      const h = l.startsWith('|') && /^\|[-| :]+\|$/.test(lines[i + 1] ?? '') ? cells(l) : null;
      const col = h?.indexOf('风险');
      if (!h || col < 1) return;
      for (let j = i + 2; lines[j]?.startsWith('|'); j++) {
        const r = cells(lines[j]);
        if (/^(?:[A-Z]{2,3}-)+R?S?-?\d{1,2}$/.test(r[0]) && !T[r[0]]) T[r[0]] = [`风险：${cut(r[col])}`, idOf(f)];
      }
    });
  }
  // Products: the heading and the bold one-liner of each product section
  for (const f of contentFiles(HB, 'products').filter(f => /^P0[1-6]-/.test(basename(f))))
    for (const sec of read(f).split(/^(?=### )/m)) {
      const h = sec.match(/^### <a id="(k\d\d)"><\/a>(K\d\d) (.+)$/m);
      if (h) T[h[2]] = [`${h[3].trim()}：${cut(sec.match(/^\*\*(.+?)。\*\*$/m)?.[1] ?? '')}`, idOf(f), h[1]];
    }
  // Levels: the tables in section 4.2 of chapter 01, the flowchart of section 5, section 4.1 of chapter 17 and section
  // 5.4 of chapter 15
  const one = chapters.find(f => basename(f).startsWith('01-'));
  const c01 = read(one);
  for (const m of c01.matchAll(/^\| ([TRL][0-4]) \| (.+) \|$/gm)) {
    const r = cells(`| ${m[1]} | ${m[2]} |`);
    T[m[1]] = [
      cut(
        m[1][0] === 'T' ? `${r[1]}；处理：${r[3]}` : m[1][0] === 'R' ? `${r[1]}，例如${r[2]}` : `${r[1]}，例如${r[2]}`,
      ),
      idOf(one),
      's-4-2',
    ];
  }
  for (const m of c01.matchAll(/(S[1-3])\["S[1-3] ([^<]+)<br\/>(.+?)"\]/g))
    T[m[1]] = [cut(`${m[2]}：${m[3].replace(/<br\/>/g, '；').replace(/'/g, '"')}`), idOf(one), 's-5'];
  const c17 = chapters.find(f => basename(f).startsWith('17-'));
  const c15 = chapters.find(f => basename(f).startsWith('15-'));
  for (const m of read(c17).matchAll(/^\| (ML[1-4]) \| ([^|]+) \| ([^|]+) \|$/gm))
    T[m[1]] = [cut(`${m[2].trim()}：${m[3]}`), idOf(c17), 's-4-1'];
  for (const m of read(c15).matchAll(/^\| (SEV[1-4]) ([^|]+) \| ([^|]+) \| ([^|]+) \|$/gm))
    T[m[1]] = [cut(`${m[2].trim()}：${m[3]}。响应：${m[4].trim()}`, 120), idOf(c15), 's-5-4'];
  return T;
}

const CODE =
  /(?<![\w-])(K\d\d|[A-Z]{3}-\d\d|(?:[A-Z]{2,3}-)+R?S?-?\d{1,2}|ML[1-4]|SEV[1-4]|[TRLS][0-4]|[A-Z]{3})(?![\w-])/g;
const SKIP = /^<\/?(a|code|pre|h[1-6]|svg|script|style|textarea)\b/;

/** Wrap the codes in a page. The definition itself becomes the target of the links. */
export function annotate(html, doc, T) {
  const seen = new Set();
  const depth = {};
  html = html
    .split(/(<[^>]+>)/)
    .map((s, i) => {
      if (i % 2) {
        const m = s.match(SKIP);
        if (m) depth[m[1]] = (depth[m[1]] ?? 0) + (s[1] === '/' ? -1 : 1);
        return s;
      }
      if (Object.values(depth).some(n => n > 0)) return s;
      return s.replace(CODE, c => (T[c] ? `<a class="t" data-t="${c}" href="#${T[c][1]}/${c}">${c}</a>` : c));
    })
    .join('');
  // A link whose whole text is a code, such as [AUD-20](…) or K06, also shows what it means
  html = html
    .replace(/<a ((?:(?!class=)[^>])*)>([A-Z][\w-]*)<\/a>/g, (m, attrs, c) =>
      T[c] && !/data-t=/.test(attrs) ? `<a class="t" data-t="${c}" ${attrs}>${c}</a>` : m,
    )
    .replace(/<a class="kref" ([^>]*)>(K\d\d)<\/a>/g, (m, attrs, c) =>
      T[c] ? `<a class="kref t" data-t="${c}" ${attrs}>${c}</a>` : m,
    );
  // In the page that defines it: the bold definition of a control, else the first table cell that holds only the code
  return html
    .replace(
      /<strong><a class="t" data-t="([A-Z]{3}-\d\d)" href="[^"]*">\1<\/a><\/strong>（(必须|应该)）/g,
      (m, c, s) =>
        T[c]?.[1] === doc && !seen.has(c) && seen.add(c) ? `<strong class="def" id="${c}">${c}</strong>（${s}）` : m,
    )
    .replace(/<td><a class="t" data-t="([^"]+)" href="[^"]*">\1<\/a><\/td>/g, (m, c) =>
      T[c]?.[1] === doc && !seen.has(c) && seen.add(c) ? `<td id="${c}">${c}</td>` : m,
    );
}

/** After every page is built: a code whose page has no anchor for it links to its section, or to the page. */
export function targets(docs, T) {
  const out = {};
  for (const [c, [tip, doc, sec]] of Object.entries(T))
    out[c] = [tip, docs[doc]?.html.includes(` id="${c}"`) ? `${doc}/${c}` : sec ? `${doc}/${sec}` : doc];
  for (const d of Object.values(docs))
    d.html = d.html.replace(/<a class="t" data-t="([^"]+)"[^>]*>/g, (m, c) =>
      m.replace(/ href="#[^"]*"/, ` href="#${out[c][1]}"`).replace(/ data-nav="[^"]*"/, ` data-nav="${out[c][1]}"`),
    );
  return out;
}
