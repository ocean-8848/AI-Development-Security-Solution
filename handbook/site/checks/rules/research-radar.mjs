// The research radar: items.json and what it names.
import { join } from 'node:path';
import { load as loadRadar, validate as validateRadar } from '../../build/radar.mjs';
import { HB, rel, near } from '../files.mjs';
import { chapters } from '../pages.mjs';
import { about, need, expect } from '../report.mjs';
import { defs } from './controls.mjs';
import { K } from './numbers.mjs';

// Research radar: fields, 7-day window, no duplicates, and every chapter, control and component it names exists
about('改 handbook/data/radar/items.json 中的这一条，格式见 handbook/site/build/radar.mjs 的 validate()');
const news = loadRadar(HB);
const NEWS = join(HB, 'data/radar/items.json');
need(
  Array.isArray(news) ? news : [0],
  1,
  '研究动态的条目',
  rel(NEWS),
  '条目被清空了。从 Git 恢复 handbook/data/radar/items.json',
);
for (const e of validateRadar(news, {
  chapters: new Set(chapters.map(p => p.match(/\/(\d\d)-[^/]+$/)[1])),
  controls: new Set(defs.keys()),
  components: new Set(K),
}))
  expect(false, e, () => near(NEWS, `"${e.match(/items\.json ([^：]+)：/)?.[1]}"`));
