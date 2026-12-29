// The identity of a number about a product (chapter 22, section 6.4): what was tested and who measured it.
export const OBJECTS = ['商业产品', '开源项目', '内部系统', '研究原型', '竞赛系统', '通用模型'];
export const BY = ['自报', '客户测量', '竞争对手测', '独立验证'];
const NOT_FOUND = '商业产品：未找到同口径测评';
const NOT_USED = '不用于产品效果比较';

/** The last column of 一眼对比 in one of the chapters 23–29, and the date on which its conclusions were checked. */
export function auditEvidence(name, text) {
  const bad = [];
  const say = x => bad.push(`${name}：${x}`);
  const table = text.match(/^### 4\.\d+ 一眼对比\n[\s\S]*?((?:^\|.*\n)+)/m)?.[1];
  if (!table) return [`${name} 没有"一眼对比"表`];
  const [head, , ...rows] = table
    .trim()
    .split('\n')
    .map(l =>
      l
        .split('|')
        .slice(1, -1)
        .map(x => x.trim()),
    );
  const from = head.indexOf('来源');
  if (!rows.length) say('"一眼对比"表没有一行产品');
  for (const r of rows) {
    const cell = r.at(-1);
    const commercial = /商业|社区版加/.test(r[from]);
    for (const [, tag] of cell.matchAll(/〔([^〕]+)〕/g)) {
      const [o, b, ...more] = tag.split('，');
      if (!OBJECTS.includes(o) || !BY.includes(b) || more.length)
        say(`${r[0]} 的标记〔${tag}〕要写成〔被测对象，谁测的〕`);
    }
    // Each result stands between semicolons. Years and section numbers are no results
    for (const x of cell.split('；'))
      if (/\d/.test(x.replace(/\d{4} 年|\d+(\.\d+)+ 节/g, '')) && !/没有公布/.test(x) && !/〔[^〕]+〕/.test(x))
        say(`${r[0]} 的"${x}"没有写明被测对象和谁测的`);
    const other = [...cell.matchAll(/〔([^，〕]+)，/g)].map(m => m[1]).filter(o => o !== '商业产品');
    const says = /内部系统|内部实验|研究原型|研究版/.test(cell);
    if (commercial && (other.length || says) && !cell.includes(NOT_USED))
      say(
        `${r[0]} 是商业产品，但数字测的是${other[0] ?? '别的对象'}：写"${NOT_FOUND}"，数字留在拆解小节，并写明"${NOT_USED}"`,
      );
    if (commercial && other.length) say(`${r[0]} 的一格中，把${other[0]}的数字放在商业产品的比较里`);
  }
  // A new review date alone does not renew a conclusion: the next review is at most one quarter after the last real
  // check
  const done = text.match(/^> 结论核对：(\d{4}) 年 (\d+) 月。下次要重验：[^\n]{8,}$/m);
  const next = text.match(/下次核对：(\d{4}) 年 (\d+) 月/);
  if (!done) say('没有写"结论核对"的年月和下次要重验的结论');
  if (done && next && (+next[1] - done[1]) * 12 + (+next[2] - done[2]) > 3)
    say(
      `下次核对是 ${next[1]} 年 ${next[2]} 月，但结论最后核对于 ${done[1]} 年 ${done[2]} 月。重新打开原文核对结论后，才能改日期`,
    );
  return bad;
}
