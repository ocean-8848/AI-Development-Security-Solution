// The one form of a control definition: **XXX-NN**（必须）要求。理由：……证据：……
// sync.mjs cuts this line into the requirement and the evidence, so a line in another form would give wrong derived
// text. Both sync.mjs and check.mjs read it here.

/**
 * Every line that starts with a bold number, as { line, id, bad }. `bad` says what is wrong, and is empty when the line
 * has the right form.
 */
export function readDefinitions(text) {
  return text.split('\n').flatMap((l, i) => {
    const id = l.match(/^(?:- )?\*\*([A-Za-z]{2,5}-\d+)\*\*/)?.[1];
    return id ? [{ line: i + 1, id, bad: wrong(l, id) }] : [];
  });
}

function wrong(l, id) {
  if (!/^[A-Z]{3}-\d{2}$/.test(id)) return '编号要写成三个大写字母、短横线和两位数字';
  if (!/^(?:- )?\*\*[^*]+\*\*（(?:必须|应该)）/.test(l)) return '编号后面要紧接（必须）或（应该）';
  for (const part of ['理由：', '证据：']) {
    const n = l.split(part).length - 1;
    if (n !== 1) return n ? `"${part}"写了 ${n} 次，只能写一次` : `没有写"${part}"`;
  }
  const why = l.indexOf('理由：');
  const proof = l.indexOf('证据：');
  if (proof < why) return '"证据："写在了"理由："之前';
  for (const [what, s] of [
    ['要求', l.slice(l.indexOf('）') + 1, why)],
    ['理由', l.slice(why + 3, proof)],
    ['证据', l.slice(proof + 3)],
  ])
    if (!/[\p{L}\d]/u.test(s)) return `${what}是空的`;
  return '';
}
