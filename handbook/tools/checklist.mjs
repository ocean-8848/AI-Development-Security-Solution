// What the page remembers about the checkboxes of a document. Plain functions without a page: build.mjs writes them into index.html, where initChecks() in shell-tail.html uses them, and check.selftest.mjs runs them.
// Stored: {v: 2, items: {key: fingerprint of the text when it was ticked}}. The key is the control number, or the fingerprint for an item without a number of its own.
// So a control that is added, removed or moved changes nothing for the others, and a control whose text changed is found.

export function fingerprint(text) {
  let h = 0x811c9dc5;
  for (const c of text.replace(/\s+/g, '')) h = Math.imul(h ^ c.codePointAt(0), 0x01000193) >>> 0;
  return h.toString(36);
}

/** One {key, print} for each text. The same number or the same text twice in one document cannot be told apart by it, so the key gets more. */
export function checkItems(texts) {
  const number = t => t.trim().match(/^[A-Z]{3}-\d{2}(?!\d)/)?.[0], count = {}, seen = {};
  for (const t of texts) count[number(t)] = (count[number(t)] ?? 0) + 1;
  return texts.map(t => {
    const print = fingerprint(t), id = number(t), base = id && count[id] === 1 ? id : '#' + print;
    seen[base] = (seen[base] ?? 0) + 1;
    return { key: seen[base] > 1 ? `${base}.${seen[base]}` : base, print };
  });
}

/** raw: the stored text or null. states: 'checked', 'review' (the text changed after it was ticked) or '' for each item.
 *  gone: ticked items that the document no longer has. lost: ticks of the first format, which kept only positions. They are not used, because a position now means another control. */
export function loadChecks(raw, items) {
  let old = null;
  try { old = JSON.parse(raw); } catch { /* not ours */ }
  if (!old || typeof old !== 'object') old = { v: 2 };
  if (old.v !== 2) return { marks: {}, states: items.map(() => ''), gone: [], lost: Object.values(old).filter(x => x === true).length };
  const all = Object.entries(old.items ?? {}).filter(([, p]) => typeof p === 'string'), keys = new Set(items.map(i => i.key)), marks = Object.fromEntries(all.filter(([k]) => keys.has(k)));
  return { marks, states: items.map(i => !Object.hasOwn(marks, i.key) ? '' : marks[i.key] === i.print ? 'checked' : 'review'), gone: all.map(([k]) => k).filter(k => !keys.has(k)), lost: 0 };
}

export const saveChecks = marks => JSON.stringify({ v: 2, items: marks });
