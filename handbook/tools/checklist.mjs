// What the page remembers about the checkboxes of a document. Plain functions without a page: build.mjs writes them into index.html, where initChecks() in shell-tail.html uses them, and check.selftest.mjs runs them.
// Stored: {v: 2, items: {key: fingerprint of the text when it was ticked}}. The key is the control number, or the fingerprint for an item without a number of its own.
// So a control that is added, removed or moved changes nothing for the others, and a control whose text changed is found.
// Several tabs can show the same list. So a page never writes its own copy of the list: it reads what is stored now, puts its changes in, and writes that.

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
 *  gone: ticked items that the document no longer has. lost: ticks of the first format, which kept only positions. They are not used, because a position now means another control.
 *  newer: a later version of this page wrote the record. This page cannot read it, and must not write over it. */
export function loadChecks(raw, items) {
  let old = null;
  try { old = JSON.parse(raw); } catch { /* not ours */ }
  if (!old || typeof old !== 'object') old = { v: 2 };
  if (old.v > 2) return { marks: {}, states: items.map(() => ''), gone: [], lost: 0, newer: true };
  if (old.v !== 2) return { marks: {}, states: items.map(() => ''), gone: [], lost: Object.values(old).filter(x => x === true).length };
  const all = Object.entries(old.items ?? {}).filter(([, p]) => typeof p === 'string'), keys = new Set(items.map(i => i.key)), marks = Object.fromEntries(all.filter(([k]) => keys.has(k)));
  return { marks, states: items.map(i => !Object.hasOwn(marks, i.key) ? '' : marks[i.key] === i.print ? 'checked' : 'review'), gone: all.map(([k]) => k).filter(k => !keys.has(k)), lost: 0 };
}

export const saveChecks = marks => JSON.stringify({ v: 2, items: marks });

/** The stored text after `changes` ({key: fingerprint, or null to remove the tick}). Everything else stays, also a tick that another tab made. null: a newer version wrote it, so nothing may be written. */
export function mergeChecks(raw, changes) {
  if (loadChecks(raw, []).newer) return null;
  let items = {};
  try { const old = JSON.parse(raw); if (old?.v === 2) items = { ...old.items }; } catch { /* not ours */ }
  for (const [k, print] of Object.entries(changes)) if (print === null) delete items[k]; else items[k] = print;
  return saveChecks(items);
}

/** What one open page knows about its list. `storage` gives the storage of the browser, and may throw, as every call to it may. Changes that could not be saved are kept in `unsaved` and tried again with the next one. */
export function openChecks(storage, key, items) {
  let unsaved = {}, failed = false;
  const read = () => { try { return storage().getItem(key); } catch { failed = true; return null; } };
  const first = loadChecks(read(), items);
  const drop = Object.fromEntries(first.gone.map(k => [k, null]));  // reported once, and removed with the first change
  return {
    gone: first.gone, lost: first.lost,
    /** The state of every item now: what is stored, and on top of it what this page could not save. */
    now() {
      const raw = read(), { states, newer = false } = loadChecks(raw, items);
      return { newer, failed, states: items.map((i, n) => newer || !Object.hasOwn(unsaved, i.key) ? states[n] : unsaved[i.key] === null ? '' : 'checked') };
    },
    set(n, on) {
      unsaved[items[n].key] = on ? items[n].print : null;
      try {
        const store = storage(), text = mergeChecks(store.getItem(key), { ...drop, ...unsaved });
        if (text !== null) store.setItem(key, text);
        unsaved = {}; failed = false;
        for (const k of Object.keys(drop)) delete drop[k];
      } catch { failed = true; }
    },
  };
}
