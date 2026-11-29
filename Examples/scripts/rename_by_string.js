// Name unnamed functions after a distinctive string they reference, e.g. "usage" -> fn_usage.
// Dry run by default; pass "apply" to rename. Every rename is undoable (see.current().undo()).
// Usage: see script Examples/scripts/rename_by_string.js --binary /bin/ls -- apply
const b = see.current();
const apply = see.args.includes('apply');
const renamed = [];
for (const s of b.strings({ referenced_only: true, max: 400 })) {
  const word = s.value.toLowerCase().match(/^[a-z][a-z0-9_]{3,24}/);
  if (!word) continue;
  for (const x of b.xrefsTo(s.address)) {
    if (!x.from_function || !/^(sub_|fn_|FUN_)/.test(x.from_function)) continue;
    const fn = b.function(x.from);
    const name = 'fn_' + word[0];
    if (renamed.some(r => r.address === fn.address || r.name === name)) continue;
    if (apply) {
      try { b.rename(fn.address, name); } catch (e) { console.warn(`skip ${fn.address}: ${e.message}`); continue; }
    }
    renamed.push({ address: fn.address, from: fn.name, name, string: s.value.slice(0, 40) });
  }
}
console.log(`${apply ? 'renamed' : 'would rename'} ${renamed.length} functions`);
return renamed;
