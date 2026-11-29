// Triage: the largest functions, the imports they call and a few interesting strings.
// Usage: see script Examples/scripts/triage.js --binary /bin/ls -- 10
const b = see.binary ? see.current() : see.open(see.args[0] || '/bin/ls');
const top = Number(see.args[see.binary ? 0 : 1] || 10);

const stubs = new Set(b.functions({ include_stubs: true }).filter(f => f.kind === 'import_stub').map(f => f.address));
const fns = b.functions({ sort: 'size' }).slice(0, top);
console.log(`${b.path} (${b.arch}): top ${fns.length} functions by size`);
for (const f of fns) {
  const imports = b.callees(f.address).filter(c => stubs.has(c.address)).map(c => c.name);
  console.log(`  ${f.address}  ${String(f.size).padStart(6)}  ${f.name}` + (imports.length ? `  -> ${imports.slice(0, 5).join(', ')}` : ''));
}

const strings = b.strings({ regex: '(?i)(error|usage|password|https?://)', max: 20 });
console.log(`${strings.length} matching strings`);
return { functions: fns.map(f => ({ address: f.address, name: f.name, size: f.size })), strings: strings.map(s => s.value) };
