// Print the call tree under a function (default: main) to a fixed depth, with a short
// decompiled preview of the root. Shows see.tools.* wrappers and SeeError handling.
// Usage: see script Examples/scripts/call_tree.js --binary /bin/ls -- main 2
const root = see.args[0] || 'main';
const depth = Number(see.args[1] || 2);
const b = see.current();

let preview;
try {
  preview = b.decompile(root).code.split('\n').slice(0, 12).join('\n');
} catch (e) {
  if (!(e instanceof see.SeeError)) throw e;
  console.warn(`decompile failed: ${e.code}: ${e.message}` + (e.remediation ? ` (${e.remediation})` : ''));
}
if (preview) console.log(preview + '\n…');

const seen = new Set();
function walk(addr, name, level) {
  console.log('  '.repeat(level) + name + ' ' + addr);
  if (level >= depth || seen.has(addr)) return;
  seen.add(addr);
  for (const c of see.tools.callees({ address: addr }).callees) walk(c.address, c.name, level + 1);
}
const start = see.tools.resolve({ query: root });
walk(start.function_start || start.address, start.function || root, 0);
return { root: start.address, visited: seen.size };
