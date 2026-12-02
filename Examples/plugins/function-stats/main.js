// Function Stats: a JavaScript plugin for See (docs/plugins.md).
// The entry script runs fresh for every invocation; it only registers handlers.

plugin.command('largest-functions', ctx => {
  const fns = ctx.binary.functions({ sort: 'size', max: 10 });
  for (const f of fns) console.log(`${f.address}  ${String(f.size).padStart(6)}  ${f.name}`);
  return `${fns.length} largest functions logged`;
});

plugin.addressAction('callers-of-here', ctx => {
  const b = ctx.binary;
  const fn = b.function(ctx.address);
  const callers = b.callers(fn.address);
  for (const c of callers) b.bookmark(c.address, `calls ${fn.name}`, ['callers']);
  return `bookmarked ${callers.length} callers of ${fn.name}`;
});

plugin.analysisPass('tag-leaf-functions', ctx => {
  const b = ctx.binary;
  const fns = b.functions();
  let tagged = 0;
  fns.forEach((f, i) => {
    if (i % 25 === 0) { ctx.progress(i / fns.length, f.name); ctx.checkCancelled(); }
    if (b.callees(f.address).length === 0) { b.bookmark(f.address, 'leaf function', ['leaf']); tagged++; }
  });
  return `${tagged} leaf functions`;
});

plugin.panel('size-table', ctx => {
  const fns = ctx.binary.functions({ sort: 'size', max: 200 });
  return plugin.table(['Address', 'Name', 'Size', 'Blocks'], fns.map(f => [f.address, f.name, f.size, f.blocks]),
                      `${fns.length} largest functions`);
});

plugin.on('rename', event => {
  console.log(`renamed ${event.address}: ${event.old_name || '(auto)'} -> ${event.name || '(auto)'}`);
});

plugin.tool('function_size_histogram', (args, ctx) => {
  const buckets = { '<64': 0, '<256': 0, '<1024': 0, '<4096': 0, '>=4096': 0 };
  for (const f of see.binaryHandle(args.binary_id).functions()) {
    const s = f.size;
    buckets[s < 64 ? '<64' : s < 256 ? '<256' : s < 1024 ? '<1024' : s < 4096 ? '<4096' : '>=4096']++;
  }
  return { buckets };
});
