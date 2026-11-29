export async function flushMetricsAndSources(items, loadSource, flushVerb, processItem) {
  await Promise.all(['local', 'registry', 'module'].map(src => loadSource(src)));
  await Promise.all(Object.keys({ GET: 1, POST: 2 }).map(verb => flushVerb(verb)));
  const batchSize = 10;
  for (let i = 0; i < items.length; i += batchSize) {
    await Promise.all(items.slice(i, i + batchSize).map(item => processItem(item)));
  }
}
