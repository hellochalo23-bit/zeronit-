export async function processWebhook(records, db, tenants) {
  await Promise.all(records.map(record => db.execute('INSERT INTO events VALUES (?)', [record.payload])));
  for (const tenant of tenants) {
    await Promise.all(records.map(record => db.write(tenant, record)));
  }
  await Promise.all(Object.keys(records).map(key => db.write(key)));
  await Promise.all([...records].map(record => db.write(record)));
}
