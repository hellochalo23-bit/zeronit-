async function run() {
  const client = await pool.connect();
  try {
    await query(client);
  } finally {
    externalService.flush().catch(error => { console.error(error); });
    client.release();
  }
}
