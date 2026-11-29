async function run() {
  const client = await pool.connect();
  try {
    await query(client);
  } finally {
    try {
      externalService.flush();
    } catch (error) {
      throw error;
    }
    client.release();
  }
}
