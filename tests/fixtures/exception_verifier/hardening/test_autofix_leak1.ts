function cleanup() {
    throw new Error("échec de nettoyage");
}

async function run() {
    const client = await pool.connect();
    try {
        await query(client);
    } finally {
        cleanup();
        client.release();
    }
}
