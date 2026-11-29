import CleanBase from "./clean_base";

class Worker extends CleanBase {
    async run() {
        const client = await pool.connect();
        try {
            await query(client);
        } finally {
            this.cleanup();
            client.release();
        }
    }
}
