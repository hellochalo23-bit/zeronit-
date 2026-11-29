import { BrokenBase as Parent } from "./broken_base.js";

class Worker extends Parent {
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
