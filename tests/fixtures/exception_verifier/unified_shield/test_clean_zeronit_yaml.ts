import { flushAudit as flush } from "@corp/audit";

async function run() {
  const client = await pool.connect();
  try {
    await query(client);
  } finally {
    flush();
    client.release();
  }
}
