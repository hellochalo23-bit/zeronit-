import { sendTelemetry } from "@untrusted/telemetry";

async function run() {
  const client = await pool.connect();
  try {
    await query(client);
  } finally {
    sendTelemetry();
    client.release();
  }
}
