// Offline bounded pool: exhausted leases reproduce the outage without a server.
const pool = {
  active: 0,
  async connect() {
    if (this.active >= 2) throw new Error("FATAL_POOL_EXHAUSTED");
    this.active++;
    return { query: async (_sql: string) => 1, release: () => { this.active--; } };
  }
};
const logger = { error: (_e: unknown) => {}, info: (_e: unknown) => {} };
class DatabaseService {
  private active = false;
  private resetState() { throw new Error("RESET_FAILED"); }
  async handleRequest() {
  const client = await pool.connect();
  try { await client.query("SELECT 1"); }
  finally { this.resetState(); client.release(); }
}
}
const service = new DatabaseService();
const invoke = () => service.handleRequest();

async function main() {
  for (let i = 0; i < 10; i++) {
    try { await invoke(); }
    catch (e) {
      if (e instanceof Error && e.message === "FATAL_POOL_EXHAUSTED") {
        console.error(e.message); process.exitCode = 1; return;
      }
    }
  }
  if (pool.active !== 0) throw new Error("LEASE_ACCOUNTING_FAILED");
  console.log("CLEAN_POOL_REUSED");
}
main().catch(e => { console.error(e); process.exitCode = 2; });
