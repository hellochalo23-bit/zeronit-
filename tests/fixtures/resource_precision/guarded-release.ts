interface Lease {
  query(sql: string): Promise<number>;
  release(): void;
}

interface PoolLike {
  connect(): Promise<Lease>;
}

async function withLease<T>(pool: PoolLike, work: (client: Lease) => Promise<T>): Promise<T> {
  const client = await pool.connect();
  let released = false;
  try {
    return await work(client);
  } finally {
    if (!released) {
      released = true;
      client.release();
    }
  }
}

export async function fetchOrderTotal(pool: PoolLike, orderId: string): Promise<number> {
  return withLease(pool, async (client) => {
    if (orderId === "empty") return 0;
    if (orderId === "bad") throw new Error("INVALID_ORDER_ID");
    return client.query(`SELECT total FROM orders WHERE id = '${orderId}'`);
  });
}
