"""Offline bounded pool with real lease accounting; no network or dependencies."""
import asyncio
import sys

class Pool:
    active = 0
    def getconn(self):
        if self.active >= 2:
            raise RuntimeError("FATAL_POOL_EXHAUSTED")
        self.active += 1
        return object()
    def putconn(self, conn):
        self.active -= 1

pool = Pool()
class Logger:
    def error(self, error):
        pass
logger = Logger()
class DatabaseService:
    def reset_state(self):
        raise RuntimeError("RESET_FAILED")
    async def handle_request(self):
        conn = pool.getconn()
        try:
            assert conn is not None
        finally:
            self.reset_state()
            pool.putconn(conn)

service = DatabaseService()
invoke = service.handle_request

async def main():
    for _ in range(10):
        try:
            await invoke()
        except RuntimeError as error:
            if str(error) == "FATAL_POOL_EXHAUSTED":
                print(str(error), file=sys.stderr)
                return 1
    assert pool.active == 0, "LEASE_ACCOUNTING_FAILED"
    print("CLEAN_POOL_REUSED")
    return 0

if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
