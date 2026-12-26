"""Domain 1 regressions for typed declarations and callback-local exception handling."""
import unittest

from src.cli.scanner import ZeroNitScanner


class ConcurrencyRegressions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanner = ZeroNitScanner(scope="all")

    def check_lines(self, source, language, rule, expected):
        result = self.scanner.scan_snippet(source, language)
        self.assertFalse(result.has_error, result.error_message or result.skipped_files)
        hits = [(m.rule_id, m.match_data["range"]["start"]["line"] + 1)
                for m in result.matches]
        self.assertEqual(hits, [(rule, n) for n in expected])

    def test_typed_global_update(self):
        self.check_lines("""import asyncio
slots = 0
lock = asyncio.Lock()
async def reserve(n: int) -> int:
    global slots
    before = slots
    await asyncio.sleep(0)
    slots = before + n
    return slots
async def partial(n: int) -> int:
    global slots
    before = slots
    await asyncio.sleep(0)
    async with lock:
        slots = before + n
    return slots
async def protected(n: int) -> int:
    global slots
    async with lock:
        before = slots
        await asyncio.sleep(0)
        slots = before + n
    return slots
""", "python", "ca-1-asyncio-state", [8, 15])

    def test_typed_blocking_and_nested_sync_helper(self):
        self.check_lines("""import asyncio
import time
async def backoff(delay: float) -> list[int]:
    if delay > 0:
        time.sleep(delay)
    return []
async def safe(delay: float) -> None:
    def worker():
        time.sleep(delay)
    await asyncio.to_thread(worker)
""", "python", "ca3-event-loop-blocking-python", [5])

    def test_typed_async_helper(self):
        self.check_lines("""async function write(n: number): Promise<void> { await save(n); }
function syncWrite(n: number): void { console.log(n); }
async function run(items: number[]) {
  await items.map(async (n) => write(n));
  await Promise.all(items.map(async (n) => write(n)));
  items.map(async (n) => syncWrite(n));
}
""", "typescript", "ca-2-foreach-async", [4])

    def test_only_protected_operations_are_suppressed(self):
        cases = [
            ("try { await save(n); } catch (err) { throw err; }", True),
            ("try { await log(n); } catch {} await save(n);", True),
            ("await save(n); try { await log(n); } catch {}", True),
            ("try { await save(n); } catch (err) { record(err); }", False),
            ("try { if (n) throw Error(); } catch { record(n); }", False),
            ("try { await save(n); } finally { cleanup(); }", True),
            ("try { await save(n); } catch {} finally { await cleanup(); }", True),
            ("try { try { await save(n); } catch (e) { throw e; } } catch {}", False),
            ("try { await save(n); } catch { await retry(n); }", True),
            ("try { await save(n); } catch {} const inner = async () => { throw Error(); };", False),
        ]
        for language in ("typescript", "javascript"):
            rule = "ca-2-foreach-async" + ("-javascript" if language == "javascript" else "")
            for method in ("forEach", "map"):
                with self.subTest(language=language, method=method):
                    lines = ["try { items." + method + "(async n => { " + body + " }); } catch {}"
                             for body, _ in cases]
                    self.check_lines("\n".join(lines), language, rule,
                                     [i for i, (_, bad) in enumerate(cases, 1) if bad])
