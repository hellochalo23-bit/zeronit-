"""Resource cleanup/retention precision, with unsafe near-matches retained."""
from pathlib import Path
import tempfile
import unittest

from src.cli.scanner import ZeroNitScanner

FIXTURES=Path(__file__).parent/'fixtures'/'resource_precision'


class ResourcePrecision(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanner=ZeroNitScanner(scope='all')

    def hits(self, source, family):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'source.ts';path.write_text(source,encoding='utf8')
            result=self.scanner.scan_paths([path])
            self.assertFalse(result.has_error,result.error_message)
            return [m for m in result.matches if m.rule_id==family]

    def test_original_guarded_lease_is_silent(self):
        source=(FIXTURES/'guarded-release.ts').read_text(encoding='utf8')
        self.assertEqual(len(self.hits(source,'leak-1-connection-pool-typescript')),0)

    def test_original_bounded_map_is_silent(self):
        source=(FIXTURES/'bounded-map.ts').read_text(encoding='utf8')
        self.assertEqual(len(self.hits(source,'leak-5-unbounded-cache-typescript')),0)

    def test_unsafe_guarded_lease_variants_remain_visible(self):
        source=(FIXTURES/'guarded-release.ts').read_text(encoding='utf8')
        variants={
            'starts released':source.replace('let released = false','let released = true'),
            'mutated in try':source.replace('return await work(client);','released = true; return await work(client);'),
            'eval mutation':source.replace('return await work(client);','eval("released = true"); return await work(client);'),
            'parenthesized eval':source.replace('return await work(client);','(eval)("released = true"); return await work(client);'),
            'non-null eval':source.replace('return await work(client);','eval!("released = true"); return await work(client);'),
            'escaped mutation':source.replace('return await work(client);',r'rel\u0065ased = true; return await work(client);'),
            'destructured mutation':source.replace('return await work(client);','({ released } = { released: true }); return await work(client);'),
            'loop destructured mutation':source.replace('return await work(client);','for ({ released } of [{ released: true }]) {} return await work(client);'),
            'checkout callback escapes flag':source.replace('pool.connect()','pool.connect(() => { released = true; })'),
            'closure mutation':source.replace('return await work(client);','const mutate = () => { released = true; }; mutate(); return await work(client);'),
            'inverted guard':source.replace('if (!released)','if (released)'),
            'wrong lease':source.replace('client.release();','other.release();'),
            'throw before release':source.replace('released = true;','released = true; throw new Error("RESET_FAILED");'),
            'conditional release':source.replace('client.release();','if (shouldRelease) client.release();'),
        }
        for name,text in variants.items():
            with self.subTest(name=name):
                self.assertTrue(self.hits(text,'leak-1-connection-pool-typescript'))

    def test_unsafe_or_unproven_cache_variants_remain_visible(self):
        source=(FIXTURES/'bounded-map.ts').read_text(encoding='utf8')
        variants={
            'never enters loop':source.replace('sessionCache.size >= MAX_SESSIONS','sessionCache.size < 0'),
            'unconditional break':source.replace('const oldest = sessionCache.keys().next().value;','break; const oldest = sessionCache.keys().next().value;'),
            'wrong map deleted':source.replace('sessionCache.delete(oldest)','otherCache.delete(oldest)'),
            'wrong key deleted':source.replace('sessionCache.delete(oldest)','sessionCache.delete("fixed")'),
            'conditional delete':source.replace('sessionCache.delete(oldest);','if (evict) sessionCache.delete(oldest);'),
            'dynamic capacity':source.replace('const MAX_SESSIONS = 8;','const MAX_SESSIONS = runtimeLimit;'),
            'capacity parameter shadows module':source.replace('value: string): void','value: string, MAX_SESSIONS: number): void'),
            'cache parameter shadows module':source.replace('value: string): void','value: string, sessionCache: Map<string,string>): void'),
            'recency creates missing key':source.replace('if (existing === undefined) return undefined;',''),
            'recency inserts different key':source.replace('sessionCache.set(key, existing);','sessionCache.set(key + "new", existing);'),
            'undefined is shadowed': 'const undefined = "k-0";\n'+source,
            'escaped capacity parameter':source.replace('value: string): void',r'value: string, MAX_SESS\u0049ONS: number): void'),
            'custom Map constructor':'class Map<K,V> { has(k:K){return false;} delete(k:K){} set(k:K,v:V){} get(k:K){return 1;} keys(){return {next(){return {value:"fixed"};}};} size=0;}\n'+source,
            'prototype mutation':'Object.assign(Map.prototype, {delete() { return false; }});\n'+source,
        }
        for name,text in variants.items():
            with self.subTest(name=name):
                self.assertTrue(self.hits(text,'leak-5-unbounded-cache-typescript'))
