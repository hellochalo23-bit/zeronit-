"""Offline stripe/stripe-node #2928 replay; supply exact parent/repair archives and tsc."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PROBE = r'''
const path = require('node:path');
const buildDir = path.resolve(process.argv[1]);
const { NodePlatformFunctions } = require(path.join(buildDir, 'platform/NodePlatformFunctions.js'));
const { createWebhooks } = require(path.join(buildDir, 'Webhooks.js'));
const platform = new NodePlatformFunctions();
const webhooks = createWebhooks(platform);
const secret = 'whsec_test_secret';
const payload = JSON.stringify({ id: 'evt_test_1', object: 'event' });
const validHeader = webhooks.generateTestHeaderString({ payload, secret });
const badNonAsciiHeader = 't=1,v1=' + 'a'.repeat(63) + '\u00e9';
const badAsciiHeader = 't=1,v1=' + 'a'.repeat(64);
const badShortHeader = 't=1,v1=short';

const results = [];
for (let i = 0; i < 3; i++) {
  for (const mode of ['non-ascii-64', 'direct-non-ascii', 'valid', 'wrong-ascii-64', 'short-ascii']) {
    try {
      if (mode === 'direct-non-ascii') {
        const eq = platform.secureCompare('cafe', 'caf\u00e9');
        results.push({ iteration: i, case: mode, state: 'returned', value: eq });
      } else if (mode === 'valid') {
        const ev = webhooks.constructEvent(payload, validHeader, secret);
        results.push({ iteration: i, case: mode, state: 'verified', id: ev.id });
      } else {
        const hdr = mode === 'non-ascii-64' ? badNonAsciiHeader : mode === 'wrong-ascii-64' ? badAsciiHeader : badShortHeader;
        webhooks.constructEvent(payload, hdr, secret, 0);
        results.push({ iteration: i, case: mode, state: 'unexpected-pass' });
      }
    } catch (err) {
      results.push({
        iteration: i,
        case: mode,
        state: 'threw',
        name: err.name,
        type: err.type || null,
        code: err.code || null,
      });
    }
  }
}
console.log(JSON.stringify({ node: process.version, results }));
'''


def fingerprint(src_dir: Path) -> str:
    digest = sha256()
    for path in sorted(src_dir.rglob("*.ts"), key=lambda p: p.relative_to(src_dir).as_posix()):
        if path.is_symlink():
            raise ValueError("Symlink in application package")
        digest.update(path.relative_to(src_dir).as_posix().encode("utf-8") + b"\0" + sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node", default="node")
    parser.add_argument("--tsc", type=Path, required=True, help="Path to local typescript/bin/tsc script")
    parser.add_argument("--parent", type=Path, required=True)
    parser.add_argument("--repair", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    manifest = json.loads((ROOT / "tests/fixtures/timing_safe_equal/manifest.json").read_text(encoding="utf-8"))["stripe_node"]
    receipt = {}
    with tempfile.TemporaryDirectory() as build_root:
        for state in ("parent", "repair"):
            source = getattr(args, state).resolve()
            src_dir = source / "src"
            before = fingerprint(src_dir)
            if before != manifest[state]["package_sha256"]:
                raise ValueError(f"{state} package differs from the reviewed exact revision")
            out_dir = Path(build_root) / state
            subprocess.run(
                [
                    args.node, str(args.tsc.resolve()),
                    "-p", str(source / "tsconfig.json"),
                    "--outDir", str(out_dir),
                    "--module", "commonjs",
                    "--moduleResolution", "node",
                    "--target", "es2022",
                    "--skipLibCheck",
                    "--noEmitOnError", "false",
                ],
                capture_output=True, text=True, encoding="utf-8", timeout=120,
            )
            if not (out_dir / "platform" / "NodePlatformFunctions.js").is_file():
                raise RuntimeError(f"Failed to compile {state} stripe-node sources")
            proc = subprocess.run(
                [args.node, "-e", PROBE, str(out_dir)],
                capture_output=True, text=True, encoding="utf-8", timeout=30, check=True,
            )
            data = json.loads(proc.stdout)
            results = data.get("results")
            if not isinstance(results, list) or len(results) != 15:
                raise AssertionError({"state": state, "expected_results": 15, "got": len(results) if isinstance(results, list) else results})
            mode_counts = {}
            for row in results:
                case = row["case"]
                mode_counts[case] = mode_counts.get(case, 0) + 1
                if case == "non-ascii-64":
                    if state == "parent":
                        if row["state"] != "threw" or row["name"] != "RangeError" or row["code"] != "ERR_CRYPTO_TIMING_SAFE_EQUAL_LENGTH":
                            raise AssertionError(row)
                    else:
                        if row["state"] != "threw" or row["type"] != "StripeSignatureVerificationError":
                            raise AssertionError(row)
                elif case == "direct-non-ascii":
                    if state == "parent":
                        if row["state"] != "threw" or row["name"] != "RangeError" or row["code"] != "ERR_CRYPTO_TIMING_SAFE_EQUAL_LENGTH":
                            raise AssertionError(row)
                    else:
                        if row["state"] != "returned" or row["value"] is not False:
                            raise AssertionError(row)
                elif case == "valid":
                    if row["state"] != "verified" or row["id"] != "evt_test_1":
                        raise AssertionError(row)
                elif case in ("wrong-ascii-64", "short-ascii"):
                    if row["state"] != "threw" or row["type"] != "StripeSignatureVerificationError":
                        raise AssertionError(row)
                else:
                    raise AssertionError(row)
            expected_modes = {
                "non-ascii-64": 3,
                "direct-non-ascii": 3,
                "valid": 3,
                "wrong-ascii-64": 3,
                "short-ascii": 3,
            }
            if mode_counts != expected_modes:
                raise AssertionError({"state": state, "expected_modes": expected_modes, "mode_counts": mode_counts})
            if fingerprint(src_dir) != before:
                raise ValueError("Application package changed during replay")
            target_file = src_dir / "platform/NodePlatformFunctions.ts"
            if sha256(target_file.read_bytes()).hexdigest() != manifest[state]["source_sha256"]:
                raise ValueError(f"{state} NodePlatformFunctions.ts differs from manifest source_sha256")
            scan = subprocess.run(
                [sys.executable, "-B", str(ROOT / "zeronit.py"), "scan", str(target_file), "--scope", "all", "--json"],
                capture_output=True, text=True, encoding="utf-8", timeout=60,
            )
            wire = json.loads(scan.stdout)
            expected = 1 if state == "parent" else 0
            if (
                scan.returncode != expected
                or wire.get("clean") is not (state == "repair")
                or len(wire["matches"]) != expected
                or wire.get("ruleSuppressedFindings", 0) != 0
                or wire.get("errorMessage")
                or wire.get("skippedFiles")
            ):
                raise AssertionError({"state": state, "exit": scan.returncode, "scan": wire})
            if expected:
                match = wire["matches"][0]
                ver = match["match"].get("verification", {})
                if (
                    match["ruleId"] != "learned-timing-unsafe-secret-typescript"
                    or match["match"]["range"]["start"]["line"] + 1 != 127
                    or ver.get("stage") != "node-timing-safe-equal-length"
                    or ver.get("stringLengthGuardOnly") is not True
                ):
                    raise AssertionError(wire)
            if sha256(target_file.read_bytes()).hexdigest() != manifest[state]["source_sha256"]:
                raise ValueError(f"{state} NodePlatformFunctions.ts changed during CLI scan")
            if fingerprint(src_dir) != before:
                raise ValueError("Application package changed during CLI scan")
            receipt[state] = {
                "revision": manifest[state]["revision"],
                "package_sha256": before,
                "application": data,
                "scan": wire,
            }
    args.out.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print("Passed: 6 original RangeError crashes, 6 repaired clean rejections, 18 controls; original scan 1 / repair scan 0.")


if __name__ == "__main__":
    main()
