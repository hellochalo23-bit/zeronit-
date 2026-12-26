"""The importer prefilter may reduce work, but never hide a loader edge."""

from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

from src.cli import frame_imports
from src.cli.frame_imports import ImportProof, FrameProbeError
from src.cli.scanner import ZeroNitScanner


class ImporterPrefilter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.command = ZeroNitScanner._resolve_ast_grep_command()

    def test_importer_can_finish_slow_selection_within_the_callers_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            subprocess.run(
                ["git", "init", "-q", str(root)], check=True, capture_output=True
            )
            target = root / "Client.tsx"
            target.write_text(
                "export default function Client(){return window.location.href;}",
                encoding="utf8",
            )
            (root / "entry.tsx").write_text(
                'import dynamic from "next/dynamic";const C=dynamic(()=>import("./Client"),{ssr:false});',
                encoding="utf8",
            )
            real_read = Path.read_bytes
            for timeout in (40, 10):
                clock = [100.0]
                delayed = [False]

                def slow_read(path):
                    raw = real_read(path)
                    if path == target and not delayed[0]:
                        delayed[0] = True
                        clock[0] += 20
                    return raw

                with patch.object(
                    frame_imports, "time", SimpleNamespace(monotonic=lambda: clock[0])
                ):
                    proof = ImportProof(root, self.command, timeout)
                    with patch.object(Path, "read_bytes", slow_read):
                        if timeout == 40:
                            self.assertTrue(proof.client_only(target))
                        else:
                            with self.assertRaises(FrameProbeError):
                                proof.client_only(target)

    def test_only_substring_noise_is_removed_from_the_native_inventory(self):
        cases = {
            "required": ("const schema = value.required();", False),
            "requires": ("const requires = true;", False),
            "requirement": ("const requirement = 1;", False),
            "plain": ("require(path);", True),
            "commented": ("require /*comment*/ (path);", True),
            "alias": ("const load = require; load(path);", True),
            "member": ("module.require(path);", True),
            "bracket": ('module["require"](path);', True),
            "escaped_property": (r'module["requ\u0069re"](path);', True),
            "factory": ("createRequire(import.meta.url)(path);", True),
            "factory_alias": (
                'import {createRequire as make} from "node:module"; make(base)(path);',
                True,
            ),
            "escaped_identifier": (r"requ\u0069re(path);", True),
            "dollar": ("$require(path);", True),
            "unicode": ("πrequire(path);", True),
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            subprocess.run(
                ["git", "init", "-q", str(root)], check=True, capture_output=True
            )
            target = root / "Client.tsx"
            target.write_text(
                "export default function Client(){return window.location.href;}",
                encoding="utf8",
            )
            for name, (source, _) in cases.items():
                (root / (name + ".ts")).write_text(source, encoding="utf8")
            proof = ImportProof(root, self.command, 15)
            with patch.object(proof, "_query", return_value=[]) as query:
                proof._index({target})
            selected = {p.stem for p in query.call_args.args[0]}
            self.assertEqual(
                selected,
                {"Client"} | {name for name, (_, keep) in cases.items() if keep},
            )

    def test_opaque_loaders_still_prevent_client_only_suppression(self):
        cases = [
            "require(variable);",
            "const load = require; load(variable);",
            "module.require(variable);",
            'module["require"](variable);',
            r"requ\u0069re(variable);",
            'import {createRequire as make} from "node:module"; const load=make(import.meta.url);load(variable);',
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            subprocess.run(
                ["git", "init", "-q", str(root)], check=True, capture_output=True
            )
            target = root / "Client.tsx"
            target.write_text(
                "export default function Client(){return window.location.href;}",
                encoding="utf8",
            )
            (root / "safe.tsx").write_text(
                'import dynamic from "next/dynamic";const C=dynamic(()=>import("./Client"),{ssr:false});',
                encoding="utf8",
            )
            other = root / "opaque.ts"
            for source in cases:
                with self.subTest(source=source):
                    other.write_text(source, encoding="utf8")
                    self.assertFalse(
                        ImportProof(root, self.command, 15).client_only(target)
                    )
