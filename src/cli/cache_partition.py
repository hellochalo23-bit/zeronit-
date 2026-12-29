"""Conservative AST proof that response Vary covers request-derived cache dimensions."""
import ast
import json
from pathlib import Path
import subprocess
import tempfile
import time

from .resource_budget import run_native
from .source_guards import LANGUAGES


def _span(row):
    data = row["range"]["byteOffset"]
    return data["start"], data["end"]


def _inside(row, outer):
    a, b = _span(row)
    x, y = _span(outer)
    return x <= a and b <= y


def _literal(row):
    try:
        value = ast.literal_eval(row["text"])
    except (ValueError, SyntaxError):
        return None
    return value if isinstance(value, str) else None


def _syntax(path, command, timeout):
    language = LANGUAGES[path.suffix.lower()]
    pair = {"pattern": {"context": "({$KEY: $VALUE})", "selector": "pair"}}
    declaration = {"kind": "variable_declarator", "all": [
        {"has": {"field": "name", "pattern": "$NAME"}},
        {"has": {"field": "value", "pattern": "$VALUE"}},
    ]}
    header = {"any": [{"pattern": p} for p in (
        "$REQUEST.headers.get($KEY)", "$REQUEST.headers.getAll($KEY)",
    )]}
    rules = [
        ("pair", pair), ("declaration", declaration),
        ("object", {"kind": "object"}), ("block", {"kind": "statement_block"}),
        ("function", {"kind": "function_declaration", "has": {"field": "name", "regex": "^GET$"}}),
        ("header", header),
        ("cookie", {"any": [{"pattern": "cookies()"}, {"pattern": "$REQUEST.cookies.get($KEY)"}]}),
        ("opaque", {"any": [{"pattern": "headers()"}, {"pattern": "$REQUEST.headers[$KEY]"},
                            {"pattern": "$REQUEST.headers.entries()"}, {"pattern": "$REQUEST.headers.forEach($$$ARGS)"}]}),
    ]
    with tempfile.TemporaryDirectory(prefix="zeronit-vary-") as directory, tempfile.TemporaryFile() as output:
        config = Path(directory) / "proof.yml"
        config.write_text("\n---\n".join(json.dumps(dict(id=key, language=language, severity="hint", rule=rule))
                                          for key, rule in rules), encoding="utf8")
        result = run_native([*command, "scan", "--rule", str(config), "--json=stream", "--threads", "1",
                             str(path)], stdout=output, stderr=subprocess.PIPE, timeout=timeout)
        if result.returncode not in (0, 1) or result.stderr or result.returncode == 1 and output.tell() == 0:
            raise ValueError("Vary AST proof incomplete")
        output.seek(0)
        rows = []
        while line := output.readline(2_000_001):
            if len(line) > 2_000_000:
                raise ValueError("Vary AST row limit exceeded")
            row = json.loads(line)
            if not isinstance(row, dict) or not {"ruleId", "range", "text"} <= row.keys():
                raise ValueError("Malformed Vary AST response")
            rows.append(row)
        return rows


def _proof(match, rows):
    variables = match.get("metaVariables", {}).get("single", {})
    options = variables.get("OPTIONS")
    if options is None:
        return False
    by_kind = {}
    for row in rows:
        by_kind.setdefault(row["ruleId"], []).append(row)

    def block(row):
        parents = [p for p in by_kind.get("block", []) if _inside(row, p)]
        return min(parents, key=lambda p: _span(p)[1] - _span(p)[0]) if parents else None

    at = block(match)
    if at is None:
        return False
    declarations = [d for d in by_kind.get("declaration", [])
                    if _span(d)[0] < _span(match)[0] and block(d) is not None and _span(block(d)) == _span(at)]

    def resolve(row):
        if row["text"].strip().isidentifier():
            candidates = [d for d in declarations if
                          d["metaVariables"]["single"]["NAME"]["text"] == row["text"].strip()]
            if len(candidates) != 1:
                return None
            row = candidates[0]["metaVariables"]["single"]["VALUE"]
        return next((o for o in by_kind.get("object", []) if _span(o) == _span(row)), None)

    def properties(obj):
        result = {}
        for pair in by_kind.get("pair", []):
            if not _inside(pair, obj):
                continue
            parents = [o for o in by_kind.get("object", []) if _inside(pair, o)]
            if _span(min(parents, key=lambda o: _span(o)[1] - _span(o)[0])) != _span(obj):
                continue
            single = pair["metaVariables"]["single"]
            key = _literal(single["KEY"]) or single["KEY"]["text"]
            if key.casefold() in result:
                return {}
            result[key.casefold()] = single["VALUE"]
        return result

    options = resolve(options)
    if options is None:
        return False
    headers = properties(options).get("headers")
    headers = resolve(headers) if headers else None
    if headers is None:
        return False
    vary = properties(headers).get("vary")
    vary = _literal(vary) if vary else None
    if vary is None:
        return False
    varies = {item.strip().casefold() for item in vary.split(",")}
    functions = [f for f in by_kind.get("function", []) if _inside(match, f)]
    if not functions:
        return False
    function = min(functions, key=lambda f: _span(f)[1] - _span(f)[0])
    needed = set()
    # Include every read in the handler, even one not used in the payload.
    # This over-approximation can retain a candidate but cannot prove safety
    # with only an unrelated Vary header.
    for row in by_kind.get("header", []):
        if not _inside(row, function):
            continue
        single = row["metaVariables"]["single"]
        if single["REQUEST"]["text"] not in ("req", "request"):
            return False
        key = _literal(single["KEY"])
        if key is None:
            return False
        needed.add(key.casefold())
    if any(_inside(r, function) for r in by_kind.get("cookie", [])):
        needed.add("cookie")
    if any(_inside(r, function) for r in by_kind.get("opaque", [])):
        return False
    return bool(needed) and needed <= varies


def filter_partitioned(matches, command, timeout):
    deadline = time.monotonic() + timeout
    cache = {}
    visible = []
    for match in matches:
        if not match.get("ruleId", "").startswith("frame-5-"):
            visible.append(match)
            continue
        path = Path(match["file"])
        if path not in cache:
            source = path.read_bytes()
            # A byte prefilter only skips expensive parsing when no Vary key exists.
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Vary verification deadline exceeded")
            cache[path] = _syntax(path, command, remaining) if b"vary" in source.lower() else []
        if not cache[path] or not _proof(match, cache[path]):
            visible.append(match)
    return visible
