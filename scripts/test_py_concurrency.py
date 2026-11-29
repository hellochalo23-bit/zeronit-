import subprocess
import tempfile
import os

code = """
async def increment(key):
    async with cache_lock:
        cache[key] = 1
"""

with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
    f.write(code)
    name = f.name

cmd = ["cmd.exe", "/c", "npx", "-p", "@ast-grep/cli", "ast-grep", "run", "--lang", "python", "-p", "async with $LOCK: $$$BODY", "--debug-query=ast", name]
res = subprocess.run(cmd, capture_output=True, text=True)
print("AST output:")
print(res.stdout)
print(res.stderr)
os.unlink(name)
