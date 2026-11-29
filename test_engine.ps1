$python = 'E:\Website\Python\python.exe'
$deps = 'E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\exception-verifier-remediation-2026-11-06\pytest-deps'
$astGrep = 'C:\Users\Shinra\AppData\Local\npm-cache\_npx\ba9c252e6628a0eb\node_modules\@ast-grep\cli-win32-x64-msvc\ast-grep.exe'
foreach ($path in @($python, $deps, $astGrep)) {
    if (-not (Test-Path -LiteralPath $path)) {
        Write-Error "Required engine test dependency is missing at $path"
        exit 2
    }
}
$priorPythonPath = $env:PYTHONPATH
$priorAstGrep = $env:ZERONIT_AST_GREP
Push-Location -LiteralPath $PSScriptRoot
try {
    $env:PYTHONPATH = if ($priorPythonPath) { "$deps;$priorPythonPath" } else { $deps }
    $env:ZERONIT_AST_GREP = $astGrep
    & $python -m pytest tests/ @args
    $code = $LASTEXITCODE
}
finally {
    $env:PYTHONPATH = $priorPythonPath
    $env:ZERONIT_AST_GREP = $priorAstGrep
    Pop-Location
}
exit $code

