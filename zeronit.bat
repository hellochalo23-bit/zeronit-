@echo off
if "%ZERONIT_AST_GREP%"=="" (
  if exist "C:\Users\%USERNAME%\AppData\Local\npm-cache\_npx\e6d901eb185971ce\node_modules\@ast-grep\cli-win32-x64-msvc\ast-grep.exe" (
    set "ZERONIT_AST_GREP=C:\Users\%USERNAME%\AppData\Local\npm-cache\_npx\e6d901eb185971ce\node_modules\@ast-grep\cli-win32-x64-msvc\ast-grep.exe"
  )
)
if exist "E:\Website\Python\python.exe" (
  "E:\Website\Python\python.exe" "%~dp0zeronit.py" %*
) else (
  python "%~dp0zeronit.py" %*
)
