@echo off
setlocal
set "SCRIPT_DIR=%~dp0"
pushd "%SCRIPT_DIR%" >nul
where python >nul 2>nul
if %ERRORLEVEL%==0 (
    python -m fireblock %*
    set "EXIT_CODE=%ERRORLEVEL%"
) else (
    where py >nul 2>nul
    if %ERRORLEVEL%==0 (
        py -3 -m fireblock %*
        set "EXIT_CODE=%ERRORLEVEL%"
    ) else (
        echo Error: Python 3.9+ is required to run Fireblock. 1>&2
        set "EXIT_CODE=1"
    )
)
popd >nul
exit /b %EXIT_CODE%
