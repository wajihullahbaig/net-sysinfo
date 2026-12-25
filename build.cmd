@echo off
setlocal enabledelayedexpansion

echo [1/3] Type-checking and compiling TypeScript frontend...
node "%~dp0node_modules\typescript\bin\tsc" -p "%~dp0tsconfig.json"
if errorlevel 1 (
    echo TypeScript compilation failed.
    exit /b 1
)

echo [2/3] Packing embedded single-file UI header...
node "%~dp0tools\embed_ui.js"
if errorlevel 1 (
    echo UI embedding failed.
    exit /b 1
)

echo [3/3] Compiling native C++20 standalone binary with MSVC...
set "VCVARS=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS%" (
    for /f "usebackq tokens=*" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -property installationPath`) do (
        set "VCVARS=%%i\VC\Auxiliary\Build\vcvars64.bat"
    )
)

if not exist "%VCVARS%" (
    echo Could not locate vcvars64.bat
    exit /b 1
)

call "%VCVARS%" >nul
if not exist "%~dp0build\obj" mkdir "%~dp0build\obj"

cl.exe /nologo /std:c++20 /O2 /MT /EHsc /utf-8 /W4 ^
    /I "%~dp0include" ^
    /I "%~dp0build\generated" ^
    /I "%~dp0third_party\spdlog\include" ^
    /Fo"%~dp0build\obj\\" ^
    /Fe"%~dp0net-profiler.exe" ^
    "%~dp0src\backend\main.cpp" ^
    "%~dp0src\backend\logger.cpp" ^
    "%~dp0src\backend\packet_parse.cpp" ^
    "%~dp0src\backend\capture.cpp" ^
    "%~dp0src\backend\process_map.cpp" ^
    "%~dp0src\backend\profiler.cpp" ^
    "%~dp0src\backend\clustering.cpp" ^
    "%~dp0src\backend\geoip.cpp" ^
    "%~dp0src\backend\traceroute.cpp" ^
    "%~dp0src\backend\url_probe.cpp" ^
    "%~dp0src\backend\sys_audit.cpp" ^
    "%~dp0src\backend\server.cpp" ^
    /link ws2_32.lib iphlpapi.lib dnsapi.lib winhttp.lib shell32.lib

if errorlevel 1 (
    echo MSVC compilation failed.
    exit /b 1
)

echo Build succeeded: %~dp0net-profiler.exe
exit /b 0
