@echo off
title [VorteX] WG.DokoonData.cv v4.0.0 - AmneziaWG ^& MASQUE H3/H2 Scanner
echo ============================================================================
echo   [VorteX] WG.DokoonData.cv v4.0.0 - AmneziaWG ^& MASQUE H3/H2 Scanner
echo   Protocols: WG ^| AWG 1.0/1.5/2.0 ^| MASQUE H3 ^& H2 ^| PattN STUN Opener
echo   Created by: VorteX (https://wg.dokoondata.cv)
echo ============================================================================
echo.

if not exist "%~dp0VorteX_AWG_Probe.py" (
  echo [ERROR] VorteX_AWG_Probe.py was not found next to this .bat file!
  echo Please put both VorteX_AWG_Probe.py and Run_VorteX_AWG_Probe.bat in the same folder.
  echo.
  pause
  exit /b 1
)

where python >nul 2>nul
if %errorlevel% neq 0 (
  where py >nul 2>nul
  if %errorlevel% neq 0 (
    echo [ERROR] Python 3 is not installed or not in PATH.
    echo Download Python 3 from https://www.python.org/downloads/
    echo Check "Add Python to PATH" during installation.
    echo.
    pause
    exit /b 1
  ) else (
    py -3 "%~dp0VorteX_AWG_Probe.py" %*
  )
) else (
  python "%~dp0VorteX_AWG_Probe.py" %*
)

echo.
echo Finished! Check VorteX_PattN_MASQUE_*.json, VorteX_AWG15_*.conf, VorteX_AWG20_*.conf, and awg_probe_results.json
pause
