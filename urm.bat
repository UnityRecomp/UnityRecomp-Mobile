@echo off
setlocal
pushd "%~dp0" || exit /b 1
python -B "%~dp0tools\urm.py" %*
set "urm_result=%errorlevel%"
popd
exit /b %urm_result%
