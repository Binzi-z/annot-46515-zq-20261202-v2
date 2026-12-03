# Windows 一键检查：运行全部测试、证书检查器与规模基准
# 用法：在仓库根目录执行  powershell -ExecutionPolicy Bypass -File run_checks.ps1
$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot
python run_all.py
exit $LASTEXITCODE
