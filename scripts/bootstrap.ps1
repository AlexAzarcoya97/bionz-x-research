# One-command host setup for Windows: repository virtual environment,
# dependencies and host path pinning. Counterpart of bootstrap.sh. Safe to
# re-run; it creates or updates venv\ but never deletes user data or artifacts.
$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot
Write-Host "host    windows/$env:PROCESSOR_ARCHITECTURE"
Write-Host "repo    $RepoRoot"

$BasePy = if ($env:BOOTSTRAP_PYTHON) { $env:BOOTSTRAP_PYTHON } else { "python" }
$VenvPy = Join-Path $RepoRoot "venv\Scripts\python.exe"
if (Test-Path $VenvPy) {
    Write-Host "venv    existing $RepoRoot\venv"
} else {
    Write-Host "venv    creating $RepoRoot\venv"
    & $BasePy -m venv (Join-Path $RepoRoot "venv")
}
$VenvPy = Join-Path $RepoRoot "venv\Scripts\python.exe"
& $VenvPy -m pip install --upgrade pip | Out-Null
Write-Host "venv    installing requirements-tools.txt"
& $VenvPy -m pip install -r (Join-Path $RepoRoot "requirements-tools.txt")

Write-Host "host    pinning paths to artifacts\.host-state\<platform>\hostconfig.json"
& $VenvPy -m tools.research.a6700_env --write-config

Write-Host "host    writing MCP client config (.mcp.json, .cursor\, .vscode\)"
& $VenvPy -m tools.research.mcp_config write

Write-Host ""
& $VenvPy -m tools.research.a6700_env
Write-Host ""
Write-Host "next steps"
Write-Host "  `"$VenvPy`" -m tools.research.a6700_preflight"
Write-Host "  `"$VenvPy`" -m tools.research.ghidra_mcp env"
