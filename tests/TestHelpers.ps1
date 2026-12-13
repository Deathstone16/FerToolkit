# Ayudantes comunes de las pruebas: aíslan TODO lo que Fer Toolkit escribe (informes, configuración, herramientas, scripts)
# en una carpeta temporal, para no tocar los datos reales del técnico.
$script:RepoRoot = Split-Path -Parent $PSScriptRoot
$script:ModulePsd1 = Join-Path $script:RepoRoot 'FerToolkit.psd1'

function New-FerTestEnv {
    param([string]$Name = 'fer-test')
    $root = Join-Path ([IO.Path]::GetTempPath()) ("$Name-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    $env:FER_REPORTS = Join-Path $root 'informes'
    $env:FER_CONFIG = Join-Path $root 'config\config.json'
    $env:FER_SCRIPTS = Join-Path $root 'scripts'
    if (-not $env:FER_TOOLS_KEEP) { $env:FER_TOOLS = Join-Path $root 'tools' }
    $root
}

function Remove-FerTestEnv {
    param([string]$Root)
    foreach ($v in 'FER_REPORTS', 'FER_CONFIG', 'FER_SCRIPTS') { Remove-Item "env:$v" -ErrorAction SilentlyContinue }
    if (-not $env:FER_TOOLS_KEEP) { Remove-Item env:FER_TOOLS -ErrorAction SilentlyContinue }
    if ($Root -and (Test-Path -LiteralPath $Root)) { Remove-Item -LiteralPath $Root -Recurse -Force -ErrorAction SilentlyContinue }
}

function Test-IsAdmin {
    ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-SharedToolsDir {
    # Herramientas descargadas una sola vez para todas las pruebas (evita bajar Hayabusa en cada ejecución).
    Join-Path ([IO.Path]::GetTempPath()) 'fer-test-tools'
}
