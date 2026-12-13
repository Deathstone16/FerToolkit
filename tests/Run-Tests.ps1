<#
.SYNOPSIS
    Ejecuta las pruebas de Fer Toolkit con Pester 5+.
.DESCRIPTION
    Tipos de prueba (etiquetas):
      Static       sintaxis, codificación, manifiesto, PSScriptAnalyzer, reglas de seguridad     (rápido)
      Unit         funciones con datos simulados (mocks), sin tocar el sistema                   (rápido)
      Integration  auditorías y ejecuciones reales contra ESTE equipo, en carpetas temporales    (1-3 min)
      Remote       sesión remota simulada (loopback con PowerShell 7 -> Windows PowerShell)      (necesita pwsh)
      Menu         el menú interactivo con entradas simuladas
      Admin        pruebas que necesitan administrador (se omiten si no lo eres; ideal en una VM)
    Pester y PSScriptAnalyzer se buscan primero en tests\.deps (se descargan ahí con -InstallDeps).
.EXAMPLE
    .\tests\Run-Tests.ps1                      # todo menos Admin
.EXAMPLE
    .\tests\Run-Tests.ps1 -Tag Static, Unit    # solo lo rápido
.EXAMPLE
    .\tests\Run-Tests.ps1 -InstallDeps          # descarga Pester y PSScriptAnalyzer a tests\.deps
#>
[CmdletBinding()]
param(
    [string[]]$Tag,
    [string[]]$ExcludeTag,
    [switch]$InstallDeps,
    [ValidateSet('None', 'Normal', 'Detailed', 'Diagnostic')][string]$Output = 'Detailed'
)
$ErrorActionPreference = 'Stop'
$deps = Join-Path $PSScriptRoot '.deps'
if ($InstallDeps) {
    New-Item -ItemType Directory -Path $deps -Force | Out-Null
    foreach ($m in @(@{ Name = 'Pester'; Version = '5.7.1' }, @{ Name = 'PSScriptAnalyzer'; Version = '1.23.0' })) {
        if (-not (Test-Path (Join-Path $deps $m.Name))) { Save-Module -Name $m.Name -MinimumVersion $m.Version -Path $deps -Repository PSGallery -Force }
    }
}
$pester = Join-Path $deps 'Pester'
if (Test-Path $pester) { Import-Module $pester -Force } else {
    $p = Get-Module Pester -ListAvailable | Where-Object { $_.Version.Major -ge 5 } | Sort-Object Version -Descending | Select-Object -First 1
    if (-not $p) { throw 'Hace falta Pester 5 o superior. Ejecuta: .\tests\Run-Tests.ps1 -InstallDeps' }
    Import-Module $p.Path -Force
}

. (Join-Path $PSScriptRoot 'TestHelpers.ps1')
if (-not $ExcludeTag -and -not (Test-IsAdmin)) { $ExcludeTag = @('Admin') }

$cfg = New-PesterConfiguration
$cfg.Run.Path = $PSScriptRoot
$cfg.Run.PassThru = $true
$cfg.Output.Verbosity = $Output
if ($Tag) { $cfg.Filter.Tag = $Tag }
if ($ExcludeTag) { $cfg.Filter.ExcludeTag = $ExcludeTag }
$resultsDir = Join-Path $PSScriptRoot 'results'
New-Item -ItemType Directory -Path $resultsDir -Force | Out-Null
$cfg.TestResult.Enabled = $true
$cfg.TestResult.OutputFormat = 'JUnitXml'
$cfg.TestResult.OutputPath = Join-Path $resultsDir ("pester-ps{0}.xml" -f $PSVersionTable.PSVersion.Major)

$r = Invoke-Pester -Configuration $cfg
Write-Host ("`n  PowerShell {0}: {1} correctas, {2} fallidas, {3} omitidas" -f $PSVersionTable.PSVersion, $r.PassedCount, $r.FailedCount, $r.SkippedCount) -ForegroundColor $(if ($r.FailedCount) { 'Red' } else { 'Green' })
exit $r.FailedCount
