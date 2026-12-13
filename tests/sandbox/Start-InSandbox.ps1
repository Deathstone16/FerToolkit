<#
.SYNOPSIS
    Se ejecuta DENTRO de Windows Sandbox (lo lanza FerToolkit.wsb): copia el repositorio, ejecuta todas las pruebas,
    incluidas las de administrador, y la prueba aislada, y deja los resultados en la carpeta compartida tests\results.
.EXAMPLE
    # No se usa a mano: abre tests\sandbox\FerToolkit.wsb con doble clic (Windows 10/11 Pro o Enterprise).
    C:\fer-ro\tests\sandbox\Start-InSandbox.ps1
#>
param([string]$Source = 'C:\fer-ro', [string]$Results = 'C:\fer-resultados')
$ErrorActionPreference = 'Continue'
$work = 'C:\fer'
Copy-Item -LiteralPath $Source -Destination $work -Recurse -Force
Set-Location $work
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$log = Join-Path $Results "sandbox-$stamp.txt"
New-Item -ItemType Directory -Path $Results -Force | Out-Null
"Fer Toolkit en Windows Sandbox - $stamp" | Set-Content $log -Encoding UTF8
# La cuenta de Windows Sandbox es administradora: aquí sí se ejecutan las pruebas Admin (punto de restauración, SYSTEM...).
& (Join-Path $work 'tests\Run-Tests.ps1') -InstallDeps *>&1 | Tee-Object -FilePath $log -Append
"Fallidas (Run-Tests): $LASTEXITCODE" | Add-Content $log -Encoding UTF8
& (Join-Path $work 'tests\Invoke-IsolatedRun.ps1') *>&1 | Tee-Object -FilePath $log -Append
"Fallidas (prueba aislada): $LASTEXITCODE" | Add-Content $log -Encoding UTF8
Copy-Item (Join-Path $work 'tests\results\*') $Results -Force -ErrorAction SilentlyContinue
Write-Host "`nResultados en la carpeta compartida: $Results" -ForegroundColor Cyan
Read-Host 'Pulsa Enter para cerrar'
