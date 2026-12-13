<#
.SYNOPSIS
    Desinstala Fer Toolkit del usuario actual.
.DESCRIPTION
    Borra el módulo y el acceso directo. Por defecto CONSERVA tus informes, tus scripts y la configuración.
    -RemoveSettings borra la configuración y las herramientas descargadas (%APPDATA%\Fer Toolkit, %LOCALAPPDATA%\Fer Toolkit).
    Los informes (Documentos\FerToolkit-Informes) nunca se borran desde aquí: son el historial de tus clientes.
.EXAMPLE
    .\uninstall.ps1
.EXAMPLE
    .\uninstall.ps1 -RemoveSettings
#>
[CmdletBinding(SupportsShouldProcess)]
param([string[]]$ModulesPath, [switch]$RemoveSettings, [switch]$KeepShortcut)
$docs = [Environment]::GetFolderPath('MyDocuments')
if (-not $ModulesPath) { $ModulesPath = @((Join-Path $docs 'WindowsPowerShell\Modules'), (Join-Path $docs 'PowerShell\Modules')) }
Remove-Module FerToolkit -ErrorAction SilentlyContinue
$targets = @($ModulesPath | ForEach-Object { Join-Path $_ 'FerToolkit' })
if (-not $KeepShortcut) { $targets += Join-Path ([Environment]::GetFolderPath('Desktop')) 'Fer Toolkit.lnk' }
if ($RemoveSettings) { $targets += @((Join-Path $env:APPDATA 'FerToolkit'), (Join-Path $env:LOCALAPPDATA 'FerToolkit')) }
foreach ($t in $targets) {
    if ((Test-Path -LiteralPath $t) -and $PSCmdlet.ShouldProcess($t, 'Eliminar')) {
        Remove-Item -LiteralPath $t -Recurse -Force
        Write-Host "  Eliminado: $t" -ForegroundColor Gray
    }
}
Write-Host '  Fer Toolkit desinstalado. Tus informes siguen en Documentos\FerToolkit-Informes y tus scripts en Documentos\FerToolkit-Scripts.' -ForegroundColor Green
