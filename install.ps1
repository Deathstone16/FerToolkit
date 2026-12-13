<#
.SYNOPSIS
    Instala o actualiza Fer Toolkit para el usuario actual (sin permisos de administrador).
.DESCRIPTION
    - Copia el módulo a Documentos\WindowsPowerShell\Modules y Documentos\PowerShell\Modules (funciona en 5.1 y 7).
    - Borra versiones anteriores de Fer Toolkit del módulo (tus informes, scripts y configuración NO se tocan).
    - Desbloquea los archivos descargados y, si hace falta, permite scripts locales para tu usuario (RemoteSigned).
    - Crea un acceso directo "Fer Toolkit" en el escritorio y comprueba que el módulo carga.
.EXAMPLE
    irm https://raw.githubusercontent.com/Deathstone16/FerToolkit/main/install.ps1 | iex
.EXAMPLE
    .\install.ps1 -WithTools          # desde una copia clonada; además descarga Autoruns y Hayabusa
#>
[CmdletBinding()]
param(
    [string]$Repo = $(if ($env:FER_REPO) { $env:FER_REPO } else { 'Deathstone16/FerToolkit' }),
    [string]$Branch = $(if ($env:FER_BRANCH) { $env:FER_BRANCH } else { 'main' }),
    [string]$Source,
    [string[]]$ModulesPath,
    [switch]$WithTools,
    [switch]$NoShortcut,
    [switch]$NoExecutionPolicy
)
# Con "irm | iex" este script corre dentro de la sesión del técnico: se restaura su configuración al terminar.
$prevEap = $ErrorActionPreference
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
function Write-Step([string]$m) { Write-Host "  > $m" -ForegroundColor Cyan }

Write-Host "`n  Instalando Fer Toolkit" -ForegroundColor White
$tmp = $null
try {
    # 1. Origen: carpeta local (clonado/descargado) o ZIP del repositorio en GitHub
    if (-not $Source -and $PSScriptRoot -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'FerToolkit.psd1'))) { $Source = $PSScriptRoot }
    $zip = $null
    if ($Source -and $Source -like '*.zip') { $zip = (Resolve-Path -LiteralPath $Source).Path; $Source = $null }   # ZIP descargado a mano
    if (-not $Source) {
        $tmp = Join-Path ([IO.Path]::GetTempPath()) ('fer-install-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $tmp | Out-Null
        if (-not $zip) {
            if ($Repo -like 'OWNER/*') { throw 'Indica el repositorio: $env:FER_REPO = "usuario/repositorio" antes de ejecutar el instalador.' }
            $zip = Join-Path $tmp 'fer.zip'
            Write-Step "Descargando $Repo ($Branch) de GitHub"
            Invoke-WebRequest -Uri "https://github.com/$Repo/archive/refs/heads/$Branch.zip" -OutFile $zip -UseBasicParsing
        }
        Expand-Archive -LiteralPath $zip -DestinationPath $tmp -Force
        $psd = Get-ChildItem -LiteralPath $tmp -Filter FerToolkit.psd1 -File -Recurse | Select-Object -First 1
        if (-not $psd) { throw 'El ZIP descargado no contiene FerToolkit.psd1.' }
        $Source = $psd.DirectoryName
    }
    $manifest = Import-PowerShellDataFile -LiteralPath (Join-Path $Source 'FerToolkit.psd1')
    $version = [string]$manifest.ModuleVersion
    Write-Step "Versión $version desde $Source"

    # 2. Destinos: módulos de usuario de Windows PowerShell 5.1 y de PowerShell 7
    if (-not $ModulesPath) {
        $docs = [Environment]::GetFolderPath('MyDocuments')
        $ModulesPath = @((Join-Path $docs 'WindowsPowerShell\Modules'), (Join-Path $docs 'PowerShell\Modules'))
    }
    $items = 'FerToolkit.psd1', 'FerToolkit.psm1', 'FerToolkit.cmd', 'README.md', 'uninstall.ps1', 'lib', 'collectors', 'catalog', 'tools\manifest.json'
    foreach ($mp in $ModulesPath) {
        $base = Join-Path $mp 'FerToolkit'
        if (Test-Path -LiteralPath $base) { Remove-Item -LiteralPath $base -Recurse -Force }
        $dest = Join-Path $base $version
        New-Item -ItemType Directory -Path $dest -Force | Out-Null
        foreach ($i in $items) {
            $src = Join-Path $Source $i
            if (-not (Test-Path -LiteralPath $src)) { throw "Falta $i en el origen." }
            $to = Join-Path $dest $i
            New-Item -ItemType Directory -Path (Split-Path $to -Parent) -Force | Out-Null
            Copy-Item -LiteralPath $src -Destination $to -Recurse -Force
        }
        Get-ChildItem -LiteralPath $dest -Recurse -File | Unblock-File
        Write-Step "Instalado en $dest"
    }

    # 3. Política de ejecución: Windows trae 'Restricted' por defecto y no cargaría ningún módulo
    if (-not $NoExecutionPolicy) {
        $eff = Get-ExecutionPolicy
        if ($eff -in 'Restricted', 'AllSigned', 'Undefined') {
            try {
                Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser -Force
                Write-Step 'Política de ejecución de tu usuario: RemoteSigned (permite scripts locales; los descargados deben ir firmados o desbloqueados).'
            }
            catch { Write-Host "  ! No se pudo cambiar la política ($($_.Exception.Message)). Usa FerToolkit.cmd, que no la necesita." -ForegroundColor Yellow }
        }
    }

    # 4. Acceso directo en el escritorio
    $installed = Join-Path (Join-Path (Join-Path $ModulesPath[0] 'FerToolkit') $version) 'FerToolkit.cmd'
    if (-not $NoShortcut) {
        try {
            $lnk = Join-Path ([Environment]::GetFolderPath('Desktop')) 'Fer Toolkit.lnk'
            $sh = New-Object -ComObject WScript.Shell
            $s = $sh.CreateShortcut($lnk)
            $s.TargetPath = $installed
            $s.WorkingDirectory = [Environment]::GetFolderPath('MyDocuments')
            $s.Description = 'Fer Toolkit - auditoría y soporte remoto'
            $s.IconLocation = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe,0"
            $s.Save()
            Write-Step "Acceso directo creado: $lnk"
        }
        catch { Write-Host "  ! No se pudo crear el acceso directo: $($_.Exception.Message)" -ForegroundColor Yellow }
    }

    # 5. Comprobación en un proceso nuevo (el que usará el técnico)
    $exe = if (Get-Command pwsh.exe -ErrorAction SilentlyContinue) { 'pwsh.exe' } else { 'powershell.exe' }
    foreach ($mp in $ModulesPath) {
        $psd1 = Join-Path (Join-Path (Join-Path $mp 'FerToolkit') $version) 'FerToolkit.psd1'
        foreach ($e in @('powershell.exe') + @(Get-Command pwsh.exe -ErrorAction SilentlyContinue | ForEach-Object { 'pwsh.exe' })) {
            $check = & $e -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '$psd1' -Force -ErrorAction Stop; (Get-Module FerToolkit).Version.ToString(); @(Get-Command -Module FerToolkit).Count" 2>&1
            $lines = @($check | ForEach-Object { [string]$_ })
            if ($lines.Count -lt 2 -or $lines[-2] -ne $version -or [int]$lines[-1] -lt 10) { throw "El módulo no cargó correctamente en ${e}: $($lines -join ' ')" }
        }
    }
    Write-Step "Comprobado: el módulo carga en Windows PowerShell$(if (Get-Command pwsh.exe -ErrorAction SilentlyContinue) { ' y PowerShell 7' })"

    if ($WithTools) {
        Write-Step 'Descargando herramientas opcionales (Autoruns, Hayabusa)...'
        & $exe -NoProfile -ExecutionPolicy Bypass -Command 'Import-Module FerToolkit; Update-FerTools'
    }

    Write-Host "`n  Fer Toolkit $version instalado." -ForegroundColor Green
    Write-Host '  Para abrirlo: icono "Fer Toolkit" del escritorio, o escribe  fer  en PowerShell.' -ForegroundColor Green
    Write-Host '  Herramientas opcionales (Autoruns, Hayabusa): menú 5 > 1, o  Update-FerTools' -ForegroundColor Gray
}
finally {
    if ($tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
    $ErrorActionPreference = $prevEap
}
