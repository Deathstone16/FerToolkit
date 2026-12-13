# Este archivo es solo ASCII y sin BOM a proposito: con 'irm | iex', Windows PowerShell 5.1 recibe la marca BOM
# como un caracter mas y el script no se puede analizar. Los tests lo comprueban.
<#
.SYNOPSIS
    Instala o actualiza Fer Toolkit para el usuario actual (sin permisos de administrador).
.DESCRIPTION
    - Copia el modulo a Documentos\WindowsPowerShell\Modules y Documentos\PowerShell\Modules (funciona en 5.1 y 7).
    - Borra versiones anteriores de Fer Toolkit del modulo (tus informes, scripts y configuracion NO se tocan).
    - Desbloquea los archivos descargados y, si hace falta, permite scripts locales para tu usuario (RemoteSigned).
    - Crea un acceso directo "Fer Toolkit" en el escritorio y comprueba que el modulo carga.
.EXAMPLE
    irm https://raw.githubusercontent.com/Deathstone16/FerToolkit/main/install.ps1 | iex
.EXAMPLE
    .\install.ps1 -WithTools          # desde una copia clonada; ademas descarga Autoruns y Hayabusa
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
# Con "irm | iex" este script corre dentro de la sesion del tecnico: se restaura su configuracion al terminar.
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
    Write-Step "Version $version desde $Source"

    # 2. Destinos: modulos de usuario de Windows PowerShell 5.1 y de PowerShell 7
    if (-not $ModulesPath) {
        $docs = [Environment]::GetFolderPath('MyDocuments')
        $ModulesPath = @((Join-Path $docs 'WindowsPowerShell\Modules'), (Join-Path $docs 'PowerShell\Modules'))
    }
    $items = 'FerToolkit.psd1', 'FerToolkit.psm1', 'FerToolkit.cmd', 'README.md', 'uninstall.ps1', 'lib', 'collectors', 'catalog', 'mcp', 'rmm', 'tools\manifest.json'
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

    # 3. Politica de ejecucion: Windows trae 'Restricted' por defecto y no cargaria ningun modulo
    if (-not $NoExecutionPolicy) {
        $eff = Get-ExecutionPolicy
        if ($eff -in 'Restricted', 'AllSigned', 'Undefined') {
            try {
                Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser -Force
                Write-Step 'Politica de ejecucion de tu usuario: RemoteSigned (permite scripts locales; los descargados deben ir firmados o desbloqueados).'
            }
            catch { Write-Host "  ! No se pudo cambiar la politica ($($_.Exception.Message)). Usa FerToolkit.cmd, que no la necesita." -ForegroundColor Yellow }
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
            $s.Description = 'Fer Toolkit - auditoria y soporte remoto'
            $s.IconLocation = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe,0"
            $s.Save()
            Write-Step "Acceso directo creado: $lnk"
        }
        catch { Write-Host "  ! No se pudo crear el acceso directo: $($_.Exception.Message)" -ForegroundColor Yellow }
    }

    # 5. Comprobacion en un proceso nuevo (el que usara el tecnico)
    $exe = if (Get-Command pwsh.exe -ErrorAction SilentlyContinue) { 'pwsh.exe' } else { 'powershell.exe' }
    foreach ($mp in $ModulesPath) {
        $psd1 = Join-Path (Join-Path (Join-Path $mp 'FerToolkit') $version) 'FerToolkit.psd1'
        foreach ($e in @('powershell.exe') + @(Get-Command pwsh.exe -ErrorAction SilentlyContinue | ForEach-Object { 'pwsh.exe' })) {
            $check = & $e -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '$psd1' -Force -ErrorAction Stop; (Get-Module FerToolkit).Version.ToString(); @(Get-Command -Module FerToolkit).Count" 2>&1
            $lines = @($check | ForEach-Object { [string]$_ })
            if ($lines.Count -lt 2 -or $lines[-2] -ne $version -or [int]$lines[-1] -lt 10) { throw "El modulo no cargo correctamente en ${e}: $($lines -join ' ')" }
        }
    }
    Write-Step "Comprobado: el modulo carga en Windows PowerShell$(if (Get-Command pwsh.exe -ErrorAction SilentlyContinue) { ' y PowerShell 7' })"

    if ($WithTools) {
        Write-Step 'Descargando herramientas opcionales (Autoruns, Hayabusa)...'
        & $exe -NoProfile -ExecutionPolicy Bypass -Command 'Import-Module FerToolkit; Update-FerTools'
    }

    # Si esta ventana tenia cargada una version anterior, se cambia por la nueva (si no, seguiria usando la
    # version vieja, cuya carpeta se acaba de borrar).
    if (Get-Module FerToolkit) {
        Remove-Module FerToolkit -Force -ErrorAction SilentlyContinue
        try { Import-Module FerToolkit -Force -ErrorAction Stop; Write-Step "Esta ventana ya usa la version $version" }
        catch { Write-Host '  ! Cierra esta ventana y abre una nueva para usar la version nueva.' -ForegroundColor Yellow }
    }
    Write-Host "`n  Fer Toolkit $version instalado." -ForegroundColor Green
    Write-Host '  Si tienes otras ventanas de Fer Toolkit abiertas, cierralas y vuelve a abrirlas.' -ForegroundColor Yellow
    Write-Host '  Para abrirlo: icono "Fer Toolkit" del escritorio, o escribe  fer  en PowerShell.' -ForegroundColor Green
    Write-Host '  Herramientas opcionales (Autoruns, Hayabusa): menu 5 > 1, o  Update-FerTools' -ForegroundColor Gray
}
finally {
    if ($tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
    $ErrorActionPreference = $prevEap
}
