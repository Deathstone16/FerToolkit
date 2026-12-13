# Fer Toolkit - script de arranque para un RMM (NinjaOne, Tactical RMM, Datto RMM, Intune, tarea programada).
# Solo ASCII y sin BOM a proposito: se pega en el editor de scripts del RMM y se ejecuta con Windows PowerShell 5.1.
<#
.SYNOPSIS
    Descarga una version FIJA de Fer Toolkit, verifica su SHA256, audita este equipo sin preguntar nada,
    imprime un JSON y termina con un codigo de salida que el RMM convierte en alerta.
.DESCRIPTION
    Codigos de salida: 0 = sin hallazgos de la gravedad indicada; 1 = hay hallazgos de esa gravedad o superior;
    2 = algun modulo fallo o no se pudo copiar el informe; 3 = no se pudo auditar (descarga, hash, modulo...).
    Fija -Version y -Sha256 con los valores de la release (pagina de Releases de GitHub, archivo .sha256): asi el
    RMM nunca ejecuta una version que no hayas revisado. Si ya esta instalado (install.ps1), usa -UseInstalled.
.EXAMPLE
    .\FerToolkit-RMM.ps1 -Version 1.2.0 -Sha256 <hash de la release> -Preset seguridad -FailOn Alta -CopyTo \\nas\fer
.EXAMPLE
    .\FerToolkit-RMM.ps1 -UseInstalled -Preset rapida -FailOn Critica
#>
[CmdletBinding()]
param(
    [string]$Version,
    [ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$Sha256,
    [string]$Repo = 'Deathstone16/FerToolkit',
    [switch]$UseInstalled,
    [ValidateSet('rapida', 'seguridad', 'completa')][string]$Preset = 'seguridad',
    [ValidateSet('Critica', 'Alta', 'Media', 'Baja', 'Nunca')][string]$FailOn = 'Alta',
    [string]$CopyTo,
    [string]$Client,
    [ValidateRange(1, 365)][int]$Days = 7
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
function Exit-Fer([string]$Message) {
    [Console]::Out.WriteLine((@{ herramienta = 'FerToolkit'; equipo = $env:COMPUTERNAME; estado = 'Fallo'; error = $Message; codigoSalida = 3 } | ConvertTo-Json))
    exit 3
}
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    if ($UseInstalled) {
        Import-Module FerToolkit -ErrorAction Stop
    }
    else {
        if ($Version -notmatch '^\d+\.\d+\.\d+$') { Exit-Fer 'Indica -Version (por ejemplo 1.2.0) o usa -UseInstalled.' }
        if (-not $Sha256) { Exit-Fer 'Indica -Sha256 con el hash publicado en la release: el RMM no debe ejecutar codigo sin verificar.' }
        $base = Join-Path $env:ProgramData 'FerToolkit\module'
        $dir = Join-Path $base $Version
        $psd = Join-Path $dir 'FerToolkit.psd1'
        if (-not (Test-Path -LiteralPath $psd)) {
            New-Item -ItemType Directory -Path $base -Force | Out-Null
            $zip = Join-Path $base "FerToolkit-$Version.zip"
            Invoke-WebRequest -Uri "https://github.com/$Repo/releases/download/v$Version/FerToolkit-$Version.zip" -OutFile $zip -UseBasicParsing
            $got = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
            if ($got -ne $Sha256.ToUpperInvariant()) { Remove-Item -LiteralPath $zip -Force; Exit-Fer "El SHA256 del paquete descargado ($got) no coincide con el indicado. No se ejecuta nada." }
            $tmp = Join-Path $base ("tmp-" + [guid]::NewGuid().ToString('N'))
            Expand-Archive -LiteralPath $zip -DestinationPath $tmp -Force
            $found = Get-ChildItem -LiteralPath $tmp -Filter FerToolkit.psd1 -Recurse -File | Select-Object -First 1
            if (-not $found) { Exit-Fer 'El paquete no contiene FerToolkit.psd1.' }
            if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
            Move-Item -LiteralPath $found.DirectoryName -Destination $dir
            Remove-Item -LiteralPath $tmp, $zip -Recurse -Force -ErrorAction SilentlyContinue
            Get-ChildItem -LiteralPath $dir -Recurse -File | Unblock-File
        }
        Import-Module $psd -Force -ErrorAction Stop
    }
}
catch { Exit-Fer $_.Exception.Message }

# El modulo usa la gravedad con tilde; aqui se acepta sin tilde para que el script sea solo ASCII.
$sev = if ($FailOn -eq 'Critica') { 'Cr' + [char]0x00ED + 'tica' } else { $FailOn }
$p = @{ Preset = $Preset; FailOn = $sev; Days = $Days }
if ($CopyTo) { $p.CopyTo = $CopyTo }
if ($Client) { $p.Client = $Client }
Invoke-FerRmmAudit @p
