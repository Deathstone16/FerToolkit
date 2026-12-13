# common.ps1 - ayudantes que se anteponen a cada recolector (compatible con PowerShell 5.1).
# Se ejecuta EN EL EQUIPO AUDITADO. Solo lectura: no modifica nada.
$ErrorActionPreference = 'SilentlyContinue'
$FerState = @{ Flags = New-Object System.Collections.ArrayList; Cache = @{} }
$RiskyPath = '\\AppData\\|\\Temp\\|\\Users\\Public\\|\\ProgramData\\|\\Downloads\\|\\\$Recycle\.Bin\\|\\Windows\\Tasks\\'
$ExePattern = '^\s*"?([^"]+?\.(?:exe|dll|sys|bat|cmd|ps1|vbs|js|com|scr))'

function Add-Flag { param([string]$Text) [void]$FerState.Flags.Add($Text) }

function Get-ExePath {
    param([string]$Cmd)
    if (-not $Cmd) { return $null }
    $c = [Environment]::ExpandEnvironmentVariables($Cmd)
    if ($c -match $ExePattern) { return $Matches[1] }
    return $null
}

function Get-FileTrust {
    param([string]$Path, [switch]$NoHash)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return [pscustomobject]@{ Path = $Path; Exists = $false; Signature = ''; Signer = ''; SHA256 = ''; Risky = $false; Review = $false }
    }
    $key = "$Path|$NoHash"
    if ($FerState.Cache.ContainsKey($key)) { return $FerState.Cache[$key] }
    $sig = Get-AuthenticodeSignature -LiteralPath $Path
    $hash = ''
    if (-not $NoHash) { $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash }
    $signer = ''
    if ($sig.SignerCertificate) { $signer = $sig.SignerCertificate.Subject }
    # Las apps de Microsoft Store (C:\Program Files\WindowsApps) van firmadas en su paquete MSIX, no en cada .exe,
    # y esa carpeta solo la puede escribir el sistema: no son «sin firma».
    $store = [bool]($Path -match '(?i)^[A-Z]:\\Program Files\\WindowsApps\\')
    if ($store -and -not $signer) { $signer = 'Paquete de Microsoft Store (MSIX)' }
    $row = [pscustomobject]@{
        Path = $Path; Exists = $true; Signature = [string]$sig.Status; Signer = $signer; SHA256 = $hash
        Risky = [bool]($Path -match $RiskyPath); Review = ([string]$sig.Status -ne 'Valid' -and -not $store)
    }
    $FerState.Cache[$key] = $row
    return $row
}

function Get-UserProfiles {
    $root = Join-Path $env:SystemDrive 'Users'
    Get-ChildItem -LiteralPath $root -Directory -Force | Where-Object {
        $_.Name -notin 'Public', 'Default', 'Default User', 'All Users' -and $_.Name -notlike 'defaultuser*'
    }
}

function Get-EvtData {
    param($Event, [string]$Name)
    $x = [xml]$Event.ToXml()
    $n = $x.Event.EventData.Data | Where-Object { $_.Name -eq $Name } | Select-Object -First 1
    if ($n) { return [string]$n.'#text' }
    return ''
}

function New-Result {
    param($Data)
    [pscustomobject]@{ Data = $Data; Flags = @($FerState.Flags) }
}
