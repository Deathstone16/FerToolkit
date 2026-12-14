# storage.ps1 - dónde guarda Fer Toolkit cada cosa (un único sitio para todas las rutas).
#
#   Informes ......... <Informes>\[<Cliente>\]<EQUIPO>\<aaaaMMdd-HHmmss>_<tipo>\     (Documentos\FerToolkit-Informes)
#   Historial ........ <Informes>\[<Cliente>\]<EQUIPO>\historial.csv                   (una fila por auditoría/ejecución)
#   Lotes ............ <Informes>\_lotes\<aaaaMMdd-HHmmss>\indice.html                  (enlaza a la carpeta de cada equipo)
#   Registro ......... <Informes>\fertoolkit.log
#   Configuración .... %APPDATA%\FerToolkit\config.json      (solo opciones y equipos recientes; nunca credenciales ni claves)
#   Herramientas ..... %LOCALAPPDATA%\FerToolkit\tools         (Autoruns, Hayabusa; descargadas y verificadas)
#   Tus scripts ...... Documentos\FerToolkit-Scripts           (biblioteca del menú Ejecutar)
#
# Variables de entorno para cambiarlo: FER_REPORTS, FER_CONFIG, FER_TOOLS, FER_SCRIPTS.

function Get-FerConfigPath {
    if ($env:FER_CONFIG) { return $env:FER_CONFIG }
    Join-Path $env:APPDATA 'FerToolkit\config.json'
}

function Get-FerReportsRoot {
    if ($env:FER_REPORTS) { return $env:FER_REPORTS }
    $cfg = Get-FerConfigPath
    if (Test-Path -LiteralPath $cfg) {
        try { $c = Get-Content -LiteralPath $cfg -Raw -Encoding UTF8 | ConvertFrom-Json; if ($c.ReportsRoot) { return [string]$c.ReportsRoot } } catch { }
    }
    Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'FerToolkit-Informes'
}

function Get-FerScriptsDir {
    # Biblioteca de scripts propios (fuera de la carpeta del módulo para que una actualización no los borre).
    if ($env:FER_SCRIPTS) { return $env:FER_SCRIPTS }
    Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'FerToolkit-Scripts'
}

function Get-FerToolsDir {
    if ($env:FER_TOOLS) { return $env:FER_TOOLS }
    Join-Path $env:LOCALAPPDATA 'FerToolkit\tools'
}

function ConvertTo-FerSafeName {
    param([string]$Name)
    $n = ($Name -replace '[^\w\.\- ]', '_').Trim(' ', '.')
    if (-not $n) { $n = 'sin-nombre' }
    $n
}

function Get-FerRemoteIdentity {
    # Nombre real del equipo y su dominio/grupo de trabajo: así el historial no depende de si se escribió IP, nombre corto o FQDN.
    param($Session)
    try {
        $id = Invoke-FerRemote -Session $Session -ScriptBlock {
            $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
            [pscustomobject]@{ Name = $env:COMPUTERNAME; Domain = [string]$cs.Domain; PartOfDomain = [bool]$cs.PartOfDomain }
        }
        [pscustomobject]@{ Name = [string]$id.Name; Domain = [string]$id.Domain; PartOfDomain = [bool]$id.PartOfDomain }
    }
    catch { $null }
}

function Get-FerHostDir {
    param([Parameter(Mandatory)][string]$HostName, [string]$Client, [string]$ReportsRoot)
    if (-not $ReportsRoot) { $ReportsRoot = Get-FerReportsRoot }
    $dir = $ReportsRoot
    if ($Client) { $dir = Join-Path $dir (ConvertTo-FerSafeName $Client) }
    Join-Path $dir (ConvertTo-FerSafeName $HostName.ToUpperInvariant())
}

function New-FerRunDir {
    param([Parameter(Mandatory)][string]$HostDir, [Parameter(Mandatory)][ValidateSet('auditoria', 'ejecucion', 'red', 'trafico', 'm365', 'mapa')][string]$Kind, [datetime]$When = (Get-Date))
    $base = Join-Path $HostDir ('{0:yyyyMMdd-HHmmss}_{1}' -f $When, $Kind)
    # Con el bloqueo, dos auditorías en paralelo (lotes) nunca eligen la misma carpeta en el mismo segundo.
    Invoke-FerLocked {
        $dir = $base; $i = 1
        while (Test-Path -LiteralPath $dir) { $i++; $dir = "$base-$i" }
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $dir
    }
}

function Invoke-FerLocked {
    # Sección crítica entre procesos y hilos de Fer Toolkit (mutex del sistema): carpetas de informes e historial.
    param([Parameter(Mandatory)][scriptblock]$Action)
    $mutex = New-Object System.Threading.Mutex($false, 'Local\FerToolkit-Storage')
    $owned = $false
    try {
        try { $owned = $mutex.WaitOne(15000) } catch [System.Threading.AbandonedMutexException] { $owned = $true }
        & $Action
    }
    finally { if ($owned) { $mutex.ReleaseMutex() }; $mutex.Dispose() }
}

function Add-FerHistory {
    param([string]$HostDir, [string]$Kind, [string]$Status, [int]$Findings, [string]$Detail, [string]$RunDir, $Risk = '')
    $row = [pscustomobject]@{
        Fecha = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'); Tipo = $Kind; Estado = $Status; Hallazgos = $Findings; Riesgo = $Risk
        Detalle = $Detail; Carpeta = (Split-Path $RunDir -Leaf); Operador = "$env:USERDOMAIN\$env:USERNAME"
    }
    $f = Join-Path $HostDir 'historial.csv'
    Invoke-FerLocked {
        for ($i = 0; $i -lt 5; $i++) {
            # Reintentos por si el CSV está abierto en Excel u otro programa.
            # -Force: un historial de una versión anterior (sin la columna Riesgo) se sigue ampliando sin error.
            try { $row | Export-Csv -LiteralPath $f -NoTypeInformation -Encoding UTF8 -Append -Force -ErrorAction Stop; break } catch { Start-Sleep -Milliseconds (200 * ($i + 1)) }
        }
    }
}

function Get-FerHistory {
    <#
    .SYNOPSIS
        Historial de auditorías y ejecuciones de un equipo (o de todos), con la ruta de cada informe.
    .EXAMPLE
        Get-FerHistory PC-CONTABILIDAD
    .EXAMPLE
        Get-FerHistory | Where-Object Tipo -eq auditoria | Format-Table
    #>
    [CmdletBinding()] param([Parameter(Position = 0)][string]$ComputerName, [string]$Client, [string]$ReportsRoot)
    if (-not $ReportsRoot) { $ReportsRoot = Get-FerReportsRoot }
    if (-not (Test-Path -LiteralPath $ReportsRoot)) { return }
    $files = if ($ComputerName) {
        $name = if (Test-FerIsLocal $ComputerName) { $env:COMPUTERNAME } else { ($ComputerName -split '\.')[0] }
        $hd = Get-FerHostDir -HostName $name -Client $Client -ReportsRoot $ReportsRoot
        @(Get-Item -LiteralPath (Join-Path $hd 'historial.csv') -ErrorAction SilentlyContinue)
    }
    else { @(Get-ChildItem -LiteralPath $ReportsRoot -Filter historial.csv -File -Recurse -Depth 2 -ErrorAction SilentlyContinue) }
    foreach ($f in $files) {
        $hd = $f.DirectoryName
        $rel = $hd.Substring($ReportsRoot.Length).Trim('\')
        foreach ($r in @(Import-Csv -LiteralPath $f.FullName -Encoding UTF8)) {
            [pscustomobject]@{
                Equipo = Split-Path $hd -Leaf; Cliente = $(if ($rel -match '\\') { Split-Path $rel -Parent } else { '' })
                Fecha = $r.Fecha; Tipo = $r.Tipo; Estado = $r.Estado; Hallazgos = [int]$r.Hallazgos
                Riesgo = $(if ("$($r.Riesgo)" -match '^\d+$') { [int]$r.Riesgo } else { $null }); Detalle = $r.Detalle
                Carpeta = Join-Path $hd $r.Carpeta; Operador = $r.Operador
            }
        }
    }
}

function Get-FerPreviousAudit {
    # Carpeta de la auditoría anterior de ese equipo (la más reciente que no sea la actual y tenga audit.json).
    param([string]$HostDir, [string]$Exclude, [ValidateSet('auditoria', 'red', 'trafico', 'm365', 'mapa')][string]$Kind = 'auditoria')
    Get-ChildItem -LiteralPath $HostDir -Directory -Filter "*_$Kind*" -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -ne $Exclude -and (Test-Path -LiteralPath (Join-Path $_.FullName 'audit.json')) } |
        Sort-Object Name -Descending | Select-Object -First 1 -ExpandProperty FullName
}

function Read-FerSettings {
    $cfg = Get-FerConfigPath
    if (-not (Test-Path -LiteralPath $cfg)) { return $null }
    try { Get-Content -LiteralPath $cfg -Raw -Encoding UTF8 | ConvertFrom-Json } catch { $null }
}

function Save-FerSettings {
    # Solo claves permitidas: así nunca se guarda por error una credencial o una clave de API.
    # Las claves que no se indican conservan el valor guardado; -Remove borra las indicadas.
    param([hashtable]$Values, [string[]]$Remove)
    $allowed = 'Days', 'SampleSeconds', 'VirusTotal', 'UseTools', 'ForAI', 'DefenderScan', 'DriverUpdateCheck', 'Recent', 'ReportsRoot', 'ThrottleLimit', 'Brand'
    $old = Read-FerSettings
    $o = [ordered]@{}
    foreach ($k in $allowed) {
        if ($k -in $Remove) { continue }
        if ($Values.ContainsKey($k) -and $null -ne $Values[$k]) { $o[$k] = $Values[$k] }
        elseif ($old -and $null -ne $old.$k) { $o[$k] = $old.$k }
    }
    $cfg = Get-FerConfigPath
    $dir = Split-Path $cfg -Parent
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $o | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $cfg -Encoding UTF8
}
