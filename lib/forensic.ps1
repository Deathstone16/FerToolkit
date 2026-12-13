# forensic.ps1 - recolección forense nativa (sin binarios externos), al estilo de los "targets" de KAPE y los artefactos de Velociraptor.
# QUÉ se recoge está en catalog\forensic.json (registros de eventos, carpetas y archivos bloqueados); aquí solo está el CÓMO.
# SOLO LECTURA sobre el sistema: copia artefactos a la carpeta temporal de Fer Toolkit, los comprime, se traen a tu equipo y se borran del remoto.
# Nunca copia lo que coincide con Exclude (SAM/SECURITY, perfiles de navegador, historial de PowerShell: pueden contener secretos).

$script:ForensicBlock = {
    param([string]$Stage, [int]$Days, [string[]]$Parts, $Catalog)
    $ErrorActionPreference = 'SilentlyContinue'
    $root = Join-Path $Stage 'forense'
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    $log = New-Object System.Collections.ArrayList
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    function Add-Log([string]$Item, [string]$State, [string]$Detail) { [void]$log.Add([pscustomobject]@{ Elemento = $Item; Estado = $State; Detalle = $Detail }) }
    $exclude = [string]$Catalog.Exclude
    $since = (Get-Date).AddDays(-$Days)

    if ('evtx' -in $Parts) {
        $d = Join-Path $root 'evtx'; New-Item -ItemType Directory -Path $d -Force | Out-Null
        $ms = [int64]$Days * 86400000
        $q = "*[System[TimeCreated[timediff(@SystemTime) <= $ms]]]"
        foreach ($l in @($Catalog.Logs)) {
            $file = Join-Path $d (($l -replace '[\\/ ]', '_') + '.evtx')
            $o = (& wevtutil.exe epl $l $file "/q:$q" 2>&1 | Out-String).Trim()
            if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $file)) { Add-Log "evtx $l" 'OK' ('{0:N1} MB' -f ((Get-Item -LiteralPath $file).Length / 1MB)) }
            else { Add-Log "evtx $l" 'Omitido' $o }
        }
    }
    if ('files' -in $Parts) {
        foreach ($t in @($Catalog.Files)) {
            if ($t.AdminOnly -and -not $isAdmin) { Add-Log $t.Name 'Omitido' 'requiere administrador'; continue }
            $base = [Environment]::ExpandEnvironmentVariables([string]$t.Path)
            # Un '*' en la ruta (p. ej. Users\*\AppData...) recorre todos los perfiles; cada uno va a su subcarpeta.
            $sources = if ($base -match '\*') { @(Get-Item -Path $base -Force -ErrorAction SilentlyContinue | Where-Object PSIsContainer) } else { @(Get-Item -LiteralPath $base -Force -ErrorAction SilentlyContinue) }
            $n = 0; $skipped = 0
            # Posición del '*' en la ruta: ese tramo (el nombre del perfil) da nombre a la subcarpeta de destino.
            $star = [Array]::FindIndex([string[]]($base -split '\\'), [Predicate[string]] { param($x) $x -match '\*' })
            foreach ($src in $sources) {
                $sub = if ($star -ge 0) { ($src.FullName -split '\\')[$star] } else { '' }
                $dest = Join-Path (Join-Path $root $t.Folder) $sub
                try {
                    $files = @(Get-ChildItem -LiteralPath $src.FullName -Filter $t.Filter -File -Force -Recurse:([bool]$t.Recurse) -ErrorAction SilentlyContinue)
                }
                catch { $files = @() }
                foreach ($file in $files) {
                    if ($exclude -and $file.FullName -match $exclude) { $skipped++; continue }
                    if ($t.OnlyRecent -and $file.LastWriteTime -lt $since) { continue }
                    $rel = $file.FullName.Substring($src.FullName.Length).TrimStart('\')
                    $target = Join-Path $dest $rel
                    New-Item -ItemType Directory -Path (Split-Path $target -Parent) -Force | Out-Null
                    try { Copy-Item -LiteralPath $file.FullName -Destination $target -ErrorAction Stop; $n++ } catch { }
                }
            }
            $detail = "$n archivos$(if ($skipped) { " ($skipped excluidos por contener posibles secretos)" })"
            Add-Log $t.Name $(if ($n) { 'OK' } else { 'Omitido' }) $(if ($n -or $sources.Count) { $detail } else { 'no existe' })
        }
    }
    if ('hives' -in $Parts) {
        # Archivos bloqueados por Windows (Amcache: programas ejecutados; SRUM: uso de red por aplicación): copia con instantánea VSS.
        $d = Join-Path $root 'artefactos'; New-Item -ItemType Directory -Path $d -Force | Out-Null
        foreach ($t in @($Catalog.Locked)) {
            $src = [Environment]::ExpandEnvironmentVariables([string]$t.Path)
            if ($exclude -and $src -match $exclude) { Add-Log $t.Name 'Omitido' 'excluido'; continue }
            if (-not $isAdmin) { Add-Log $t.Name 'Omitido' 'requiere administrador'; continue }
            if (-not (Test-Path -LiteralPath $src)) { Add-Log $t.Name 'Omitido' 'no existe'; continue }
            $o = (& esentutl.exe /y $src /vss /d (Join-Path $d (Split-Path $src -Leaf)) 2>&1 | Out-String).Trim()
            if (Test-Path -LiteralPath (Join-Path $d (Split-Path $src -Leaf))) { Add-Log $t.Name 'OK' 'copiado con VSS' } else { Add-Log $t.Name 'Error' ($o -split "`n" | Select-Object -Last 1) }
        }
    }
    if ('state' -in $Parts) {
        $d = Join-Path $root 'estado'; New-Item -ItemType Directory -Path $d -Force | Out-Null
        Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\drivers\etc\hosts') -Destination $d -ErrorAction SilentlyContinue
        Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate | Export-Csv -LiteralPath (Join-Path $d 'procesos.csv') -NoTypeInformation -Encoding UTF8
        Get-NetTCPConnection -ErrorAction SilentlyContinue | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess, CreationTime | Export-Csv -LiteralPath (Join-Path $d 'conexiones.csv') -NoTypeInformation -Encoding UTF8
        Get-DnsClientCache -ErrorAction SilentlyContinue | Select-Object Entry, Data, TimeToLive | Export-Csv -LiteralPath (Join-Path $d 'cache-dns.csv') -NoTypeInformation -Encoding UTF8
        Get-CimInstance Win32_Service | Select-Object Name, State, StartMode, StartName, PathName | Export-Csv -LiteralPath (Join-Path $d 'servicios.csv') -NoTypeInformation -Encoding UTF8
        Add-Log 'Estado en vivo (procesos, conexiones, DNS, servicios, hosts)' 'OK' ''
    }
    $zip = Join-Path $Stage 'forense.zip'
    $manifest = Join-Path $root 'MANIFIESTO.csv'
    $log | Export-Csv -LiteralPath $manifest -NoTypeInformation -Encoding UTF8
    Get-ChildItem -LiteralPath $root -File -Recurse | ForEach-Object { '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash, $_.FullName.Substring($root.Length + 1) } |
        Set-Content -LiteralPath (Join-Path $root 'SHA256SUMS.txt') -Encoding UTF8
    Compress-Archive -Path (Join-Path $root '*') -DestinationPath $zip -CompressionLevel Optimal -Force -ErrorAction Stop
    [pscustomobject]@{ Zip = $zip; Hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash; SizeMB = [math]::Round((Get-Item -LiteralPath $zip).Length / 1MB, 1); Log = @($log); Admin = $isAdmin }
}

function Invoke-FerForensic {
    param($Session, [string]$StageDir, [int]$Days = 14, [string]$OutDir, [ValidateSet('evtx', 'files', 'hives', 'state')][string[]]$Parts = @('evtx', 'files', 'hives', 'state'))
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $title = 'Recolección forense (triaje)'
    try {
        $r = Invoke-FerRemote -Session $Session -ScriptBlock $script:ForensicBlock -ArgumentList @($StageDir, $Days, $Parts, (Get-FerCatalog forensic))
        $local = Join-Path $OutDir 'forense.zip'
        Copy-FerFromTarget -Session $Session -Source $r.Zip -Destination $local
        $h = (Get-FileHash -LiteralPath $local -Algorithm SHA256).Hash
        if ($h -ne $r.Hash) { throw "El ZIP forense llegó dañado (hash distinto: remoto $($r.Hash), local $h)." }
        $flags = @()
        if (-not $r.Admin) { $flags += 'Forense: sesión sin administrador; faltan Security.evtx y los objetivos que requieren administrador (Prefetch, tareas, Amcache, SRUM...).' }
        $data = [pscustomobject]@{
            Resumen   = [pscustomobject]@{ Archivo = 'forense.zip'; TamanoMB = $r.SizeMB; SHA256 = $h; Dias = $Days; Administrador = [bool]$r.Admin }
            Contenido = @($r.Log)
        }
        New-FerToolResult 'forensic' $title $sw $data $flags
    }
    catch { New-FerToolResult 'forensic' $title $sw $null @() $_.Exception.Message }
}
