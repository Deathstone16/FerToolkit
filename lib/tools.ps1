# tools.ps1 - herramientas externas opcionales: descarga verificada (Update-FerTools), Autoruns y Hayabusa.

function Assert-FerToolFile {
    # Devuelve la ruta del archivo si existe y su hash coincide con el registrado al descargarlo.
    param([Parameter(Mandatory)][string]$Name)
    $bin = Get-FerToolsDir
    $f = Join-Path $bin $Name
    if (-not (Test-Path -LiteralPath $f)) { throw "Falta $Name. Ejecuta Update-FerTools (menú 5 > 1) primero." }
    $hashFile = Join-Path $bin 'hashes.json'
    if (-not (Test-Path -LiteralPath $hashFile)) { throw 'Falta tools\bin\hashes.json. Ejecuta Update-FerTools de nuevo.' }
    $known = (Get-Content -LiteralPath $hashFile -Raw -Encoding UTF8 | ConvertFrom-Json).$Name
    if (-not $known) { throw "$Name no figura en hashes.json. Ejecuta Update-FerTools de nuevo." }
    $now = (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash
    if ($known -ne $now) { throw "$Name no coincide con el hash registrado (archivo alterado). Ejecuta Update-FerTools de nuevo." }
    $f
}

function Save-FerToolHash {
    param([string]$Name, [string]$Hash)
    $hashFile = Join-Path (Get-FerToolsDir) 'hashes.json'
    $h = [ordered]@{}
    if (Test-Path -LiteralPath $hashFile) { (Get-Content -LiteralPath $hashFile -Raw -Encoding UTF8 | ConvertFrom-Json).PSObject.Properties | ForEach-Object { $h[$_.Name] = $_.Value } }
    $h[$Name] = $Hash
    $h | ConvertTo-Json | Set-Content -LiteralPath $hashFile -Encoding UTF8
}

function Update-FerTools {
    <#
    .SYNOPSIS
        Descarga las herramientas opcionales de tools\manifest.json a %LOCALAPPDATA%\FerToolkit\tools y verifica su integridad.
    .DESCRIPTION
        Autoruns: firma Authenticode de Microsoft. Hayabusa: hash SHA-256 publicado por GitHub
    para el archivo de la versión. Cada archivo instalado queda registrado en tools\bin\hashes.json y se comprueba antes de usarlo.
    .EXAMPLE
        Update-FerTools
    .EXAMPLE
        Update-FerTools -Only hayabusa
    #>
    [CmdletBinding()] param([string[]]$Only)
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $manifest = Get-Content -LiteralPath (Join-Path $script:Root 'tools\manifest.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $bin = Get-FerToolsDir
    New-Item -ItemType Directory -Path $bin -Force | Out-Null
    $okAll = $true
    foreach ($t in $manifest.tools) {
        if ($Only -and $t.id -notin $Only) { continue }
        $tmp = Join-Path ([IO.Path]::GetTempPath()) ('fer-dl-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $tmp | Out-Null
        try {
            if ($t.type -eq 'zip-url') {
                Write-FerLog "Descargando $($t.name) desde $($t.url)"
                $zip = Join-Path $tmp 'pkg.zip'
                Invoke-WebRequest -Uri $t.url -OutFile $zip -UseBasicParsing -ErrorAction Stop
                $x = Join-Path $tmp 'x'
                Expand-Archive -LiteralPath $zip -DestinationPath $x -Force
                foreach ($f in $t.files) {
                    $src = Join-Path $x $f
                    if (-not (Test-Path -LiteralPath $src)) { throw "No está $f en el paquete." }
                    $sig = Get-AuthenticodeSignature -LiteralPath $src
                    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch [regex]::Escape($t.signer)) { throw "Firma inválida para $f (estado $($sig.Status)). No se instala." }
                    Copy-Item -LiteralPath $src -Destination (Join-Path $bin $f) -Force
                    Save-FerToolHash $f (Get-FileHash -LiteralPath (Join-Path $bin $f) -Algorithm SHA256).Hash
                    Write-FerLog "$f instalado (firma válida de $($t.signer))." 'OK'
                }
            }
            elseif ($t.type -eq 'github-release') {
                $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$($t.repo)/releases/latest" -Headers @{ 'User-Agent' = 'FerToolkit'; Accept = 'application/vnd.github+json' } -UseBasicParsing -ErrorAction Stop
                $asset = @($rel.assets | Where-Object { $_.name -match $t.asset }) | Select-Object -First 1
                if (-not $asset) { throw "No se encontró el archivo de Windows en la versión $($rel.tag_name)." }
                if ([string]$asset.digest -notmatch '^sha256:([0-9a-fA-F]{64})$') { throw 'GitHub no publica el hash SHA-256 de este archivo: no se instala sin poder verificarlo.' }
                $expected = $Matches[1].ToUpperInvariant()
                Write-FerLog "Descargando $($t.name) $($rel.tag_name) ($([math]::Round($asset.size / 1MB, 1)) MB)"
                $dl = Join-Path $tmp $asset.name
                Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $dl -UseBasicParsing -ErrorAction Stop
                $got = (Get-FileHash -LiteralPath $dl -Algorithm SHA256).Hash
                if ($got -ne $expected) { throw "El hash no coincide con el publicado en GitHub (esperado $expected, obtenido $got). No se instala." }
                $dest = Join-Path $bin $t.saveAs
                Move-Item -LiteralPath $dl -Destination $dest -Force
                if ($t.extract) {
                    $xdir = Join-Path $bin $t.id
                    if (Test-Path -LiteralPath $xdir) { Remove-Item -LiteralPath $xdir -Recurse -Force }
                    Expand-Archive -LiteralPath $dest -DestinationPath $xdir -Force
                }
                Save-FerToolHash $t.saveAs (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash
                Write-FerLog "$($t.saveAs) $($rel.tag_name) instalado (hash SHA-256 verificado con GitHub)." 'OK'
            }
            else { throw "Tipo de herramienta desconocido: $($t.type)" }
        }
        catch { $okAll = $false; Write-FerLog "Fallo con $($t.name): $($_.Exception.Message)" 'ERROR' }
        finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
    }
    if (-not $okAll) { Write-FerLog 'Alguna herramienta no se instaló (ver mensajes anteriores).' 'WARN' }
}

function New-FerToolResult {
    param([string]$Id, [string]$Title, $Sw, $Data, $Flags, [string]$ErrorText)
    [pscustomobject]@{ Id = $Id; Title = $Title; Ok = (-not $ErrorText); Seconds = [math]::Round($Sw.Elapsed.TotalSeconds, 1); Data = $Data; Flags = @($Flags); Error = $(if ($ErrorText) { $ErrorText } else { $null }) }
}

#region ---- Autoruns ----
function ConvertFrom-FerAutorunsCsv {
    param([string]$Csv)
    $rows = @($Csv | ConvertFrom-Csv)
    $flags = @()
    foreach ($r in $rows) {
        $img = $r.'Image Path'
        if ($img -and $img -notmatch '^File not found' -and ($r.Signer -match '^\(Not verified\)' -or -not $r.Signer)) {
            $flags += "Autoruns: entrada sin firma verificada [$($r.Category)] $($r.Entry) -> $img"
        }
    }
    [pscustomobject]@{
        Flags = @($flags | Select-Object -First 60)
        Data  = [pscustomobject]@{
            Resumen = [pscustomobject]@{ Entradas = $rows.Count; SinFirmaVerificada = $flags.Count }
            Entries = @($rows | Select-Object 'Entry Location', Entry, Category, Enabled, Signer, 'Image Path', 'Launch String', 'SHA-256')
        }
    }
}

function Invoke-FerAutoruns {
    param($Session, [string]$StageDir)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        $exe = Assert-FerToolFile 'autorunsc64.exe'
        $remoteExe = Join-Path $StageDir 'autorunsc64.exe'
        Copy-FerToTarget -Session $Session -Source $exe -Destination $remoteExe
        $csv = Invoke-FerRemote -Session $Session -ArgumentList @($remoteExe) -ScriptBlock { param($e) (& $e -accepteula -nobanner -a '*' -c -h -s 2>$null) -join "`n" }
        $p = ConvertFrom-FerAutorunsCsv -Csv $csv
        New-FerToolResult 'autoruns' 'Autoruns (Sysinternals)' $sw $p.Data $p.Flags
    }
    catch { New-FerToolResult 'autoruns' 'Autoruns (Sysinternals)' $sw $null @() $_.Exception.Message }
}
#endregion

#region ---- Hayabusa (reglas Sigma sobre los registros de eventos) ----
function ConvertFrom-FerHayabusaCsv {
    param([object[]]$Rows, [int]$Days)
    $rows = @($Rows)
    $lvl = { param($l) switch -regex ([string]$l) { '^crit' { 'critical' } '^high' { 'high' } '^med' { 'medium' } '^low' { 'low' } default { [string]$l } } }
    $norm = @($rows | ForEach-Object {
            [pscustomobject]@{ Fecha = $_.Timestamp; Nivel = (& $lvl $_.Level); Regla = $_.RuleTitle; Equipo = $_.Computer; Canal = $_.Channel; EventoId = $_.EventID; Detalles = $_.Details }
        })
    $byRule = @($norm | Group-Object Nivel, Regla | Sort-Object { switch ($_.Group[0].Nivel) { 'critical' { 0 } 'high' { 1 } 'medium' { 2 } default { 3 } } }, Count -Descending |
            ForEach-Object { [pscustomobject]@{ Nivel = $_.Group[0].Nivel; Regla = $_.Group[0].Regla; Veces = $_.Count; Primera = ($_.Group | Sort-Object Fecha | Select-Object -First 1).Fecha; Ultima = ($_.Group | Sort-Object Fecha | Select-Object -Last 1).Fecha } })
    $flags = @($byRule | Where-Object { $_.Nivel -in 'critical', 'high' } | Select-Object -First 30 | ForEach-Object { "Hayabusa [$($_.Nivel)] $($_.Regla) (x$($_.Veces), última $($_.Ultima))" })
    $count = { param($n) @($norm | Where-Object { $_.Nivel -eq $n }).Count }
    [pscustomobject]@{
        Flags = $flags
        Data  = [pscustomobject]@{
            Resumen  = [pscustomobject]@{ Dias = $Days; Detecciones = $norm.Count; Criticas = (& $count 'critical'); Altas = (& $count 'high'); Medias = (& $count 'medium') }
            PorRegla = $byRule
            Detecciones = @($norm | Sort-Object Fecha -Descending | Select-Object -First 1000)
        }
    }
}

function Invoke-FerHayabusa {
    # EvtxDir: solo para pruebas (analiza una carpeta de .evtx en lugar de los registros en vivo, que exigen administrador).
    param($Session, [string]$StageDir, [int]$Days = 14, [string]$OutDir, [string]$EvtxDir)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $title = 'Hayabusa (reglas Sigma sobre eventos)'
    try {
        $zip = Assert-FerToolFile 'hayabusa.zip'
        $rz = Join-Path $StageDir 'hayabusa.zip'
        Copy-FerToTarget -Session $Session -Source $zip -Destination $rz
        $res = Invoke-FerRemote -Session $Session -ArgumentList @($StageDir, $rz, $Days, $EvtxDir) -ScriptBlock {
            param($stage, $zip, $days, $evtxDir)
            if (-not $evtxDir) {
                $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
                if (-not $isAdmin) { throw 'Hayabusa necesita una sesión de administrador para leer los registros de eventos.' }
            }
            $dir = Join-Path $stage 'hayabusa'
            Expand-Archive -LiteralPath $zip -DestinationPath $dir -Force
            $exe = Get-ChildItem -LiteralPath $dir -Filter 'hayabusa*.exe' -File -Recurse | Select-Object -First 1
            if (-not $exe) { throw 'No se encontró hayabusa.exe dentro del paquete.' }
            $csv = Join-Path $stage 'hayabusa.csv'
            $in = if ($evtxDir) { @('--directory', $evtxDir) } else { @('--live-analysis') }
            Push-Location $exe.DirectoryName
            try {
                $o = (& $exe.FullName dfir-timeline @in --output $csv --no-wizard --quiet --quiet-errors --no-color --no-summary --min-level medium --time-offset "$($days)d" --clobber --utc 2>&1 | Out-String)
                $code = $LASTEXITCODE
            }
            finally { Pop-Location }
            [pscustomobject]@{ Code = $code; Csv = $csv; Exists = (Test-Path -LiteralPath $csv); Log = $o }
        }
        if ($res.Code -ne 0 -and -not $res.Exists) { throw "Hayabusa falló (código $($res.Code)): $(([string]$res.Log).Trim() -split "`n" | Select-Object -Last 3)" }
        if (-not $res.Exists) {
            $p = ConvertFrom-FerHayabusaCsv -Rows @() -Days $Days
            return (New-FerToolResult 'hayabusa' $title $sw $p.Data $p.Flags)
        }
        $local = Join-Path $OutDir 'hayabusa.csv'
        Copy-FerFromTarget -Session $Session -Source $res.Csv -Destination $local
        $p = ConvertFrom-FerHayabusaCsv -Rows @(Import-Csv -LiteralPath $local -Encoding UTF8) -Days $Days
        New-FerToolResult 'hayabusa' $title $sw $p.Data $p.Flags
    }
    catch { New-FerToolResult 'hayabusa' $title $sw $null @() $_.Exception.Message }
}
#endregion
