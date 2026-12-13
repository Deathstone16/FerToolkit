# vulnintel.ps1 - prioridad de vulnerabilidades: cruza las CVE encontradas (p. ej. por los scripts de Nmap) con el
# catálogo KEV de CISA (vulnerabilidades que se están explotando de verdad) y con EPSS de FIRST (probabilidad de que se
# exploten en los próximos 30 días). Solo se envían identificadores de CVE: nunca datos del cliente.
# Caché en <herramientas>\intel (KEV 24 h, EPSS 7 días); sin conexión se usa la caché o se omite sin fallar.

$script:KevUrl = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
$script:EpssUrl = 'https://api.first.org/data/v1/epss'
$script:VulnIntelFetcher = { param([string]$Url) Invoke-RestMethod -Uri $Url -TimeoutSec 20 -UseBasicParsing -ErrorAction Stop }

function Get-FerIntelDir {
    $d = Join-Path (Get-FerToolsDir) 'intel'
    if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    $d
}

function Get-FerKevCatalog {
    # Devuelve un diccionario CVE -> entrada del catálogo KEV (o $null si no hay ni conexión ni caché).
    param([switch]$Offline)
    $file = Join-Path (Get-FerIntelDir) 'kev.json'
    $fresh = (Test-Path -LiteralPath $file) -and ((Get-Date) - (Get-Item -LiteralPath $file).LastWriteTime).TotalHours -lt 24
    if (-not $fresh -and -not $Offline) {
        try {
            $data = & $script:VulnIntelFetcher $script:KevUrl
            if (@($data.vulnerabilities).Count) { $data | ConvertTo-Json -Depth 5 -Compress | Set-Content -LiteralPath $file -Encoding UTF8 }
        }
        catch { Write-FerLog "KEV de CISA no disponible ($($_.Exception.Message)); se usa la copia guardada si existe." 'WARN' }
    }
    if (-not (Test-Path -LiteralPath $file)) { return $null }
    $kev = @{}
    foreach ($v in @((Get-Content -LiteralPath $file -Raw -Encoding UTF8 | ConvertFrom-Json).vulnerabilities)) { $kev[[string]$v.cveID] = $v }
    $kev
}

function Get-FerEpssScores {
    # Devuelve un diccionario CVE -> @{ Epss; Percentil } (consulta en lotes de 50 y guarda 7 días).
    param([string[]]$Cve, [switch]$Offline)
    $file = Join-Path (Get-FerIntelDir) 'epss.json'
    $cache = @{}
    if (Test-Path -LiteralPath $file) { try { foreach ($p in (Get-Content -LiteralPath $file -Raw -Encoding UTF8 | ConvertFrom-Json).PSObject.Properties) { $cache[$p.Name] = $p.Value } } catch { } }
    $limit = (Get-Date).AddDays(-7).ToString('yyyy-MM-dd')
    $need = @($Cve | Select-Object -Unique | Where-Object { -not $cache.ContainsKey($_) -or [string]$cache[$_].Fecha -lt $limit })
    if ($need.Count -and -not $Offline) {
        for ($i = 0; $i -lt $need.Count; $i += 50) {
            $batch = $need[$i..([math]::Min($i + 49, $need.Count - 1))]
            try {
                $r = & $script:VulnIntelFetcher ("$($script:EpssUrl)?cve=" + ($batch -join ','))
                foreach ($d in @($r.data)) { $cache[[string]$d.cve] = [pscustomobject]@{ Epss = [double]$d.epss; Percentil = [double]$d.percentile; Fecha = (Get-Date).ToString('yyyy-MM-dd') } }
            }
            catch { Write-FerLog "EPSS no disponible ($($_.Exception.Message))." 'WARN'; break }
        }
        [pscustomobject]$cache | ConvertTo-Json -Depth 3 -Compress | Set-Content -LiteralPath $file -Encoding UTF8
    }
    $out = @{}; foreach ($c in $Cve) { if ($cache.ContainsKey($c)) { $out[$c] = $cache[$c] } }
    $out
}

function Get-FerCveIds {
    # CVE mencionadas en los hallazgos y en las tablas de los recolectores, con dónde aparecen.
    param([object[]]$Collectors)
    $found = [ordered]@{}
    $add = { param($text, $where) foreach ($m in [regex]::Matches([string]$text, 'CVE-\d{4}-\d{4,7}', 'IgnoreCase')) { $id = $m.Value.ToUpper(); if (-not $found.Contains($id)) { $found[$id] = New-Object System.Collections.ArrayList }; if ($where -and $found[$id] -notcontains $where) { [void]$found[$id].Add($where) } } }
    foreach ($c in @($Collectors | Where-Object { $_.Ok })) {
        foreach ($f in @($c.Flags)) { & $add $f (([string]$f -split ' ')[1]) }
        foreach ($t in (Get-FerTables $c.Data)) {
            foreach ($row in @($t.Rows)) {
                $txt = ($row.PSObject.Properties | ForEach-Object { [string]$_.Value }) -join ' '
                if ($txt -match 'CVE-') { $where = if ($row.PSObject.Properties['IP']) { "$($row.IP)$(if ($row.PSObject.Properties['Puerto'] -and $row.Puerto) { ":$($row.Puerto)" })" } else { '' }; & $add $txt $where }
            }
        }
    }
    $found
}

function Get-FerVulnIntel {
    <#
    .SYNOPSIS
        Prioriza CVE con el catálogo KEV de CISA (se están explotando ahora) y con EPSS (probabilidad de explotación).
    .DESCRIPTION
        Solo envía los identificadores de CVE a cisa.gov y a api.first.org. Guarda una copia (KEV 24 h, EPSS 7 días) y,
    sin conexión, usa esa copia. Prioridad: Inmediata (en KEV), Alta (EPSS >= 10 % o percentil >= 90) o Normal.
    .EXAMPLE
        Get-FerVulnIntel CVE-2017-7921, CVE-2021-44228
    .EXAMPLE
        Get-FerVulnIntel CVE-2019-0708 -Offline
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory, Position = 0)][ValidatePattern('^CVE-\d{4}-\d{4,7}$')][string[]]$Cve, [switch]$Offline)
    $ids = @($Cve | ForEach-Object { $_.ToUpper() } | Select-Object -Unique)
    $kev = Get-FerKevCatalog -Offline:$Offline
    $epss = Get-FerEpssScores -Cve $ids -Offline:$Offline
    foreach ($id in $ids) {
        $k = if ($kev) { $kev[$id] } else { $null }
        $e = $epss[$id]
        $prio = if ($k) { 'Inmediata' } elseif ($e -and ($e.Epss -ge 0.1 -or $e.Percentil -ge 0.9)) { 'Alta' } else { 'Normal' }
        [pscustomobject]@{
            CVE = $id; Prioridad = $prio; EnKEV = [bool]$k; FechaKEV = $(if ($k) { [string]$k.dateAdded } else { '' })
            Ransomware = $(if ($k) { [string]$k.knownRansomwareCampaignUse -eq 'Known' } else { $false })
            Producto = $(if ($k) { "$($k.vendorProject) $($k.product)" } else { '' }); Accion = $(if ($k) { [string]$k.requiredAction } else { '' })
            EPSS = $(if ($e) { [math]::Round($e.Epss, 4) } else { $null }); Percentil = $(if ($e) { [math]::Round($e.Percentil, 3) } else { $null })
            KEVDisponible = ($null -ne $kev)
        }
    }
}

function New-FerVulnIntelCollector {
    # Recolector «virtual» (se calcula en tu equipo) con la prioridad de las CVE encontradas por los demás.
    param([object[]]$Collectors, [switch]$Offline)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $found = Get-FerCveIds -Collectors $Collectors
    if (-not $found.Count) { return $null }
    $col = [pscustomobject]@{ Id = 'vulnintel'; Title = 'Prioridad de vulnerabilidades (KEV de CISA y EPSS)'; Ok = $true; Seconds = 0; Data = $null; Flags = @(); Error = $null }
    try {
        $rows = @(Get-FerVulnIntel -Cve @($found.Keys) -Offline:$Offline | ForEach-Object { $_ | Add-Member -NotePropertyName Donde -NotePropertyValue ((@($found[$_.CVE]) | Where-Object { $_ }) -join ', ') -PassThru })
        $flags = New-Object System.Collections.ArrayList
        foreach ($r in $rows | Where-Object EnKEV) { [void]$flags.Add("CVE: $($r.CVE) está en el catálogo KEV de CISA: se está explotando activamente ($($r.Producto)$(if ($r.Ransomware) { '; usada en campañas de ransomware' })). Corregir de inmediato$(if ($r.Donde) { " en $($r.Donde)" }).") }
        foreach ($r in $rows | Where-Object { -not $_.EnKEV -and $_.Prioridad -eq 'Alta' }) { [void]$flags.Add("CVE: $($r.CVE) con EPSS $([math]::Round(100 * $r.EPSS, 1)) % (percentil $([math]::Round(100 * $r.Percentil))): probabilidad alta de explotación$(if ($r.Donde) { " en $($r.Donde)" }).") }
        if (-not ($rows | Select-Object -First 1).KEVDisponible) { [void]$flags.Add('CVE: no se pudo consultar el catálogo KEV de CISA (sin conexión y sin copia guardada).') }
        $col.Data = [pscustomobject]@{
            Resumen = [pscustomobject]@{ CVE = $rows.Count; EnKEV = @($rows | Where-Object EnKEV).Count; PrioridadAlta = @($rows | Where-Object Prioridad -eq 'Alta').Count; Fuentes = 'CISA KEV, FIRST EPSS' }
            CVE     = @($rows | Sort-Object @{ e = { @{ 'Inmediata' = 0; 'Alta' = 1; 'Normal' = 2 }[$_.Prioridad] } }, @{ e = { -[double]$_.EPSS } } | Select-Object CVE, Prioridad, EnKEV, FechaKEV, Ransomware, Producto, EPSS, Percentil, Donde, Accion)
        }
        $col.Flags = @($flags)
    }
    catch { $col.Ok = $false; $col.Error = $_.Exception.Message }
    $col.Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1)
    $col
}
