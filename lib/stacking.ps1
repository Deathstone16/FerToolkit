# stacking.ps1 - análisis de rarezas entre equipos ("stacking" / frecuencia mínima, la técnica central de Kansa).
# En una red sana casi todos los equipos tienen los mismos servicios, tareas y programas de inicio:
# lo que aparece en uno o dos equipos de veinte es lo primero que hay que mirar. Qué se apila lo define catalog\stacking.json.

function Get-FerStackKey {
    # Clave normalizada de un elemento: columnas indicadas, en minúsculas, sin el nombre de usuario en las rutas de perfil.
    param($Row, [string[]]$Columns)
    $parts = foreach ($c in $Columns) {
        $v = [string]$Row.$c
        ($v -replace '(?i)(\\users\\)[^\\]+', '$1*').Trim().ToLowerInvariant()
    }
    if (-not (($parts | Where-Object { $_ }) )) { return $null }
    $parts -join ' | '
}

function Invoke-FerStackAnalysis {
    <#
    .SYNOPSIS
        Busca elementos raros entre varias auditorías (técnica "stacking" de Kansa): servicios, tareas, programas de inicio,
    procesos o administradores que aparecen en muy pocos equipos.
    .DESCRIPTION
        Acepta la carpeta de un lote (_lotes\<fecha>, usa su indice.csv) o una lista de carpetas de auditoría.
    Escribe apilado.html y apilado.csv en -OutDir (por defecto, la carpeta del lote).
    .EXAMPLE
        Invoke-FerStackAnalysis -BatchDir "$env:USERPROFILE\Documents\FerToolkit-Informes\_lotes\20261201-101500"
    .EXAMPLE
        Invoke-FerStackAnalysis -AuditDir $dir1, $dir2, $dir3 -MaxHosts 1 -OutDir C:\temp
    #>
    [CmdletBinding(DefaultParameterSetName = 'Batch')]
    param(
        [Parameter(ParameterSetName = 'Batch', Mandatory)][string]$BatchDir,
        [Parameter(ParameterSetName = 'Dirs', Mandatory)][string[]]$AuditDir,
        [int]$MaxHosts = 0,
        [string]$OutDir
    )
    if ($PSCmdlet.ParameterSetName -eq 'Batch') {
        $idx = Join-Path $BatchDir 'indice.csv'
        if (-not (Test-Path -LiteralPath $idx)) { throw "No existe $idx (¿es la carpeta de un lote?)." }
        $AuditDir = @(Import-Csv -LiteralPath $idx -Encoding UTF8 | Where-Object { $_.Estado -eq 'OK' -and $_.Carpeta } | ForEach-Object Carpeta)
        if (-not $OutDir) { $OutDir = $BatchDir }
    }
    if (-not $OutDir) { throw 'Indica -OutDir.' }
    $audits = foreach ($d in $AuditDir) {
        try { $a = Read-FerAuditJson $d; [pscustomobject]@{ Host = $(if ($a.HostName) { [string]$a.HostName } else { [string]$a.Target }); Dir = $d; Audit = $a } }
        catch { Write-FerLog "Rarezas: se omite $d ($($_.Exception.Message))" 'WARN' }
    }
    # Un mismo equipo auditado dos veces cuenta una sola vez (la auditoría más reciente).
    $audits = @($audits | Group-Object Host | ForEach-Object { $_.Group | Sort-Object Dir | Select-Object -Last 1 })
    $n = $audits.Count
    if ($n -lt 2) { throw "Hacen falta al menos 2 equipos distintos para comparar (hay $n)." }
    # Por defecto: raro = presente en el 20 % de los equipos o menos (al menos 1).
    if ($MaxHosts -le 0) { $MaxHosts = [math]::Max(1, [math]::Floor($n * 0.2)) }

    $rows = New-Object System.Collections.ArrayList
    $sections = New-Object System.Collections.ArrayList
    foreach ($s in @((Get-FerCatalog stacking).stacks)) {
        $count = @{}; $hosts = @{}; $sample = @{}; $present = 0
        foreach ($a in $audits) {
            $col = @($a.Audit.Collectors) | Where-Object { $_.Id -eq $s.Collector -and $_.Ok } | Select-Object -First 1
            if (-not $col -or -not $col.Data -or -not $col.Data.PSObject.Properties[$s.Table]) { continue }
            $present++
            $seen = @{}
            foreach ($r in @($col.Data.($s.Table))) {
                $k = Get-FerStackKey -Row $r -Columns $s.Columns
                if (-not $k -or $seen.ContainsKey($k)) { continue }
                $seen[$k] = $true
                if (-not $count.ContainsKey($k)) { $count[$k] = 0; $hosts[$k] = New-Object System.Collections.ArrayList; $sample[$k] = $r }
                $count[$k]++; [void]$hosts[$k].Add($a.Host)
            }
        }
        # Si el módulo solo se ejecutó en un equipo, todo parecería "raro": no se apila.
        if ($present -lt 2) { [void]$sections.Add([pscustomobject]@{ Title = $s.Title; Present = $present; Rare = @(); Total = $count.Count }); continue }
        $limit = [math]::Min($MaxHosts, $present - 1)
        $rare = @($count.Keys | Where-Object { $count[$_] -le $limit } | Sort-Object @{ e = { $count[$_] } }, @{ e = { $_ } } | ForEach-Object {
                $r = $sample[$_]
                $row = [pscustomobject]@{
                    Grupo = $s.Title; Elemento = (($s.Columns | ForEach-Object { [string]$r.$_ } | Where-Object { $_ }) -join ' | ')
                    Equipos = $count[$_]; De = $present; Donde = (@($hosts[$_]) -join ', ')
                    Firmante = $(if ($r.PSObject.Properties['Firmante']) { [string]$r.Firmante } elseif ($r.PSObject.Properties['Signer']) { [string]$r.Signer } else { '' })
                }
                [void]$rows.Add($row); $row
            })
        [void]$sections.Add([pscustomobject]@{ Title = $s.Title; Present = $present; Rare = $rare; Total = $count.Count })
    }
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
    $csv = Join-Path $OutDir 'apilado.csv'; $html = Join-Path $OutDir 'apilado.html'
    @($rows) | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8
    ConvertTo-FerStackHtml -Sections @($sections) -Hosts @($audits.Host) -MaxHosts $MaxHosts | Set-Content -LiteralPath $html -Encoding UTF8
    Write-FerLog "Rarezas: $($rows.Count) elementos presentes en $MaxHosts equipo(s) o menos de $n. Informe: $html" 'OK'
    [pscustomobject]@{ Equipos = $n; MaxEquipos = $MaxHosts; Raros = $rows.Count; Informe = $html; Csv = $csv; Detalle = @($rows) }
}

function ConvertTo-FerStackHtml {
    param([object[]]$Sections, [string[]]$Hosts, [int]$MaxHosts)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><title>Fer Toolkit - Rarezas entre equipos</title><style>body{font:14px/1.5 Segoe UI,system-ui,sans-serif;margin:0;background:#f4f6f8;color:#1b2430}header{background:#0e1116;color:#e6edf3;padding:20px 28px}h1{margin:0;font-size:20px}main{max-width:1200px;margin:0 auto;padding:20px}.card{background:#fff;border:1px solid #d7dde4;border-radius:10px;padding:14px 18px;margin:14px 0}h2{font-size:16px;margin:0 0 8px}table{border-collapse:collapse;width:100%;font-size:12.5px}th,td{border:1px solid #e1e6ec;padding:4px 8px;text-align:left;vertical-align:top;word-break:break-word}th{background:#eef2f6}.muted{color:#667085}</style></head><body>')
    [void]$sb.AppendLine("<header><h1>Rarezas entre equipos (stacking)</h1><div>$(@($Hosts).Count) equipos · raro = presente en $MaxHosts equipo(s) o menos</div></header><main>")
    [void]$sb.AppendLine("<div class='card'><p>Lo que casi todos los equipos tienen suele ser normal; lo que aparece en uno solo merece una mirada. <b>Raro no significa malicioso</b>: puede ser un programa que solo usa una persona.</p><p class='muted'>Equipos: $(Get-FerEnc ((@($Hosts) | Sort-Object) -join ', '))</p></div>")
    foreach ($s in $Sections) {
        [void]$sb.AppendLine("<div class='card'><h2>$(Get-FerEnc $s.Title) <span class='muted'>($(@($s.Rare).Count) raros de $($s.Total) distintos; datos de $($s.Present) equipos)</span></h2>")
        if ($s.Present -lt 2) { [void]$sb.AppendLine("<p class='muted'>Este módulo no se ejecutó en al menos dos equipos: no se puede comparar.</p></div>"); continue }
        if (-not @($s.Rare).Count) { [void]$sb.AppendLine("<p class='muted'>Nada raro: todo lo encontrado está en varios equipos.</p></div>"); continue }
        [void]$sb.AppendLine('<table><tr><th>Elemento</th><th>Equipos</th><th>Dónde</th><th>Firmante</th></tr>')
        foreach ($r in $s.Rare) { [void]$sb.AppendLine("<tr><td>$(Get-FerEnc $r.Elemento)</td><td>$($r.Equipos)/$($r.De)</td><td>$(Get-FerEnc $r.Donde)</td><td>$(Get-FerEnc $r.Firmante)</td></tr>") }
        [void]$sb.AppendLine('</table></div>')
    }
    [void]$sb.AppendLine('</main></body></html>')
    $sb.ToString()
}
