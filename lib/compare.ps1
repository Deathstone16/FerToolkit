# compare.ps1 - comparar dos auditorías del mismo equipo (antes / después).

# Columnas que cambian solas entre ejecuciones y no indican un cambio real del equipo.
$script:VolatileColumns = '^(PID|ParentPID|PPID|ProcessId|ParentProcessId|CPU.*|Memoria.*|MemoriaMB|WS.*|Handles|Hilos|Threads|Inicio|Iniciado|StartTime|CreationTime|Segundos|Seconds|DiasEncendido|Encendido.*|Uptime.*|Libre.*|LibreGB|LibrePct|Free.*|TiempoReal|EdadFirmasDias|Antiguedad.*|UltimaEjecucion|LastRunTime|NextRunTime|ProximaEjecucion|Fecha.*Consulta)$'

function Read-FerAuditJson {
    param([Parameter(Mandatory)][string]$Path)
    $f = $Path
    if (Test-Path -LiteralPath $Path -PathType Container) { $f = Join-Path $Path 'audit.json' }
    if (-not (Test-Path -LiteralPath $f)) { throw "No se encontró audit.json en: $Path" }
    Get-Content -LiteralPath $f -Raw -Encoding UTF8 | ConvertFrom-Json
}

function Get-FerRowKey {
    param($Row)
    $parts = foreach ($p in $Row.PSObject.Properties) { if ($p.Name -notmatch $script:VolatileColumns) { "$($p.Name)=$($p.Value)" } }
    ($parts -join '|')
}

function Compare-FerAudit {
    <#
    .SYNOPSIS
        Compara dos auditorías (carpetas o audit.json): qué apareció, qué desapareció y qué hallazgos son nuevos o se resolvieron.
    .DESCRIPTION
        Con -ComputerName compara automáticamente las dos últimas auditorías de ese equipo.
    .EXAMPLE
        Compare-FerAudit -ComputerName PC-CONTABILIDAD -OutFile cambios.html
    .EXAMPLE
        Compare-FerAudit 'C:\...\PC1\20261201-100000_auditoria' 'C:\...\PC1\20261213-100000_auditoria'
    #>
    [CmdletBinding(DefaultParameterSetName = 'Paths')]
    param(
        [Parameter(ParameterSetName = 'Paths', Mandatory, Position = 0)][string]$Reference,
        [Parameter(ParameterSetName = 'Paths', Mandatory, Position = 1)][string]$Difference,
        [Parameter(ParameterSetName = 'Host', Mandatory)][string]$ComputerName,
        [Parameter(ParameterSetName = 'Host')][string]$Client,
        [string]$OutFile, [int]$MaxRows = 200
    )
    if ($PSCmdlet.ParameterSetName -eq 'Host') {
        $audits = @(Get-FerHistory -ComputerName $ComputerName -Client $Client | Where-Object { $_.Tipo -eq 'auditoria' -and (Test-Path -LiteralPath (Join-Path $_.Carpeta 'audit.json')) } | Sort-Object Fecha)
        if ($audits.Count -lt 2) { throw "Hacen falta al menos dos auditorías de $ComputerName para comparar (hay $($audits.Count))." }
        $Reference = $audits[-2].Carpeta; $Difference = $audits[-1].Carpeta
    }
    $a = Read-FerAuditJson $Reference
    $b = Read-FerAuditJson $Difference
    if ($a.Target -ne $b.Target) { Write-FerLog "Atención: se comparan equipos distintos ($($a.Target) y $($b.Target))." 'WARN' }
    $mods = New-Object System.Collections.ArrayList
    $ids = @(@($a.Collectors | ForEach-Object Id) + @($b.Collectors | ForEach-Object Id) | Select-Object -Unique)
    foreach ($id in $ids) {
        $ca = $a.Collectors | Where-Object { $_.Id -eq $id } | Select-Object -First 1
        $cb = $b.Collectors | Where-Object { $_.Id -eq $id } | Select-Object -First 1
        $title = if ($cb) { $cb.Title } else { $ca.Title }
        # Un módulo que solo se ejecutó en una de las dos auditorías no aporta hallazgos "nuevos" ni "resueltos".
        $both = [bool]($ca -and $cb -and $ca.Ok -and $cb.Ok)
        $fa = @(); $fb = @()
        if ($both) { $fa = @($ca.Flags | Where-Object { $_ }); $fb = @($cb.Flags | Where-Object { $_ }) }
        $m = [ordered]@{
            Id = $id; Title = $title; SoloEnUno = (-not $ca -or -not $cb)
            NuevosHallazgos = @($fb | Where-Object { $_ -notin $fa }); HallazgosResueltos = @($fa | Where-Object { $_ -notin $fb })
            Tablas = New-Object System.Collections.ArrayList; Cambios = New-Object System.Collections.ArrayList
        }
        if ($both) {
            $ta = @{}; foreach ($t in (Get-FerTables $ca.Data)) { $ta[$t.Name] = $t }
            $tb = @{}; foreach ($t in (Get-FerTables $cb.Data)) { $tb[$t.Name] = $t }
            foreach ($name in @(@($ta.Keys) + @($tb.Keys) | Select-Object -Unique)) {
                $ra = @(); if ($ta.ContainsKey($name)) { $ra = @($ta[$name].Rows) }
                $rb = @(); if ($tb.ContainsKey($name)) { $rb = @($tb[$name].Rows) }
                if ($ra.Count -le 1 -and $rb.Count -le 1) {
                    # Tabla de una fila (Resumen, Info...): se comparan sus valores campo a campo.
                    $oa = $ra | Select-Object -First 1; $ob = $rb | Select-Object -First 1
                    $names = @(@($oa.PSObject.Properties.Name) + @($ob.PSObject.Properties.Name) | Where-Object { $_ -and $_ -notmatch $script:VolatileColumns } | Select-Object -Unique)
                    foreach ($n in $names) {
                        $va = if ($oa) { [string]$oa.$n } else { '' }; $vb = if ($ob) { [string]$ob.$n } else { '' }
                        if ($va -ne $vb) { [void]$m.Cambios.Add([pscustomobject]@{ Tabla = $name; Campo = $n; Antes = $va; Despues = $vb }) }
                    }
                    continue
                }
                $ka = @{}; foreach ($r in $ra) { $ka[(Get-FerRowKey $r)] = $r }
                $kb = @{}; foreach ($r in $rb) { $kb[(Get-FerRowKey $r)] = $r }
                $added = @($kb.Keys | Where-Object { -not $ka.ContainsKey($_) } | ForEach-Object { $kb[$_] })
                $removed = @($ka.Keys | Where-Object { -not $kb.ContainsKey($_) } | ForEach-Object { $ka[$_] })
                if ($added.Count -or $removed.Count) {
                    [void]$m.Tablas.Add([pscustomobject]@{ Tabla = $name; Antes = $ra.Count; Despues = $rb.Count; Nuevas = $added; Desaparecidas = $removed })
                }
            }
        }
        [void]$mods.Add([pscustomobject]$m)
    }
    $res = [pscustomobject]@{
        Equipo = $b.Target; Antes = $a.Started; Despues = $b.Started
        # Auditorías anteriores a la puntuación de riesgo no la tienen: se deja vacío.
        RiesgoAntes = $(if ($a.PSObject.Properties['Riesgo'] -and $a.Riesgo) { [int]$a.Riesgo.Global } else { $null })
        RiesgoDespues = $(if ($b.PSObject.Properties['Riesgo'] -and $b.Riesgo) { [int]$b.Riesgo.Global } else { $null })
        NuevosHallazgos = @($mods | ForEach-Object { $_.NuevosHallazgos }).Count
        HallazgosResueltos = @($mods | ForEach-Object { $_.HallazgosResueltos }).Count
        TablasConCambios = @($mods | ForEach-Object { $_.Tablas }).Count
        Modulos = @($mods)
    }
    if ($OutFile) {
        ConvertTo-FerCompareHtml -C $res -MaxRows $MaxRows | Set-Content -LiteralPath $OutFile -Encoding UTF8
        Write-FerLog "Comparación guardada en $OutFile" 'OK'
    }
    $res
}

function ConvertTo-FerCompareHtml {
    param($C, [int]$MaxRows = 200)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><title>Fer Toolkit - Comparación de auditorías</title><style>')
    [void]$sb.AppendLine('body{font:14px/1.5 Segoe UI,system-ui,sans-serif;margin:0;background:#f4f6f8;color:#1b2430}header{background:#0e1116;color:#e6edf3;padding:20px 28px}h1{margin:0;font-size:20px}main{max-width:1200px;margin:0 auto;padding:20px}.card{background:#fff;border:1px solid #d7dde4;border-radius:10px;padding:14px 18px;margin:14px 0}table{border-collapse:collapse;width:100%;font-size:12.5px;margin:8px 0}th,td{border:1px solid #e1e6ec;padding:4px 8px;text-align:left;vertical-align:top;word-break:break-word}th{background:#eef2f6}.add{color:#b42318}.del{color:#067647}summary{cursor:pointer;font-weight:600}</style></head><body>')
    [void]$sb.AppendLine("<header><h1>Comparación de auditorías</h1><div>Equipo: <b>$(Get-FerEnc $C.Equipo)</b> · antes: $(Get-FerEnc $C.Antes) · después: $(Get-FerEnc $C.Despues)</div></header><main>")
    [void]$sb.AppendLine("<div class='card'><b>$($C.NuevosHallazgos)</b> hallazgos nuevos · <b>$($C.HallazgosResueltos)</b> resueltos · <b>$($C.TablasConCambios)</b> tablas con cambios$(if ($null -ne $C.RiesgoAntes -and $null -ne $C.RiesgoDespues) { " · riesgo <b>$($C.RiesgoAntes)</b> → <b>$($C.RiesgoDespues)</b>/100" })</div>")
    foreach ($m in $C.Modulos) {
        if (-not (@($m.NuevosHallazgos).Count + @($m.HallazgosResueltos).Count + @($m.Tablas).Count + @($m.Cambios).Count) -and -not $m.SoloEnUno) { continue }
        [void]$sb.AppendLine("<div class='card'><h2>$(Get-FerEnc $m.Title)</h2>")
        if ($m.SoloEnUno) { [void]$sb.AppendLine('<p>Este módulo solo está en una de las dos auditorías.</p>') }
        if (@($m.NuevosHallazgos).Count) { [void]$sb.AppendLine('<h3>Hallazgos nuevos</h3><ul>'); foreach ($f in $m.NuevosHallazgos) { [void]$sb.AppendLine("<li class='add'>$(Get-FerEnc $f)</li>") }; [void]$sb.AppendLine('</ul>') }
        if (@($m.HallazgosResueltos).Count) { [void]$sb.AppendLine('<h3>Hallazgos que ya no aparecen</h3><ul>'); foreach ($f in $m.HallazgosResueltos) { [void]$sb.AppendLine("<li class='del'>$(Get-FerEnc $f)</li>") }; [void]$sb.AppendLine('</ul>') }
        if (@($m.Cambios).Count) {
            [void]$sb.AppendLine('<h3>Valores que cambiaron</h3><table><tr><th>Tabla</th><th>Campo</th><th>Antes</th><th>Después</th></tr>')
            foreach ($x in $m.Cambios) { [void]$sb.AppendLine("<tr><td>$(Get-FerEnc $x.Tabla)</td><td>$(Get-FerEnc $x.Campo)</td><td>$(Get-FerEnc $x.Antes)</td><td>$(Get-FerEnc $x.Despues)</td></tr>") }
            [void]$sb.AppendLine('</table>')
        }
        foreach ($t in $m.Tablas) {
            foreach ($kind in 'Nuevas', 'Desaparecidas') {
                $rows = @($t.$kind); if (-not $rows.Count) { continue }
                $cls = if ($kind -eq 'Nuevas') { 'add' } else { 'del' }
                $cols = @($rows[0].PSObject.Properties.Name)
                [void]$sb.AppendLine("<details><summary class='$cls'>$(Get-FerEnc $t.Tabla): $($rows.Count) filas $($kind.ToLower())</summary><table><tr>")
                foreach ($col in $cols) { [void]$sb.Append("<th>$(Get-FerEnc $col)</th>") }
                [void]$sb.AppendLine('</tr>')
                foreach ($r in ($rows | Select-Object -First $MaxRows)) { [void]$sb.Append('<tr>'); foreach ($col in $cols) { [void]$sb.Append("<td>$(Get-FerEnc $r.$col)</td>") }; [void]$sb.AppendLine('</tr>') }
                [void]$sb.AppendLine('</table></details>')
            }
        }
        [void]$sb.AppendLine('</div>')
    }
    [void]$sb.AppendLine('</main></body></html>')
    $sb.ToString()
}
