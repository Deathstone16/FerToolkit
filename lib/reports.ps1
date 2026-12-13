# reports.ps1 - informes HTML, CSV, JSON y resúmenes

#region ---- informes ----
function ConvertTo-FerFlatRow {
    param($Row)
    if ($null -eq $Row) { return [pscustomobject]@{ Valor = '' } }
    if ($Row -is [string] -or $Row -is [ValueType]) { return [pscustomobject]@{ Valor = [string]$Row } }
    $o = [ordered]@{}
    foreach ($p in $Row.PSObject.Properties) {
        $v = $p.Value
        if ($null -eq $v) { $o[$p.Name] = '' }
        elseif ($v -is [datetime]) { $o[$p.Name] = $v.ToString('yyyy-MM-dd HH:mm:ss') }
        elseif ($v -is [string] -and $v -match '^/Date\((-?\d+)[^)]*\)/$') {
            # Fechas de un audit.json escrito por Windows PowerShell 5.1
            $o[$p.Name] = [DateTimeOffset]::FromUnixTimeMilliseconds([int64]$Matches[1]).LocalDateTime.ToString('yyyy-MM-dd HH:mm:ss')
        }
        elseif ($v -is [string] -or $v -is [ValueType]) { $o[$p.Name] = [string]$v }
        elseif ($v -is [System.Collections.IEnumerable]) { $o[$p.Name] = (@($v | ForEach-Object { [string]$_ }) -join ', ') }
        else { $o[$p.Name] = [string]$v }
    }
    [pscustomobject]$o
}

function Get-FerTables {
    param($Data)
    $tables = @()
    if ($null -eq $Data) { return $tables }
    foreach ($p in $Data.PSObject.Properties) {
        $v = $p.Value
        if ($null -eq $v -or $v -is [string] -or $v -is [ValueType]) { continue }
        if ($v -is [System.Collections.IEnumerable]) {
            $rows = @($v)
            if ($rows.Count) { $tables += [pscustomobject]@{ Name = $p.Name; Rows = @($rows | ForEach-Object { ConvertTo-FerFlatRow $_ }) } }
        }
        else { $tables += [pscustomobject]@{ Name = $p.Name; Rows = @(ConvertTo-FerFlatRow $v) } }
    }
    $tables
}

function Get-FerEnc { param($s) [System.Net.WebUtility]::HtmlEncode([string]$s) }

function ConvertTo-FerHtml {
    param($R)
    $sb = New-Object System.Text.StringBuilder
    $totalFlags = 0; foreach ($c in $R.Collectors) { $totalFlags += @($c.Flags).Count }
    # Análisis de red y de tráfico usan el mismo informe con otro título (y sin equipo remoto que limpiar).
    $title = if ($R.PSObject.Properties['ReportTitle'] -and $R.ReportTitle) { [string]$R.ReportTitle } else { 'Informe de auditoría (solo lectura)' }
    $whoLabel = if ($R.PSObject.Properties['ReportTitle'] -and $R.ReportTitle) { 'Destino' } else { 'Equipo' }
    $brand = Get-FerBrand
    $head = if ($brand -and $brand.Color) { $brand.Color } else { '#0e1116' }
    $cleanTxt = if ($R.Cleanup) { " Limpieza del equipo remoto: <b>$(Get-FerEnc $R.Cleanup)</b>." } else { '' }
    [void]$sb.AppendLine('<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><title>Fer Toolkit - ' + (Get-FerEnc $title) + '</title><style>')
    [void]$sb.AppendLine('body{font:14px/1.5 Segoe UI,system-ui,sans-serif;margin:0;background:#f4f6f8;color:#1b2430}header{background:' + $head + ';color:#fff;padding:20px 28px;display:flex;gap:18px;align-items:center}header img{max-height:56px;max-width:200px;background:#fff;border-radius:6px;padding:4px}h1{margin:0;font-size:20px}main{max-width:1200px;margin:0 auto;padding:20px}footer{max-width:1200px;margin:0 auto 30px;padding:0 20px;color:#667085;font-size:12px}')
    [void]$sb.AppendLine('.exec{border-left:5px solid ' + $head + '}.noprint{float:right}@media print{body{background:#fff}.noprint,#q,.search{display:none}details{display:block}details>summary{list-style:none}.card{break-inside:avoid;border:0}header{-webkit-print-color-adjust:exact;print-color-adjust:exact}}')
    [void]$sb.AppendLine('.card{background:#fff;border:1px solid #d7dde4;border-radius:10px;padding:14px 18px;margin:14px 0}h2{font-size:16px;margin:0 0 8px}summary{cursor:pointer;font-weight:600}table{border-collapse:collapse;width:100%;font-size:12.5px;margin:8px 0}')
    [void]$sb.AppendLine('th,td{border:1px solid #e1e6ec;padding:4px 8px;text-align:left;vertical-align:top;word-break:break-word}th{background:#eef2f6}.flag{color:#8a4b00}.bad{color:#b42318;font-weight:600}.ok{color:#067647}.muted{color:#667085}</style></head><body>')
    $who = if ($R.HostName -and $R.HostName -ne $R.Target) { "$($R.HostName) ($($R.Target))" } else { [string]$R.Target }
    if ($R.Client) { $who = "$who · cliente: $($R.Client)" }
    $logo = Get-FerBrandLogoUri $brand
    $logoHtml = if ($logo) { "<img src='$logo' alt='logo'>" } else { '' }
    $company = if ($brand -and $brand.Empresa) { "<div style='font-size:13px;opacity:.9'>$(Get-FerEnc $brand.Empresa)</div>" } else { '' }
    [void]$sb.AppendLine("<header>$logoHtml<div>$company<h1>$(Get-FerEnc $title)</h1><div>${whoLabel}: <b>$(Get-FerEnc $who)</b> ·$(Get-FerEnc $R.Started) → $(Get-FerEnc $R.Finished) · Operador: $(Get-FerEnc $R.Operator)</div></div></header><main>")
    [void]$sb.AppendLine((ConvertTo-FerExecutiveHtml $R))
    if ($R.PSObject.Properties['QuickCheck'] -and @($R.QuickCheck).Count) { [void]$sb.AppendLine((ConvertTo-FerQuickCheckHtml @($R.QuickCheck))) }
    [void]$sb.AppendLine("<div class='card search'><button class='noprint' onclick='window.print()'>Imprimir / guardar PDF</button><input id='q' type='search' placeholder='Filtrar todas las tablas (escribe un nombre, ruta, IP...)' style='width:100%;padding:8px;font-size:14px;box-sizing:border-box'><p class='muted'>Haz clic en el encabezado de una columna para ordenarla.</p></div>")
    [void]$sb.AppendLine("<div class='card'><h2>Resumen</h2><p>Hallazgos a revisar: <b>$totalFlags</b>. Una marca significa <i>a revisar</i>, no es un veredicto de malware.$cleanTxt</p><table><tr><th>Módulo</th><th>Estado</th><th>Segundos</th><th>Hallazgos</th></tr>")
    foreach ($c in $R.Collectors) {
        $st = if ($c.Ok) { "<span class='ok'>OK</span>" } else { "<span class='bad'>Error: $(Get-FerEnc $c.Error)</span>" }
        [void]$sb.AppendLine("<tr><td>$(Get-FerEnc $c.Title)</td><td>$st</td><td>$($c.Seconds)</td><td>$(@($c.Flags).Count)</td></tr>")
    }
    [void]$sb.AppendLine('</table></div>')
    [void]$sb.AppendLine('<!--FER-CAMBIOS-->')
    if ($R.PSObject.Properties['Riesgo'] -and $R.Riesgo) {
        [void]$sb.AppendLine((ConvertTo-FerRiskHtml -Risk $R.Riesgo -Findings @($R.Hallazgos)))
    }
    elseif ($totalFlags) {
        [void]$sb.AppendLine("<div class='card'><h2>Hallazgos</h2>")
        foreach ($c in $R.Collectors) {
            if (@($c.Flags).Count) {
                [void]$sb.AppendLine("<h3>$(Get-FerEnc $c.Title)</h3><ul>")
                foreach ($f in $c.Flags) { [void]$sb.AppendLine("<li class='flag'>$(Get-FerEnc $f)</li>") }
                [void]$sb.AppendLine('</ul>')
            }
        }
        [void]$sb.AppendLine('</div>')
    }
    if (@($R.Vt).Count) {
        [void]$sb.AppendLine("<div class='card'><h2>VirusTotal (solo se enviaron hashes)</h2><p class='muted'>1-3 detecciones de unos 70 motores suelen ser falsos positivos (heurísticas con instaladores y herramientas de red). Se considera malicioso a partir de 10, o de 4 sin firma válida.</p><table><tr><th>Veredicto</th><th>Detecciones</th><th>Etiqueta</th><th>Firma</th><th>Origen</th><th>Ruta</th><th>Hash</th></tr>")
        foreach ($v in $R.Vt) {
            $verdict = if ($v.PSObject.Properties['Veredicto'] -and $v.Veredicto) { $v.Veredicto } else { $v.Estado }
            $cls = if ($verdict -in 'Malicioso', 'Probable amenaza') { 'bad' } else { '' }
            $tot = if ($v.PSObject.Properties['Total'] -and $v.Total) { " / $($v.Total)" } else { '' }
            $sig = if ($v.PSObject.Properties['Firmante'] -and $v.Firmante) { $v.Firmante } elseif ($v.PSObject.Properties['FirmaLocal']) { $v.FirmaLocal } else { '' }
            $lab = if ($v.PSObject.Properties['Etiqueta']) { $v.Etiqueta } else { '' }
            [void]$sb.AppendLine("<tr><td class='$cls'>$(Get-FerEnc $verdict)</td><td>$($v.Maliciosos)$tot$(if ($v.Sospechosos) { " (+$($v.Sospechosos) sosp.)" })</td><td>$(Get-FerEnc $lab)</td><td>$(Get-FerEnc $sig)</td><td>$(Get-FerEnc $v.Origen)</td><td>$(Get-FerEnc $v.Ruta)</td><td><a href='$(Get-FerEnc $v.Enlace)' rel='noopener noreferrer'>$(Get-FerEnc $v.Hash.Substring(0,[math]::Min(16,$v.Hash.Length)))…</a></td></tr>")
        }
        [void]$sb.AppendLine('</table></div>')
    }
    foreach ($c in $R.Collectors) {
        if (-not $c.Ok) { continue }
        [void]$sb.AppendLine("<div class='card'><h2>$(Get-FerEnc $c.Title)</h2>")
        foreach ($t in (Get-FerTables $c.Data)) {
            $rows = @($t.Rows); $cols = @($rows[0].PSObject.Properties.Name)
            [void]$sb.AppendLine("<details><summary>$(Get-FerEnc $t.Name) <span class='muted'>($($rows.Count))</span></summary><table><tr>")
            foreach ($col in $cols) { [void]$sb.Append("<th>$(Get-FerEnc $col)</th>") }
            [void]$sb.AppendLine('</tr>')
            foreach ($row in ($rows | Select-Object -First 400)) {
                [void]$sb.Append('<tr>'); foreach ($col in $cols) { [void]$sb.Append("<td>$(Get-FerEnc $row.$col)</td>") }; [void]$sb.AppendLine('</tr>')
            }
            [void]$sb.AppendLine('</table>')
            if ($rows.Count -gt 400) { [void]$sb.AppendLine("<p class='muted'>Se muestran 400 de $($rows.Count) filas; el CSV contiene todas.</p>") }
            [void]$sb.AppendLine('</details>')
        }
        [void]$sb.AppendLine('</div>')
    }
    [void]$sb.AppendLine('</main>')
    $foot = @()
    if ($brand -and $brand.Empresa) { $foot += "Preparado por $($brand.Empresa)" }
    if ($brand -and $brand.Contacto) { $foot += $brand.Contacto }
    if ($brand -and $brand.Pie) { $foot += $brand.Pie }
    $foot += 'Generado con Fer Toolkit (solo lectura)'
    [void]$sb.AppendLine("<footer>$(Get-FerEnc ($foot -join ' · '))</footer>")
    [void]$sb.AppendLine($script:ReportScript)
    [void]$sb.AppendLine('</body></html>')
    $sb.ToString()
}

# Ordenar por columna y filtrar filas en el informe HTML (sin dependencias externas).
$script:ReportScript = @'
<script>
(function () {
  document.querySelectorAll('table').forEach(function (t) {
    var head = t.rows[0]; if (!head) return;
    Array.prototype.forEach.call(head.cells, function (c, i) {
      if (c.tagName !== 'TH') return;
      c.style.cursor = 'pointer'; c.title = 'Ordenar';
      c.addEventListener('click', function () {
        var rows = Array.prototype.slice.call(t.rows, 1);
        var asc = c.getAttribute('data-asc') !== '1'; c.setAttribute('data-asc', asc ? '1' : '0');
        rows.sort(function (a, b) {
          var x = a.cells[i] ? a.cells[i].textContent : '', y = b.cells[i] ? b.cells[i].textContent : '';
          var nx = parseFloat(x.replace(',', '.')), ny = parseFloat(y.replace(',', '.'));
          var r = (!isNaN(nx) && !isNaN(ny) && /^[\s\d.,-]+$/.test(x + y)) ? nx - ny : x.localeCompare(y, 'es', { numeric: true });
          return asc ? r : -r;
        });
        rows.forEach(function (r) { r.parentNode.appendChild(r); });
      });
    });
  });
  var q = document.getElementById('q'); if (!q) return;
  q.addEventListener('input', function () {
    var v = q.value.toLowerCase();
    document.querySelectorAll('table').forEach(function (t) {
      Array.prototype.forEach.call(t.rows, function (r, idx) { if (idx === 0) return; r.style.display = (!v || r.textContent.toLowerCase().indexOf(v) >= 0) ? '' : 'none'; });
    });
    document.querySelectorAll('li.flag').forEach(function (li) { li.style.display = (!v || li.textContent.toLowerCase().indexOf(v) >= 0) ? '' : 'none'; });
    if (v) document.querySelectorAll('details').forEach(function (d) { d.open = true; });
  });
})();
</script>
'@

function Add-FerCompareLink {
    # Tras comparar con la auditoría anterior, añade al informe un recuadro con el resumen y el enlace a cambios.html.
    param([string]$OutDir, $Compare)
    $html = Join-Path $OutDir 'informe.html'
    if (-not (Test-Path -LiteralPath $html) -or -not $Compare) { return }
    $card = "<div class='card'><h2>Cambios desde la auditoría anterior ($(Get-FerEnc $Compare.Antes))</h2><p><b>$($Compare.NuevosHallazgos)</b> hallazgos nuevos · <b>$($Compare.HallazgosResueltos)</b> resueltos · <b>$($Compare.TablasConCambios)</b> tablas con cambios.$(if ($null -ne $Compare.RiesgoAntes -and $null -ne $Compare.RiesgoDespues) { " Riesgo: <b>$($Compare.RiesgoAntes)</b> → <b>$($Compare.RiesgoDespues)</b>/100." }) <a href='cambios.html'>Ver detalle</a></p></div>"
    $t = [IO.File]::ReadAllText($html)
    [IO.File]::WriteAllText($html, $t.Replace('<!--FER-CAMBIOS-->', $card), (New-Object System.Text.UTF8Encoding $true))
    Write-FerChecksums -OutDir $OutDir
}

function Get-FerSummaryText {
    param($R)
    $L = New-Object System.Collections.ArrayList
    if ($R.PSObject.Properties['ReportTitle'] -and $R.ReportTitle) { [void]$L.Add("$(([string]$R.ReportTitle).ToUpper()) - destino: $($R.Target)") }
    else { [void]$L.Add("RESUMEN DE AUDITORÍA (solo lectura) - equipo: $($R.Target)") }
    [void]$L.Add("Periodo de ejecución: $($R.Started) a $($R.Finished)")
    $sys = $R.Collectors | Where-Object { $_.Id -eq 'system' -and $_.Ok }
    if ($sys) { $i = $sys.Data.Info; [void]$L.Add("SO: $($i.SO) ($($i.Version)) | Dominio: $($i.Dominio) | Encendido: $($i.DiasEncendido) días | RAM: $($i.RAM_GB) GB") }
    [void]$L.Add('Nota: cada hallazgo es "a revisar", no un veredicto de malware.')
    if ($R.PSObject.Properties['QuickCheck'] -and @($R.QuickCheck).Count) {
        [void]$L.Add("COMPROBACIÓN RÁPIDA: $(@($R.QuickCheck | Where-Object Estado -eq 'PASA').Count) de $(@($R.QuickCheck).Count) correctos")
        foreach ($q in @($R.QuickCheck | Where-Object Estado -ne 'PASA')) { [void]$L.Add("  [$($q.Estado)] $($q.Control): $($q.Detalle)") }
    }
    if ($R.PSObject.Properties['Riesgo'] -and $R.Riesgo) {
        [void]$L.Add("RIESGO GLOBAL: $($R.Riesgo.Global)/100 ($($R.Riesgo.Nivel)) - $($R.Riesgo.Criticos) críticos, $($R.Riesgo.Altos) altos")
        foreach ($c in @($R.Riesgo.Categorias)) { [void]$L.Add("  $($c.Categoria): $($c.Riesgo)/100 ($($c.Nivel))") }
        $top = @($R.Hallazgos | Where-Object { $_.Gravedad -in 'Crítica', 'Alta' })
        if ($top.Count) {
            [void]$L.Add('PRIORIDAD (críticos y altos):')
            foreach ($f in $top | Select-Object -First 25) { [void]$L.Add("  [$($f.Gravedad)] $($f.Hallazgo)$(if ($f.Ajuste) { "  -> remedio: ajuste $($f.Ajuste)" })") }
        }
    }
    [void]$L.Add('')
    foreach ($c in $R.Collectors) {
        [void]$L.Add("== $($c.Title) ==")
        if (-not $c.Ok) { [void]$L.Add("  ERROR: $($c.Error)"); continue }
        if ($c.Data -and $c.Data.PSObject.Properties['Resumen'] -and $c.Data.Resumen) { [void]$L.Add('  ' + ((ConvertTo-FerFlatRow $c.Data.Resumen).PSObject.Properties | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join '; ') }
        if (-not @($c.Flags).Count) { [void]$L.Add('  (sin hallazgos)') }
        foreach ($f in @($c.Flags | Select-Object -First 40)) { [void]$L.Add("  - $f") }
        if (@($c.Flags).Count -gt 40) { [void]$L.Add("  ... y $(@($c.Flags).Count - 40) más (ver informe).") }
    }
    if (@($R.Vt).Count) {
        [void]$L.Add('== VirusTotal =='); $hits = @($R.Vt | Where-Object { $_.Maliciosos -gt 0 -or $_.Sospechosos -gt 0 })
        [void]$L.Add("  Hashes consultados: $(@($R.Vt).Count); con detecciones: $($hits.Count)")
        foreach ($h in $hits) { [void]$L.Add("  - $(if ($h.PSObject.Properties['Veredicto'] -and $h.Veredicto) { $h.Veredicto } else { $h.Estado }) ($($h.Maliciosos)$(if ($h.PSObject.Properties['Total'] -and $h.Total) { " de $($h.Total)" }) maliciosos/$($h.Sospechosos) sospechosos) $($h.Ruta) [$($h.Origen)]") }
    }
    $L -join "`r`n"
}

function Protect-FerText {
    param([string]$Text, [string]$Target, [string[]]$Users)
    $t = $Text
    if ($Target) { $t = [regex]::Replace($t, [regex]::Escape($Target), 'HOST', 'IgnoreCase') }
    $i = 0
    foreach ($u in ($Users | Where-Object { $_ -and $_.Length -ge 3 -and $_ -notin 'Administrator', 'Administrador', 'Guest', 'Invitado' } | Select-Object -Unique)) {
        $i++; $t = [regex]::Replace($t, '(?<![A-Za-z0-9])' + [regex]::Escape($u) + '(?![A-Za-z0-9])', "USER-$i", 'IgnoreCase')
    }
    $t = [regex]::Replace($t, '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}', 'EMAIL')
    $t = [regex]::Replace($t, '\b([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b', 'MAC')
    $st = @{ n = 0; map = @{} }
    $ev = [System.Text.RegularExpressions.MatchEvaluator] {
        param($m)
        $ip = $m.Value
        if ($ip -match '^(127\.|0\.0\.0\.0|255\.)') { return $ip }
        if (-not $st.map.ContainsKey($ip)) { $st.n++; $st.map[$ip] = "IP-$($st.n)" }
        $st.map[$ip]
    }
    [regex]::Replace($t, '\b(?:\d{1,3}\.){3}\d{1,3}\b', $ev)
}

function Write-FerReports {
    param($R, [string]$OutDir, [switch]$ForAI)
    $csvDir = Join-Path $OutDir 'csv'; New-Item -ItemType Directory -Path $csvDir -Force | Out-Null
    foreach ($c in $R.Collectors) {
        if (-not $c.Ok) { continue }
        foreach ($t in (Get-FerTables $c.Data)) { $t.Rows | Export-Csv -LiteralPath (Join-Path $csvDir ("{0}_{1}.csv" -f $c.Id, $t.Name)) -NoTypeInformation -Encoding UTF8 }
    }
    if (@($R.Vt).Count) { $R.Vt | Export-Csv -LiteralPath (Join-Path $csvDir 'virustotal.csv') -NoTypeInformation -Encoding UTF8 }
    $R | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $OutDir 'audit.json') -Encoding UTF8
    Write-FerFindingsJsonl -R $R -OutDir $OutDir
    ConvertTo-FerHtml $R | Set-Content -LiteralPath (Join-Path $OutDir 'informe.html') -Encoding UTF8
    $summary = Get-FerSummaryText $R
    $summary | Set-Content -LiteralPath (Join-Path $OutDir 'resumen.txt') -Encoding UTF8
    if ($ForAI) {
        $sys = $R.Collectors | Where-Object { $_.Id -eq 'system' -and $_.Ok }
        $users = @(); if ($sys) { $users = @($sys.Data.Profiles) + @($sys.Data.Users | ForEach-Object { $_.Name }) }
        $short = ($R.Target -split '\.')[0]
        $anon = Protect-FerText -Text $summary -Target $R.Target -Users $users
        if ($short -and $short -ne $R.Target) { $anon = Protect-FerText -Text $anon -Target $short -Users @() }
        # Con 'localhost' o una IP, el nombre real del equipo también sale en el texto (inventario, sistema).
        foreach ($n in @($R.HostName, ($R.HostName -split '\.')[0]) | Where-Object { $_ -and $_.Length -ge 3 -and $_ -ne $R.Target } | Select-Object -Unique) { $anon = Protect-FerText -Text $anon -Target $n -Users @() }
        $anon | Set-Content -LiteralPath (Join-Path $OutDir 'resumen-ia.txt') -Encoding UTF8
    }
    Write-FerChecksums -OutDir $OutDir
}

function Write-FerFindingsJsonl {
    # hallazgos.jsonl: una línea JSON por hallazgo, para importar en un SIEM (Splunk, Sentinel, Wazuh, Graylog...).
    param($R, [string]$OutDir)
    if (-not $R.PSObject.Properties['Hallazgos']) { return }
    $when = if ($R.Finished) { [string]$R.Finished } else { (Get-Date).ToString('s') }
    $lines = foreach ($f in @($R.Hallazgos)) {
        [ordered]@{ fecha = $when; herramienta = 'FerToolkit'; destino = [string]$R.Target; equipo = [string]$R.HostName; cliente = [string]$R.Client
            gravedad = [string]$f.Gravedad; categoria = [string]$f.Categoria; modulo = [string]$f.Modulo; regla = [string]$f.Regla; mitre = [string]$f.Mitre; hallazgo = [string]$f.Hallazgo } | ConvertTo-Json -Compress
    }
    [IO.File]::WriteAllLines((Join-Path $OutDir 'hallazgos.jsonl'), [string[]]@($lines), (New-Object System.Text.UTF8Encoding $false))
}

function Write-FerChecksums {
    # SHA256SUMS.txt permite demostrar después que el informe no se modificó.
    param([string]$OutDir)
    Get-ChildItem -LiteralPath $OutDir -Recurse -File | Where-Object { $_.Name -ne 'SHA256SUMS.txt' } |
        ForEach-Object { '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash, $_.FullName.Substring($OutDir.Length + 1) } |
        Set-Content -LiteralPath (Join-Path $OutDir 'SHA256SUMS.txt') -Encoding UTF8
}
#endregion
