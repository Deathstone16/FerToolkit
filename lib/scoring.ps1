# scoring.ps1 - gravedad de cada hallazgo y puntuación de riesgo (al estilo PingCastle / PrivescCheck).
# Los recolectores siguen devolviendo los hallazgos como texto (así la comparación entre auditorías no cambia);
# aquí se clasifican con catalog\rules.json. Riesgo por categoría = suma de pesos (máx. 100);
# riesgo global = la peor categoría (criterio de PingCastle: un área muy mal no se compensa con otras bien).

$script:SeverityOrder = @{ 'Crítica' = 0; 'Alta' = 1; 'Media' = 2; 'Baja' = 3; 'Info' = 4 }

function Get-FerFinding {
    # Clasifica un hallazgo: gravedad, categoría, regla aplicada y ajuste que lo corrige (si existe).
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text, [string]$Module = '*')
    $cat = Get-FerCatalog rules
    $def = $cat.defaults.$Module
    if (-not $def) { $def = $cat.defaults.'*' }
    $res = [ordered]@{ Gravedad = [string]$def.Severity; Categoria = [string]$def.Category; Modulo = $Module; Hallazgo = $Text; Regla = ''; Ajuste = ''; Mitre = '' }
    foreach ($r in @($cat.rules)) {
        if ([regex]::IsMatch($Text, [string]$r.Pattern, 'IgnoreCase')) {
            $res.Gravedad = [string]$r.Severity
            if ($r.Category) { $res.Categoria = [string]$r.Category }
            $res.Regla = [string]$r.Id
            if ($r.Tweak) { $res.Ajuste = [string]$r.Tweak }
            if ($r.Mitre) { $res.Mitre = [string]$r.Mitre }
            break
        }
    }
    # Si la regla no indica técnica, se usa la que traiga el propio hallazgo entre corchetes: [T1059.001].
    if (-not $res.Mitre -and $Text -match '\[(T\d{4}(?:\.\d{3})?)\]') { $res.Mitre = $Matches[1] }
    [pscustomobject]$res
}

function Get-FerFindings {
    # Todos los hallazgos de una auditoría, clasificados y ordenados de más a menos grave.
    param([object[]]$Collectors)
    $all = foreach ($c in @($Collectors)) { foreach ($f in @($c.Flags | Where-Object { $_ })) { Get-FerFinding -Text ([string]$f) -Module ([string]$c.Id) } }
    @($all | Sort-Object @{ e = { $script:SeverityOrder[$_.Gravedad] } }, Categoria, Modulo)
}

function Get-FerRiskScore {
    # Puntuación 0-100 (0 = sin riesgo) por categoría y global, con el nivel en palabras.
    param([object[]]$Findings)
    $w = (Get-FerCatalog rules).weights
    $cats = [ordered]@{}
    foreach ($f in @($Findings)) {
        if (-not $cats.Contains($f.Categoria)) { $cats[$f.Categoria] = [ordered]@{ Puntos = 0; Criticos = 0; Altos = 0; Total = 0 } }
        $c = $cats[$f.Categoria]
        $c.Puntos += [int]$w.($f.Gravedad); $c.Total++
        if ($f.Gravedad -eq 'Crítica') { $c.Criticos++ } elseif ($f.Gravedad -eq 'Alta') { $c.Altos++ }
    }
    $rows = foreach ($k in $cats.Keys) {
        $s = [math]::Min(100, $cats[$k].Puntos)
        [pscustomobject]@{ Categoria = $k; Riesgo = $s; Nivel = (Get-FerRiskLevel $s); Criticos = $cats[$k].Criticos; Altos = $cats[$k].Altos; Hallazgos = $cats[$k].Total }
    }
    $rows = @($rows | Sort-Object Riesgo -Descending)
    # Las categorías de «outsideGlobal» (p. ej. Cumplimiento) se muestran pero no cuentan en el riesgo global.
    $outside = @((Get-FerCatalog rules).outsideGlobal)
    $counted = @($rows | Where-Object { $_.Categoria -notin $outside })
    $global = if ($counted.Count) { $counted[0].Riesgo } else { 0 }
    [pscustomobject]@{
        Global = $global; Nivel = (Get-FerRiskLevel $global)
        Criticos = @($Findings | Where-Object Gravedad -eq 'Crítica').Count; Altos = @($Findings | Where-Object Gravedad -eq 'Alta').Count
        Categorias = $rows
    }
}

function Get-FerRiskLevel {
    param([int]$Score)
    if ($Score -ge 60) { 'Alto' } elseif ($Score -ge 25) { 'Medio' } elseif ($Score -gt 0) { 'Bajo' } else { 'Sin riesgo' }
}

function ConvertTo-FerRiskHtml {
    # Tarjeta de riesgo + tabla de hallazgos con gravedad y remedio (sustituye a la lista plana de hallazgos).
    param($Risk, [object[]]$Findings)
    $color = @{ 'Alto' = '#b42318'; 'Medio' = '#b54708'; 'Bajo' = '#067647'; 'Sin riesgo' = '#067647' }
    $sev = @{ 'Crítica' = '#7a1010'; 'Alta' = '#b42318'; 'Media' = '#b54708'; 'Baja' = '#475467'; 'Info' = '#98a2b3' }
    $tweaks = @{}; foreach ($t in @((Get-FerCatalog tweaks).tweaks)) { $tweaks[$t.Id] = $t.Title }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append("<div class='card'><h2>Riesgo</h2><div style='display:flex;gap:18px;flex-wrap:wrap;align-items:center'>")
    [void]$sb.Append("<div style='font-size:40px;font-weight:700;color:$($color[$Risk.Nivel])'>$($Risk.Global)<span style='font-size:16px'>/100</span></div>")
    [void]$sb.Append("<div><b style='color:$($color[$Risk.Nivel])'>$(Get-FerEnc $Risk.Nivel)</b><br><span class='muted'>$($Risk.Criticos) críticos · $($Risk.Altos) altos · 0 = sin riesgo. El global es la peor categoría (el cumplimiento CIS se muestra aparte y no cuenta).</span></div></div><table><tr><th>Categoría</th><th>Riesgo</th><th>Nivel</th><th>Críticos</th><th>Altos</th><th>Hallazgos</th></tr>")
    foreach ($c in @($Risk.Categorias)) {
        $bar = "<div style='background:#eef2f6;border-radius:4px;width:160px'><div style='background:$($color[$c.Nivel]);height:8px;border-radius:4px;width:$([int](1.6 * $c.Riesgo))px'></div></div>"
        [void]$sb.Append("<tr><td>$(Get-FerEnc $c.Categoria)</td><td>$($c.Riesgo) $bar</td><td>$(Get-FerEnc $c.Nivel)</td><td>$($c.Criticos)</td><td>$($c.Altos)</td><td>$($c.Hallazgos)</td></tr>")
    }
    [void]$sb.AppendLine('</table></div>')
    if (@($Findings).Count) {
        [void]$sb.Append("<div class='card'><h2>Hallazgos ($(@($Findings).Count))</h2><p class='muted'>Ordenados de más a menos grave. Un hallazgo es <i>a revisar</i>, no un veredicto. «Remedio» indica el ajuste de Fer Toolkit que lo corrige (Ejecutar → Ajustes del sistema).</p><table><tr><th>Gravedad</th><th>Categoría</th><th>Módulo</th><th>Hallazgo</th><th>MITRE ATT&amp;CK</th><th>Remedio</th></tr>")
        foreach ($f in $Findings) {
            $fix = if ($f.Ajuste) { "$(Get-FerEnc $f.Ajuste)<br><span class='muted'>$(Get-FerEnc $tweaks[$f.Ajuste])</span>" } else { '' }
            [void]$sb.Append("<tr><td style='color:$($sev[$f.Gravedad]);font-weight:600'>$(Get-FerEnc $f.Gravedad)</td><td>$(Get-FerEnc $f.Categoria)</td><td>$(Get-FerEnc $f.Modulo)</td><td class='flag'>$(Get-FerEnc $f.Hallazgo)</td><td>$(ConvertTo-FerMitreLink $f.Mitre)</td><td>$fix</td></tr>")
        }
        [void]$sb.AppendLine('</table></div>')
    }
    $sb.ToString()
}

function ConvertTo-FerMitreLink {
    # Enlace a la técnica de MITRE ATT&CK (T1557.001 -> https://attack.mitre.org/techniques/T1557/001/).
    param([string]$Id)
    if ($Id -notmatch '^T(\d{4})(?:\.(\d{3}))?$') { return '' }
    $url = if ($Matches[2]) { "https://attack.mitre.org/techniques/T$($Matches[1])/$($Matches[2])/" } else { "https://attack.mitre.org/techniques/T$($Matches[1])/" }
    "<a href='$url' rel='noopener noreferrer'>$Id</a>"
}
