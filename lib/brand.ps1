# brand.ps1 - marca de la empresa en los informes (logo, nombre, color, contacto, pie) y resumen ejecutivo para el
# cliente. La marca se guarda en la configuración (config.json, clave Brand); el logo se copia junto a la configuración
# y se incrusta en cada informe (data URI), así el informe se abre sin conexión y no carga nada de Internet.

$script:BrandLogoTypes = @{ '.png' = 'image/png'; '.jpg' = 'image/jpeg'; '.jpeg' = 'image/jpeg'; '.gif' = 'image/gif'; '.svg' = 'image/svg+xml' }

function Get-FerBrand {
    <#
    .SYNOPSIS
        Muestra la marca de la empresa que aparece en los informes (nombre, logo, color, contacto y pie).
    .EXAMPLE
        Get-FerBrand
    #>
    [CmdletBinding()] param()
    $c = Read-FerSettings
    if (-not $c -or -not $c.Brand) { return $null }
    $b = $c.Brand
    [pscustomobject]@{ Empresa = [string]$b.Company; Contacto = [string]$b.Contact; Color = [string]$b.Color; Logo = [string]$b.Logo; Pie = [string]$b.Footer }
}

function Set-FerBrand {
    <#
    .SYNOPSIS
        Pone la marca de tu empresa en todos los informes: nombre, logo, color de la cabecera, contacto y pie de página.
    .DESCRIPTION
        El logo (PNG, JPG, GIF o SVG de hasta 512 KB) se copia a la carpeta de configuración y se incrusta en cada
    informe. -Clear quita la marca. Los parámetros que no indiques conservan su valor.
    .EXAMPLE
        Set-FerBrand -Company 'Soporte Informático Pérez' -Logo C:\Marca\logo.png -Color '#0B5394' -Contact 'soporte@ejemplo.com · 600 000 000'
    .EXAMPLE
        Set-FerBrand -Footer 'Informe confidencial: solo para el cliente.'
    .EXAMPLE
        Set-FerBrand -Clear
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [ValidateLength(1, 80)][string]$Company,
        [string]$Logo,
        [ValidatePattern('^#[0-9A-Fa-f]{6}$')][string]$Color,
        [ValidateLength(0, 160)][string]$Contact,
        [ValidateLength(0, 300)][string]$Footer,
        [switch]$Clear
    )
    $cfgDir = Split-Path (Get-FerConfigPath) -Parent
    if ($Clear) {
        if ($PSCmdlet.ShouldProcess('marca de los informes', 'Quitar')) {
            Save-FerSettings -Values @{} -Remove 'Brand'
            Get-ChildItem -LiteralPath $cfgDir -Filter 'logo.*' -File -ErrorAction SilentlyContinue | Remove-Item -Force
        }
        return
    }
    $cur = Get-FerBrand
    $b = [ordered]@{
        Company = $(if ($PSBoundParameters.ContainsKey('Company')) { $Company } elseif ($cur) { $cur.Empresa } else { '' })
        Contact = $(if ($PSBoundParameters.ContainsKey('Contact')) { $Contact } elseif ($cur) { $cur.Contacto } else { '' })
        Color   = $(if ($PSBoundParameters.ContainsKey('Color')) { $Color } elseif ($cur -and $cur.Color) { $cur.Color } else { '#0E1116' })
        Footer  = $(if ($PSBoundParameters.ContainsKey('Footer')) { $Footer } elseif ($cur) { $cur.Pie } else { '' })
        Logo    = $(if ($cur) { $cur.Logo } else { '' })
    }
    if ($PSBoundParameters.ContainsKey('Logo')) {
        if (-not $Logo) { $b.Logo = '' }
        else {
            if (-not (Test-Path -LiteralPath $Logo -PathType Leaf)) { throw "No existe el logo: $Logo" }
            $item = Get-Item -LiteralPath $Logo
            $ext = $item.Extension.ToLowerInvariant()
            if (-not $script:BrandLogoTypes.ContainsKey($ext)) { throw "Formato de logo no admitido ($ext). Usa PNG, JPG, GIF o SVG." }
            if ($item.Length -gt 512KB) { throw "El logo ocupa $([math]::Round($item.Length / 1KB)) KB; el máximo es 512 KB." }
            if ($PSCmdlet.ShouldProcess($Logo, 'Copiar el logo a la configuración')) {
                if (-not (Test-Path -LiteralPath $cfgDir)) { New-Item -ItemType Directory -Path $cfgDir -Force | Out-Null }
                Get-ChildItem -LiteralPath $cfgDir -Filter 'logo.*' -File -ErrorAction SilentlyContinue | Remove-Item -Force
                $dest = Join-Path $cfgDir "logo$ext"
                Copy-Item -LiteralPath $item.FullName -Destination $dest -Force
                $b.Logo = $dest
            }
        }
    }
    if ($PSCmdlet.ShouldProcess('marca de los informes', 'Guardar')) { Save-FerSettings -Values @{ Brand = [pscustomobject]$b } }
    Get-FerBrand
}

function Get-FerBrandLogoUri {
    param($Brand)
    if (-not $Brand -or -not $Brand.Logo -or -not (Test-Path -LiteralPath $Brand.Logo -PathType Leaf)) { return '' }
    $ext = [IO.Path]::GetExtension($Brand.Logo).ToLowerInvariant()
    if (-not $script:BrandLogoTypes.ContainsKey($ext)) { return '' }
    "data:$($script:BrandLogoTypes[$ext]);base64,$([Convert]::ToBase64String([IO.File]::ReadAllBytes($Brand.Logo)))"
}

function Get-FerExecutiveText {
    # Resumen en lenguaje de cliente: nivel de riesgo, qué significa, lo más urgente y los siguientes pasos.
    param($R)
    $lines = New-Object System.Collections.ArrayList
    $risk = if ($R.PSObject.Properties['Riesgo']) { $R.Riesgo } else { $null }
    if ($risk) {
        $meaning = switch ($risk.Nivel) {
            'Alto' { 'Hay problemas de seguridad importantes que conviene corregir cuanto antes.' }
            'Medio' { 'No hay urgencias graves, pero sí puntos que mejorar en las próximas semanas.' }
            'Bajo' { 'El estado general es bueno; quedan detalles menores.' }
            default { 'No se encontraron problemas.' }
        }
        [void]$lines.Add("Nivel de riesgo: $($risk.Nivel) ($($risk.Global)/100). $meaning")
    }
    $q = if ($R.PSObject.Properties['QuickCheck']) { @($R.QuickCheck) } else { @() }
    $cis = @($R.Collectors) | Where-Object { $_.Id -eq 'compliance' -and $_.Ok } | Select-Object -First 1
    if ($cis -and $null -ne $cis.Data.Resumen.CumplimientoPct) { [void]$lines.Add("Cumplimiento de buenas prácticas (CIS): $($cis.Data.Resumen.CumplimientoPct) % de los controles revisados.") }
    if ($q.Count) { [void]$lines.Add("Controles básicos correctos: $(@($q | Where-Object Estado -eq 'PASA').Count) de $($q.Count).") }
    $top = @($R.Hallazgos | Where-Object { $_.Gravedad -in 'Crítica', 'Alta' } | Select-Object -First 5)
    [pscustomobject]@{ Lineas = @($lines); Prioridades = $top; Fallos = @($q | Where-Object Estado -eq 'FALLA') }
}

function ConvertTo-FerExecutiveHtml {
    param($R)
    $x = Get-FerExecutiveText $R
    if (-not $x.Lineas.Count) { return '' }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append("<div class='card exec'><h2>Resumen ejecutivo</h2>")
    foreach ($l in $x.Lineas) { [void]$sb.Append("<p>$(Get-FerEnc $l)</p>") }
    if ($x.Prioridades.Count -or $x.Fallos.Count) {
        [void]$sb.Append('<p><b>Lo más urgente:</b></p><ol>')
        foreach ($f in $x.Prioridades) { [void]$sb.Append("<li>$(Get-FerEnc $f.Hallazgo) <span class='muted'>($(Get-FerEnc $f.Gravedad))</span></li>") }
        foreach ($f in $x.Fallos | Select-Object -First ([math]::Max(0, 5 - $x.Prioridades.Count))) { [void]$sb.Append("<li>$(Get-FerEnc $f.Control): $(Get-FerEnc $f.QueHacer)</li>") }
        [void]$sb.Append('</ol>')
    }
    [void]$sb.AppendLine("<p class='muted'>El detalle técnico de cada punto está más abajo, ordenado de más a menos grave.</p></div>")
    $sb.ToString()
}
