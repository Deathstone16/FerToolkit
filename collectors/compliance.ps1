# Cumplimiento de una línea base CIS (solo lectura): cada control de catalog\baseline.json se lee del registro, la
# directiva de seguridad, la directiva de auditoría, el firewall, Defender, los registros de eventos o los servicios,
# y se marca PASA / FALLA / N/D (no se pudo leer, normalmente por falta de administrador).
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

function Test-CisValue {
    # ¿Cumple el valor actual lo que pide el control? Función pura (las pruebas la usan sin un equipo).
    param([string]$Op, $Expected, $Actual)
    if ($null -eq $Actual) { return ($Op -eq 'ne') }
    switch ($Op) {
        'eq' { return ([string]$Actual -eq [string]$Expected) }
        'ne' { return ([string]$Actual -ne [string]$Expected) }
        'ge' { return ([double]$Actual -ge [double]$Expected) }
        'le' { return ([double]$Actual -le [double]$Expected) }
        'range' { $e = @($Expected); return ([double]$Actual -ge [double]$e[0] -and [double]$Actual -le [double]$e[1]) }
        'bits' { return ((([int64]$Actual) -band ([int64]$Expected)) -eq [int64]$Expected) }
        'countge' { return (@($Actual | Where-Object { $_ }).Count -ge [int]$Expected) }
    }
    $false
}

function Format-CisExpected {
    param([string]$Op, $Expected)
    switch ($Op) {
        'eq' { "$Expected" } 'ne' { "distinto de $Expected" } 'ge' { ">= $Expected" } 'le' { "<= $Expected" }
        'range' { $e = @($Expected); "entre $($e[0]) y $($e[1])" } 'bits' { "incluye $Expected" } 'countge' { "al menos $Expected" }
        default { "$Expected" }
    }
}

# --- lecturas (una vez cada fuente) ---
$secpol = @{}; $secpolOk = $false
if ($isAdmin) {
    $cfg = Join-Path $env:TEMP ('fer-cis-' + [guid]::NewGuid().ToString('N') + '.inf')
    & secedit.exe /export /cfg $cfg /areas SECURITYPOLICY 2>&1 | Out-Null
    if (Test-Path -LiteralPath $cfg) {
        foreach ($l in Get-Content -LiteralPath $cfg) { if ($l -match '^\s*([A-Za-z]+)\s*=\s*(-?\d+)\s*$') { $secpol[$Matches[1]] = [int64]$Matches[2] } }
        Remove-Item -LiteralPath $cfg -Force -ErrorAction SilentlyContinue
        $secpolOk = $true
    }
}
$audit = @{}; $auditOk = $false
if ($isAdmin) {
    $x = Join-Path $env:TEMP ('fer-aud-' + [guid]::NewGuid().ToString('N') + '.csv')
    & auditpol.exe /backup /file:$x 2>&1 | Out-Null
    if (Test-Path -LiteralPath $x) {
        foreach ($r in @(Import-Csv -LiteralPath $x)) { if ($r.'Subcategory GUID') { $audit[([string]$r.'Subcategory GUID').ToUpper()] = [int64]$r.'Setting Value' } }
        Remove-Item -LiteralPath $x -Force -ErrorAction SilentlyContinue
        $auditOk = $true
    }
}
$fw = @{}
foreach ($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction SilentlyContinue)) { $fw[[string]$p.Name] = $p }
$mp = $null; try { $mp = Get-MpPreference -ErrorAction Stop } catch { }
$svcCache = @{}

$rows = New-Object System.Collections.ArrayList
foreach ($c in @($Opts.Baseline.controls)) {
    $readable = $true; $actual = $null
    switch ([string]$c.Kind) {
        'Registry' {
            $actual = try { (Get-ItemProperty -LiteralPath $c.Path -Name $c.Name -ErrorAction Stop).($c.Name) } catch { $null }
        }
        'SecPol' { $readable = $secpolOk; if ($secpolOk -and $secpol.ContainsKey([string]$c.Name)) { $actual = $secpol[[string]$c.Name] } }
        'AuditPol' { $readable = $auditOk; if ($auditOk) { $actual = if ($audit.ContainsKey(([string]$c.Guid).ToUpper())) { $audit[([string]$c.Guid).ToUpper()] } else { 0 } } }
        'Firewall' {
            $p = $fw[[string]$c.Profile]
            if (-not $p) { $readable = $false }
            else {
                $v = [string]$p.($c.Name)
                $actual = switch ($v) { 'True' { 1 } 'False' { 0 } 'NotConfigured' { if ($c.Name -eq 'LogBlocked') { 0 } elseif ($c.Name -eq 'DefaultInboundAction') { 'Block' } else { 1 } } default { $v } }
            }
        }
        'MpPreference' { if (-not $mp) { $readable = $false } else { $actual = $mp.($c.Name) } }
        'EventLog' { $l = Get-WinEvent -ListLog ([string]$c.Name) -ErrorAction SilentlyContinue; if ($l) { $actual = [int64]$l.MaximumSizeInBytes } else { $readable = $false } }
        'Service' {
            if (-not $svcCache.ContainsKey([string]$c.Name)) { $s = Get-Service -Name $c.Name -ErrorAction SilentlyContinue; $svcCache[[string]$c.Name] = $(if ($s) { [string]$s.Status } else { 'No existe' }) }
            $actual = $svcCache[[string]$c.Name]
        }
        default { $readable = $false }
    }
    if ($readable -and $null -eq $actual -and $null -ne $c.Default) { $actual = $c.Default }
    $state = if (-not $readable) { 'N/D' } elseif (Test-CisValue -Op $c.Op -Expected $c.Value -Actual $actual) { 'PASA' } else { 'FALLA' }
    $shown = if (-not $readable) { '(sin permiso para leerlo)' } elseif ($null -eq $actual) { '(sin configurar)' } elseif ($actual -is [System.Array]) { "$(@($actual).Count) elementos" } else { [string]$actual }
    [void]$rows.Add([pscustomobject]@{
            Id = $c.Id; Area = $c.Area; Control = $c.Title; Estado = $state; Actual = $shown; Recomendado = (Format-CisExpected -Op $c.Op -Expected $c.Value)
            Prioridad = $c.Priority; Mitre = [string]$c.Mitre; Informa = ($c.Report -ne $false)
        })
}

foreach ($r in $rows | Where-Object { $_.Estado -eq 'FALLA' -and $_.Informa }) { Add-Flag "$($r.Id) $($r.Control): actual $($r.Actual), recomendado $($r.Recomendado) (prioridad $($r.Prioridad))$(if ($r.Mitre) { " [$($r.Mitre)]" })." }
$pass = @($rows | Where-Object Estado -eq 'PASA').Count; $fail = @($rows | Where-Object Estado -eq 'FALLA').Count; $nd = @($rows | Where-Object Estado -eq 'N/D').Count
$pct = if ($pass + $fail) { [math]::Round(100 * $pass / ($pass + $fail)) } else { $null }
if ($nd) { Add-Flag "Cumplimiento: $nd controles no se pudieron leer sin administrador (directiva de contraseñas y de auditoría)." }

$areas = @($rows | Group-Object Area | ForEach-Object {
        $p = @($_.Group | Where-Object Estado -eq 'PASA').Count; $f = @($_.Group | Where-Object Estado -eq 'FALLA').Count
        [pscustomobject]@{ Area = $_.Name; Pasan = $p; Fallan = $f; NoLeidos = @($_.Group | Where-Object Estado -eq 'N/D').Count; CumplimientoPct = $(if ($p + $f) { [math]::Round(100 * $p / ($p + $f)) } else { $null }) }
    } | Sort-Object CumplimientoPct)

New-Result ([pscustomobject]@{
        Resumen   = [pscustomobject]@{ LineaBase = 'CIS Windows (nivel 1, subconjunto)'; Controles = $rows.Count; Pasan = $pass; Fallan = $fail; NoLeidos = $nd; CumplimientoPct = $pct; Administrador = $isAdmin }
        PorArea   = $areas
        Controles = @($rows | Select-Object Id, Area, Control, Estado, Actual, Recomendado, Prioridad, Mitre)
    })
