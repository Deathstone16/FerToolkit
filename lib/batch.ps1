# batch.ps1 - auditar varios equipos a la vez (inspirado en Kansa: misma recolección en N equipos y resultados por equipo).

function Get-FerADComputer {
    <#
    .SYNOPSIS
        Lista equipos Windows activos del dominio de TU equipo (por LDAP, sin RSAT).
    .EXAMPLE
        Get-FerADComputer -ActiveDays 30 -SearchBase 'OU=Oficina,DC=cliente,DC=local'
    #>
    [CmdletBinding()] param([string]$SearchBase, [int]$ActiveDays = 30, [switch]$IncludeServers)
    $since = (Get-Date).AddDays(-$ActiveDays).ToFileTimeUtc()
    $os = if ($IncludeServers) { '(operatingSystem=Windows*)' } else { '(operatingSystem=Windows*)(!(operatingSystem=*Server*))' }
    $filter = "(&(objectCategory=computer)$os(!(userAccountControl:1.2.840.113556.1.4.803:=2))(lastLogonTimestamp>=$since))"
    $root = if ($SearchBase) { [ADSI]"LDAP://$SearchBase" } else { [ADSI]'' }
    $s = New-Object DirectoryServices.DirectorySearcher($root, $filter)
    $s.PageSize = 500
    foreach ($p in 'dNSHostName', 'name', 'operatingSystem', 'lastLogonTimestamp') { [void]$s.PropertiesToLoad.Add($p) }
    $res = $s.FindAll()
    try {
        foreach ($r in $res) {
            $p = $r.Properties
            $n = if ($p['dnshostname'].Count) { [string]$p['dnshostname'][0] } else { [string]$p['name'][0] }
            [pscustomobject]@{ Equipo = $n; SO = [string]$p['operatingsystem'][0]; UltimoInicio = [DateTime]::FromFileTimeUtc([int64]$p['lastlogontimestamp'][0]).ToLocalTime() }
        }
    }
    finally { $res.Dispose() }
}

function Read-FerComputerList {
    # Acepta .txt (un equipo por línea, # = comentario) o .csv con columna Equipo / ComputerName / Name / Host.
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { throw "No existe la lista: $Path" }
    if ($Path -match '\.csv$') {
        $rows = @(Import-Csv -LiteralPath $Path -Encoding UTF8)
        $col = @('Equipo', 'ComputerName', 'Name', 'Host', 'Hostname') | Where-Object { $rows.Count -and $rows[0].PSObject.Properties[$_] } | Select-Object -First 1
        if (-not $col) { throw 'El CSV necesita una columna Equipo, ComputerName, Name o Host.' }
        $list = $rows | ForEach-Object { [string]$_.$col }
    }
    else { $list = Get-Content -LiteralPath $Path -Encoding UTF8 }
    @($list | ForEach-Object { ($_ -replace '#.*$', '').Trim() } | Where-Object { $_ -and $_ -match '^[\w\.\-:]+$' } | Select-Object -Unique)
}

function Add-FerVtToAudit {
    # Añade a una auditoría ya guardada los resultados de VirusTotal y regenera sus informes.
    param([string]$Dir, [hashtable]$VtByHash, [switch]$ForAI)
    $r = Read-FerAuditJson $Dir
    $cands = Get-FerVtCandidates -Results @($r.Collectors)
    $vt = @($cands | Where-Object { $VtByHash.ContainsKey($_.Hash) } | ForEach-Object {
            $x = $VtByHash[$_.Hash]
            [pscustomobject]@{ Hash = $_.Hash; Origen = $_.Origen; Ruta = $_.Ruta; Estado = $x.Estado; Maliciosos = $x.Maliciosos; Sospechosos = $x.Sospechosos; Limpios = $x.Limpios; SinDeteccion = $x.SinDeteccion; Nombre = $x.Nombre; Enlace = $x.Enlace }
        })
    if (-not $vt.Count) { return 0 }
    $col = New-FerVtCollector -Vt $vt
    $r.Collectors = @(@($r.Collectors | Where-Object { $_.Id -ne 'virustotal' }) + $col)
    $r.Vt = $vt
    Write-FerReports -R $r -OutDir $Dir -ForAI:$ForAI
    @($col.Flags).Count
}

function Invoke-FerAuditBatch {
    <#
    .SYNOPSIS
        Audita varios equipos en paralelo (solo lectura) y genera un índice con el resultado de cada uno.
    .DESCRIPTION
        Acepta los mismos parámetros que Invoke-FerAudit. VirusTotal se consulta al final, una sola vez por hash
    repetido entre equipos, para respetar el límite de la cuenta gratuita.
    .EXAMPLE
        Invoke-FerAuditBatch -ComputerName PC1,PC2,PC3 -UseCurrentUser
    .EXAMPLE
        Invoke-FerAuditBatch -ListPath .\equipos.txt -Credential (Get-Credential) -ThrottleLimit 6
    .EXAMPLE
        Invoke-FerAuditBatch -FromAD -ADActiveDays 30 -UseCurrentUser -Modules system,health,hardening
    #>
    [CmdletBinding(DefaultParameterSetName = 'Names')]
    param(
        [Parameter(ParameterSetName = 'Names', Mandatory, Position = 0)][string[]]$ComputerName,
        [Parameter(ParameterSetName = 'List', Mandatory)][string]$ListPath,
        [Parameter(ParameterSetName = 'AD', Mandatory)][switch]$FromAD,
        [Parameter(ParameterSetName = 'AD')][string]$ADSearchBase,
        [Parameter(ParameterSetName = 'AD')][int]$ADActiveDays = 30,
        [Parameter(ParameterSetName = 'AD')][switch]$IncludeServers,
        [ValidateRange(1, 32)][int]$ThrottleLimit = 4,
        [pscredential]$Credential, [ValidateSet('WinRM', 'SSH')][string]$Transport = 'WinRM', [switch]$UseSSL,
        [ValidateSet('Default', 'Basic', 'Negotiate', 'NegotiateWithImplicitCredential', 'Credssp', 'Digest', 'Kerberos')][string]$Authentication,
        [switch]$UseCurrentUser, [switch]$SkipCertCheck, [string]$UserName, [string]$KeyFilePath, [ValidateRange(1, 65535)][int]$Port,
        [string[]]$Modules, [int]$Days = 14, [int]$SampleSeconds = 0, [int]$DownloadsDays = 0,
        [switch]$DefenderScan, [switch]$NoDriverUpdateCheck, [switch]$UseTools, [switch]$Hayabusa, [switch]$Forensic,
        [switch]$VirusTotal, [securestring]$VtKey, [int]$VtMax = 60,
        [string]$Client, [string]$ReportsRoot, [switch]$ForAI, [int]$TimeoutSec = 3600
    )
    if (-not $ReportsRoot) { $ReportsRoot = Get-FerReportsRoot }
    $targets = switch ($PSCmdlet.ParameterSetName) {
        'Names' { @($ComputerName | ForEach-Object { $_ -split '[,;\s]+' } | Where-Object { $_ } | Select-Object -Unique) }
        'List' { Read-FerComputerList $ListPath }
        'AD' { @(Get-FerADComputer -SearchBase $ADSearchBase -ActiveDays $ADActiveDays -IncludeServers:$IncludeServers | ForEach-Object Equipo) }
    }
    $targets = @($targets)
    if (-not $targets.Count) { throw 'No hay equipos que auditar.' }
    if (-not $UseCurrentUser -and -not $Credential -and $Transport -eq 'WinRM' -and @($targets | Where-Object { -not (Test-FerIsLocal $_) }).Count) {
        $Credential = Get-Credential -Message "Credenciales para los $($targets.Count) equipos"
        if (-not $Credential) { throw 'No se proporcionaron credenciales.' }
    }
    $started = Get-Date
    $batchDir = Join-Path $ReportsRoot ('_lotes\{0:yyyyMMdd-HHmmss}' -f $started)
    New-Item -ItemType Directory -Path $batchDir -Force | Out-Null
    $script:LogFile = Join-Path $ReportsRoot 'fertoolkit.log'
    Write-FerLog "LOTE: $($targets.Count) equipos, $ThrottleLimit a la vez. Carpeta: $batchDir"

    $p = @{}
    foreach ($k in 'Credential', 'Transport', 'UseSSL', 'Authentication', 'UseCurrentUser', 'SkipCertCheck', 'UserName', 'KeyFilePath', 'Port', 'Modules', 'Days',
        'SampleSeconds', 'DownloadsDays', 'DefenderScan', 'NoDriverUpdateCheck', 'UseTools', 'Hayabusa', 'Forensic', 'ForAI', 'TimeoutSec', 'Client') {
        if ($PSBoundParameters.ContainsKey($k)) {
            $v = $PSBoundParameters[$k]
            # Los [switch] no sobreviven bien a la serialización de Start-Job: se pasan como [bool].
            if ($v -is [System.Management.Automation.SwitchParameter]) { $v = $v.IsPresent }
            $p[$k] = $v
        }
    }
    if ($Credential) { $p.Credential = $Credential }
    $p.ReportsRoot = $ReportsRoot
    $psd1 = Join-Path $script:Root 'FerToolkit.psd1'
    $factory = $script:TestSessionFactory

    $work = {
        param($Target, $Psd1, $P, $Factory)
        $ErrorActionPreference = 'Stop'
        try {
            Import-Module $Psd1 -Force
            if ($Factory) { & (Get-Module FerToolkit) { param($f) $script:TestSessionFactory = [scriptblock]::Create($f) } $Factory.ToString() }
            $r = Invoke-FerAudit -ComputerName $Target @P 6>$null
            [pscustomobject]@{ Equipo = $Target; Estado = 'OK'; Hallazgos = $r.Hallazgos; Riesgo = $r.Riesgo; Nuevos = $r.Nuevos; Carpeta = $r.Carpeta; Limpieza = $r.Limpieza; Error = '' }
        }
        catch { [pscustomobject]@{ Equipo = $Target; Estado = 'ERROR'; Hallazgos = 0; Riesgo = $null; Nuevos = $null; Carpeta = ''; Limpieza = ''; Error = $_.Exception.Message } }
    }
    $results = New-Object System.Collections.ArrayList
    $jobs = New-Object System.Collections.ArrayList
    $useThread = [bool](Get-Command Start-ThreadJob -ErrorAction SilentlyContinue)
    $queue = New-Object System.Collections.Queue
    foreach ($t in $targets) { $queue.Enqueue($t) }
    $total = $targets.Count
    while ($queue.Count -or $jobs.Count) {
        while ($queue.Count -and $jobs.Count -lt $ThrottleLimit) {
            $t = $queue.Dequeue()
            $args2 = @($t, $psd1, $p, $factory)
            $j = if ($useThread) { Start-ThreadJob -ScriptBlock $work -ArgumentList $args2 -ThrottleLimit $ThrottleLimit } else { Start-Job -ScriptBlock $work -ArgumentList $args2 }
            [void]$jobs.Add($j)
            Write-FerLog "Iniciado: $t"
        }
        $done = @($jobs | Where-Object { $_.State -in 'Completed', 'Failed', 'Stopped' })
        foreach ($j in $done) {
            $o = @(Receive-Job -Job $j -ErrorAction SilentlyContinue | Where-Object { $_.PSObject.Properties['Equipo'] }) | Select-Object -Last 1
            if (-not $o) { $o = [pscustomobject]@{ Equipo = '?'; Estado = 'ERROR'; Hallazgos = 0; Carpeta = ''; Limpieza = ''; Error = "El trabajo terminó en estado $($j.State)" } }
            [void]$results.Add($o)
            Remove-Job -Job $j -Force
            [void]$jobs.Remove($j)
            Write-FerLog ("[{0}/{1}] {2}: {3} {4}" -f $results.Count, $total, $o.Equipo, $o.Estado, $(if ($o.Estado -eq 'OK') { "$($o.Hallazgos) hallazgos" } else { $o.Error })) $(if ($o.Estado -eq 'OK') { 'OK' } else { 'ERROR' })
        }
        if (-not $done.Count) { Start-Sleep -Milliseconds 500 }
    }

    if ($VirusTotal) {
        $okDirs = @($results | Where-Object { $_.Estado -eq 'OK' -and $_.Carpeta } | ForEach-Object Carpeta)
        $all = @{}
        foreach ($d in $okDirs) { foreach ($c in (Get-FerVtCandidates -Results @((Read-FerAuditJson $d).Collectors))) { if (-not $all.ContainsKey($c.Hash)) { $all[$c.Hash] = $c } } }
        if ($all.Count) {
            $key = Get-FerVtKey -VtKey $VtKey
            Write-FerLog "VirusTotal: $($all.Count) hashes únicos en el lote; se consultan hasta $VtMax."
            $vt = @(Invoke-FerVtLookup -Candidates @($all.Values) -ApiKey $key -Max $VtMax)
            $key = $null
            $byHash = @{}; foreach ($v in $vt) { $byHash[$v.Hash] = $v }
            foreach ($r in $results | Where-Object { $_.Estado -eq 'OK' -and $_.Carpeta }) {
                $n = Add-FerVtToAudit -Dir $r.Carpeta -VtByHash $byHash -ForAI:$ForAI
                $r.Hallazgos += $n
            }
        }
    }

    $index = Join-Path $batchDir 'indice.html'
    @($results) | Select-Object Equipo, Estado, Hallazgos, Riesgo, Nuevos, Carpeta, Limpieza, Error | Export-Csv -LiteralPath (Join-Path $batchDir 'indice.csv') -NoTypeInformation -Encoding UTF8
    # Rarezas entre equipos (Kansa): necesita al menos dos equipos distintos auditados.
    $stack = $null
    if (@($results | Where-Object { $_.Estado -eq 'OK' }).Count -ge 2) {
        try { $stack = Invoke-FerStackAnalysis -BatchDir $batchDir }
        catch { Write-FerLog "Rarezas entre equipos: $($_.Exception.Message)" 'WARN' }
    }
    ConvertTo-FerBatchHtml -Results @($results) -ReportsRoot $ReportsRoot -Started $started -Stack $stack | Set-Content -LiteralPath $index -Encoding UTF8
    $ok = @($results | Where-Object { $_.Estado -eq 'OK' }).Count
    Write-FerLog "FIN LOTE: $ok de $total equipos auditados. Índice: $index" $(if ($ok -eq $total) { 'OK' } else { 'WARN' })
    [pscustomobject]@{ Equipos = $total; Correctos = $ok; Fallidos = $total - $ok; Indice = $index; Carpeta = $batchDir; Rarezas = $(if ($stack) { $stack.Informe } else { $null }); Resultados = @($results) }
}

function ConvertTo-FerBatchHtml {
    # El índice vive en <Informes>\_lotes\<fecha>\: los enlaces suben dos niveles hasta la carpeta de cada equipo.
    param([object[]]$Results, [string]$ReportsRoot, [datetime]$Started, $Stack)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><title>Fer Toolkit - Lote de auditorías</title><style>body{font:14px/1.5 Segoe UI,system-ui,sans-serif;margin:0;background:#f4f6f8;color:#1b2430}header{background:#0e1116;color:#e6edf3;padding:20px 28px}h1{margin:0;font-size:20px}main{max-width:1100px;margin:0 auto;padding:20px}table{border-collapse:collapse;width:100%;background:#fff}th,td{border:1px solid #e1e6ec;padding:6px 10px;text-align:left}th{background:#eef2f6}.bad{color:#b42318;font-weight:600}.ok{color:#067647}</style></head><body>')
    [void]$sb.AppendLine("<header><h1>Lote de auditorías (solo lectura)</h1><div>Inicio: $(Get-FerEnc $Started.ToString('yyyy-MM-dd HH:mm')) · equipos: $(@($Results).Count)</div></header><main>$(if ($Stack) { "<p><a href='apilado.html'>Rarezas entre equipos</a>: <b>$($Stack.Raros)</b> elementos que aparecen en $($Stack.MaxEquipos) equipo(s) o menos.</p>" })<table><tr><th>Equipo</th><th>Estado</th><th>Riesgo</th><th>Hallazgos</th><th>Nuevos desde la anterior</th><th>Informe</th><th>Limpieza / error</th></tr>")
    foreach ($r in ($Results | Sort-Object @{ e = { $_.Estado -ne 'OK' }; Descending = $true }, @{ e = { [int]$_.Riesgo }; Descending = $true }, @{ e = { [int]$_.Hallazgos }; Descending = $true })) {
        $link = ''
        if ($r.Carpeta -and $r.Carpeta.StartsWith($ReportsRoot, [StringComparison]::OrdinalIgnoreCase)) {
            $rel = '../../' + ($r.Carpeta.Substring($ReportsRoot.Length).TrimStart('\', '/') -replace '\\', '/')
            $link = "<a href='$(Get-FerEnc ($rel + '/informe.html'))'>informe</a>"
            if (Test-Path -LiteralPath (Join-Path $r.Carpeta 'cambios.html')) { $link += " · <a href='$(Get-FerEnc ($rel + '/cambios.html'))'>cambios</a>" }
        }
        $st = if ($r.Estado -eq 'OK') { "<span class='ok'>OK</span>" } else { "<span class='bad'>ERROR</span>" }
        $note = if ($r.Estado -eq 'OK') { $r.Limpieza } else { $r.Error }
        $nuevos = if ($null -ne $r.Nuevos -and "$($r.Nuevos)" -ne '') { [string]$r.Nuevos } else { '(primera vez)' }
        $name = if ($r.Equipo) { $r.Equipo } else { $r.Target }
        [void]$sb.AppendLine("<tr><td>$(Get-FerEnc $name)</td><td>$st</td><td>$(if ("$($r.Riesgo)" -ne '') { "$([int]$r.Riesgo)/100" })</td><td>$([int]$r.Hallazgos)</td><td>$(Get-FerEnc $nuevos)</td><td>$link</td><td>$(Get-FerEnc $note)</td></tr>")
    }
    [void]$sb.AppendLine('</table></main></body></html>')
    $sb.ToString()
}
