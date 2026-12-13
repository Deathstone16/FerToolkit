# audit.ps1 - modo AUDITORÍA (solo lectura) y comprobación de conectividad.

function Test-FerTarget {
    <#
    .SYNOPSIS
        Comprueba requisitos para conectarse a un equipo (DNS, puertos WinRM/SSH/RDP, TrustedHosts).
    .EXAMPLE
        Test-FerTarget PC-CLIENTE
    .EXAMPLE
        Test-FerTarget 203.0.113.20 -Port 8585     # además comprueba un puerto WinRM/SSH no estándar
    #>
    [CmdletBinding()] param([Parameter(Mandatory, Position = 0)][string]$ComputerName, [ValidateRange(1, 65535)][int[]]$Port)
    function Test-Port($h, $p) {
        try { $c = New-Object System.Net.Sockets.TcpClient; $ar = $c.BeginConnect($h, $p, $null, $null); $ok = $ar.AsyncWaitHandle.WaitOne(2500) -and $c.Connected; $c.Close(); $ok } catch { $false }
    }
    $ip = try { ([System.Net.Dns]::GetHostAddresses($ComputerName) | Select-Object -First 1).IPAddressToString } catch { $null }
    $th = try { (Get-Item WSMan:\localhost\Client\TrustedHosts -ErrorAction Stop).Value } catch { '(no legible; ejecuta como administrador)' }
    $r = [pscustomobject]@{
        Equipo = $ComputerName; IP = $ip; WinRM_HTTP_5985 = (Test-Port $ComputerName 5985); WinRM_HTTPS_5986 = (Test-Port $ComputerName 5986)
        SSH_22 = (Test-Port $ComputerName 22); RDP_3389 = (Test-Port $ComputerName 3389); TrustedHosts = $th
    }
    $custom = @($Port | Where-Object { $_ -notin 5985, 5986, 22, 3389 } | Select-Object -Unique)
    foreach ($p in $custom) { $r | Add-Member -NotePropertyName "Puerto_$p" -NotePropertyValue (Test-Port $ComputerName $p) }
    $r
    if ($custom.Count -and -not @($custom | Where-Object { $r."Puerto_$_" }).Count) {
        Write-FerLog "El puerto $($custom -join ', ') no responde: revisa la IP, la redirección del router o el firewall del cliente." 'WARN'
    }
    elseif (-not $custom.Count -and -not $r.WinRM_HTTP_5985 -and -not $r.WinRM_HTTPS_5986 -and -not $r.SSH_22) {
        Write-FerLog 'Ningún puerto de administración responde. En el destino: Enable-PSRemoting -Force (y revisar el firewall).' 'WARN'
    }
    if ($r.WinRM_HTTP_5985 -and $th -notmatch [regex]::Escape($ComputerName) -and $th -ne '*') {
        Write-FerLog "Si el destino NO está en un dominio, añade en TU equipo (como administrador): Set-Item WSMan:\localhost\Client\TrustedHosts -Value '$ComputerName' -Concatenate -Force" 'INFO'
        Write-FerLog 'En un dominio, usa -UseCurrentUser o credenciales DOMINIO\usuario con el nombre completo (FQDN) del equipo.' 'INFO'
    }
}

function Invoke-FerAudit {
    <#
    .SYNOPSIS
        Auditoría de SOLO LECTURA de un equipo (WinRM o SSH). Trae los resultados a tu equipo, limpia el remoto
    y compara automáticamente con la auditoría anterior de ese mismo equipo.
    .DESCRIPTION
        Los informes se guardan en <Informes>\[<Cliente>\]<EQUIPO>\<fecha>_auditoria\ (ver Get-FerHistory).
    .EXAMPLE
        Invoke-FerAudit PC-CLIENTE -Client "Gestoría López" -Days 14 -VirusTotal -ForAI
    .EXAMPLE
        Invoke-FerAudit 10.0.0.15 -UseSSL -SkipCertCheck -Modules health,hardening -UseTools -Hayabusa
    .EXAMPLE
        Invoke-FerAudit DC01 -UseCurrentUser -Modules ad,security
    .EXAMPLE
        Invoke-FerAudit 203.0.113.20 -Port 8585      # WinRM en un puerto no estándar
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)][string]$ComputerName,
        [pscredential]$Credential,
        [ValidateSet('WinRM', 'SSH')][string]$Transport = 'WinRM',
        [switch]$UseSSL,
        [ValidateSet('Default', 'Basic', 'Negotiate', 'NegotiateWithImplicitCredential', 'Credssp', 'Digest', 'Kerberos')][string]$Authentication,
        [switch]$UseCurrentUser, [switch]$SkipCertCheck,
        [string]$UserName, [string]$KeyFilePath, [ValidateRange(1, 65535)][int]$Port,
        [ValidateSet('system', 'processes', 'persistence', 'network', 'connectivity', 'downloads', 'drivers', 'vpn', 'security', 'health', 'hardening', 'ad', 'inventory', 'compliance')][string[]]$Modules,
        [ValidateRange(1, 365)][int]$Days = 14, [ValidateRange(0, 3600)][int]$SampleSeconds = 0, [ValidateRange(1, 60)][int]$SampleIntervalSec = 5, [int]$DownloadsDays = 0,
        [switch]$DefenderScan, [switch]$NoDriverUpdateCheck, [switch]$UseTools, [switch]$Hayabusa, [switch]$Forensic,
        [switch]$VirusTotal, [securestring]$VtKey, [ValidateRange(1, 500)][int]$VtMax = 40,
        [string]$Client, [string]$ReportsRoot, [switch]$NoCompare,
        [switch]$ForAI, [int]$TimeoutSec = 3600, [switch]$PassThru
    )
    Assert-FerRoot
    $started = Get-Date
    if (-not $Modules) { $Modules = $script:CollectorOrder }
    if (-not $ReportsRoot) { $ReportsRoot = Get-FerReportsRoot }
    $script:LogFile = Join-Path $ReportsRoot 'fertoolkit.log'
    Write-FerLog "INICIO auditoría de $ComputerName (solo lectura). Módulos: $($Modules -join ', ')"

    $ctx = $null; $outDir = $null; $hostDir = $null; $results = @(); $vt = @(); $fatal = $null
    try {
        $ctx = Open-FerContext -Connection (Get-FerConnectionArgs -ComputerName $ComputerName -Bound $PSBoundParameters -TimeoutSec $TimeoutSec)
        $hostDir = Get-FerHostDir -HostName $ctx.HostName -Client $Client -ReportsRoot $ReportsRoot
        $outDir = New-FerRunDir -HostDir $hostDir -Kind auditoria -When $started
        $opts = @{ Days = $Days; SampleSeconds = $SampleSeconds; SampleIntervalSec = $SampleIntervalSec; DownloadsDays = $DownloadsDays
            DefenderScan = [bool]$DefenderScan; DriverUpdateCheck = (-not $NoDriverUpdateCheck)
            Lifecycle = (Get-FerCatalog lifecycle); Baseline = (Get-FerCatalog baseline) }

        # Pasos de la auditoría: cada recolector y cada herramienta opcional es un paso con la misma forma de resultado.
        $steps = New-Object System.Collections.ArrayList
        foreach ($m in $Modules) { [void]$steps.Add(@{ Title = $script:Collectors[$m].Title; Collector = $m }) }
        if ($UseTools) { [void]$steps.Add(@{ Title = 'Autoruns'; Run = { Invoke-FerAutoruns -Session $ctx.Session -StageDir (Get-FerContextStage $ctx) } }) }
        if ($Hayabusa) { [void]$steps.Add(@{ Title = 'Hayabusa'; Run = { Invoke-FerHayabusa -Session $ctx.Session -StageDir (Get-FerContextStage $ctx) -Days $Days -OutDir $outDir } }) }
        if ($Forensic) { [void]$steps.Add(@{ Title = 'Recolección forense'; Run = { Invoke-FerForensic -Session $ctx.Session -StageDir (Get-FerContextStage $ctx) -Days $Days -OutDir $outDir } }) }
        $i = 0
        foreach ($s in $steps) {
            $i++
            Write-Progress -Activity "Auditando $ComputerName" -Status $s.Title -PercentComplete (100 * ($i - 1) / $steps.Count)
            $r = if ($s.Collector) { Invoke-FerCollector -Session $ctx.Session -Id $s.Collector -Opts $opts } else { & $s.Run }
            $results += $r
            if ($r.Ok) { Write-FerLog ("{0}: {1} hallazgos ({2}s)" -f $r.Title, @($r.Flags).Count, $r.Seconds) 'OK' }
            else { Write-FerLog ("{0}: ERROR {1}" -f $r.Title, $r.Error) 'ERROR' }
        }
        Write-Progress -Activity "Auditando $ComputerName" -Completed

        if ($VirusTotal) {
            $cands = @(Get-FerVtCandidates -Results $results)
            if ($cands.Count) {
                $key = Get-FerVtKey -VtKey $VtKey
                Write-FerLog "VirusTotal: consultando hasta $([math]::Min($cands.Count, $VtMax)) de $($cands.Count) hashes (solo hashes; ~16 s por consulta)."
                $vt = @(Invoke-FerVtLookup -Candidates $cands -ApiKey $key -Max $VtMax)
                $key = $null
                $results += New-FerVtCollector -Vt $vt
            }
            else { Write-FerLog 'VirusTotal: no hay hashes candidatos (necesitas los módulos downloads, persistence o processes).' 'WARN' }
        }
    }
    catch { $fatal = $_; Write-FerLog "Fallo: $($_.Exception.Message)" 'ERROR' }
    finally { Close-FerContext $ctx }
    if (-not $outDir) { throw $fatal }
    if ($fatal) { $results += [pscustomobject]@{ Id = 'fallo'; Title = 'Interrupción de la auditoría'; Ok = $false; Seconds = 0; Data = $null; Flags = @(); Error = $fatal.Exception.Message } }

    $findings = @(Get-FerFindings -Collectors $results)
    $risk = Get-FerRiskScore -Findings $findings
    $quick = @(Get-FerQuickCheck -Collectors $results)
    $report = [pscustomobject]@{
        Riesgo = $risk; Hallazgos = $findings; QuickCheck = $quick
        Target = $ComputerName; HostName = $ctx.HostName; Domain = $ctx.Domain; Client = $Client; Mode = 'Auditoría (solo lectura)'
        Started = $started.ToString('s'); Finished = (Get-Date).ToString('s'); Modules = @($Modules)
        Operator = "$env:USERDOMAIN\$env:USERNAME@$env:COMPUTERNAME"; Cleanup = $ctx.Cleanup; Collectors = $results; Vt = $vt
    }
    Write-FerReports -R $report -OutDir $outDir -ForAI:$ForAI
    $total = 0; foreach ($c in $results) { $total += @($c.Flags).Count }

    # Comparación con la auditoría anterior de este equipo
    $cmp = $null; $prev = $null
    if (-not $NoCompare) {
        $prev = Get-FerPreviousAudit -HostDir $hostDir -Exclude $outDir
        if ($prev) {
            try { $cmp = Compare-FerAudit -Reference $prev -Difference $outDir -OutFile (Join-Path $outDir 'cambios.html'); Add-FerCompareLink -OutDir $outDir -Compare $cmp }
            catch { Write-FerLog "No se pudo comparar con la auditoría anterior: $($_.Exception.Message)" 'WARN' }
        }
    }
    $status = if ($fatal) { 'Incompleta' } elseif (@($results | Where-Object { -not $_.Ok }).Count) { 'Con errores' } else { 'OK' }
    Add-FerHistory -HostDir $hostDir -Kind auditoria -Status $status -Findings $total -Detail ($Modules -join ',') -RunDir $outDir -Risk $risk.Global
    $msg = "FIN auditoría de $($ctx.HostName): $total hallazgos a revisar. Riesgo $($risk.Global)/100 ($($risk.Nivel))."
    if ($cmp) { $msg += " Desde la anterior: $($cmp.NuevosHallazgos) nuevos, $($cmp.HallazgosResueltos) resueltos." }
    Write-FerLog "$msg Informe: $outDir\informe.html" 'OK'
    $summary = [pscustomobject]@{
        Target = $ComputerName; Equipo = $ctx.HostName; Estado = $status; Hallazgos = $total; Riesgo = $risk.Global; NivelRiesgo = $risk.Nivel
        RiesgoAnterior = $(if ($cmp) { $cmp.RiesgoAntes } else { $null })
        Nuevos = $(if ($cmp) { $cmp.NuevosHallazgos } else { $null }); Resueltos = $(if ($cmp) { $cmp.HallazgosResueltos } else { $null })
        Informe = (Join-Path $outDir 'informe.html'); Cambios = $(if ($cmp) { Join-Path $outDir 'cambios.html' } else { $null })
        Anterior = $prev; Carpeta = $outDir; Limpieza = $ctx.Cleanup
    }
    if ($PassThru) { $summary | Add-Member -NotePropertyName Detalle -NotePropertyValue $report -PassThru } else { $summary }
}
