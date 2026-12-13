# Conectividad a lo largo del tiempo (solo lectura).
# 1) Reconstruye el HISTORIAL desde los registros de eventos de Windows (caídas, reconexiones, Wi-Fi).
# 2) Opcional: muestreo en vivo (ping al gateway e internet + DNS) durante N segundos.
$days = [int]$Opts.Days; if ($days -le 0) { $days = 14 }
$since = (Get-Date).AddDays(-$days)

$events = New-Object System.Collections.ArrayList
$defs = @(
    @{ Log = 'Microsoft-Windows-NetworkProfile/Operational'; Src = 'Red'; Field = 'Name'; Map = @{ 10000 = 'Conectado'; 10001 = 'Desconectado' } },
    @{ Log = 'Microsoft-Windows-WLAN-AutoConfig/Operational'; Src = 'WiFi'; Field = 'ProfileName'; Map = @{ 8001 = 'Conectado'; 8002 = 'Fallo'; 8003 = 'Desconectado' } }
)
$logsAvailable = @()
foreach ($d in $defs) {
    $evs = @(Get-WinEvent -FilterHashtable @{ LogName = $d.Log; Id = [int[]]$d.Map.Keys; StartTime = $since } -MaxEvents 5000)
    if ($evs.Count) { $logsAvailable += $d.Log }
    foreach ($e in $evs) {
        $name = Get-EvtData $e $d.Field
        if (-not $name) { $name = Get-EvtData $e 'SSID' }
        [void]$events.Add([pscustomobject]@{ Hora = $e.TimeCreated; Origen = $d.Src; Id = $e.Id; Tipo = $d.Map[[int]$e.Id]; Red = $name })
    }
}

# Eventos de contexto: apagado, reinicio, suspensión y reanudación (para no confundir con caídas de red)
$ctx = New-Object System.Collections.ArrayList
$ctxQueries = @(
    @{ LogName = 'System'; Id = 6005, 6006, 6008, 41, 1074; StartTime = $since },
    @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Power'; Id = 42; StartTime = $since },
    @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Power-Troubleshooter'; Id = 1; StartTime = $since }
)
foreach ($query in $ctxQueries) {
    foreach ($e in @(Get-WinEvent -FilterHashtable $query -MaxEvents 2000)) {
        $tipo = switch ($e.Id) { 6005 { 'Inicio del sistema' } 6006 { 'Apagado limpio' } 6008 { 'Apagado inesperado' } 41 { 'Reinicio inesperado' } 1074 { 'Apagado/reinicio solicitado' } 42 { 'Suspensión' } 1 { 'Reanudación' } default { "Id $($e.Id)" } }
        [void]$ctx.Add([pscustomobject]@{ Hora = $e.TimeCreated; Evento = $tipo })
    }
}

# Caídas: pares Desconectado -> Conectado por red
$ordered = @($events | Where-Object { $_.Origen -eq 'Red' } | Sort-Object Hora)
$open = @{}; $outages = New-Object System.Collections.ArrayList
foreach ($e in $ordered) {
    if ($e.Tipo -eq 'Desconectado') { $open[$e.Red] = $e.Hora }
    elseif ($e.Tipo -eq 'Conectado' -and $open.ContainsKey($e.Red)) {
        $start = $open[$e.Red]; $open.Remove($e.Red)
        $mins = [math]::Round(($e.Hora - $start).TotalMinutes, 1)
        $near = @($ctx | Where-Object { $_.Hora -ge $start.AddMinutes(-2) -and $_.Hora -le $e.Hora.AddMinutes(2) })
        $reason = if ($near.Count) { 'Coincide con: ' + (($near | Select-Object -ExpandProperty Evento -Unique) -join ', ') } else { 'Sin evento de energía: posible caída real' }
        [void]$outages.Add([pscustomobject]@{ Red = $e.Red; Inicio = $start; Fin = $e.Hora; Minutos = $mins; Causa = $reason })
    }
}
$stillDown = @($open.GetEnumerator() | ForEach-Object { [pscustomobject]@{ Red = $_.Key; DesconectadoDesde = $_.Value } })

# DNS-Client 1014 (tiempos de espera de resolución), si el registro está habilitado
$dnsTimeouts = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-DNS-Client/Operational'; Id = 1014; StartTime = $since } -MaxEvents 3000)

# Muestreo en vivo opcional
$samples = New-Object System.Collections.ArrayList
$sampleSecs = [int]$Opts.SampleSeconds
if ($sampleSecs -gt 0) {
    $interval = [int]$Opts.SampleIntervalSec; if ($interval -le 0) { $interval = 5 }
    $gw = (Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1).NextHop
    $ping = New-Object System.Net.NetworkInformation.Ping
    $end = (Get-Date).AddSeconds($sampleSecs)
    while ((Get-Date) -lt $end) {
        $row = [ordered]@{ Hora = (Get-Date).ToString('s'); Gateway = -1; Internet = -1; DNS = 0 }
        if ($gw) { try { $r = $ping.Send($gw, 1000); if ($r.Status -eq 'Success') { $row.Gateway = [int]$r.RoundtripTime } } catch { } }
        try { $r = $ping.Send('1.1.1.1', 1000); if ($r.Status -eq 'Success') { $row.Internet = [int]$r.RoundtripTime } } catch { }
        try { [void][System.Net.Dns]::GetHostAddresses('www.microsoft.com'); $row.DNS = 1 } catch { }
        [void]$samples.Add([pscustomobject]$row)
        Start-Sleep -Seconds $interval
    }
}
$failedSamples = @($samples | Where-Object { $_.Internet -lt 0 -or $_.DNS -eq 0 })

$real = @($outages | Where-Object { $_.Causa -like 'Sin evento*' -and $_.Minutos -ge 1 })
if ($real.Count) {
    Add-Flag "Conectividad: $($real.Count) caídas de red de 1 minuto o más SIN evento de energía asociado en $days días (la más larga: $((($real | Sort-Object Minutos -Descending | Select-Object -First 1).Minutos)) min)."
}
if ($stillDown.Count) { Add-Flag "Conectividad: la red '$($stillDown[0].Red)' figura como desconectada desde $($stillDown[0].DesconectadoDesde)." }
if ($dnsTimeouts.Count -gt 20) { Add-Flag "DNS: $($dnsTimeouts.Count) tiempos de espera de resolución en $days días." }
if ($samples.Count -and $failedSamples.Count) { Add-Flag "Muestreo en vivo: $($failedSamples.Count) de $($samples.Count) muestras con fallo de internet o DNS." }
if (-not $logsAvailable.Count) { Add-Flag 'Conectividad: los registros de red de Windows no tenían eventos en el periodo (o están deshabilitados/limpiados).' }

New-Result ([pscustomobject]@{
    Resumen = [pscustomobject]@{ DiasAnalizados = $days; EventosRed = $events.Count; Caidas = $outages.Count; CaidasSinCausaEnergia = $real.Count; TimeoutsDNS = $dnsTimeouts.Count; MuestrasVivo = $samples.Count; MuestrasConFallo = $failedSamples.Count }
    Outages = @($outages | Sort-Object Inicio)
    StillDown = $stillDown
    Events = @($events | Sort-Object Hora)
    PowerContext = @($ctx | Sort-Object Hora)
    LiveSamples = @($samples)
})
