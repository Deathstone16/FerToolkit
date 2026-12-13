# Estado de red actual: adaptadores, conexiones por proceso, puertos en escucha, DNS, hosts (solo lectura)
$adapters = @(Get-NetIPConfiguration | ForEach-Object {
    [pscustomobject]@{
        Interfaz = $_.InterfaceAlias; Descripcion = $_.InterfaceDescription
        IPv4 = ($_.IPv4Address.IPAddress -join ', '); Gateway = ($_.IPv4DefaultGateway.NextHop -join ', '); DNS = ($_.DNSServer.ServerAddresses -join ', ')
    }
})
$status = @(Get-NetAdapter | Select-Object Name, InterfaceDescription, Status, LinkSpeed, MacAddress, MediaType)

$pmap = @{}
foreach ($p in Get-CimInstance Win32_Process) {
    $t = Get-FileTrust $p.ExecutablePath -NoHash
    $pmap[[int]$p.ProcessId] = [pscustomobject]@{ Nombre = $p.Name; Ruta = $p.ExecutablePath; Firma = $t.Signature; Revisar = $t.Review }
}
$private = '^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|::1|fe80|fc|fd|0\.0\.0\.0|::$)'
$conns = @(Get-NetTCPConnection | Where-Object { $_.State -in 'Established', 'Listen' } | ForEach-Object {
    $pr = $pmap[[int]$_.OwningProcess]
    $ext = ($_.State -eq 'Established') -and ($_.RemoteAddress -notmatch $private)
    [pscustomobject]@{
        Estado = [string]$_.State; Local = "$($_.LocalAddress):$($_.LocalPort)"; Remoto = "$($_.RemoteAddress):$($_.RemotePort)"
        PID = $_.OwningProcess; Proceso = $pr.Nombre; Ruta = $pr.Ruta; Firma = $pr.Firma; Externa = $ext
        Revisar = [bool]($pr -and $pr.Revisar -and ($ext -or ($_.State -eq 'Listen' -and $_.LocalAddress -notmatch '^(127\.|::1$)')))
    }
})
$dns = @(Get-DnsClientCache | Select-Object -First 300 Entry, Type, Data)
$hosts = @(Get-Content (Join-Path $env:SystemRoot 'System32\drivers\etc\hosts') | Where-Object { $_ -and $_ -notmatch '^\s*#' } | ForEach-Object { [pscustomobject]@{ Linea = $_ } })
$shares = @(Get-SmbShare | Where-Object { $_.Name -notmatch '^\w\$$|^ADMIN\$$|^IPC\$$' } | Select-Object Name, Path, Description)

foreach ($c in $conns) { if ($c.Revisar) { Add-Flag ("Red: $($c.Proceso) (PID $($c.PID), firma $($c.Firma)) " + $(if ($c.Estado -eq "Listen") { "escuchando en $($c.Local)" } else { "conectado a $($c.Remoto)" })) } }
if ($hosts.Count) { Add-Flag "El archivo hosts tiene $($hosts.Count) entradas activas: confirmar que son legítimas." }
if ($shares.Count) { Add-Flag "$($shares.Count) recursos compartidos SMB no administrativos." }

New-Result ([pscustomobject]@{ Adapters = $adapters; AdapterStatus = $status; Connections = $conns; HostsFile = $hosts; SmbShares = $shares; DnsCache = $dns })
