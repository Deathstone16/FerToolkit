#region ---- mapa de red, dispositivos y diagnóstico (ping, traza, puertos, DNS) ----
# Todo es de solo lectura y sin herramientas externas: se ejecuta en el equipo elegido (este o uno remoto por WinRM/SSH),
# así se ve la red A LA QUE ESTÁ CONECTADO ESE EQUIPO. Nmap, si está instalado, solo se usa para el nombre del fabricante.
#
# Descubrimiento: ping a toda la subred en paralelo + tabla ARP (los Windows con firewall no responden al ping pero sí a
# ARP, así que también aparecen) + nombre (DNS inverso / NetBIOS) + puertos habituales para adivinar el tipo.
# Topología: traza (TTL creciente) desde el equipo hasta Internet: puerta de enlace, routers intermedios (doble NAT,
# CGNAT del operador) y el proveedor. Los switches y puntos de acceso sin IP visible no se pueden ver así.

# Funciones que se ejecutan en el equipo elegido (por eso van como texto: se incrustan en los bloques remotos).
$script:NetHelperCode = @'
function Test-NmPrivate([string]$Ip) { [bool]($Ip -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|127\.)') }
function Test-NmCgnat([string]$Ip) { [bool]($Ip -match '^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.') }
function Resolve-NmTarget([string]$Dest) {
    $a = $null
    if ([System.Net.IPAddress]::TryParse($Dest, [ref]$a)) { return $a.ToString() }
    try { $x = [System.Net.Dns]::GetHostAddresses($Dest) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1 } catch { $x = $null }
    if (-not $x) { throw "No se pudo resolver el nombre '$Dest' desde $env:COMPUTERNAME." }
    $x.IPAddressToString
}
function Resolve-NmNames([string[]]$Ips, [int]$Ms = 3000) {
    $res = @{}; $tasks = @{}
    foreach ($ip in @($Ips | Select-Object -Unique)) { try { $tasks[$ip] = [System.Net.Dns]::GetHostEntryAsync($ip) } catch { } }
    if ($tasks.Count) { try { [void][System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]@($tasks.Values), $Ms) } catch { } }
    foreach ($k in $tasks.Keys) {
        $t = $tasks[$k]
        if ($t.Status -eq 'RanToCompletion' -and $t.Result.HostName -and $t.Result.HostName -ne $k) { $res[$k] = $t.Result.HostName }
    }
    $res
}
function Invoke-NmTrace([string]$Dest, [int]$MaxHops = 20, [int]$Timeout = 1000, [int]$Tries = 2, [switch]$NoNames) {
    $ip = Resolve-NmTarget $Dest
    $p = New-Object System.Net.NetworkInformation.Ping
    $buf = New-Object byte[] 32
    $hops = New-Object System.Collections.ArrayList
    $silent = 0; $reached = $false
    try {
        for ($ttl = 1; $ttl -le $MaxHops; $ttl++) {
            $opt = New-Object System.Net.NetworkInformation.PingOptions($ttl, $true)
            $addr = ''; $rtts = @(); $last = ''
            for ($i = 0; $i -lt $Tries; $i++) {
                $sw = [Diagnostics.Stopwatch]::StartNew()
                try { $r = $p.Send($ip, $Timeout, $buf, $opt) } catch { $r = $null }
                $sw.Stop()
                if ($r -and ([string]$r.Status -in 'TtlExpired', 'Success')) {
                    $addr = $r.Address.ToString(); $last = [string]$r.Status
                    $rtts += $(if ([string]$r.Status -eq 'Success' -and $r.RoundtripTime -gt 0) { [int]$r.RoundtripTime } else { [int]$sw.ElapsedMilliseconds })
                }
            }
            if ($addr) { $silent = 0 } else { $silent++ }
            [void]$hops.Add([pscustomobject]@{
                    Salto = $ttl; IP = $addr; Nombre = ''
                    Ms = $(if ($rtts.Count) { [int](($rtts | Measure-Object -Average).Average) } else { $null })
                    Min = $(if ($rtts.Count) { ($rtts | Measure-Object -Minimum).Minimum } else { $null })
                    Max = $(if ($rtts.Count) { ($rtts | Measure-Object -Maximum).Maximum } else { $null })
                    Privada = $(if ($addr) { Test-NmPrivate $addr } else { $null }); CGNAT = $(if ($addr) { Test-NmCgnat $addr } else { $false })
                    Estado = $(if (-not $addr) { 'Sin respuesta' } elseif ($last -eq 'Success') { 'Destino' } else { 'Responde' })
                })
            if ($last -eq 'Success') { $reached = $true; break }
            if ($silent -ge 4) { break }
        }
    }
    finally { $p.Dispose() }
    while ($hops.Count -and -not $hops[$hops.Count - 1].IP) { $hops.RemoveAt($hops.Count - 1) }   # silencios del final
    if (-not $NoNames) {
        $n = Resolve-NmNames @($hops | Where-Object IP | ForEach-Object IP) 2500
        foreach ($h in $hops) { if ($h.IP -and $n.ContainsKey($h.IP)) { $h.Nombre = $n[$h.IP] } }
    }
    [pscustomobject]@{ Destino = $Dest; IP = $ip; Alcanzado = $reached; Saltos = @($hops) }
}
function Invoke-NmPing([string]$Dest, [int]$Count = 10, [int]$Timeout = 1000, [int]$Size = 32, [int]$IntervalMs = 1000) {
    $ip = Resolve-NmTarget $Dest
    $p = New-Object System.Net.NetworkInformation.Ping
    $buf = New-Object byte[] $Size
    $rows = New-Object System.Collections.ArrayList
    try {
        for ($i = 1; $i -le $Count; $i++) {
            try { $r = $p.Send($ip, $Timeout, $buf) } catch { $r = $null }
            $ok = $r -and [string]$r.Status -eq 'Success'
            [void]$rows.Add([pscustomobject]@{ N = $i; Estado = $(if ($ok) { 'Responde' } elseif ($r) { [string]$r.Status } else { 'Error' }); Ms = $(if ($ok) { [int]$r.RoundtripTime } else { $null }); TTL = $(if ($ok -and $r.Options) { $r.Options.Ttl } else { $null }) })
            if ($i -lt $Count) { Start-Sleep -Milliseconds $IntervalMs }
        }
    }
    finally { $p.Dispose() }
    $ms = @($rows | Where-Object { $null -ne $_.Ms } | ForEach-Object Ms)
    $jit = $null
    if ($ms.Count -gt 1) { $d = 0; for ($i = 1; $i -lt $ms.Count; $i++) { $d += [math]::Abs($ms[$i] - $ms[$i - 1]) }; $jit = [math]::Round($d / ($ms.Count - 1), 1) }
    [pscustomobject]@{
        Destino = $Dest; IP = $ip; Enviados = $Count; Recibidos = $ms.Count; PerdidaPct = [math]::Round(100 * ($Count - $ms.Count) / [math]::Max($Count, 1), 1)
        MinMs = $(if ($ms.Count) { ($ms | Measure-Object -Minimum).Minimum }); MediaMs = $(if ($ms.Count) { [math]::Round(($ms | Measure-Object -Average).Average, 1) }); MaxMs = $(if ($ms.Count) { ($ms | Measure-Object -Maximum).Maximum })
        JitterMs = $jit; Respuestas = @($rows)
    }
}
function Test-NmPort([string]$Dest, [int[]]$Ports, [int]$Timeout = 2000) {
    $ip = Resolve-NmTarget $Dest
    foreach ($port in $Ports) {
        $c = New-Object System.Net.Sockets.TcpClient
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $estado = 'Sin respuesta (filtrado o apagado)'
        try {
            $t = $c.ConnectAsync($ip, $port)
            $done = $false; try { $done = $t.Wait($Timeout) } catch { }
            if ($done -and $c.Connected) { $estado = 'Abierto' }
            elseif ($t.IsFaulted) {
                $se = $t.Exception.InnerException
                if ($se -is [System.Net.Sockets.SocketException] -and $se.SocketErrorCode -eq 'ConnectionRefused') { $estado = 'Cerrado (el equipo responde y lo rechaza)' }
                elseif ($se) { $estado = "Error: $($se.Message)" }
            }
        }
        finally { $sw.Stop(); $c.Dispose() }
        [pscustomobject]@{ Destino = $Dest; IP = $ip; Puerto = $port; Estado = $estado; Ms = $(if ($estado -eq 'Abierto') { [int]$sw.ElapsedMilliseconds } else { $null }) }
    }
}
'@

$script:NetMapBody = @'
param([string]$Subnet, [bool]$Discover, [bool]$Probe, [string]$TraceTo, [int]$MaxHosts, [int[]]$ProbePorts)
$ErrorActionPreference = 'Stop'
$notes = New-Object System.Collections.ArrayList

# --- interfaces ---
$routes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object { $_.RouteMetric + $_.InterfaceMetric })
$mainIdx = if ($routes.Count) { $routes[0].InterfaceIndex } else { $null }
$wifi = @{}
try {
    $cur = $null
    foreach ($l in @(netsh wlan show interfaces 2>$null)) {
        if ($l -match '^\s*(Name|Nombre)\s*:\s*(.+)$') { $cur = $Matches[2].Trim(); $wifi[$cur] = @{} }
        elseif ($cur -and $l -match '^\s*SSID\s*:\s*(.*)$') { $wifi[$cur].SSID = $Matches[1].Trim() }
        elseif ($cur -and $l -match '^\s*BSSID\s*:\s*(.+)$') { $wifi[$cur].BSSID = $Matches[1].Trim() }
        elseif ($cur -and $l -match '^\s*(Signal|Se\S+al)\s*:\s*(\d+)\s*%') { $wifi[$cur].Senal = [int]$Matches[2] }
        elseif ($cur -and $l -match '^\s*(Authentication|Autenticaci\S+n)\s*:\s*(.+)$') { $wifi[$cur].Seguridad = $Matches[2].Trim() }
        elseif ($cur -and $l -match '^\s*(Radio type|Tipo de radio)\s*:\s*(.+)$') { $wifi[$cur].Radio = $Matches[2].Trim() }
        elseif ($cur -and $l -match '^\s*(Channel|Canal)\s*:\s*(\d+)') { $wifi[$cur].Canal = [int]$Matches[2] }
    }
}
catch { }
$ifaces = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' } | ForEach-Object {
        $a = $_
        $v4 = @(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue)
        $v6 = @(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue | Where-Object { $_.PrefixOrigin -ne 'WellKnown' -and $_.IPAddress -notlike 'fe80*' })
        $gw = @(Get-NetRoute -InterfaceIndex $a.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | ForEach-Object NextHop | Where-Object { $_ -and $_ -ne '0.0.0.0' })
        $dns = @(Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object ServerAddresses)
        $ipi = Get-NetIPInterface -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
        $w = if ($wifi.ContainsKey($a.Name)) { $wifi[$a.Name] } else { $null }
        $kind = if ($w -or $a.PhysicalMediaType -match '802\.11|Native 802') { 'Wi-Fi' } elseif ($a.InterfaceDescription -match 'VPN|TAP|WireGuard|Tunnel|Fortinet|Cisco AnyConnect|OpenVPN|Tailscale|ZeroTier') { 'VPN' } elseif ($a.InterfaceDescription -match 'Hyper-V|VirtualBox|VMware|WSL|Loopback') { 'Virtual' } else { 'Ethernet' }
        [pscustomobject]@{
            Principal = ($a.ifIndex -eq $mainIdx); Nombre = $a.Name; Tipo = $kind; Adaptador = $a.InterfaceDescription; MAC = ($a.MacAddress -replace '-', ':')
            IPv4 = (@($v4 | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" }) -join ', '); IPv6 = (@($v6 | ForEach-Object IPAddress) -join ', ')
            PuertaEnlace = ($gw -join ', '); DNS = ($dns -join ', '); DHCP = $(if ($ipi) { [string]$ipi.Dhcp -eq 'Enabled' } else { $null })
            Velocidad = [string]$a.LinkSpeed; SSID = $(if ($w) { $w.SSID }); SenalPct = $(if ($w) { $w.Senal }); SeguridadWiFi = $(if ($w) { $w.Seguridad })
            Radio = $(if ($w) { $w.Radio }); Canal = $(if ($w) { $w.Canal }); BSSID = $(if ($w) { $w.BSSID })
            _Ip = $(if ($v4) { [string]($v4 | Where-Object { $_.IPAddress -notlike '169.254.*' } | Select-Object -First 1).IPAddress }); _Prefix = $(if ($v4) { [int]$v4[0].PrefixLength }); _Gw = $(if ($gw) { $gw[0] })
        }
    })
$main = $ifaces | Where-Object Principal | Select-Object -First 1
if (-not $main) { $main = $ifaces | Where-Object { $_._Ip -and $_.Tipo -ne 'Virtual' } | Select-Object -First 1 }
foreach ($i in $ifaces) { if ($i.IPv4 -match '(^|, )169\.254\.') { [void]$notes.Add("Mapa de red: el adaptador '$($i.Nombre)' tiene una IP 169.254.x.x (no recibió IP del DHCP).") } }

# --- subred a recorrer ---
$net = $null; $hosts = @()
if ($Discover) {
    $cidr = $Subnet
    if (-not $cidr -and $main -and $main._Ip) {
        $pre = [math]::Max([int]$main._Prefix, 22)
        $cidr = "$($main._Ip)/$pre"
        if ([int]$main._Prefix -lt 22) { [void]$notes.Add("Info: la red es /$($main._Prefix); se recorre solo la /22 de este equipo ($cidr). Indica otra subred para ver más.") }
    }
    if (-not $cidr) { throw 'No hay ninguna red IPv4 activa en este equipo.' }
    if ($cidr -notmatch '^(\d{1,3}(\.\d{1,3}){3})/(\d{1,2})$') { throw "Subred no válida: '$cidr' (usa el formato 192.168.1.0/24)." }
    $ipb = ([System.Net.IPAddress]::Parse($Matches[1])).GetAddressBytes(); [Array]::Reverse($ipb)
    $n = [uint64][BitConverter]::ToUInt32($ipb, 0); $pfx = [int]$Matches[3]
    if ($pfx -lt 16) { throw 'La subred es demasiado grande (mínimo /16).' }
    $mask = ([uint64]4294967295 -shl (32 - $pfx)) -band [uint64]4294967295
    $first = ($n -band $mask); $last = $first + [math]::Pow(2, 32 - $pfx) - 1
    if ($pfx -le 30) { $first++; $last-- }
    $cnt = [math]::Min([uint64]($last - $first + 1), [uint64]$MaxHosts)
    $hosts = @(for ($k = [uint64]0; $k -lt $cnt; $k++) { $bb = [BitConverter]::GetBytes([uint32]($first + $k)); [Array]::Reverse($bb); (New-Object System.Net.IPAddress (, $bb)).ToString() })
    if (($last - $first + 1) -gt $MaxHosts) { [void]$notes.Add("Info: solo se recorrieron las primeras $MaxHosts direcciones de $cidr.") }
    $nb = [BitConverter]::GetBytes([uint32]($n -band $mask)); [Array]::Reverse($nb)
    $net = "$((New-Object System.Net.IPAddress (, $nb)).ToString())/$pfx"
}

# --- barrido: ping en paralelo, después la tabla ARP ---
$dev = @{}
if ($Discover) {
    for ($o = 0; $o -lt $hosts.Count; $o += 128) {
        $batch = @($hosts[$o..([math]::Min($o + 127, $hosts.Count - 1))])
        $pend = @(foreach ($h in $batch) { $pg = New-Object System.Net.NetworkInformation.Ping; [pscustomobject]@{ Ip = $h; P = $pg; T = $pg.SendPingAsync($h, 900) } })
        try { [void][System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]@($pend | ForEach-Object T), 3000) } catch { }
        foreach ($x in $pend) {
            if ($x.T.Status -eq 'RanToCompletion' -and [string]$x.T.Result.Status -eq 'Success') {
                $dev[$x.Ip] = [pscustomobject]@{ IP = $x.Ip; MAC = ''; Nombre = ''; Ping = $true; Ms = [int]$x.T.Result.RoundtripTime; TTL = $(if ($x.T.Result.Options) { $x.T.Result.Options.Ttl }); Puertos = @(); Origen = 'Ping' }
            }
            $x.P.Dispose()
        }
    }
    $inNet = @{}; foreach ($h in $hosts) { $inNet[$h] = $true }
    foreach ($nb in @(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.State -notin 'Unreachable', 'Incomplete' -and $inNet.ContainsKey($_.IPAddress) })) {
        $mac = ([string]$nb.LinkLayerAddress) -replace '-', ':'
        if (-not $mac -or $mac -match '^(00:){5}00$|^(FF:){5}FF$') { continue }
        if ($dev.ContainsKey($nb.IPAddress)) { $dev[$nb.IPAddress].MAC = $mac }
        else { $dev[$nb.IPAddress] = [pscustomobject]@{ IP = $nb.IPAddress; MAC = $mac; Nombre = ''; Ping = $false; Ms = $null; TTL = $null; Puertos = @(); Origen = 'ARP (no responde al ping)' } }
    }
    if ($main -and $main._Ip -and $inNet.ContainsKey($main._Ip)) {
        $dev[$main._Ip] = [pscustomobject]@{ IP = $main._Ip; MAC = $main.MAC; Nombre = $env:COMPUTERNAME; Ping = $true; Ms = 0; TTL = $null; Puertos = @(); Origen = 'Este equipo' }
    }
    $names = Resolve-NmNames @($dev.Keys) 4000
    foreach ($k in @($dev.Keys)) { if (-not $dev[$k].Nombre -and $names.ContainsKey($k)) { $dev[$k].Nombre = $names[$k] } }

    if ($Probe -and $dev.Count) {
        $pairs = @(foreach ($k in $dev.Keys) { foreach ($pt in $ProbePorts) { [pscustomobject]@{ Ip = $k; Port = $pt } } })
        for ($o = 0; $o -lt $pairs.Count; $o += 256) {
            $chunk = @($pairs[$o..([math]::Min($o + 255, $pairs.Count - 1))])
            $pend = @(foreach ($x in $chunk) { $c = New-Object System.Net.Sockets.TcpClient; [pscustomobject]@{ Ip = $x.Ip; Port = $x.Port; C = $c; T = $c.ConnectAsync($x.Ip, $x.Port) } })
            try { [void][System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]@($pend | ForEach-Object T), 700) } catch { }
            foreach ($x in $pend) {
                if ($x.T.Status -eq 'RanToCompletion' -and $x.C.Connected) { $dev[$x.Ip].Puertos += $x.Port }
                try { $x.C.Dispose() } catch { }
            }
        }
    }
}

# --- ruta hacia Internet ---
$trace = $null
if ($TraceTo) { try { $trace = Invoke-NmTrace -Dest $TraceTo -MaxHops 20 -Timeout 1000 -Tries 2 } catch { [void]$notes.Add("Info: no se pudo trazar la ruta a $TraceTo ($($_.Exception.Message)).") } }
$gwInfo = $null
if ($main -and $main._Gw) {
    $gp = $null; try { $gp = (New-Object System.Net.NetworkInformation.Ping).Send($main._Gw, 1000) } catch { }
    $gm = Get-NetNeighbor -IPAddress $main._Gw -ErrorAction SilentlyContinue | Select-Object -First 1
    $gwInfo = [pscustomobject]@{ IP = $main._Gw; Responde = [bool]($gp -and [string]$gp.Status -eq 'Success'); Ms = $(if ($gp -and [string]$gp.Status -eq 'Success') { [int]$gp.RoundtripTime }); MAC = $(if ($gm) { ([string]$gm.LinkLayerAddress) -replace '-', ':' } else { '' }) }
    if ($dev.ContainsKey($main._Gw) -and $gwInfo.MAC -eq '') { $gwInfo.MAC = $dev[$main._Gw].MAC }
}

[pscustomobject]@{
    Equipo = $env:COMPUTERNAME; Red = $net; Principal = $main; Interfaces = @($ifaces); PuertaEnlace = $gwInfo
    Dispositivos = @($dev.Values | Sort-Object { $b = ([System.Net.IPAddress]::Parse($_.IP)).GetAddressBytes(); [Array]::Reverse($b); [BitConverter]::ToUInt32($b, 0) })
    Traza = $trace; Notas = @($notes); Recorridas = $hosts.Count
}
'@

$script:NetDiagBody = @'
param([string]$Tool, [string]$Dest, [int]$Count, [int[]]$Ports, [string]$DnsServer, [string]$DnsType)
$ErrorActionPreference = 'Stop'
switch ($Tool) {
    'Ping' { Invoke-NmPing -Dest $Dest -Count $Count }
    'Traza' { Invoke-NmTrace -Dest $Dest -MaxHops 30 -Timeout 1500 -Tries 3 }
    'Puerto' { @(Test-NmPort -Dest $Dest -Ports $Ports) }
    'DNS' {
        $p = @{ Name = $Dest; ErrorAction = 'Stop'; DnsOnly = $true }
        if ($DnsServer) { $p.Server = $DnsServer }
        if ($DnsType) { $p.Type = $DnsType }
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $r = @(Resolve-DnsName @p); $sw.Stop()
        $srv = if ($DnsServer) { $DnsServer } else { ((Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object ServerAddresses) | Select-Object -First 1) }
        @($r | Where-Object { $_.Section -ne 'Additional' } | ForEach-Object {
                $data = if ($_.IPAddress) { $_.IPAddress } elseif ($_.NameHost) { $_.NameHost } elseif ($_.NameExchange) { "$($_.NameExchange) (prioridad $($_.Preference))" } elseif ($_.Strings) { ($_.Strings -join ' ') } elseif ($_.PrimaryServer) { $_.PrimaryServer } else { '' }
                [pscustomobject]@{ Nombre = $_.Name; Tipo = [string]$_.Type; Dato = $data; TTL = $_.TTL; Servidor = $srv; Ms = [int]$sw.ElapsedMilliseconds }
            })
    }
    'Ruta' {
        @(Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -notmatch '^(224\.|255\.)' -and $_.DestinationPrefix -notlike '*/32' } |
            Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | ForEach-Object { [pscustomobject]@{ Destino = $_.DestinationPrefix; Siguiente = $_.NextHop; Interfaz = $_.InterfaceAlias; Metrica = $_.RouteMetric + $_.InterfaceMetric } })
    }
    'Conexiones' {
        $pn = @{}; foreach ($pr in @(Get-Process -ErrorAction SilentlyContinue)) { $pn[[int]$pr.Id] = $pr.ProcessName }
        @(Get-NetTCPConnection -State Established, Listen -ErrorAction SilentlyContinue | Sort-Object State, LocalPort | ForEach-Object {
                [pscustomobject]@{ Estado = [string]$_.State; Local = "$($_.LocalAddress):$($_.LocalPort)"; Remoto = $(if ([string]$_.State -eq 'Listen') { '' } else { "$($_.RemoteAddress):$($_.RemotePort)" }); Proceso = $pn[[int]$_.OwningProcess]; PID = $_.OwningProcess }
            })
    }
}
'@

$script:NetMapBlock = [scriptblock]::Create(($script:NetMapBody -split "`n", 2)[0] + "`n" + $script:NetHelperCode + "`n" + ($script:NetMapBody -split "`n", 2)[1])
$script:NetDiagBlock = [scriptblock]::Create(($script:NetDiagBody -split "`n", 2)[0] + "`n" + $script:NetHelperCode + "`n" + ($script:NetDiagBody -split "`n", 2)[1])
$script:DefaultProbePorts = @(22, 23, 53, 80, 135, 139, 443, 445, 515, 554, 631, 3389, 5000, 8080, 8291, 9100, 62078)

#region fabricante y tipo
$script:OuiCache = $null
function Get-FerOuiTable {
    # Prefijos de MAC -> fabricante. Se usa el archivo nmap-mac-prefixes si Nmap está instalado (FER_OUI fija otro).
    if ($null -ne $script:OuiCache) { return $script:OuiCache }
    $t = @{}
    $f = $env:FER_OUI
    if (-not $f) { $nm = Get-FerNetToolPath nmap; if ($nm) { $f = Join-Path (Split-Path $nm -Parent) 'nmap-mac-prefixes' } }
    if ($f -and (Test-Path -LiteralPath $f)) {
        foreach ($l in [IO.File]::ReadLines($f)) { if ($l.Length -gt 7 -and $l[0] -ne '#') { $t[$l.Substring(0, 6).ToUpperInvariant()] = $l.Substring(7).Trim() } }
    }
    $script:OuiCache = $t
    $t
}

function Get-FerMacInfo {
    # Fabricante y si la MAC es aleatoria (privada): los móviles y Windows la cambian por red para no ser rastreados.
    param([string]$Mac)
    $hex = ($Mac -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    if ($hex.Length -lt 6) { return [pscustomobject]@{ Fabricante = ''; Aleatoria = $false } }
    $random = ([Convert]::ToInt32($hex.Substring(1, 1), 16) -band 2) -ne 0
    $vendor = (Get-FerOuiTable)[$hex.Substring(0, 6)]
    [pscustomobject]@{ Fabricante = $(if ($vendor) { $vendor } elseif ($random) { '(MAC privada / aleatoria)' } else { '' }); Aleatoria = $random }
}

function Get-FerDeviceGuess {
    # Tipo probable con lo que se sabe sin Nmap: fabricante, puertos abiertos, TTL del ping y MAC aleatoria.
    param([string]$Vendor, [int[]]$Ports, $Ttl, [bool]$RandomMac, [bool]$IsGateway, [bool]$IsSelf)
    if ($IsSelf) { return 'Este equipo' }
    if ($IsGateway) { return 'Router (puerta de enlace)' }
    $p = @($Ports)
    if ($p -contains 62078) { return 'iPhone / iPad' }
    $t = Get-FerDeviceType -Vendor $Vendor -OpenPorts @($p | ForEach-Object { "$_/tcp" })
    if ($t -ne 'Desconocido') { return $t }
    if ($Vendor -match 'Apple') { return 'Apple (Mac, iPhone, iPad...)' }
    if ($Vendor -match 'Raspberry') { return 'Raspberry Pi' }
    if ($Vendor -match 'Espressif|Tuya|Shelly|Sonoff|Itead|Broadlink|Xiaomi Communications|Philips Lighting|Signify') { return 'IoT / domótica' }
    if ($Vendor -match 'Amazon|Google|Roku|Sonos|LG Electronics|Sony|Chromecast|Nintendo|Microsoft.*Xbox') { return 'Multimedia / asistente / consola' }
    if ($Vendor -match 'Samsung|OnePlus|Oppo|Vivo|Motorola|Realme') { return 'Móvil / tablet / TV' }
    if ($Vendor -match 'VMware|Parallels|QEMU|Xen' -or $Vendor -match '^Microsoft$') { return 'Máquina virtual' }
    if ($p -contains 22 -or $p -contains 80 -or $p -contains 443) { return 'Equipo con servicios web/SSH' }
    if ($RandomMac) { return 'Móvil o portátil (MAC privada)' }
    if ($Ttl -and [int]$Ttl -gt 64 -and [int]$Ttl -le 128) { return 'Probable Windows' }
    if ($Ttl -and [int]$Ttl -le 64) { return 'Probable Linux / Android / Apple' }
    'Desconocido'
}
#endregion

#region topología
function Get-FerUpstreamPath {
    # Lee la traza y separa: routers privados (incluido el propio router y dobles NAT), CGNAT del operador y el proveedor.
    param($Trace, [string]$Gateway)
    $hops = @($Trace.Saltos)
    $resp = @($hops | Where-Object IP)
    $priv = @($resp | Where-Object { $_.Privada -and -not $_.CGNAT })
    $cg = @($resp | Where-Object CGNAT)
    $firstPublic = $resp | Where-Object { -not $_.Privada -and -not $_.CGNAT } | Select-Object -First 1
    # Un salto privado después del router puede ser otro router del cliente (doble NAT) o la red interna del operador
    # (muchos usan 10.x). Solo se cuenta como router del cliente si es 192.168.x / 172.16-31.x, o 10.x a menos de 3 ms
    # más que el router local (está en el mismo sitio).
    $gwMs = ($resp | Where-Object IP -eq $Gateway | Select-Object -First 1).Ms
    if ($null -eq $gwMs) { $gwMs = ($resp | Select-Object -First 1).Ms }
    $others = @($priv | Where-Object { $_.IP -ne $Gateway })
    $routers = @($others | Where-Object { $_.IP -match '^(192\.168\.|172\.(1[6-9]|2\d|3[01])\.)' -or ($_.IP -like '10.*' -and $null -ne $_.Ms -and $null -ne $gwMs -and $_.Ms -le $gwMs + 3) })
    $ispInternal = @($others | Where-Object { $_ -notin $routers })
    [pscustomobject]@{
        Saltos = $hops; RoutersPrivados = $routers; RedOperador = $ispInternal; CGNAT = $cg; Proveedor = $firstPublic
        DobleNAT = ($routers.Count -ge 1)
        Alcanzado = [bool]$Trace.Alcanzado; Destino = $Trace.Destino
    }
}

function ConvertTo-FerTopologySvg {
    # Dibujo de la red: Internet arriba, la ruta del equipo hacia arriba (proveedor, CGNAT, routers) y la LAN debajo
    # del router, con el equipo analizado resaltado. Todo el texto pasa por HtmlEncode.
    param($Map, $Path, [string]$Label)
    $enc = { param($s) [System.Net.WebUtility]::HtmlEncode([string]$s) }
    $W = 1160; $nw = 320; $nh = 58; $cx = ($W - $nw) / 2
    $nodes = New-Object System.Collections.ArrayList
    $node = { param($title, $l1, $l2, $kind) [void]$nodes.Add([pscustomobject]@{ T = $title; L1 = $l1; L2 = $l2; K = $kind }) }
    & $node 'Internet' $(if ($Path) { "Traza hasta $($Path.Destino)$(if (-not $Path.Alcanzado) { ' (no alcanzado)' })" } else { '' }) '' 'cloud'
    if ($Path) {
        $resp = @($Path.Saltos | Where-Object IP)
        $pubs = @($resp | Where-Object { -not $_.Privada -and -not $_.CGNAT })
        if ($pubs.Count -gt 1) { & $node "… $($pubs.Count - 1) saltos más en Internet" "$($pubs[1].IP) → $($pubs[-1].IP)" "$($pubs[-1].Ms) ms al final" 'hop' }
        if ($Path.Proveedor) { & $node 'Proveedor de Internet (primer salto público)' "$($Path.Proveedor.IP)$(if ($Path.Proveedor.Nombre) { "  $($Path.Proveedor.Nombre)" })" "salto $($Path.Proveedor.Salto) · $($Path.Proveedor.Ms) ms" 'isp' }
        foreach ($h in @($Path.RedOperador | Sort-Object Salto -Descending)) { & $node 'Red interna del operador' "$($h.IP)$(if ($h.Nombre) { "  $($h.Nombre)" })" "salto $($h.Salto) · $($h.Ms) ms" 'hop' }
        foreach ($h in @($Path.CGNAT | Sort-Object Salto -Descending)) { & $node 'CGNAT del operador (IP compartida)' "$($h.IP)$(if ($h.Nombre) { "  $($h.Nombre)" })" "salto $($h.Salto) · $($h.Ms) ms" 'isp' }
        foreach ($h in @($Path.RoutersPrivados | Sort-Object Salto -Descending)) { & $node 'Router intermedio (red privada)' "$($h.IP)$(if ($h.Nombre) { "  $($h.Nombre)" })" "salto $($h.Salto) · $($h.Ms) ms" 'router2' }
        $silent = @($Path.Saltos | Where-Object { -not $_.IP }).Count
        if ($silent) { $nodes[0].L2 = "$silent salto(s) no responden (normal en routers del operador)" }
    }
    $gw = $Map.PuertaEnlace
    $gwDev = if ($gw) { @($Map.Dispositivos) | Where-Object IP -eq $gw.IP | Select-Object -First 1 } else { $null }
    if ($gw) { & $node 'Router / puerta de enlace' "$($gw.IP)$(if ($gwDev -and $gwDev.Nombre) { "  $($gwDev.Nombre)" })" "$(if ($gwDev -and $gwDev.Fabricante) { "$($gwDev.Fabricante) · " })$(if ($gw.Responde) { "$($gw.Ms) ms" } else { 'no responde al ping' })" 'gw' }
    $m = $Map.Principal
    $lanTitle = "Red local $($Map.Red)$(if ($m -and $m.SSID) { " · Wi-Fi '$($m.SSID)'" })"

    $y = 20; $vgap = 34
    $parts = New-Object System.Collections.ArrayList
    $col = @{ cloud = '#e8f1fb'; hop = '#f4f4f4'; isp = '#fff4e0'; router2 = '#fdebd3'; gw = '#dff3e4'; dev = '#ffffff'; self = '#e3ecff' }
    $stroke = @{ cloud = '#5b8bd0'; hop = '#9a9a9a'; isp = '#d08b2c'; router2 = '#c46a00'; gw = '#2f8f4e'; dev = '#9aa5b1'; self = '#2b5cd6' }
    $prevBottom = $null
    foreach ($n in $nodes) {
        if ($null -ne $prevBottom) { [void]$parts.Add("<line x1='$($cx + $nw / 2)' y1='$prevBottom' x2='$($cx + $nw / 2)' y2='$y' stroke='#8792a2' stroke-width='2'/>") }
        $rx = if ($n.K -eq 'cloud') { 26 } else { 8 }
        [void]$parts.Add("<rect x='$cx' y='$y' width='$nw' height='$nh' rx='$rx' fill='$($col[$n.K])' stroke='$($stroke[$n.K])' stroke-width='1.5'/>")
        [void]$parts.Add("<text x='$($cx + $nw / 2)' y='$($y + 18)' text-anchor='middle' font-weight='600' font-size='13'>$(& $enc $n.T)</text>")
        if ($n.L1) { [void]$parts.Add("<text x='$($cx + $nw / 2)' y='$($y + 35)' text-anchor='middle' font-size='11.5'>$(& $enc $n.L1)</text>") }
        if ($n.L2) { [void]$parts.Add("<text x='$($cx + $nw / 2)' y='$($y + 50)' text-anchor='middle' font-size='11' fill='#555'>$(& $enc $n.L2)</text>") }
        $prevBottom = $y + $nh; $y += $nh + $vgap
    }
    # LAN: barra horizontal y los dispositivos en rejilla
    $devs = @($Map.Dispositivos | Where-Object { -not $gw -or $_.IP -ne $gw.IP })
    $cols = 6; $dw = 178; $dh = 70; $hg = 12; $vg = 16
    $used = [math]::Max(1, [math]::Min($cols, $devs.Count))
    $gridW = [math]::Max($used * $dw + ($used - 1) * $hg, 520); $gx = ($W - $gridW) / 2
    $cardsX = ($W - ($used * $dw + ($used - 1) * $hg)) / 2
    $busY = $y + 6
    if ($null -ne $prevBottom) { [void]$parts.Add("<line x1='$($cx + $nw / 2)' y1='$prevBottom' x2='$($cx + $nw / 2)' y2='$busY' stroke='#8792a2' stroke-width='2'/>") }
    [void]$parts.Add("<line x1='$gx' y1='$busY' x2='$($gx + $gridW)' y2='$busY' stroke='#2f8f4e' stroke-width='3'/>")
    [void]$parts.Add("<text x='$gx' y='$($busY - 8)' font-size='12' font-weight='600' fill='#2f8f4e'>$(& $enc $lanTitle) · $($devs.Count) dispositivo(s)</text>")
    $y = $busY + 22
    for ($i = 0; $i -lt $devs.Count; $i++) {
        $d = $devs[$i]; $r = [math]::Floor($i / $cols); $c = $i % $cols
        $x = $cardsX + $c * ($dw + $hg); $yy = $y + $r * ($dh + $vg)
        $k = if ($d.Tipo -eq 'Este equipo') { 'self' } else { 'dev' }
        if ($r -eq 0) { [void]$parts.Add("<line x1='$($x + $dw / 2)' y1='$busY' x2='$($x + $dw / 2)' y2='$yy' stroke='#b9c2cc' stroke-width='1'/>") }
        $name = if ($d.Nombre) { ($d.Nombre -split '\.')[0] } else { '(sin nombre)' }
        if ($name.Length -gt 24) { $name = $name.Substring(0, 23) + '…' }
        $ven = if ($d.Fabricante -like '(MAC privada*') { '' } else { [string]$d.Fabricante }; if ($ven.Length -gt 28) { $ven = $ven.Substring(0, 27) + '…' }
        [void]$parts.Add("<rect x='$x' y='$yy' width='$dw' height='$dh' rx='7' fill='$($col[$k])' stroke='$($stroke[$k])' stroke-width='$(if ($k -eq 'self') { 2.5 } else { 1 })'/>")
        [void]$parts.Add("<text x='$($x + 8)' y='$($yy + 16)' font-size='12' font-weight='600'>$(& $enc $d.IP)</text>")
        [void]$parts.Add("<text x='$($x + 8)' y='$($yy + 31)' font-size='11'>$(& $enc $name)</text>")
        [void]$parts.Add("<text x='$($x + 8)' y='$($yy + 46)' font-size='10.5' fill='#444'>$(& $enc $d.Tipo)</text>")
        if ($ven) { [void]$parts.Add("<text x='$($x + 8)' y='$($yy + 61)' font-size='10' fill='#777'>$(& $enc $ven)</text>") }
    }
    $rows = [math]::Max(1, [math]::Ceiling($devs.Count / $cols))
    $H = $y + $rows * ($dh + $vg) + 10
    "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 $W $H' width='100%' style='max-width:$($W)px;font-family:Segoe UI,Arial,sans-serif' role='img' aria-label='$(& $enc "Topología de red de $Label")'>$($parts -join '')</svg>"
}
#endregion

function Get-FerNetMapCollector {
    # Enriquece el resultado del equipo (fabricante, tipo) y lo convierte en un recolector más del informe.
    param([Parameter(Mandatory)]$Raw, $Path)
    $gwIp = if ($Raw.PuertaEnlace) { $Raw.PuertaEnlace.IP } else { '' }
    $selfIp = if ($Raw.Principal) { $Raw.Principal._Ip } else { '' }
    $devs = @(foreach ($d in @($Raw.Dispositivos)) {
            $mi = Get-FerMacInfo $d.MAC
            $ports = @($d.Puertos | Sort-Object -Unique)
            [pscustomobject]@{
                IP = $d.IP; Nombre = $d.Nombre; MAC = $d.MAC; Fabricante = $mi.Fabricante
                Tipo = Get-FerDeviceGuess -Vendor $mi.Fabricante -Ports $ports -Ttl $d.TTL -RandomMac $mi.Aleatoria -IsGateway ($d.IP -eq $gwIp) -IsSelf ($d.IP -eq $selfIp)
                Ms = $d.Ms; TTL = $d.TTL; PuertosAbiertos = ($ports -join ', '); Visto = $d.Origen
            }
        })
    $ifs = @($Raw.Interfaces | ForEach-Object { $x = [ordered]@{}; foreach ($p in $_.PSObject.Properties) { if ($p.Name -notlike '_*' -and $p.Name -notin 'PSComputerName', 'RunspaceId', 'PSShowComputerName') { $x[$p.Name] = $p.Value } }; [pscustomobject]$x })
    $flags = New-Object System.Collections.ArrayList
    foreach ($n in @($Raw.Notas)) { if ($n -like 'Mapa de red:*') { [void]$flags.Add($n) } }
    $m = $Raw.Principal
    if ($m -and $m.SeguridadWiFi -and $m.SeguridadWiFi -match '^(Open|Abierta|WEP)') { [void]$flags.Add("Mapa de red: conectado a la Wi-Fi '$($m.SSID)' con seguridad '$($m.SeguridadWiFi)' (Wi-Fi abierta o WEP: el tráfico se puede espiar).") }
    if ($Raw.PuertaEnlace -and -not $Raw.PuertaEnlace.Responde -and -not ($devs | Where-Object IP -eq $gwIp)) { [void]$flags.Add("Mapa de red: la puerta de enlace $gwIp no responde (ni al ping ni a ARP).") }
    foreach ($d in $devs) { if ($d.PuertosAbiertos -split ', ' -contains '23') { [void]$flags.Add("Mapa de red: Telnet (23) abierto en $($d.IP) $(if ($d.Nombre) { "($($d.Nombre)) " })- $($d.Tipo): la contraseña viaja sin cifrar.") } }
    if ($Path) {
        if ($Path.DobleNAT) { [void]$flags.Add("Mapa de red: posible doble NAT, hay $(@($Path.RoutersPrivados).Count + 1) routers privados antes de Internet ($((@($gwIp) + @($Path.RoutersPrivados | ForEach-Object IP)) -join ' → ')). Puede dar problemas con VPN, videollamadas, consolas o abrir puertos.") }
        if (@($Path.CGNAT).Count) { [void]$flags.Add("Mapa de red: el operador usa CGNAT ($(@($Path.CGNAT)[0].IP)): la IP pública es compartida y no se pueden abrir puertos hacia dentro.") }
        if (-not $Path.Alcanzado -and -not $Path.Proveedor) { [void]$flags.Add("Mapa de red: no se llega a $($Path.Destino); la traza se corta en la red local.") }
    }
    $route = if ($Path) { @($Path.Saltos | ForEach-Object { [pscustomobject]@{ Salto = $_.Salto; IP = $_.IP; Nombre = $_.Nombre; Ms = $_.Ms; Min = $_.Min; Max = $_.Max; Tramo = $(if (-not $_.IP) { 'sin respuesta' } elseif ($_.IP -eq $gwIp) { 'router local' } elseif ($_.CGNAT) { 'CGNAT del operador' } elseif ($_.IP -in @($Path.RoutersPrivados | ForEach-Object IP)) { 'router privado (cliente)' } elseif ($_.Privada) { 'red interna del operador' } elseif ($Path.Proveedor -and $_.IP -eq $Path.Proveedor.IP) { 'proveedor' } else { 'Internet' }) } }) } else { @() }
    $types = @($devs | Group-Object Tipo | Sort-Object Count -Descending | ForEach-Object { [pscustomobject]@{ Tipo = $_.Name; Cantidad = $_.Count } })
    $info = @($Raw.Notas | Where-Object { $_ -notlike 'Mapa de red:*' })
    [pscustomobject]@{
        Id = 'mapa'; Title = "Red de $($Raw.Equipo)$(if ($Raw.Red) { " ($($Raw.Red))" })"; Ok = $true; Seconds = 0; Error = $null; Flags = @($flags)
        Data = [pscustomobject]@{
            Resumen = [pscustomobject]@{ Equipo = $Raw.Equipo; IP = $(if ($m) { $m.IPv4 }); PuertaEnlace = $gwIp; DNS = $(if ($m) { $m.DNS }); Red = $Raw.Red; DireccionesRecorridas = $Raw.Recorridas; Dispositivos = $devs.Count; Notas = ($info -join ' ') }
            Interfaces = $ifs; Dispositivos = $devs; TiposDeDispositivo = $types; RutaAInternet = $route
        }
    }
}

function Invoke-FerNetMap {
    <#
    .SYNOPSIS
        Mapa de la red a la que está conectado un equipo: su IP y configuración, todos los dispositivos de esa red
        (IP, nombre, MAC, fabricante, tipo probable, puertos habituales) y la topología hacia Internet.
    .DESCRIPTION
        Se ejecuta EN el equipo elegido (este o uno remoto por WinRM/SSH), así que muestra la red del cliente aunque el
        técnico esté en otra. Solo lectura: ping, ARP, DNS inverso, conexión TCP a unos pocos puertos y una traza.
        Genera informe.html (con el dibujo de la topología), topologia.html y tablas CSV; compara con el mapa anterior
        del mismo equipo, así se ven los dispositivos nuevos.
    .EXAMPLE
        Invoke-FerNetMap
    .EXAMPLE
        Invoke-FerNetMap PC-RECEPCION -UseCurrentUser -Client "Gestoría López"
    .EXAMPLE
        Invoke-FerNetMap -Subnet 192.168.10.0/24 -NoPortProbe -TraceTo 8.8.8.8
    #>
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)][string]$ComputerName = 'localhost',
        [ValidatePattern('^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$')][string]$Subnet,
        [string]$TraceTo = '1.1.1.1', [switch]$NoTrace, [switch]$NoDiscover, [switch]$NoPortProbe, [ValidateRange(16, 4096)][int]$MaxHosts = 1024,
        [pscredential]$Credential, [ValidateSet('WinRM', 'SSH')][string]$Transport = 'WinRM', [switch]$UseSSL,
        [ValidateSet('Default', 'Basic', 'Negotiate', 'NegotiateWithImplicitCredential', 'Credssp', 'Digest', 'Kerberos')][string]$Authentication,
        [switch]$UseCurrentUser, [switch]$SkipCertCheck, [string]$UserName, [string]$KeyFilePath, [ValidateRange(1, 65535)][int]$Port,
        [string]$Client, [string]$ReportsRoot, [switch]$ForAI, [switch]$NoCompare, [int]$TimeoutSec = 1800
    )
    Assert-FerRoot
    $started = Get-Date
    if (-not $ReportsRoot) { $ReportsRoot = Get-FerReportsRoot }
    $script:LogFile = Join-Path $ReportsRoot 'fertoolkit.log'
    $local = Test-FerIsLocal $ComputerName
    $ctx = $null
    $args2 = @($Subnet, (-not $NoDiscover.IsPresent), (-not $NoPortProbe.IsPresent), $(if ($NoTrace) { '' } else { $TraceTo }), $MaxHosts, $script:DefaultProbePorts)
    try {
        if ($local) { $label = $env:COMPUTERNAME; $sess = $null }
        else {
            $ctx = Open-FerContext -Connection (Get-FerConnectionArgs -ComputerName $ComputerName -Bound $PSBoundParameters -TimeoutSec $TimeoutSec)
            $label = $ctx.HostName; $sess = $ctx.Session
        }
        Write-FerLog "INICIO mapa de red desde $label$(if ($Subnet) { " ($Subnet)" })."
        $raw = Invoke-FerRemote -Session $sess -ScriptBlock $script:NetMapBlock -ArgumentList $args2
    }
    finally { Close-FerContext $ctx }
    $path = if ($raw.Traza) { Get-FerUpstreamPath -Trace $raw.Traza -Gateway $(if ($raw.PuertaEnlace) { $raw.PuertaEnlace.IP }) } else { $null }
    $col = Get-FerNetMapCollector -Raw $raw -Path $path
    $map = [pscustomobject]@{ Red = $raw.Red; Principal = $raw.Principal; PuertaEnlace = $raw.PuertaEnlace; Dispositivos = $col.Data.Dispositivos }
    $svg = ConvertTo-FerTopologySvg -Map $map -Path $path -Label $label

    $hostDir = Get-FerHostDir -HostName $label -Client $Client -ReportsRoot $ReportsRoot
    $outDir = New-FerRunDir -HostDir $hostDir -Kind mapa -When $started
    $note = 'Se dibuja lo que se ve desde el equipo: los switches y puntos de acceso que no tienen IP propia (o no responden) no aparecen, y todo lo de la red local se muestra colgando del router.'
    $topo = "<!DOCTYPE html><html lang='es'><head><meta charset='utf-8'><title>Topología de red - $(Get-FerEnc $label)</title><style>body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#222}p{color:#555;font-size:13px}</style></head><body><h1>Topología de red desde $(Get-FerEnc $label)</h1><p>$(Get-FerEnc $started.ToString('yyyy-MM-dd HH:mm')) · $(Get-FerEnc $note)</p>$svg</body></html>"
    [IO.File]::WriteAllText((Join-Path $outDir 'topologia.html'), $topo, (New-Object System.Text.UTF8Encoding $true))
    $card = "<div class='card'><h2>Topología de la red</h2><p class='muted'>$(Get-FerEnc $note) <a href='topologia.html'>Abrir a pantalla completa</a></p>$svg</div>"
    $sum = Write-FerNetReport -Kind mapa -HostDir $hostDir -OutDir $outDir -Label $label -Title 'Mapa de red y dispositivos' -Collectors @($col) `
        -Client $Client -Detail "$($col.Data.Dispositivos.Count) dispositivos en $($raw.Red)" -Started $started -ForAI:$ForAI -NoCompare:$NoCompare `
        -Cleanup $(if ($ctx) { $ctx.Cleanup } else { '' }) -ExtraHtml $card
    $sum | Add-Member -NotePropertyName Dispositivos -NotePropertyValue $col.Data.Dispositivos.Count
    $sum | Add-Member -NotePropertyName Red -NotePropertyValue $raw.Red
    $sum | Add-Member -NotePropertyName IP -NotePropertyValue $col.Data.Resumen.IP
    $sum | Add-Member -NotePropertyName PuertaEnlace -NotePropertyValue $col.Data.Resumen.PuertaEnlace
    $sum | Add-Member -NotePropertyName Topologia -NotePropertyValue (Join-Path $outDir 'topologia.html')
    $sum | Add-Member -NotePropertyName Lista -NotePropertyValue $col.Data.Dispositivos -PassThru
}

function Get-FerNetConfig {
    <#
    .SYNOPSIS
        IP, máscara, puerta de enlace, DNS, DHCP, MAC y Wi-Fi (red, señal, seguridad, canal) de un equipo. Rápido y sin informe.
    .EXAMPLE
        Get-FerNetConfig PC-RECEPCION -UseCurrentUser | Format-List
    #>
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)][string]$ComputerName = 'localhost',
        [pscredential]$Credential, [ValidateSet('WinRM', 'SSH')][string]$Transport = 'WinRM', [switch]$UseSSL,
        [ValidateSet('Default', 'Basic', 'Negotiate', 'NegotiateWithImplicitCredential', 'Credssp', 'Digest', 'Kerberos')][string]$Authentication,
        [switch]$UseCurrentUser, [switch]$SkipCertCheck, [string]$UserName, [string]$KeyFilePath, [ValidateRange(1, 65535)][int]$Port
    )
    $ctx = $null
    try {
        $sess = $null
        if (-not (Test-FerIsLocal $ComputerName)) { $ctx = Open-FerContext -Connection (Get-FerConnectionArgs -ComputerName $ComputerName -Bound $PSBoundParameters -TimeoutSec 300); $sess = $ctx.Session }
        $raw = Invoke-FerRemote -Session $sess -ScriptBlock $script:NetMapBlock -ArgumentList @('', $false, $false, '', 16, @())
    }
    finally { Close-FerContext $ctx }
    @($raw.Interfaces | ForEach-Object { $x = [ordered]@{ Equipo = $raw.Equipo }; foreach ($p in $_.PSObject.Properties) { if ($p.Name -notlike '_*' -and $p.Name -notin 'PSComputerName', 'RunspaceId', 'PSShowComputerName') { $x[$p.Name] = $p.Value } }; [pscustomobject]$x } | Sort-Object { -[int]$_.Principal })
}

function Invoke-FerNetDiag {
    <#
    .SYNOPSIS
        Diagnóstico de red DESDE el equipo elegido: ping (pérdida, latencia, jitter), traza (tracert), prueba de puertos
        TCP, consulta DNS, tabla de rutas y conexiones abiertas. Solo lectura.
    .EXAMPLE
        Invoke-FerNetDiag -Tool Ping -Destination 8.8.8.8 -Count 20
    .EXAMPLE
        Invoke-FerNetDiag PC-RECEPCION -Tool Traza -Destination www.google.com -UseCurrentUser
    .EXAMPLE
        Invoke-FerNetDiag -Tool Puerto -Destination 192.168.1.20 -Ports 445, 3389, 9100
    .EXAMPLE
        Invoke-FerNetDiag -Tool DNS -Destination cliente.com -DnsType MX -DnsServer 1.1.1.1
    #>
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)][string]$ComputerName = 'localhost',
        [Parameter(Mandatory)][ValidateSet('Ping', 'Traza', 'Puerto', 'DNS', 'Ruta', 'Conexiones')][string]$Tool,
        [ValidatePattern('^[A-Za-z0-9\.\-:_]+$')][string]$Destination,
        [ValidateRange(1, 500)][int]$Count = 10, [ValidateRange(1, 65535)][int[]]$Ports = @(80, 443),
        [ValidatePattern('^[A-Za-z0-9\.\-:]+$')][string]$DnsServer, [ValidateSet('A', 'AAAA', 'MX', 'TXT', 'CNAME', 'NS', 'SOA', 'PTR', 'SRV', 'ANY')][string]$DnsType,
        [pscredential]$Credential, [ValidateSet('WinRM', 'SSH')][string]$Transport = 'WinRM', [switch]$UseSSL,
        [ValidateSet('Default', 'Basic', 'Negotiate', 'NegotiateWithImplicitCredential', 'Credssp', 'Digest', 'Kerberos')][string]$Authentication,
        [switch]$UseCurrentUser, [switch]$SkipCertCheck, [string]$UserName, [string]$KeyFilePath, [ValidateRange(1, 65535)][int]$Port
    )
    if ($Tool -notin 'Ruta', 'Conexiones' -and -not $Destination) { throw "Indica el destino (-Destination) para $Tool." }
    $ctx = $null
    try {
        $sess = $null
        if (-not (Test-FerIsLocal $ComputerName)) { $ctx = Open-FerContext -Connection (Get-FerConnectionArgs -ComputerName $ComputerName -Bound $PSBoundParameters -TimeoutSec 900); $sess = $ctx.Session }
        Invoke-FerRemote -Session $sess -ScriptBlock $script:NetDiagBlock -ArgumentList @($Tool, $Destination, $Count, $Ports, $DnsServer, $DnsType) |
            Select-Object * -ExcludeProperty PSComputerName, RunspaceId, PSShowComputerName
    }
    finally { Close-FerContext $ctx }
}
#endregion
