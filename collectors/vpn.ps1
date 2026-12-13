# VPN: conexiones de Windows, perfiles .pbk, adaptadores y software de terceros, rutas, DNS, proxy y configs OpenVPN/WireGuard.
# Los secretos (claves, contraseñas, PreSharedKey, PrivateKey) NUNCA se leen ni se incluyen.
$vpnPattern = 'vpn|wireguard|wintun|tap-windows|openvpn|anyconnect|cisco|fortinet|forticlient|globalprotect|pangp|nordlynx|nordvpn|expressvpn|protonvpn|surfshark|checkpoint|sonicwall|pulse|zscaler|tailscale|zerotier|wan miniport \((ikev2|l2tp|pptp|sstp)\)'

$conns = @(
    Get-VpnConnection -AllUserConnection | Select-Object @{n = 'Ambito'; e = { 'Todos los usuarios' } }, Name, ServerAddress, TunnelType, AuthenticationMethod, EncryptionLevel, SplitTunneling, RememberCredential, ConnectionStatus
    Get-VpnConnection | Select-Object @{n = 'Ambito'; e = { 'Usuario de la sesión' } }, Name, ServerAddress, TunnelType, AuthenticationMethod, EncryptionLevel, SplitTunneling, RememberCredential, ConnectionStatus
) | Where-Object { $_ }

# Perfiles rasphone.pbk (se omiten claves con Pass/Key/Secret/Cred/Token/Pw)
$keep = 'PhoneNumber', 'VpnStrategy', 'Type', 'AuthRestrictions', 'DataEncryption', 'IpPrioritizeRemote', 'NetworkOutageTime'
$pbkFiles = @(Join-Path $env:ProgramData 'Microsoft\Network\Connections\Pbk\rasphone.pbk') + @(Get-UserProfiles | ForEach-Object { Join-Path $_.FullName 'AppData\Roaming\Microsoft\Network\Connections\Pbk\rasphone.pbk' })
$pbk = @()
foreach ($f in $pbkFiles) {
    if (-not (Test-Path -LiteralPath $f)) { continue }
    $cur = $null
    foreach ($l in Get-Content -LiteralPath $f) {
        if ($l -match '^\[(.+)\]\s*$') { if ($cur) { $pbk += [pscustomobject]$cur }; $cur = [ordered]@{ Perfil = $Matches[1]; Archivo = $f } }
        elseif ($cur -and $l -match '^([^=]+)=(.*)$' -and $Matches[1] -in $keep) { $cur[$Matches[1]] = $Matches[2] }
    }
    if ($cur) { $pbk += [pscustomobject]$cur }
}

$adapters = @(Get-NetAdapter -IncludeHidden | Where-Object { $_.InterfaceDescription -match $vpnPattern -or $_.Name -match $vpnPattern } |
    Select-Object Name, InterfaceDescription, Status, ifIndex, MacAddress)

$software = @(
    foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*') {
        Get-ItemProperty $k | Where-Object { $_.DisplayName -match $vpnPattern } | Select-Object @{n = 'Nombre'; e = { $_.DisplayName } }, @{n = 'Version'; e = { $_.DisplayVersion } }, @{n = 'Editor'; e = { $_.Publisher } }
    }
) | Sort-Object Nombre -Unique
$services = @(Get-Service | Where-Object { $_.Name -match 'vpn|wireguard|openvpn|tailscale|zerotier|anyconnect|forti|pangps|vpnagent' -or $_.DisplayName -match 'vpn|wireguard|openvpn|tailscale|zerotier' } | Select-Object Name, DisplayName, Status, StartType)

# Rutas y DNS en adaptadores VPN
$ifIdx = @($adapters | ForEach-Object { $_.ifIndex })
$routes = @(); $vpnDns = @()
if ($ifIdx.Count) {
    $routes = @(Get-NetRoute -AddressFamily IPv4 | Where-Object { $_.InterfaceIndex -in $ifIdx -and $_.DestinationPrefix -ne '255.255.255.255/32' -and $_.DestinationPrefix -notlike '224.*' } |
        Select-Object InterfaceAlias, DestinationPrefix, NextHop, RouteMetric)
    $vpnDns = @(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.InterfaceIndex -in $ifIdx } | Select-Object InterfaceAlias, ServerAddresses)
}
$fullTunnel = @($routes | Where-Object { $_.DestinationPrefix -in '0.0.0.0/0', '0.0.0.0/1', '128.0.0.0/1' })

# Configs OpenVPN (solo directivas relevantes) y WireGuard (solo nombres)
$ovpn = @()
$ovDirs = @('C:\Program Files\OpenVPN\config', 'C:\Program Files (x86)\OpenVPN\config') + @(Get-UserProfiles | ForEach-Object { Join-Path $_.FullName 'OpenVPN\config' })
foreach ($d in $ovDirs) {
    foreach ($f in Get-ChildItem -LiteralPath $d -Filter *.ovpn -Recurse -File) {
        $text = Get-Content -LiteralPath $f.FullName
        $pick = $text | Where-Object { $_ -match '^\s*(remote|proto|cipher|data-ciphers|auth|tls-version-min|redirect-gateway|dev|compress|comp-lzo|auth-user-pass)\b' } | ForEach-Object { $_.Trim() }
        $ovpn += [pscustomobject]@{ Archivo = $f.FullName; Directivas = ($pick -join ' | ') }
    }
}
$wg = @(Get-ChildItem 'C:\Program Files\WireGuard\Data\Configurations' -File | Select-Object Name, LastWriteTime)
$proxy = (netsh winhttp show proxy 2>&1 | Out-String).Trim()

# --- hallazgos ---
foreach ($c in $conns) {
    if ($c.TunnelType -eq 'Pptp') { Add-Flag "VPN '$($c.Name)' usa PPTP (obsoleto e inseguro)." }
    if ($c.AuthenticationMethod -match 'Pap|Chap' -and $c.AuthenticationMethod -notmatch 'MsChapv2|Eap') { Add-Flag "VPN '$($c.Name)' usa autenticación débil ($($c.AuthenticationMethod -join ', '))." }
    if ($c.RememberCredential) { Add-Flag "VPN '$($c.Name)' tiene credenciales recordadas en el equipo." }
    if ($c.SplitTunneling) { Add-Flag "VPN '$($c.Name)' permite túnel dividido (el tráfico no VPN sale por la red local)." }
}
foreach ($o in $ovpn) {
    if ($o.Directivas -match 'cipher\s+(BF-CBC|DES|RC2)') { Add-Flag "OpenVPN usa un cifrado débil en $($o.Archivo)." }
    if ($o.Directivas -match 'auth-user-pass\s+\S+') { Add-Flag "OpenVPN guarda credenciales en un archivo ($($o.Archivo))." }
    if ($o.Directivas -match 'comp-lzo|compress') { Add-Flag "OpenVPN con compresión habilitada (riesgo VORACLE) en $($o.Archivo)." }
}
if ($software.Count -and -not $adapters.Count) { Add-Flag 'Hay software VPN instalado pero no se detectó adaptador VPN.' }
if ($adapters | Where-Object { $_.Status -eq 'Up' }) { if (-not $fullTunnel.Count) { Add-Flag 'Hay un adaptador VPN activo sin ruta por defecto por el túnel (túnel dividido o sin tráfico forzado).' } }
if ($proxy -notmatch '(?i)direct|directo|direkt') { Add-Flag "Hay proxy WinHTTP configurado: $($proxy -replace '\s+', ' ')" }

New-Result ([pscustomobject]@{
    Resumen = [pscustomobject]@{ ConexionesWindows = $conns.Count; PerfilesPbk = $pbk.Count; AdaptadoresVpn = $adapters.Count; SoftwareVpn = $software.Count; RutaPorDefectoPorTunel = ($fullTunnel.Count -gt 0) }
    WindowsConnections = $conns; Pbk = $pbk; Adapters = $adapters; Software = $software; Services = $services
    Routes = $routes; Dns = $vpnDns; OpenVpn = $ovpn; WireGuard = $wg; WinHttpProxy = [pscustomobject]@{ Config = $proxy }
})
