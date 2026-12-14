# netscan.ps1 - análisis de red de CUALQUIER dispositivo con IP (Nmap) y análisis del tráfico (Wireshark/tshark, pktmon).
# Mismo diseño que la auditoría: datos en catalog\netscan.json, resultado con forma de recolector (Id, Title, Ok, Data,
# Flags), gravedad por catalog\rules.json, informes con Write-FerReports, historial y comparación con el análisis anterior.
# Solo observa: no se usan scripts de Nmap intrusivos, de fuerza bruta, de denegación de servicio ni de explotación.

# Puntos de extensión para las pruebas (se sustituyen por simulaciones): ProcessRunner ejecuta nmap o dumpcap mostrando su progreso; TsharkRunner devuelve la salida de tshark.
$script:ProcessRunner = {
    param([string]$Exe, [string[]]$Arguments)
    $ErrorActionPreference = 'Continue'
    & $Exe @Arguments 2>&1 | ForEach-Object { Write-Host "   $_" -ForegroundColor DarkGray }
    $LASTEXITCODE
}
$script:TsharkRunner = {
    param([string]$Exe, [string[]]$Arguments)
    $ErrorActionPreference = 'Continue'
    & $Exe @Arguments 2>$null
}

#region ---- herramientas ----
$script:NmapVersionCache = @{}
function Test-FerIsAdmin {
    ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-FerNetToolPath {
    # Ruta de nmap.exe / tshark.exe / dumpcap.exe. FER_NMAP, FER_TSHARK o FER_DUMPCAP fijan otra ruta ('none' = no usarla).
    param([Parameter(Mandatory)][ValidateSet('nmap', 'tshark', 'dumpcap')][string]$Name)
    $v = [Environment]::GetEnvironmentVariable(@{ nmap = 'FER_NMAP'; tshark = 'FER_TSHARK'; dumpcap = 'FER_DUMPCAP' }[$Name])
    if ($v -eq 'none') { return $null }
    if ($v -and (Test-Path -LiteralPath $v)) { return (Resolve-Path -LiteralPath $v).Path }
    $c = Get-Command "$Name.exe" -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($c) { return $c.Source }
    $dirs = if ($Name -eq 'nmap') { @("${env:ProgramFiles(x86)}\Nmap", "$env:ProgramFiles\Nmap") } else { @("$env:ProgramFiles\Wireshark", "${env:ProgramFiles(x86)}\Wireshark") }
    foreach ($d in $dirs) { if ($d -and (Test-Path -LiteralPath (Join-Path $d "$Name.exe"))) { return (Join-Path $d "$Name.exe") } }
    $null
}

function Get-FerNetTools {
    <#
    .SYNOPSIS
        Estado de las herramientas de red: Nmap, Wireshark (tshark y dumpcap), Npcap, pktmon y si se ejecuta como administrador.
    .EXAMPLE
        Get-FerNetTools
    #>
    [CmdletBinding()] param()
    $ver = { param($p) if ($p) { try { [string](Get-Item -LiteralPath $p).VersionInfo.ProductVersion } catch { '' } } else { '' } }
    $nmVer = { param($p)
        # nmap.exe no lleva versión en sus propiedades: se pregunta una vez por sesión
        if (-not $p) { return '' }
        if (-not $script:NmapVersionCache.ContainsKey($p)) {
            $l = try { & $p --version 2>$null | Select-Object -First 1 } catch { '' }
            $script:NmapVersionCache[$p] = if ("$l" -match 'version\s+([\d\.]+)') { $Matches[1] } else { '' }
        }
        $script:NmapVersionCache[$p]
    }
    $nm = Get-FerNetToolPath nmap; $ts = Get-FerNetToolPath tshark
    [pscustomobject]@{
        Nmap = $nm; NmapVersion = (& $nmVer $nm)
        Tshark = $ts; Dumpcap = (Get-FerNetToolPath dumpcap); WiresharkVersion = (& $ver $ts)
        Npcap = [bool](Get-Service -Name npcap -ErrorAction SilentlyContinue)
        Pktmon = (Test-Path -LiteralPath (Join-Path $env:SystemRoot 'System32\pktmon.exe'))
        Administrador = (Test-FerIsAdmin)
    }
}

function Install-FerNetTools {
    <#
    .SYNOPSIS
        Instala Nmap y/o Wireshark con winget en el equipo del técnico (pide permisos de administrador al instalar).
    .DESCRIPTION
        Nmap y Wireshark necesitan Npcap para capturar. El instalador de Nmap lo incluye; si no quedara instalado,
        descárgalo de https://npcap.com. Sin Wireshark, el tráfico se puede capturar con pktmon pero no analizar.
    .EXAMPLE
        Install-FerNetTools -Tool nmap, wireshark
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([ValidateSet('nmap', 'wireshark')][string[]]$Tool = @('nmap', 'wireshark'))
    $ids = @{ nmap = 'Insecure.Nmap'; wireshark = 'WiresharkFoundation.Wireshark' }
    $wg = Get-Command winget.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $wg) { throw 'winget no está disponible en este equipo. Instala "Instalador de aplicación" desde Microsoft Store, o descarga Nmap de https://nmap.org/download y Wireshark de https://www.wireshark.org.' }
    foreach ($t in $Tool) {
        $have = if ($t -eq 'nmap') { Get-FerNetToolPath nmap } else { Get-FerNetToolPath tshark }
        if ($have) { Write-FerLog "$($ids[$t]) ya está instalado ($have)." 'OK'; continue }
        if (-not $PSCmdlet.ShouldProcess($ids[$t], 'Instalar con winget')) { continue }
        Write-FerLog "Instalando $($ids[$t]) con winget (puede pedir permisos de administrador)..."
        & $wg.Source install --id $ids[$t] -e --source winget --accept-package-agreements --accept-source-agreements
        if ($LASTEXITCODE) { Write-FerLog "winget terminó con el código $LASTEXITCODE al instalar $($ids[$t])." 'WARN' }
    }
    $st = Get-FerNetTools
    if (-not $st.Npcap) { Write-FerLog 'Npcap no está instalado: Nmap y Wireshark lo necesitan para capturar. Descárgalo de https://npcap.com.' 'WARN' }
    $st
}
#endregion

#region ---- Nmap ----
function Get-FerNmapArgs {
    # Argumentos de nmap para un perfil. Sin administrador se usa --unprivileged y se omiten AdminArgs (SO, MAC, UDP).
    param([Parameter(Mandatory)]$ScanProfile, [string]$Ports, [bool]$Admin, [Parameter(Mandatory)][string]$XmlPath, [Parameter(Mandatory)][string]$TextPath, [Parameter(Mandatory)][string[]]$Targets)
    $a = New-Object System.Collections.Generic.List[string]
    if (-not $Admin) { $a.Add('--unprivileged') }
    $src = @($ScanProfile.Args) + $(if ($Admin) { @($ScanProfile.AdminArgs) } else { @() })
    for ($i = 0; $i -lt $src.Count; $i++) {
        $x = [string]$src[$i]
        if ($Ports -and $x -in '-p', '--top-ports') { $i++; continue }   # los puertos elegidos sustituyen a los del perfil
        if ($Ports -and $x -eq '-p-') { continue }
        $a.Add($x)
    }
    if ($Ports -and $ScanProfile.Id -ne 'descubrir') { $a.Add('-p'); $a.Add($Ports) }
    foreach ($x in @('--reason', '--stats-every', '30s', '-oX', $XmlPath, '-oN', $TextPath)) { $a.Add($x) }
    foreach ($t in $Targets) { $a.Add($t) }
    , $a.ToArray()
}

function Read-FerXmlFile {
    # La salida de Nmap trae <!DOCTYPE>: se ignora y nunca se resuelve nada externo.
    param([Parameter(Mandatory)][string]$Path)
    $set = New-Object System.Xml.XmlReaderSettings
    $set.DtdProcessing = [System.Xml.DtdProcessing]::Ignore
    $set.XmlResolver = $null
    $r = [System.Xml.XmlReader]::Create($Path, $set)
    try { $d = New-Object System.Xml.XmlDocument; $d.XmlResolver = $null; $d.Load($r); $d } finally { $r.Close() }
}

function Get-FerXA { param($Node, [string]$Name) if ($Node) { [string]$Node.GetAttribute($Name) } else { '' } }

$script:DeviceTypeNames = @{
    'printer' = 'Impresora'; 'router' = 'Router'; 'broadband router' = 'Router'; 'switch' = 'Switch'; 'WAP' = 'Punto de acceso Wi-Fi'
    'webcam' = 'Cámara'; 'storage-misc' = 'Almacenamiento (NAS)'; 'phone' = 'Teléfono'; 'VoIP phone' = 'Teléfono IP'; 'VoIP adapter' = 'Adaptador VoIP'
    'media device' = 'Multimedia (TV, streaming)'; 'firewall' = 'Firewall'; 'security-misc' = 'Dispositivo de seguridad'; 'specialized' = 'Especializado'
    'game console' = 'Consola'; 'power-device' = 'SAI / energía'; 'PBX' = 'Centralita'; 'load balancer' = 'Balanceador'; 'bridge' = 'Puente de red'
    'remote management' = 'Gestión remota (iLO, iDRAC...)'; 'terminal server' = 'Servidor de terminales'; 'print server' = 'Servidor de impresión'; 'hub' = 'Concentrador'
}

function Get-FerDeviceType {
    # Tipo de dispositivo: primero lo que dice Nmap (osclass / devicetype); si no, por sus puertos y el fabricante de la MAC.
    param([string]$OsClassType, [string]$OsFamily, [string]$ServiceDeviceType, [string]$Vendor, [string[]]$OpenPorts)
    $t = if ($OsClassType) { $OsClassType } elseif ($ServiceDeviceType) { $ServiceDeviceType } else { '' }
    if ($t -and $t -ne 'general purpose') { if ($script:DeviceTypeNames.ContainsKey($t)) { return $script:DeviceTypeNames[$t] } else { return $t } }
    $p = @($OpenPorts)
    $has = { param([string[]]$l) @($l | Where-Object { $_ -in $p }).Count -gt 0 }
    if (& $has '9100/tcp', '515/tcp', '631/tcp') { return 'Impresora' }
    if ((& $has '554/tcp', '37777/tcp', '34567/tcp') -or $Vendor -match 'Hikvision|Dahua|Axis|Uniview|Reolink|Hanwha|Vivotek') { return 'Cámara / grabador' }
    if (& $has '502/tcp', '102/tcp', '47808/udp', '20000/tcp', '44818/tcp') { return 'Industrial / automatización' }
    if ($Vendor -match 'Synology|QNAP|Western Digital|Buffalo|Asustor') { return 'Almacenamiento (NAS)' }
    if ($Vendor -match 'MikroTik|Ubiquiti|TP-?LINK|Cisco|Juniper|Fortinet|Netgear|D-Link|Huawei|ZTE|Sagemcom|Technicolor|Zyxel|Aruba|Ruckus' -or (& $has '8291/tcp')) { return 'Router / equipo de red' }
    if (& $has '1883/tcp', '8883/tcp', '5683/udp') { return 'IoT' }
    if ($OsFamily -eq 'Windows' -or (& $has '135/tcp', '445/tcp', '3389/tcp')) { return 'PC / servidor Windows' }
    if ($OsFamily -match 'Linux') { return 'Equipo Linux' }
    if ($OsFamily -match 'Mac OS|iOS') { return 'Apple' }
    if ($OsFamily) { return $OsFamily }
    'Desconocido'
}

function ConvertFrom-FerNmapXml {
    # nmap.xml -> tablas Dispositivos, Puertos y Scripts (solo dispositivos que responden y puertos abiertos).
    param([Parameter(Mandatory)][string]$Path)
    $x = Read-FerXmlFile $Path
    $run = $x.SelectSingleNode('/nmaprun')
    $hosts = New-Object System.Collections.ArrayList; $ports = New-Object System.Collections.ArrayList; $scripts = New-Object System.Collections.ArrayList
    foreach ($h in @($x.SelectNodes('/nmaprun/host'))) {
        if ((Get-FerXA $h.SelectSingleNode('status') 'state') -ne 'up') { continue }
        $ipN = @($h.SelectNodes('address') | Where-Object { $_.GetAttribute('addrtype') -in 'ipv4', 'ipv6' }) | Select-Object -First 1
        $ip = Get-FerXA $ipN 'addr'
        $mac = $h.SelectSingleNode("address[@addrtype='mac']")
        $name = Get-FerXA $h.SelectSingleNode('hostnames/hostname') 'name'
        $os = $h.SelectSingleNode('os/osmatch')
        $cls = if ($os) { $os.SelectSingleNode('osclass') } else { $null }
        $open = @(); $svcDevType = ''; $svcOs = ''
        foreach ($p in @($h.SelectNodes('ports/port'))) {
            $state = Get-FerXA $p.SelectSingleNode('state') 'state'
            if ($state -notin 'open', 'open|filtered') { continue }
            $svc = $p.SelectSingleNode('service')
            $pid_ = Get-FerXA $p 'portid'; $proto = Get-FerXA $p 'protocol'
            $sname = Get-FerXA $svc 'name'; if ((Get-FerXA $svc 'tunnel') -eq 'ssl' -and $sname -and $sname -notmatch 's$') { $sname = "$sname (TLS)" }
            if (-not $svcDevType) { $svcDevType = Get-FerXA $svc 'devicetype' }
            if (-not $svcOs) { $svcOs = Get-FerXA $svc 'ostype' }
            $open += "$pid_/$proto"
            [void]$ports.Add([pscustomobject]@{
                    IP = $ip; Puerto = [int]$pid_; Protocolo = $proto; Estado = $state; Servicio = $sname
                    Producto = Get-FerXA $svc 'product'; Version = Get-FerXA $svc 'version'; Extra = Get-FerXA $svc 'extrainfo'
                    Dispositivo = Get-FerXA $svc 'devicetype'; CPE = (@($p.SelectNodes('service/cpe') | ForEach-Object { $_.InnerText }) -join ' ')
                    Razon = Get-FerXA $p.SelectSingleNode('state') 'reason'
                })
            foreach ($s in @($p.SelectNodes('script'))) {
                [void]$scripts.Add([pscustomobject]@{ IP = $ip; Puerto = "$pid_/$proto"; Script = Get-FerXA $s 'id'; Resultado = ((Get-FerXA $s 'output').Trim()) })
            }
        }
        foreach ($s in @($h.SelectNodes('hostscript/script'))) {
            [void]$scripts.Add([pscustomobject]@{ IP = $ip; Puerto = ''; Script = Get-FerXA $s 'id'; Resultado = ((Get-FerXA $s 'output').Trim()) })
        }
        $osName = Get-FerXA $os 'name'
        $family = Get-FerXA $cls 'osfamily'; if (-not $family -and $svcOs) { $family = $svcOs }
        $vendor = Get-FerXA $mac 'vendor'
        $srtt = Get-FerXA $h.SelectSingleNode('times') 'srtt'
        [void]$hosts.Add([pscustomobject]@{
                IP = $ip; Nombre = $name; MAC = (Get-FerXA $mac 'addr'); Fabricante = $vendor
                Tipo = (Get-FerDeviceType -OsClassType (Get-FerXA $cls 'type') -OsFamily $family -ServiceDeviceType $svcDevType -Vendor $vendor -OpenPorts $open)
                SistemaOperativo = $(if ($osName) { $osName } elseif ($svcOs) { $svcOs } else { '' }); Precision = (Get-FerXA $os 'accuracy')
                PuertosAbiertos = $open.Count; Servicios = (@($open | Select-Object -First 20) -join ', ')
                Razon = Get-FerXA $h.SelectSingleNode('status') 'reason'
                Latencia_ms = $(if ($srtt -match '^\d+$') { [math]::Round([int]$srtt / 1000, 1) } else { '' })
            })
    }
    $fin = $x.SelectSingleNode('/nmaprun/runstats/finished')
    [pscustomobject]@{
        Hosts = @($hosts); Ports = @($ports); Scripts = @($scripts)
        Version = (Get-FerXA $run 'version'); Elapsed = (Get-FerXA $fin 'elapsed'); Exit = (Get-FerXA $fin 'exit'); Summary = (Get-FerXA $fin 'summary')
    }
}

function Get-FerNetFindings {
    # Hallazgos (texto) de un análisis de Nmap. La gravedad la pone catalog\rules.json (reglas RED-*).
    param([object[]]$Hosts, [object[]]$Ports, [object[]]$Scripts)
    $cat = Get-FerCatalog netscan
    $known = @{}; foreach ($k in @($cat.ports)) { $known["$($k.Port)/$($k.Proto)"] = $k }
    $out = New-Object System.Collections.ArrayList
    foreach ($p in @($Ports)) {
        $k = $known["$($p.Puerto)/$($p.Protocolo)"]
        if (-not $k -or $p.Estado -ne 'open') { continue }
        $what = $k.Service; if ($p.Producto) { $what = "$what - $($p.Producto)$(if ($p.Version) { " $($p.Version)" })" }
        [void]$out.Add("Red: $($p.IP) puerto $($p.Puerto)/$($p.Protocolo) ($what): $($k.Text)")
    }
    $snmpDone = @{}
    foreach ($s in @($Scripts)) {
        $where = if ($s.Puerto) { "$($s.IP) puerto $($s.Puerto)" } else { [string]$s.IP }
        $o = [string]$s.Resultado
        if ($o -match 'State: (LIKELY )?VULNERABLE') {
            $title = (@($o -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -notmatch '^(VULNERABLE|State:)' }) | Select-Object -First 1)
            [void]$out.Add("Red: $where`: $($s.Script) VULNERABLE - $title")
        }
        switch -Regex ($s.Script) {
            '^ftp-anon$' { if ($o -match 'Anonymous FTP login allowed') { [void]$out.Add("Red: $where`: FTP anónimo permitido (cualquiera entra sin contraseña)") } }
            '^smb-security-mode$' { if ($o -match 'message_signing: disabled') { [void]$out.Add("Red: $where`: firma SMB no obligatoria (permite ataques de retransmisión NTLM)") } }
            '^smb2-security-mode$' { if ($o -match 'not required') { [void]$out.Add("Red: $where`: firma SMB no obligatoria (permite ataques de retransmisión NTLM)") } }
            '^smb-protocols$' { if ($o -match 'NT LM 0\.12|SMBv1') { [void]$out.Add("Red: $where`: SMBv1 activo (protocolo obsoleto, el que usó WannaCry)") } }
            '^ssl-enum-ciphers$' {
                $weak = @(); foreach ($v in 'SSLv2', 'SSLv3', 'TLSv1.0', 'TLSv1.1') { if ($o -match [regex]::Escape($v) + ':') { $weak += $v } }
                if ($o -match 'least strength: ([C-F])') { $weak += "cifrados de nivel $($Matches[1])" }
                if ($weak) { [void]$out.Add("Red: $where`: TLS débil ($($weak -join ', '))") }
            }
            '^ssl-cert$' {
                if ($o -match 'Not valid after:\s*(\d{4}-\d{2}-\d{2})') {
                    $d = [datetime]::ParseExact($Matches[1], 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
                    if ($d -lt (Get-Date)) { [void]$out.Add("Red: $where`: certificado caducado el $($Matches[1])") }
                }
                $subj = if ($o -match '(?m)^Subject:\s*(.+)$') { $Matches[1].Trim() } else { '' }
                $iss = if ($o -match '(?m)^Issuer:\s*(.+)$') { $Matches[1].Trim() } else { '' }
                if ($subj -and $subj -eq $iss) { [void]$out.Add("Red: $where`: certificado autofirmado ($subj)") }
            }
            '^snmp-(info|sysdescr|interfaces|netstat|processes|win32-\w+)$' {
                if ($o -and -not $snmpDone.ContainsKey($s.IP)) { $snmpDone[$s.IP] = $true; [void]$out.Add("Red: $($s.IP): la comunidad SNMP 'public' responde (cualquiera puede leer la configuración del dispositivo)") }
            }
            '^vnc-info$' { if ($o -match '(?s)Security types:.*\bNone\b') { [void]$out.Add("Red: $where`: VNC sin contraseña") } }
        }
    }
    foreach ($h in @($Hosts)) {
        if ($h.SistemaOperativo -match 'Windows (XP|Vista|7|8(\.1)?\b|2000)|Windows Server 200[038]|Windows Server 2012') {
            [void]$out.Add("Red: $($h.IP): sistema operativo sin soporte de seguridad ($($h.SistemaOperativo))")
        }
        if ([int]$h.PuertosAbiertos -gt 25) { [void]$out.Add("Red: $($h.IP) tiene $($h.PuertosAbiertos) puertos abiertos (revisa si todos son necesarios)") }
    }
    @($out | Select-Object -Unique)
}

function Invoke-FerNetScan {
    <#
    .SYNOPSIS
        Analiza con Nmap cualquier dispositivo con IP (PC, servidor, impresora, router, cámara, NAS, IoT) o una red entera:
    dispositivos, puertos, servicios y versiones, sistema operativo, tipo de dispositivo, certificados y configuraciones inseguras.
    .DESCRIPTION
        Perfiles (catalog\netscan.json): descubrir, rapido, completo, vulnerabilidades. Solo se usan scripts de Nmap que no
        alteran el dispositivo. Como administrador además detecta sistema operativo, MAC/fabricante y UDP.
        El informe queda en <Informes>\[<Cliente>\]RED_<destino>\<fecha>_red\ y se compara con el análisis anterior del mismo
        destino (dispositivos y puertos nuevos o cerrados).
    .EXAMPLE
        Invoke-FerNetScan 192.168.1.0/24 -ScanProfile descubrir -Client "Gestoría López"
    .EXAMPLE
        Invoke-FerNetScan 192.168.1.50 -ScanProfile completo
    .EXAMPLE
        Invoke-FerNetScan 192.168.1.1, 192.168.1.20-30 -ScanProfile vulnerabilidades -Ports 80,443,8080
    .EXAMPLE
        Invoke-FerNetScan 10.0.0.0/24 -ScanProfile vulnerabilidades -OfflineIntel   # KEV/EPSS solo desde la copia guardada
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9\.\-:/_]*$')][string[]]$Target,
        [ValidateSet('descubrir', 'rapido', 'completo', 'vulnerabilidades')][string]$ScanProfile = 'rapido',
        [ValidatePattern('^[TUtu0-9:,\-]+$')][string[]]$Ports,
        [string]$Client, [string]$ReportsRoot, [switch]$ForAI, [switch]$NoCompare,
        [switch]$NoVulnIntel, [switch]$OfflineIntel
    )
    $started = Get-Date
    $portSpec = (@($Ports) | Where-Object { $_ }) -join ','   # -Ports 80,443 llega como lista
    $nmap = Get-FerNetToolPath nmap
    if (-not $nmap) { throw 'Nmap no está instalado. Instálalo con Install-FerNetTools -Tool nmap (menú 6 > 6) o desde https://nmap.org/download.' }
    $prof = @((Get-FerCatalog netscan).profiles | Where-Object Id -eq $ScanProfile)[0]
    if (-not $ReportsRoot) { $ReportsRoot = Get-FerReportsRoot }
    $script:LogFile = Join-Path $ReportsRoot 'fertoolkit.log'
    $label = 'RED_' + ((($Target -join '_') -replace '[/:]', '-'))
    if ($label.Length -gt 60) { $label = $label.Substring(0, 60) }
    $hostDir = Get-FerHostDir -HostName $label -Client $Client -ReportsRoot $ReportsRoot
    $outDir = New-FerRunDir -HostDir $hostDir -Kind red -When $started
    $admin = Test-FerIsAdmin
    $xml = Join-Path $outDir 'nmap.xml'; $txt = Join-Path $outDir 'nmap.txt'
    $nmapArgs = Get-FerNmapArgs -ScanProfile $prof -Ports $portSpec -Admin $admin -XmlPath $xml -TextPath $txt -Targets $Target
    Write-FerLog "INICIO análisis de red de $($Target -join ', ') con Nmap (perfil: $($prof.Title))$(if (-not $admin) { '. Sin administrador: no se detectan sistema operativo, MAC ni UDP' })."
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $col = [pscustomobject]@{ Id = 'nmap'; Title = "Nmap: dispositivos, puertos y servicios ($($prof.Title))"; Ok = $false; Seconds = 0; Data = $null; Flags = @(); Error = $null }
    try {
        $code = & $script:ProcessRunner $nmap $nmapArgs
        if (-not (Test-Path -LiteralPath $xml)) { throw "Nmap terminó con el código $code sin generar resultados (revisa el destino y los permisos)." }
        $r = ConvertFrom-FerNmapXml $xml
        $open = @($r.Ports | Where-Object Estado -eq 'open').Count
        $col.Data = [pscustomobject]@{
            Resumen      = [pscustomobject]@{
                Destino = ($Target -join ', '); Perfil = $prof.Title; Dispositivos = @($r.Hosts).Count; PuertosAbiertos = $open
                Segundos = $r.Elapsed; Administrador = $(if ($admin) { 'Sí' } else { 'No (sin SO, MAC ni UDP)' }); Nmap = $r.Version
                Comando = 'nmap ' + (($nmapArgs | ForEach-Object { if ($_ -match '\s') { "`"$_`"" } else { $_ } }) -join ' ')
            }
            Dispositivos = $r.Hosts; Puertos = $r.Ports; Scripts = $r.Scripts
        }
        $col.Flags = @(Get-FerNetFindings -Hosts $r.Hosts -Ports $r.Ports -Scripts $r.Scripts)
        $col.Ok = $true
        Write-FerLog ("Nmap: {0} dispositivos, {1} puertos abiertos, {2} hallazgos ({3}s)." -f @($r.Hosts).Count, $open, @($col.Flags).Count, $r.Elapsed) 'OK'
    }
    catch { $col.Error = $_.Exception.Message; Write-FerLog "Nmap: ERROR $($_.Exception.Message)" 'ERROR' }
    $col.Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1)
    $cols = @($col)
    # Las CVE que encuentre Nmap se priorizan con KEV de CISA y EPSS (solo se envían los identificadores de CVE).
    if ($col.Ok -and -not $NoVulnIntel) { $vi = New-FerVulnIntelCollector -Collectors $cols -Offline:$OfflineIntel; if ($vi) { $cols += $vi } }
    $sum = Write-FerNetReport -Kind red -HostDir $hostDir -OutDir $outDir -Label ($Target -join ', ') -Title 'Informe de análisis de red (Nmap)' -Collectors $cols `
        -Client $Client -Detail "perfil $ScanProfile" -Started $started -ForAI:$ForAI -NoCompare:$NoCompare
    $sum | Add-Member -NotePropertyName Dispositivos -NotePropertyValue $(if ($col.Ok) { $col.Data.Resumen.Dispositivos } else { 0 })
    $sum | Add-Member -NotePropertyName PuertosAbiertos -NotePropertyValue $(if ($col.Ok) { $col.Data.Resumen.PuertosAbiertos } else { 0 })
    $sum | Add-Member -NotePropertyName Error -NotePropertyValue $col.Error -PassThru
}
#endregion

#region ---- tráfico ----
$script:PktmonBlock = {
    # Corre en el equipo que captura (local o remoto). pktmon viene con Windows 10 2004+ / Server 2022 y necesita administrador.
    param([string]$Dir, [int]$Seconds, [int]$MaxMB)
    $ErrorActionPreference = 'Stop'
    $adm = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $adm) { throw 'pktmon necesita permisos de administrador en el equipo que captura.' }
    $pm = Join-Path $env:SystemRoot 'System32\pktmon.exe'
    if (-not (Test-Path -LiteralPath $pm)) { throw 'Este Windows no tiene pktmon (Windows 10 2004 / Server 2022 o posterior).' }
    $ErrorActionPreference = 'Continue'
    if ((& $pm help 2>&1 | Out-String) -notmatch 'etl2pcap') { throw 'El pktmon de este Windows no puede convertir a pcapng (requiere Windows 10 2004 o posterior).' }
    $etl = Join-Path $Dir 'captura.etl'; $pcap = Join-Path $Dir 'captura.pcapng'
    $o = & $pm start --capture --comp nics --pkt-size 0 --file-name $etl --file-size $MaxMB 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "pktmon no pudo empezar a capturar (¿hay otra captura de pktmon en marcha?): $($o.Trim())" }
    try { Start-Sleep -Seconds $Seconds }
    finally { $null = & $pm stop 2>&1 }
    $o = & $pm etl2pcap $etl --out $pcap 2>&1 | Out-String
    Remove-Item -LiteralPath $etl -Force -ErrorAction SilentlyContinue
    if (-not (Test-Path -LiteralPath $pcap)) { throw "pktmon no pudo convertir la captura: $($o.Trim())" }
    [pscustomobject]@{ Pcap = $pcap; Bytes = (Get-Item -LiteralPath $pcap).Length }
}

function Get-FerCaptureInterface {
    # Interfaz de dumpcap por la que sale la ruta por defecto (se identifica por el GUID del adaptador, sin depender del idioma).
    param([Parameter(Mandatory)][string]$Dumpcap)
    $list = @(& $Dumpcap -D 2>$null)
    try {
        $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1
        $guid = (Get-NetAdapter -InterfaceIndex $route.InterfaceIndex -ErrorAction Stop).InterfaceGuid
        $line = $list | Where-Object { $_ -like "*$guid*" } | Select-Object -First 1
        if ($line -match '^(\d+)\.') { return $Matches[1] }
    }
    catch { }
    if ($list.Count -and $list[0] -match '^(\d+)\.') { return $Matches[1] }
    '1'
}

function Get-FerIpScope {
    param([string]$Ip)
    if ($Ip -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|127\.)|^(fe80|fc|fd)') { 'Privada' }
    elseif ($Ip -match '^(22[4-9]|23\d)\.|^ff|^255\.255\.255\.255$') { 'Multidifusión / difusión' }
    else { 'Pública' }
}

function ConvertFrom-FerTsharkFields {
    # Una sola pasada de tshark (campos separados por tabulador) -> tablas y hallazgos.
    # Nunca guarda el contenido de las credenciales: solo que existen y entre qué equipos.
    param([string[]]$Lines, [int]$Retransmissions = 0, [string]$File)
    $cat = Get-FerCatalog netscan
    $clear = @{}; foreach ($t in @($cat.traffic)) { $clear[[string]$t.Protocol] = $t }
    $proto = @{}; $conv = @{}; $ends = @{}; $dns = @{}; $sni = @{}; $http = @{}; $dport = @{}; $expo = @{}; $cred = @{}
    $total = 0; $bytes = [int64]0; $tcp = 0; $tmax = 0.0
    $inc = { param($h, $k, $n) if ($h.ContainsKey($k)) { $h[$k][0]++; $h[$k][1] += $n } else { $h[$k] = @(1, [int64]$n) } }
    foreach ($l in $Lines) {
        $f = $l -split "`t"
        if ($f.Count -lt 17 -or -not $f[0]) { continue }
        $total++
        $len = 0; [void][int]::TryParse($f[1], [ref]$len); $bytes += $len
        $tr = 0.0; if ([double]::TryParse($f[2], [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$tr) -and $tr -gt $tmax) { $tmax = $tr }
        $ps = @($f[0] -split ':' | Select-Object -Unique)
        foreach ($p in $ps) { & $inc $proto $p $len }
        if ($ps -contains 'tcp') { $tcp++ }
        $src = if ($f[3]) { $f[3] } else { $f[5] }; $dst = if ($f[4]) { $f[4] } else { $f[6] }
        $pair = $null
        if ($src -and $dst) {
            $pair = if ([string]::CompareOrdinal($src, $dst) -le 0) { "$src|$dst" } else { "$dst|$src" }
            & $inc $conv $pair $len; & $inc $ends $src $len; & $inc $ends $dst $len
        }
        if ($f[7]) { & $inc $dport "$($f[7])/tcp" $len } elseif ($f[8]) { & $inc $dport "$($f[8])/udp" $len }
        if ($f[9] -and $f[10] -in '0', 'False', 'false') { & $inc $dns $f[9] 0 }
        if ($f[11]) { & $inc $sni $f[11] 0 }
        if ($f[12]) { & $inc $http $f[12] 0 }
        $kind = if ($f[13]) { 'HTTP (cabecera Authorization)' } elseif ($f[14] -match '^(USER|PASS)$') { 'FTP' } elseif ($f[15] -match '^(USER|PASS|APOP)$') { 'POP3' } elseif ($f[16] -match '^AUTH$') { 'SMTP AUTH' } else { $null }
        if ($kind -and $pair) { & $inc $cred "$kind|$pair" 0 }
        foreach ($p in $ps) { if ($clear.ContainsKey($p) -and $pair) { & $inc $expo "$p|$pair" $len } }
    }
    $top = { param($h, [int]$n, [scriptblock]$mk) @($h.GetEnumerator() | Sort-Object { $_.Value[0] } -Descending | Select-Object -First $n | ForEach-Object { & $mk $_.Key $_.Value }) }
    $retrPct = if ($tcp) { [math]::Round(100 * $Retransmissions / $tcp, 2) } else { 0 }
    $data = [pscustomobject]@{
        Resumen          = [pscustomobject]@{ Archivo = $File; Paquetes = $total; MB = [math]::Round($bytes / 1MB, 2); Duracion_s = [math]::Round($tmax, 1); PaquetesTCP = $tcp; Retransmisiones_pct = $retrPct; Equipos = $ends.Count; Conversaciones = $conv.Count }
        Protocolos       = & $top $proto 80 { param($k, $v) [pscustomobject]@{ Protocolo = $k; Paquetes = $v[0]; KB = [math]::Round($v[1] / 1KB, 1); Porcentaje = $(if ($total) { [math]::Round(100 * $v[0] / $total, 1) } else { 0 }) } }
        Conversaciones   = & $top $conv 300 { param($k, $v) $a = $k -split '\|'; [pscustomobject]@{ A = $a[0]; B = $a[1]; Paquetes = $v[0]; KB = [math]::Round($v[1] / 1KB, 1) } }
        Equipos          = & $top $ends 300 { param($k, $v) [pscustomobject]@{ IP = $k; Ambito = (Get-FerIpScope $k); Paquetes = $v[0]; KB = [math]::Round($v[1] / 1KB, 1) } }
        PuertosDestino   = & $top $dport 100 { param($k, $v) [pscustomobject]@{ Puerto = $k; Paquetes = $v[0]; KB = [math]::Round($v[1] / 1KB, 1) } }
        DNS              = & $top $dns 300 { param($k, $v) [pscustomobject]@{ Nombre = $k; Consultas = $v[0] } }
        TLS_Servidores   = & $top $sni 300 { param($k, $v) [pscustomobject]@{ Servidor = $k; Conexiones = $v[0] } }
        HTTP_SinCifrar   = & $top $http 300 { param($k, $v) [pscustomobject]@{ Host = $k; Peticiones = $v[0] } }
        TextoPlano       = & $top $expo 300 { param($k, $v) $a = $k -split '\|'; [pscustomobject]@{ Protocolo = $a[0]; A = $a[1]; B = $a[2]; Paquetes = $v[0] } }
        Credenciales     = & $top $cred 100 { param($k, $v) $a = $k -split '\|'; [pscustomobject]@{ Tipo = $a[0]; A = $a[1]; B = $a[2]; Paquetes = $v[0]; Nota = 'El contenido NO se guarda en el informe' } }
    }
    $flags = New-Object System.Collections.ArrayList
    foreach ($c in @($data.Credenciales | Select-Object -First 15)) { [void]$flags.Add("Tráfico: credenciales visibles en texto plano ($($c.Tipo)) entre $($c.A) y $($c.B)") }
    foreach ($g in @($data.TextoPlano | Group-Object Protocolo)) {
        $t = $clear[$g.Name]; $n = 0; foreach ($r in $g.Group) { $n += $r.Paquetes }
        $pairs = @($g.Group | Sort-Object Paquetes -Descending | Select-Object -First 3 | ForEach-Object { "$($_.A) <-> $($_.B)" }) -join '; '
        [void]$flags.Add("Tráfico: $($t.Title) $($t.Text) - $n paquetes ($pairs)")
    }
    if ($tcp -ge 200 -and $retrPct -ge 3) { [void]$flags.Add("Tráfico: $retrPct% de retransmisiones TCP (posible problema de red: Wi-Fi, cable, congestión o pérdida de paquetes)") }
    [pscustomobject]@{ Data = $data; Flags = @($flags) }
}

function Get-FerTrafficCollector {
    # Analiza un .pcap/.pcapng con tshark y devuelve un resultado con forma de recolector.
    param([Parameter(Mandatory)][string]$Path, [string]$Title = 'Tráfico de red (Wireshark)')
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $col = [pscustomobject]@{ Id = 'trafico'; Title = $Title; Ok = $false; Seconds = 0; Data = $null; Flags = @(); Error = $null }
    try {
        $ts = Get-FerNetToolPath tshark
        if (-not $ts) { throw 'Wireshark (tshark) no está instalado: la captura se guardó, pero no se puede analizar. Instálalo con Install-FerNetTools -Tool wireshark (menú 6 > 6).' }
        $fields = 'frame.protocols', 'frame.len', 'frame.time_relative', 'ip.src', 'ip.dst', 'ipv6.src', 'ipv6.dst', 'tcp.dstport', 'udp.dstport',
        'dns.qry.name', 'dns.flags.response', 'tls.handshake.extensions_server_name', 'http.host', 'http.authorization',
        'ftp.request.command', 'pop.request.command', 'smtp.req.command'
        $a = @('-n', '-r', $Path, '-T', 'fields', '-E', 'separator=/t', '-E', 'occurrence=f') + @($fields | ForEach-Object { '-e', $_ })
        Write-FerLog "Analizando la captura con tshark: $(Split-Path $Path -Leaf)"
        $lines = @(& $script:TsharkRunner $ts $a)
        if (-not $lines.Count) { throw "tshark no devolvió paquetes de $Path (¿archivo vacío o dañado?)." }
        $retr = @(& $script:TsharkRunner $ts @('-n', '-r', $Path, '-Y', 'tcp.analysis.retransmission', '-T', 'fields', '-e', 'frame.number')).Count
        $r = ConvertFrom-FerTsharkFields -Lines $lines -Retransmissions $retr -File (Split-Path $Path -Leaf)
        $col.Data = $r.Data; $col.Flags = $r.Flags; $col.Ok = $true
        Write-FerLog ("Tráfico: {0} paquetes, {1} equipos, {2} hallazgos." -f $r.Data.Resumen.Paquetes, $r.Data.Resumen.Equipos, @($r.Flags).Count) 'OK'
    }
    catch { $col.Error = $_.Exception.Message; Write-FerLog "Tráfico: $($_.Exception.Message)" 'WARN' }
    $col.Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1)
    $col
}

function Invoke-FerTrafficCapture {
    <#
    .SYNOPSIS
        Captura el tráfico de red de este equipo o de un equipo remoto durante unos segundos y lo analiza con Wireshark (tshark):
    protocolos, conversaciones, equipos, DNS, servidores TLS, HTTP sin cifrar, protocolos inseguros, credenciales en claro y
    retransmisiones.
    .DESCRIPTION
        Este equipo: dumpcap de Wireshark (con -HostFilter se captura solo una IP) o, sin Wireshark, pktmon como administrador.
        Equipo remoto (WinRM/SSH): pktmon en el destino (necesita administrador allí), se trae el .pcapng y se borra del destino.
        La captura (captura.pcapng) queda en la carpeta del informe para abrirla en Wireshark. Contiene datos del cliente:
        trátala como confidencial.
    .EXAMPLE
        Invoke-FerTrafficCapture -Seconds 120
    .EXAMPLE
        Invoke-FerTrafficCapture -Seconds 60 -HostFilter 192.168.1.40      # solo el tráfico de una impresora, cámara...
    .EXAMPLE
        Invoke-FerTrafficCapture PC-CLIENTE -Seconds 300 -UseCurrentUser -Client "Gestoría López"
    #>
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)][string]$ComputerName = 'localhost',
        [ValidateRange(5, 3600)][int]$Seconds = 60,
        [ValidatePattern('^[0-9A-Fa-f\.:]+$')][string]$HostFilter,
        [string]$Interface,
        [ValidateRange(10, 4096)][int]$MaxMB = 512,
        [pscredential]$Credential, [ValidateSet('WinRM', 'SSH')][string]$Transport = 'WinRM', [switch]$UseSSL,
        [ValidateSet('Default', 'Basic', 'Negotiate', 'NegotiateWithImplicitCredential', 'Credssp', 'Digest', 'Kerberos')][string]$Authentication,
        [switch]$UseCurrentUser, [switch]$SkipCertCheck, [string]$UserName, [string]$KeyFilePath, [ValidateRange(1, 65535)][int]$Port,
        [string]$Client, [string]$ReportsRoot, [switch]$ForAI, [switch]$NoCompare, [int]$TimeoutSec = 7200
    )
    $started = Get-Date
    if (-not $ReportsRoot) { $ReportsRoot = Get-FerReportsRoot }
    $script:LogFile = Join-Path $ReportsRoot 'fertoolkit.log'
    $local = Test-FerIsLocal $ComputerName
    $ctx = $null; $outDir = $null; $hostDir = $null; $pcap = $null; $how = ''; $fatal = $null
    try {
        if ($local) {
            $hostDir = Get-FerHostDir -HostName $env:COMPUTERNAME -Client $Client -ReportsRoot $ReportsRoot
            $outDir = New-FerRunDir -HostDir $hostDir -Kind trafico -When $started
            $pcap = Join-Path $outDir 'captura.pcapng'
            $dc = Get-FerNetToolPath dumpcap
            if ($dc) {
                $if = if ($Interface) { $Interface } else { Get-FerCaptureInterface -Dumpcap $dc }
                $a = @('-i', $if, '-a', "duration:$Seconds", '-a', "filesize:$($MaxMB * 1024)", '-w', $pcap, '-q')
                if ($HostFilter) { $a += @('-f', "host $HostFilter") }
                $how = "dumpcap (Wireshark), interfaz $if$(if ($HostFilter) { ", solo $HostFilter" })"
                Write-FerLog "INICIO captura de tráfico de este equipo durante $Seconds s con $how."
                $code = & $script:ProcessRunner $dc $a
                if (-not (Test-Path -LiteralPath $pcap)) { throw "dumpcap terminó con el código $code sin crear la captura. Si Npcap se instaló 'solo para administradores', abre PowerShell como administrador." }
            }
            else {
                if ($HostFilter) { Write-FerLog 'pktmon no filtra por IP aquí: se captura todo y el análisis muestra cada equipo por separado.' 'WARN' }
                $how = 'pktmon (Windows)'
                Write-FerLog "INICIO captura de tráfico de este equipo durante $Seconds s con pktmon (no hay Wireshark)."
                $null = Invoke-FerRemote -Session $null -ScriptBlock $script:PktmonBlock -ArgumentList @($outDir, $Seconds, $MaxMB)
            }
        }
        else {
            $ctx = Open-FerContext -Connection (Get-FerConnectionArgs -ComputerName $ComputerName -Bound $PSBoundParameters -TimeoutSec $TimeoutSec)
            $hostDir = Get-FerHostDir -HostName $ctx.HostName -Client $Client -ReportsRoot $ReportsRoot
            $outDir = New-FerRunDir -HostDir $hostDir -Kind trafico -When $started
            $how = "pktmon en $($ctx.HostName)"
            Write-FerLog "INICIO captura de tráfico en $($ctx.HostName) durante $Seconds s con pktmon."
            $stage = Get-FerContextStage $ctx
            $rem = Invoke-FerRemote -Session $ctx.Session -ScriptBlock $script:PktmonBlock -ArgumentList @($stage, $Seconds, $MaxMB)
            $pcap = Join-Path $outDir 'captura.pcapng'
            Copy-FerFromTarget -Session $ctx.Session -Source $rem.Pcap -Destination $pcap
        }
    }
    catch { $fatal = $_; Write-FerLog "Captura: ERROR $($_.Exception.Message)" 'ERROR' }
    finally { Close-FerContext $ctx }
    if (-not $outDir) { throw $fatal }
    $col = if ($fatal -or -not (Test-Path -LiteralPath $pcap)) {
        [pscustomobject]@{ Id = 'trafico'; Title = 'Tráfico de red'; Ok = $false; Seconds = 0; Data = $null; Flags = @(); Error = $(if ($fatal) { $fatal.Exception.Message } else { 'No se obtuvo la captura.' }) }
    }
    else { Get-FerTrafficCollector -Path $pcap -Title "Tráfico de red ($Seconds s, $how)" }
    $label = if ($local) { $env:COMPUTERNAME } else { $ctx.HostName }
    $sum = Write-FerNetReport -Kind trafico -HostDir $hostDir -OutDir $outDir -Label $label -Title 'Informe de tráfico de red (Wireshark)' -Collectors @($col) `
        -Client $Client -Detail "$Seconds s, $how" -Started $started -ForAI:$ForAI -NoCompare:$NoCompare -Cleanup $(if ($ctx) { $ctx.Cleanup } else { '' })
    $sum | Add-Member -NotePropertyName Captura -NotePropertyValue $(if ($pcap -and (Test-Path -LiteralPath $pcap)) { $pcap } else { $null })
    $sum | Add-Member -NotePropertyName Error -NotePropertyValue $col.Error -PassThru
}

function Invoke-FerTrafficAnalysis {
    <#
    .SYNOPSIS
        Analiza un archivo de captura (.pcap/.pcapng de Wireshark, pktmon, tcpdump, un router o un firewall) con tshark y
    genera el mismo informe que una captura en vivo.
    .EXAMPLE
        Invoke-FerTrafficAnalysis C:\Capturas\oficina.pcapng -Client "Gestoría López"
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory, Position = 0)][string]$Path, [string]$Label, [string]$Client, [string]$ReportsRoot, [switch]$ForAI, [switch]$NoCompare)
    $started = Get-Date
    $src = (Resolve-Path -LiteralPath $Path -ErrorAction Stop).Path
    if (-not $ReportsRoot) { $ReportsRoot = Get-FerReportsRoot }
    $script:LogFile = Join-Path $ReportsRoot 'fertoolkit.log'
    if (-not $Label) { $Label = 'CAPTURA_' + [IO.Path]::GetFileNameWithoutExtension($src) }
    $hostDir = Get-FerHostDir -HostName $Label -Client $Client -ReportsRoot $ReportsRoot
    $outDir = New-FerRunDir -HostDir $hostDir -Kind trafico -When $started
    $col = Get-FerTrafficCollector -Path $src -Title "Tráfico de red ($(Split-Path $src -Leaf))"
    $sum = Write-FerNetReport -Kind trafico -HostDir $hostDir -OutDir $outDir -Label $Label -Title 'Informe de tráfico de red (Wireshark)' -Collectors @($col) `
        -Client $Client -Detail (Split-Path $src -Leaf) -Started $started -ForAI:$ForAI -NoCompare:$NoCompare
    $sum | Add-Member -NotePropertyName Captura -NotePropertyValue $src
    $sum | Add-Member -NotePropertyName Error -NotePropertyValue $col.Error -PassThru
}
#endregion

#region ---- informe común ----
function Write-FerNetReport {
    # Riesgo, informes, comparación con el anterior del mismo tipo e historial: igual que una auditoría.
    param([string]$Kind, [string]$HostDir, [string]$OutDir, [string]$Label, [string]$Title, [object[]]$Collectors, [string]$Client,
        [string]$Detail, [datetime]$Started, [switch]$ForAI, [switch]$NoCompare, [string]$Cleanup = '', [string]$ExtraHtml)
    $findings = @(Get-FerFindings -Collectors $Collectors)
    $risk = Get-FerRiskScore -Findings $findings
    $report = [pscustomobject]@{
        Riesgo = $risk; Hallazgos = $findings; ReportTitle = $Title
        Target = $Label; HostName = $Label; Domain = ''; Client = $Client; Mode = $Title
        Started = $Started.ToString('s'); Finished = (Get-Date).ToString('s'); Modules = @($Collectors | ForEach-Object Id)
        Operator = "$env:USERDOMAIN\$env:USERNAME@$env:COMPUTERNAME"; Cleanup = $Cleanup; Collectors = $Collectors; Vt = @()
    }
    Write-FerReports -R $report -OutDir $OutDir -ForAI:$ForAI
    if ($ExtraHtml) {
        # Contenido propio del informe (p. ej. la topología) justo antes del recuadro de cambios.
        $html = Join-Path $OutDir 'informe.html'
        $t = [IO.File]::ReadAllText($html)
        [IO.File]::WriteAllText($html, $t.Replace('<!--FER-CAMBIOS-->', "$ExtraHtml<!--FER-CAMBIOS-->"), (New-Object System.Text.UTF8Encoding $true))
        Write-FerChecksums -OutDir $OutDir
    }
    $total = 0; foreach ($c in $Collectors) { $total += @($c.Flags).Count }
    $cmp = $null
    if (-not $NoCompare) {
        $prev = Get-FerPreviousAudit -HostDir $HostDir -Exclude $OutDir -Kind $Kind
        if ($prev) {
            try { $cmp = Compare-FerAudit -Reference $prev -Difference $OutDir -OutFile (Join-Path $OutDir 'cambios.html'); Add-FerCompareLink -OutDir $OutDir -Compare $cmp }
            catch { Write-FerLog "No se pudo comparar con el análisis anterior: $($_.Exception.Message)" 'WARN' }
        }
    }
    $status = if (@($Collectors | Where-Object { -not $_.Ok }).Count) { 'Con errores' } else { 'OK' }
    Add-FerHistory -HostDir $HostDir -Kind $Kind -Status $status -Findings $total -Detail $Detail -RunDir $OutDir -Risk $risk.Global
    Write-FerLog "FIN $($Title.Substring(0, 1).ToLower() + $Title.Substring(1)) de $Label`: $total hallazgos. Riesgo $($risk.Global)/100 ($($risk.Nivel)). Informe: $OutDir\informe.html" 'OK'
    [pscustomobject]@{
        Destino = $Label; Estado = $status; Hallazgos = $total; Riesgo = $risk.Global; NivelRiesgo = $risk.Nivel
        Nuevos = $(if ($cmp) { $cmp.NuevosHallazgos } else { $null }); Resueltos = $(if ($cmp) { $cmp.HallazgosResueltos } else { $null })
        Informe = (Join-Path $OutDir 'informe.html'); Cambios = $(if ($cmp) { Join-Path $OutDir 'cambios.html' } else { $null }); Carpeta = $OutDir
    }
}

function Get-FerLocalSubnet {
    # Red de este equipo (la de la ruta por defecto) para proponerla al descubrir dispositivos. Redes grandes se limitan a la /24 propia.
    try {
        $r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1
        $a = Get-NetIPAddress -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.IPAddress -notlike '169.254.*' } | Select-Object -First 1
        ConvertTo-FerCidr -Ip $a.IPAddress -Prefix ([math]::Max(24, [int]$a.PrefixLength))
    }
    catch { '' }
}

function ConvertTo-FerCidr {
    param([Parameter(Mandatory)][string]$Ip, [ValidateRange(0, 32)][int]$Prefix)
    $b = ([System.Net.IPAddress]::Parse($Ip)).GetAddressBytes(); [Array]::Reverse($b)
    $n = [uint64][BitConverter]::ToUInt32($b, 0)
    $mask = if ($Prefix -eq 0) { [uint64]0 } else { ([uint64]4294967295 -shl (32 - $Prefix)) -band [uint64]4294967295 }
    $nb = [BitConverter]::GetBytes([uint32]($n -band $mask)); [Array]::Reverse($nb)
    "$((New-Object System.Net.IPAddress (, $nb)).ToString())/$Prefix"
}
#endregion
