# Pruebas del análisis de red (Nmap) y de tráfico (Wireshark/tshark). Las unitarias usan una red de ejemplo
# (tests\fixtures\nmap-red.xml) y salidas de tshark simuladas; las de integración usan Nmap y Wireshark reales si están
# instalados (si no, se omiten).
BeforeDiscovery {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    Import-Module $script:ModulePsd1 -Force
    $script:Tools = Get-FerNetTools
}
BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    Import-Module $script:ModulePsd1 -Force
    $script:Env = New-FerTestEnv 'fer-red'
    $script:Root = $env:FER_REPORTS
    $script:Fixture = Join-Path $PSScriptRoot 'fixtures\nmap-red.xml'
    # KEV y EPSS simulados: las pruebas no salen a internet (la CVE de la cámara de ejemplo está en KEV).
    & (Get-Module FerToolkit) {
        $script:VulnIntelFetcher = { param($Url)
            if ($Url -match 'cisa') { [pscustomobject]@{ vulnerabilities = @([pscustomobject]@{ cveID = 'CVE-2017-7921'; vendorProject = 'Hikvision'; product = 'Cámaras'; dateAdded = '2021-11-03'; knownRansomwareCampaignUse = 'Unknown'; requiredAction = 'Actualizar' }) } }
            else { [pscustomobject]@{ data = @([pscustomobject]@{ cve = 'CVE-2017-7921'; epss = '0.94'; percentile = '0.99' }) } }
        }
    }
    # Línea de tshark con los 17 campos que pide Fer Toolkit (ver Get-FerTrafficCollector). Se define dentro del
    # módulo para poder usarla en InModuleScope.
    & (Get-Module FerToolkit) { function script:New-TsLine {
        param([string]$Protocols, [int]$Len = 100, [string]$Src = '192.0.2.10', [string]$Dst = '192.0.2.1', [string]$TcpPort = '', [string]$UdpPort = '',
            [string]$DnsName = '', [string]$DnsResp = '', [string]$Sni = '', [string]$HttpHost = '', [string]$HttpAuth = '', [string]$Ftp = '', [string]$Pop = '', [string]$Smtp = '')
        @($Protocols, $Len, '0.5', $Src, $Dst, '', '', $TcpPort, $UdpPort, $DnsName, $DnsResp, $Sni, $HttpHost, $HttpAuth, $Ftp, $Pop, $Smtp) -join "`t"
    } }
}
AfterAll { Remove-FerTestEnv $script:Env }

Describe 'Catálogo de red (netscan.json)' -Tag Unit {
    It 'es válido y ningún perfil usa scripts intrusivos ni escribe fuera del informe' {
        InModuleScope FerToolkit {
            $c = Get-FerCatalog netscan -NoCache
            @($c.profiles).Id | Should -Be @('descubrir', 'rapido', 'completo', 'vulnerabilidades')
            foreach ($p in $c.profiles) {
                $all = @($p.Args) + @($p.AdminArgs)
                $i = [array]::IndexOf($all, '--script')
                if ($i -ge 0) { $all[$i + 1] | Should -Match 'not \(intrusive or dos or brute or exploit' }
                ($all -join ' ') | Should -Not -Match '-o[NXGA]\b'
            }
        }
    }
    It 'el validador rechaza un perfil peligroso' {
        InModuleScope FerToolkit {
            $bad = [pscustomobject]@{ profiles = @([pscustomobject]@{ Id = 'malo'; Args = @('-sV', '--script', 'vuln'); AdminArgs = @() }); ports = @(); traffic = @() }
            { & $script:CatalogValidators.netscan $bad } | Should -Throw '*intrusivos*'
            $bad.profiles[0].Args = @('-sV', '-oN', 'C:\x.txt')
            { & $script:CatalogValidators.netscan $bad } | Should -Throw '*no está permitido*'
        }
    }
}

Describe 'Argumentos de Nmap' -Tag Unit {
    It 'sin administrador usa --unprivileged y no pide SO, MAC ni UDP' {
        InModuleScope FerToolkit {
            $p = (Get-FerCatalog netscan).profiles | Where-Object Id -eq 'completo'
            $a = Get-FerNmapArgs -ScanProfile $p -Admin $false -XmlPath 'C:\r\n.xml' -TextPath 'C:\r\n.txt' -Targets '192.0.2.0/24'
            $a[0] | Should -Be '--unprivileged'
            $a | Should -Not -Contain '-O'
            $a | Should -Not -Contain '-sU'
            $a[-1] | Should -Be '192.0.2.0/24'
            $a[([array]::IndexOf($a, '-oX')) + 1] | Should -Be 'C:\r\n.xml'
        }
    }
    It 'como administrador añade SO y UDP; los puertos elegidos sustituyen a los del perfil' {
        InModuleScope FerToolkit {
            $p = (Get-FerCatalog netscan).profiles | Where-Object Id -eq 'completo'
            $a = Get-FerNmapArgs -ScanProfile $p -Admin $true -XmlPath 'x' -TextPath 'y' -Targets 'h'
            $a | Should -Contain '-O'; $a | Should -Contain '-sU'; $a | Should -Not -Contain '--unprivileged'
            $r = (Get-FerCatalog netscan).profiles | Where-Object Id -eq 'rapido'
            $a = Get-FerNmapArgs -ScanProfile $r -Admin $false -Ports '80,443' -XmlPath 'x' -TextPath 'y' -Targets 'h'
            $a | Should -Not -Contain '--top-ports'
            $a[([array]::IndexOf($a, '-p')) + 1] | Should -Be '80,443'
        }
    }
    It 'Invoke-FerNetScan rechaza destinos que parecen opciones de Nmap' {
        { Invoke-FerNetScan '-iL' } | Should -Throw
        { Invoke-FerNetScan '192.0.2.1;calc' } | Should -Throw
        { Invoke-FerNetScan 192.0.2.1 -Ports '80 --script x' } | Should -Throw
    }
}

Describe 'Lectura del XML de Nmap y hallazgos' -Tag Unit {
    BeforeAll { $script:N = & (Get-Module FerToolkit) { param($f) ConvertFrom-FerNmapXml $f } $script:Fixture }
    It 'lee solo los dispositivos que responden y los puertos abiertos' {
        @($script:N.Hosts).Count | Should -Be 4
        @($script:N.Ports | Where-Object { $_.IP -eq '192.0.2.1' }).Puerto | Should -Be @(23, 8291)   # el 80 cerrado no cuenta
        ($script:N.Hosts | Where-Object IP -eq '192.0.2.1').Fabricante | Should -Match 'MikroTik'
        ($script:N.Hosts | Where-Object IP -eq '192.0.2.12').Nombre | Should -Be 'srv-contabilidad'
        @($script:N.Scripts | Where-Object Puerto -eq '').Script | Should -Contain 'smb2-security-mode'
    }
    It 'identifica el tipo de cualquier dispositivo con IP' {
        ($script:N.Hosts | Where-Object IP -eq '192.0.2.1').Tipo | Should -Be 'Router'
        ($script:N.Hosts | Where-Object IP -eq '192.0.2.5').Tipo | Should -Be 'Impresora'
        ($script:N.Hosts | Where-Object IP -eq '192.0.2.9').Tipo | Should -Be 'Cámara'
        ($script:N.Hosts | Where-Object IP -eq '192.0.2.12').Tipo | Should -Be 'PC / servidor Windows'
        InModuleScope FerToolkit {
            Get-FerDeviceType -OpenPorts '502/tcp' | Should -Be 'Industrial / automatización'
            Get-FerDeviceType -Vendor 'Synology Incorporated' -OpenPorts '5000/tcp' | Should -Be 'Almacenamiento (NAS)'
            Get-FerDeviceType -OpenPorts '1883/tcp' | Should -Be 'IoT'
            Get-FerDeviceType | Should -Be 'Desconocido'
        }
    }
    It 'convierte lo encontrado en hallazgos con la gravedad adecuada' {
        InModuleScope FerToolkit -Parameters @{ N = $script:N } {
            param($N)
            $flags = @(Get-FerNetFindings -Hosts $N.Hosts -Ports $N.Ports -Scripts $N.Scripts)
            $sev = @{}; foreach ($f in $flags) { $x = Get-FerFinding -Text $f -Module nmap; $sev[$x.Regla] = $x.Gravedad }
            $sev['RED-VULNERABLE'] | Should -Be 'Crítica'       # cámara con CVE-2017-7921
            $sev['RED-TEXTO-PLANO'] | Should -Be 'Alta'         # Telnet del router, FTP de la impresora
            $sev['RED-SIN-PASSWORD'] | Should -Be 'Alta'        # FTP anónimo y SNMP public
            $sev['RED-BD-EXPUESTA'] | Should -Be 'Alta'         # SQL Server
            $sev['RED-SMB1'] | Should -Be 'Alta'
            $sev['RED-SO-SIN-SOPORTE'] | Should -Be 'Alta'      # Windows Server 2008 R2
            $sev['RED-SMB-FIRMA'] | Should -Be 'Media'
            $sev['RED-TLS-DEBIL'] | Should -Be 'Media'
            $sev['RED-CERT-CADUCADO'] | Should -Be 'Media'
            $sev['RED-ADMIN-REMOTA'] | Should -Be 'Media'       # RDP y Winbox
            ($flags -join "`n") | Should -Match 'Hikvision IP Camera Authentication Bypass'
            ($flags -join "`n") | Should -Match 'certificado autofirmado'
        }
    }
}

Describe 'Análisis de red completo (Nmap simulado)' -Tag Unit {
    BeforeAll {
        & (Get-Module FerToolkit) {
            param($fx)
            $script:SavedRunner = $script:ProcessRunner
            $script:FakeFixture = $fx
            # Nmap simulado: copia la red de ejemplo donde Fer Toolkit le pide el XML (-oX) y crea el texto (-oN)
            $script:ProcessRunner = { param($Exe, [string[]]$Arguments)
                Copy-Item $script:FakeFixture $Arguments[[array]::IndexOf($Arguments, '-oX') + 1]
                Set-Content $Arguments[[array]::IndexOf($Arguments, '-oN') + 1] 'nmap simulado'
                0 }
        } $script:Fixture
        $env:FER_NMAP = (Get-Command powershell.exe).Source    # cualquier .exe: el ejecutor está simulado
        $script:R1 = Invoke-FerNetScan 192.0.2.0/28 -ScanProfile rapido -Client 'Cliente Red' -ForAI 6>$null
        $script:R2 = Invoke-FerNetScan 192.0.2.0/28 -ScanProfile rapido -Client 'Cliente Red' 6>$null
    }
    AfterAll {
        Remove-Item env:FER_NMAP -ErrorAction SilentlyContinue
        & (Get-Module FerToolkit) { $script:ProcessRunner = $script:SavedRunner }
    }
    It 'genera el informe con dispositivos, puertos, riesgo e historial del destino' {
        $script:R1.Estado | Should -Be 'OK'
        $script:R1.Dispositivos | Should -Be 4
        $script:R1.PuertosAbiertos | Should -Be 10
        $script:R1.NivelRiesgo | Should -Be 'Alto'
        $script:R1.Carpeta | Should -Match 'Cliente Red\\RED_192\.0\.2\.0-28\\\d{8}-\d{6}_red'
        foreach ($f in 'informe.html', 'audit.json', 'nmap.xml', 'nmap.txt', 'resumen.txt', 'resumen-ia.txt', 'SHA256SUMS.txt', 'csv\nmap_Dispositivos.csv', 'csv\nmap_Puertos.csv') {
            Test-Path (Join-Path $script:R1.Carpeta $f) | Should -BeTrue -Because $f
        }
        $html = [System.Net.WebUtility]::HtmlDecode((Get-Content $script:R1.Informe -Raw -Encoding UTF8))
        $html | Should -Match 'Informe de análisis de red \(Nmap\)'
        $html | Should -Not -Match 'Limpieza del equipo remoto'
        $h = @(Get-FerHistory -ReportsRoot $script:Root | Where-Object Tipo -eq 'red')
        $h.Count | Should -Be 2
        $h[0].Equipo | Should -Be 'RED_192.0.2.0-28'
    }
    It 'el resumen para IA no contiene las IP reales' {
        (Get-Content (Join-Path $script:R1.Carpeta 'resumen-ia.txt') -Raw) | Should -Not -Match '192\.0\.2\.'
    }
    It 'el segundo análisis del mismo destino se compara con el primero' {
        $script:R2.Cambios | Should -Not -BeNullOrEmpty
        Test-Path $script:R2.Cambios | Should -BeTrue
        $script:R2.Nuevos | Should -Be 0
    }
}

Describe 'Análisis de tráfico (tshark simulado)' -Tag Unit {
    It 'calcula protocolos, conversaciones, DNS y servidores TLS' {
        InModuleScope FerToolkit {
            $l = @(
                (New-TsLine 'eth:ethertype:ip:udp:dns' -UdpPort 53 -DnsName 'contoso.example' -DnsResp 'False'),
                (New-TsLine 'eth:ethertype:ip:udp:dns' -Src '192.0.2.1' -Dst '192.0.2.10' -DnsName 'contoso.example' -DnsResp 'True'),
                (New-TsLine 'eth:ethertype:ip:tcp:tls' -Dst '203.0.113.5' -TcpPort 443 -Sni 'login.example' -Len 600)
            )
            $r = ConvertFrom-FerTsharkFields -Lines $l -File 'x.pcapng'
            $r.Data.Resumen.Paquetes | Should -Be 3
            ($r.Data.DNS | Where-Object Nombre -eq 'contoso.example').Consultas | Should -Be 1    # las respuestas no cuentan
            $r.Data.TLS_Servidores[0].Servidor | Should -Be 'login.example'
            ($r.Data.Equipos | Where-Object IP -eq '203.0.113.5').Ambito | Should -Be 'Pública'
            ($r.Data.Equipos | Where-Object IP -eq '192.0.2.1').Ambito | Should -Be 'Pública'
            ($r.Data.Protocolos | Where-Object Protocolo -eq 'dns').Paquetes | Should -Be 2
            $r.Flags | Should -BeNullOrEmpty
        }
    }
    It 'detecta credenciales en claro sin guardar nunca su contenido' {
        InModuleScope FerToolkit {
            $secret = 'Basic dXN1YXJpbzpzZWNyZXRv'
            $l = @(
                (New-TsLine 'eth:ethertype:ip:tcp:http' -Src '10.0.0.5' -Dst '10.0.0.9' -TcpPort 80 -HttpHost 'impresora.local' -HttpAuth $secret),
                (New-TsLine 'eth:ethertype:ip:tcp:ftp' -Src '10.0.0.5' -Dst '10.0.0.7' -TcpPort 21 -Ftp 'PASS'),
                (New-TsLine 'eth:ethertype:ip:tcp:telnet' -Src '10.0.0.5' -Dst '10.0.0.1' -TcpPort 23),
                (New-TsLine 'eth:ethertype:ip:udp:llmnr' -Src '10.0.0.5' -Dst '224.0.0.252' -UdpPort 5355),
                (New-TsLine 'eth:ethertype:ip:tcp:nbss:smb' -Src '10.0.0.5' -Dst '10.0.0.20' -TcpPort 445)
            )
            $r = ConvertFrom-FerTsharkFields -Lines $l
            ($r | ConvertTo-Json -Depth 8) | Should -Not -Match 'dXN1YXJpbzpzZWNyZXRv'
            $sev = @{}; foreach ($f in $r.Flags) { $x = Get-FerFinding -Text $f -Module trafico; $sev[$x.Regla] = $x.Gravedad }
            $sev['TRAF-CREDENCIALES'] | Should -Be 'Crítica'
            $sev['RED-TEXTO-PLANO'] | Should -Be 'Alta'
            $sev['RED-SMB1'] | Should -Be 'Alta'
            $sev['TRAF-DIFUSION'] | Should -Be 'Media'
            @($r.Data.Credenciales).Tipo | Should -Contain 'FTP'
            @($r.Data.Credenciales).Tipo | Should -Contain 'HTTP (cabecera Authorization)'
            @($r.Data.HTTP_SinCifrar).Host | Should -Be 'impresora.local'
        }
    }
    It 'avisa de muchas retransmisiones TCP (red lenta)' {
        InModuleScope FerToolkit {
            $l = @(1..250 | ForEach-Object { New-TsLine 'eth:ethertype:ip:tcp' -TcpPort 443 })
            $r = ConvertFrom-FerTsharkFields -Lines $l -Retransmissions 20
            $r.Data.Resumen.Retransmisiones_pct | Should -Be 8
            (Get-FerFinding -Text ($r.Flags | Select-Object -First 1) -Module trafico).Regla | Should -Be 'TRAF-RETRANSMISIONES'
        }
    }
    It 'sin Wireshark guarda el informe con el aviso de instalarlo' {
        $pcap = Join-Path $script:Env 'vacia.pcapng'; Set-Content $pcap 'x'
        $env:FER_TSHARK = 'none'
        try { $r = Invoke-FerTrafficAnalysis $pcap 6>$null 3>$null } finally { Remove-Item env:FER_TSHARK }
        $r.Estado | Should -Be 'Con errores'
        $r.Error | Should -Match 'Wireshark \(tshark\) no está instalado'
        Test-Path $r.Informe | Should -BeTrue
    }
    It 'analiza un archivo con tshark simulado y crea el informe de tráfico' {
        $pcap = Join-Path $script:Env 'oficina.pcapng'; Set-Content $pcap 'x'
        & (Get-Module FerToolkit) {
            $script:SavedTs = $script:TsharkRunner
            $script:TsharkRunner = { param($Exe, [string[]]$Arguments)
                if ($Arguments -contains 'tcp.analysis.retransmission') { return @() }
                @("eth:ethertype:ip:tcp:telnet`t80`t1.0`t10.0.0.5`t10.0.0.1`t`t`t23`t`t`t`t`t`t`t`t`t") }
        }
        $env:FER_TSHARK = (Get-Command powershell.exe).Source
        try { $r = Invoke-FerTrafficAnalysis $pcap -Client 'Cliente Red' 6>$null }
        finally { Remove-Item env:FER_TSHARK; & (Get-Module FerToolkit) { $script:TsharkRunner = $script:SavedTs } }
        $r.Estado | Should -Be 'OK'
        $r.Destino | Should -Be 'CAPTURA_oficina'
        $r.Hallazgos | Should -Be 1
        [System.Net.WebUtility]::HtmlDecode((Get-Content $r.Informe -Raw -Encoding UTF8)) | Should -Match '<title>Fer Toolkit - Informe de tráfico de red \(Wireshark\)</title>'
        @(Get-FerHistory -ReportsRoot $script:Root | Where-Object Tipo -eq 'trafico').Count | Should -BeGreaterThan 0
    }
    It 'calcula la red local en formato CIDR' {
        InModuleScope FerToolkit {
            ConvertTo-FerCidr 192.168.1.77 24 | Should -Be '192.168.1.0/24'
            ConvertTo-FerCidr 10.20.30.40 20 | Should -Be '10.20.16.0/20'
            ConvertTo-FerCidr 172.16.5.4 32 | Should -Be '172.16.5.4/32'
        }
    }
}

Describe 'Nmap real contra este equipo' -Tag Integration -Skip:(-not $script:Tools.Nmap) {
    It 'encuentra el puerto 135 (RPC, siempre abierto en Windows) y lo identifica' {
        # Un puerto que responde: un puerto mudo haría que la detección de versiones agotara todos sus intentos (minutos).
        $r = Invoke-FerNetScan 127.0.0.1 -ScanProfile rapido -Ports 135 -NoCompare 6>$null
        $r.Estado | Should -Be 'OK'
        $r.Dispositivos | Should -Be 1
        $csv = @(Import-Csv (Join-Path $r.Carpeta 'csv\nmap_Puertos.csv'))
        ($csv | Where-Object { [int]$_.Puerto -eq 135 }).Servicio | Should -Be 'msrpc'
        (Import-Csv (Join-Path $r.Carpeta 'csv\nmap_Dispositivos.csv')).Tipo | Should -Be 'PC / servidor Windows'
    }
}
Describe 'Captura real con Wireshark' -Tag Integration -Skip:(-not $script:Tools.Dumpcap) {
    It 'captura unos segundos de este equipo, la analiza y guarda el .pcapng' {
        $r = Invoke-FerTrafficCapture -Seconds 5 -NoCompare 6>$null 3>$null
        if ($r.Error -match 'Npcap|administrador') { Set-ItResult -Skipped -Because "Npcap no permite capturar sin administrador: $($r.Error)"; return }
        $r.Estado | Should -Be 'OK'
        Test-Path $r.Captura | Should -BeTrue
        $j = Get-Content (Join-Path $r.Carpeta 'audit.json') -Raw | ConvertFrom-Json
        $j.Collectors[0].Data.Resumen.Paquetes | Should -BeGreaterThan 0
    }
}
