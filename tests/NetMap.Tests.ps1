# Pruebas del mapa de red: fabricante y MAC aleatoria, tipo de dispositivo, lectura de la traza (doble NAT, red del
# operador, CGNAT), dibujo de la topología sin inyección, hallazgos y su gravedad; y, en este equipo, ping, puertos,
# configuración y un mapa real de la red de loopback.
BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    Import-Module $script:ModulePsd1 -Force
    $script:Env = New-FerTestEnv 'fer-netmap'
    $script:Oui = Join-Path $script:Env 'oui.txt'
    Set-Content -LiteralPath $script:Oui -Value "# prueba`n001132 Synology Incorporated`nB827EB Raspberry Pi Foundation`n3C8D20 Google`nA4B1C1 Taicang T&W Electronics" -Encoding ASCII
    $env:FER_OUI = $script:Oui
    InModuleScope FerToolkit { $script:OuiCache = $null }
    function New-Hop([int]$n, [string]$ip, $ms) {
        [pscustomobject]@{ Salto = $n; IP = $ip; Nombre = ''; Ms = $ms; Min = $ms; Max = $ms
            Privada = $(if ($ip) { [bool]($ip -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)') } else { $null })
            CGNAT = [bool]($ip -match '^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.'); Estado = $(if ($ip) { 'Responde' } else { 'Sin respuesta' }) }
    }
}
AfterAll {
    Remove-Item env:FER_OUI -ErrorAction SilentlyContinue
    InModuleScope FerToolkit { $script:OuiCache = $null }
    Remove-FerTestEnv $script:Env
}

Describe 'Mapa de red (lógica)' -Tag Unit {
    It 'reconoce el fabricante y las MAC aleatorias' {
        InModuleScope FerToolkit {
            (Get-FerMacInfo '00:11:32:aa:bb:cc').Fabricante | Should -Be 'Synology Incorporated'
            (Get-FerMacInfo 'B8-27-EB-01-02-03').Fabricante | Should -Be 'Raspberry Pi Foundation'
            $r = Get-FerMacInfo 'DA:A1:19:00:00:01'
            $r.Aleatoria | Should -BeTrue
            $r.Fabricante | Should -Match 'aleatoria'
            (Get-FerMacInfo '00:11:32:aa:bb:cc').Aleatoria | Should -BeFalse
            (Get-FerMacInfo '').Fabricante | Should -Be ''
        }
    }
    It 'adivina el tipo de dispositivo' {
        InModuleScope FerToolkit {
            Get-FerDeviceGuess -Vendor '' -Ports @() -Ttl $null -RandomMac $false -IsGateway $true -IsSelf $false | Should -Be 'Router (puerta de enlace)'
            Get-FerDeviceGuess -Vendor '' -Ports @(9100, 80) -Ttl 64 -RandomMac $false -IsGateway $false -IsSelf $false | Should -Be 'Impresora'
            Get-FerDeviceGuess -Vendor 'Synology Incorporated' -Ports @() -Ttl 64 -RandomMac $false -IsGateway $false -IsSelf $false | Should -Be 'Almacenamiento (NAS)'
            Get-FerDeviceGuess -Vendor '' -Ports @(62078) -Ttl 64 -RandomMac $true -IsGateway $false -IsSelf $false | Should -Be 'iPhone / iPad'
            Get-FerDeviceGuess -Vendor '' -Ports @() -Ttl $null -RandomMac $true -IsGateway $false -IsSelf $false | Should -Match 'MAC privada'
            Get-FerDeviceGuess -Vendor '' -Ports @(445, 3389) -Ttl 128 -RandomMac $false -IsGateway $false -IsSelf $false | Should -Be 'PC / servidor Windows'
            Get-FerDeviceGuess -Vendor '' -Ports @() -Ttl 128 -RandomMac $false -IsGateway $false -IsSelf $false | Should -Be 'Probable Windows'
            Get-FerDeviceGuess -Vendor 'Raspberry Pi Foundation' -Ports @() -Ttl 64 -RandomMac $false -IsGateway $false -IsSelf $false | Should -Be 'Raspberry Pi'
        }
    }
    It 'lee la traza: proveedor, red interna del operador, doble NAT y CGNAT' {
        $one = [pscustomobject]@{ Destino = '1.1.1.1'; Alcanzado = $true; Saltos = @((New-Hop 1 '192.168.1.1' 2), (New-Hop 2 '181.89.6.19' 4), (New-Hop 3 '' $null), (New-Hop 4 '1.1.1.1' 16)) }
        $isp10 = [pscustomobject]@{ Destino = '1.1.1.1'; Alcanzado = $true; Saltos = @((New-Hop 1 '192.168.1.1' 1), (New-Hop 2 '10.40.0.1' 9), (New-Hop 3 '200.1.2.3' 11), (New-Hop 4 '1.1.1.1' 15)) }
        $dbl = [pscustomobject]@{ Destino = '1.1.1.1'; Alcanzado = $true; Saltos = @((New-Hop 1 '192.168.0.1' 1), (New-Hop 2 '192.168.1.1' 2), (New-Hop 3 '100.70.0.1' 8), (New-Hop 4 '200.1.2.3' 10), (New-Hop 5 '1.1.1.1' 15)) }
        InModuleScope FerToolkit -Parameters @{ One = $one; Isp = $isp10; Dbl = $dbl } {
            $a = Get-FerUpstreamPath -Trace $One -Gateway '192.168.1.1'
            $a.DobleNAT | Should -BeFalse
            $a.Proveedor.IP | Should -Be '181.89.6.19'
            $b = Get-FerUpstreamPath -Trace $Isp -Gateway '192.168.1.1'
            $b.DobleNAT | Should -BeFalse                     # 10.x a 9 ms: red del operador, no un router del cliente
            @($b.RedOperador).Count | Should -Be 1
            $c = Get-FerUpstreamPath -Trace $Dbl -Gateway '192.168.0.1'
            $c.DobleNAT | Should -BeTrue
            @($c.RoutersPrivados)[0].IP | Should -Be '192.168.1.1'
            @($c.CGNAT)[0].IP | Should -Be '100.70.0.1'
        }
    }
    It 'genera hallazgos con la gravedad correcta y dibuja la topología sin inyectar HTML' {
        $raw = [pscustomobject]@{
            Equipo = 'PC1'; Red = '192.168.0.0/24'; Recorridas = 254; Notas = @('Info: nota')
            Principal = [pscustomobject]@{ _Ip = '192.168.0.10'; IPv4 = '192.168.0.10/24'; DNS = '192.168.0.1'; SSID = 'Bar'; SeguridadWiFi = 'Abierta' }
            Interfaces = @([pscustomobject]@{ Principal = $true; Nombre = 'Wi-Fi'; IPv4 = '192.168.0.10/24'; _Ip = '192.168.0.10' })
            PuertaEnlace = [pscustomobject]@{ IP = '192.168.0.1'; Responde = $true; Ms = 1; MAC = 'A4:B1:C1:00:00:01' }
            Dispositivos = @(
                [pscustomobject]@{ IP = '192.168.0.1'; MAC = 'A4:B1:C1:00:00:01'; Nombre = ''; Ms = 1; TTL = 64; Puertos = @(80); Origen = 'Ping' }
                [pscustomobject]@{ IP = '192.168.0.10'; MAC = '00:11:22:33:44:55'; Nombre = 'PC1'; Ms = 0; TTL = $null; Puertos = @(); Origen = 'Este equipo' }
                [pscustomobject]@{ IP = '192.168.0.20'; MAC = '00:11:32:00:00:02'; Nombre = '<script>alert(1)</script>'; Ms = 2; TTL = 64; Puertos = @(23, 80); Origen = 'Ping' })
        }
        $trace = [pscustomobject]@{ Destino = '1.1.1.1'; Alcanzado = $true; Saltos = @((New-Hop 1 '192.168.0.1' 1), (New-Hop 2 '192.168.1.1' 2), (New-Hop 3 '200.1.2.3' 9)) }
        InModuleScope FerToolkit -Parameters @{ Raw = $raw; Trace = $trace } {
            $path = Get-FerUpstreamPath -Trace $Trace -Gateway '192.168.0.1'
            $c = Get-FerNetMapCollector -Raw $Raw -Path $path
            @($c.Data.Dispositivos).Count | Should -Be 3
            ($c.Data.Dispositivos | Where-Object IP -eq '192.168.0.1').Tipo | Should -Be 'Router (puerta de enlace)'
            ($c.Data.Dispositivos | Where-Object IP -eq '192.168.0.10').Tipo | Should -Be 'Este equipo'
            $g = @{}; foreach ($f in $c.Flags) { $x = Get-FerFinding $f 'mapa'; $g[$x.Regla] = $x.Gravedad }
            $g['MAPA-WIFI-INSEGURA'] | Should -Be 'Alta'
            $g['MAPA-TELNET'] | Should -Be 'Media'
            $g['MAPA-DOBLE-NAT'] | Should -Be 'Baja'
            @($c.Flags | Where-Object { $_ -like '*nota*' }).Count | Should -Be 0     # las notas informativas no son hallazgos
            $map = [pscustomobject]@{ Red = $Raw.Red; Principal = $Raw.Principal; PuertaEnlace = $Raw.PuertaEnlace; Dispositivos = $c.Data.Dispositivos }
            $svg = ConvertTo-FerTopologySvg -Map $map -Path $path -Label 'PC1'
            $svg | Should -Match '^<svg '
            $svg | Should -Not -Match '<script>'
            $svg | Should -Match '&lt;script&gt;'
            $svg | Should -Match 'Router intermedio'
            $svg | Should -Match '200\.1\.2\.3'
        }
    }
}

Describe 'Mapa y diagnóstico de red en este equipo' -Tag Integration {
    It 'ping, puertos y configuración' {
        $p = Invoke-FerNetDiag -Tool Ping -Destination 127.0.0.1 -Count 2
        $p.Recibidos | Should -Be 2
        $p.PerdidaPct | Should -Be 0
        $l = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0); $l.Start()
        try {
            $port = $l.LocalEndpoint.Port
            $r = @(Invoke-FerNetDiag -Tool Puerto -Destination 127.0.0.1 -Ports $port)
            $r[0].Estado | Should -Be 'Abierto'
        }
        finally { $l.Stop() }
        @(Invoke-FerNetDiag -Tool Ruta).Count | Should -BeGreaterThan 0
        @(Get-FerNetConfig).Count | Should -BeGreaterThan 0
        { Invoke-FerNetDiag -Tool Ping } | Should -Throw
    }
    It 'mapa de una subred pequeña con informe y topología' {
        $r = Invoke-FerNetMap -Subnet 127.0.0.0/30 -NoTrace -NoPortProbe -NoCompare
        $r.Red | Should -Be '127.0.0.0/30'
        $r.Dispositivos | Should -BeGreaterOrEqual 1
        Test-Path -LiteralPath $r.Topologia | Should -BeTrue
        (Get-Content -LiteralPath $r.Informe -Raw -Encoding UTF8) | Should -Match 'Topología de la red'
        (Get-ChildItem $r.Carpeta -Recurse -Filter *.csv).Count | Should -BeGreaterThan 0
    }
}
