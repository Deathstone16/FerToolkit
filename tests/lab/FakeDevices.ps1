<#
.SYNOPSIS
    Dispositivos de red SIMULADOS para el laboratorio de Fer Toolkit (tests\lab\Invoke-NetworkLab.ps1).
.DESCRIPTION
    Cada "dispositivo" es una dirección de loopback propia (127.0.0.11-16: solo accesible desde este equipo) con los
    puertos y respuestas típicos de un router, una impresora, una cámara, un servidor de datos, un PC con VNC y un PLC.
    Responden lo justo para que Nmap reconozca el servicio y sus scripts seguros (ftp-anon, vnc-info...) funcionen.
    No hay nada real detrás: ni archivos, ni bases de datos, ni vídeo.
    Se detiene al crear StopFile, o como máximo a los MaxMinutes. Para "apagar" un servicio, escribe ip:puerto en ClosePortsFile.
#>
param(
    [Parameter(Mandatory)][string]$ReadyFile,
    [Parameter(Mandatory)][string]$StopFile,
    [string]$ClosePortsFile,
    [int]$MaxMinutes = 30
)
$ErrorActionPreference = 'Stop'

$devices = @(
    @{ Name = 'Router MikroTik'; IP = '127.0.0.11'; Ports = @(@{ P = 23; K = 'telnet' }, @{ P = 80; K = 'http-router' }) }
    @{ Name = 'Impresora Brother'; IP = '127.0.0.12'; Ports = @(@{ P = 21; K = 'ftp' }, @{ P = 80; K = 'http-printer' }, @{ P = 9100; K = 'jetdirect' }) }
    @{ Name = 'Cámara Hikvision'; IP = '127.0.0.13'; Ports = @(@{ P = 80; K = 'http-camera' }, @{ P = 554; K = 'rtsp' }) }
    @{ Name = 'Servidor de datos'; IP = '127.0.0.14'; Ports = @(@{ P = 3306; K = 'mysql' }, @{ P = 6379; K = 'redis' }, @{ P = 2375; K = 'docker' }) }
    @{ Name = 'PC con VNC'; IP = '127.0.0.15'; Ports = @(@{ P = 5900; K = 'vnc' }) }
    @{ Name = 'PLC industrial'; IP = '127.0.0.16'; Ports = @(@{ P = 502; K = 'modbus' }) }
)

# Atiende UNA conexión (corre en su propio hilo del grupo de runspaces).
$handler = {
    param($Client, [string]$Kind)
    $enc = [Text.Encoding]::ASCII
    try {
        $Client.ReceiveTimeout = 4000; $Client.SendTimeout = 4000
        $s = $Client.GetStream()
        function Send-Text([string]$t) { $b = $enc.GetBytes($t); $s.Write($b, 0, $b.Length); $s.Flush() }
        function Send-Bytes([byte[]]$b) { $s.Write($b, 0, $b.Length); $s.Flush() }
        function Receive-Text { $buf = New-Object byte[] 8192; try { $n = $s.Read($buf, 0, $buf.Length) } catch { return $null }; if ($n -le 0) { return $null }; $enc.GetString($buf, 0, $n) }
        function Send-Http([string]$Status, [string]$Headers, [string]$Body) {
            Send-Text ("HTTP/1.1 $Status`r`n$Headers" + "Content-Length: $($Body.Length)`r`nConnection: close`r`n`r`n$Body")
        }
        switch ($Kind) {
            'telnet' {
                Send-Text "`r`n`r`nMikroTik v6.49.7 (stable)`r`nLogin: "
                for ($i = 0; $i -lt 4; $i++) { if ($null -eq (Receive-Text)) { break }; Send-Text "`r`nPassword: " }
            }
            'ftp' {
                Send-Text "220 Brother NC-8300h FTP server ready.`r`n"
                while ($true) {
                    $r = Receive-Text
                    if ($null -eq $r) { break }
                    foreach ($line in @($r -split "`r?`n" | Where-Object { $_ })) {
                        switch -Regex (($line -split ' ')[0].ToUpperInvariant()) {
                            '^USER$' { Send-Text "331 Password required.`r`n" }
                            '^PASS$' { Send-Text "230 Login successful.`r`n" }
                            '^SYST$' { Send-Text "215 UNIX Type: L8`r`n" }
                            '^PWD$' { Send-Text "257 `"/`" is the current directory.`r`n" }
                            '^(TYPE|MODE|STRU)$' { Send-Text "200 OK.`r`n" }
                            '^FEAT$' { Send-Text "211 End`r`n" }
                            '^QUIT$' { Send-Text "221 Goodbye.`r`n"; return }
                            default { Send-Text "502 Command not implemented.`r`n" }
                        }
                    }
                }
            }
            'http-printer' {
                $r = Receive-Text
                if ($r -match '(?im)^Authorization:') { Send-Http '200 OK' "Server: debut/1.30`r`nContent-Type: text/html`r`n" '<html><head><title>Brother HL-L2350DW series</title></head><body>Estado: Listo</body></html>' }
                else { Send-Http '401 Unauthorized' "Server: debut/1.30`r`nWWW-Authenticate: Basic realm=`"Brother HL-L2350DW`"`r`nContent-Type: text/html`r`n" '' }
            }
            'http-router' {
                $null = Receive-Text
                Send-Http '200 OK' "Content-Type: text/html`r`n" '<html><head><title>RouterOS router configuration page</title></head><body>mikrotik routeros > administration</body></html>'
            }
            'http-camera' {
                $null = Receive-Text
                Send-Http '200 OK' "Server: Hikvision-Webs`r`nContent-Type: text/html`r`n" '<html><head><title>Hikvision Digital Technology</title></head><body>Web Components</body></html>'
            }
            'rtsp' {
                $r = Receive-Text
                $cseq = if ($r -match '(?im)^CSeq:\s*(\d+)') { $Matches[1] } else { '1' }
                Send-Text "RTSP/1.0 200 OK`r`nCSeq: $cseq`r`nServer: Hikvision-Webs`r`nPublic: OPTIONS, DESCRIBE, PLAY, PAUSE, SETUP, TEARDOWN, SET_PARAMETER, GET_PARAMETER`r`n`r`n"
            }
            'jetdirect' {
                $r = Receive-Text
                if ($r -match 'INFO ID') { Send-Text "@PJL INFO ID`r`n`"Brother HL-L2350DW series:8C5-K7G:Ver.1.33`"`r`n`f" }
            }
            'mysql' {
                # Saludo del protocolo de MySQL (versión 5.5.62) para que Nmap lo identifique
                $p = New-Object System.Collections.Generic.List[byte]
                $p.Add(0x0a); $p.AddRange($enc.GetBytes('5.5.62-log')); $p.Add(0)
                $p.AddRange([byte[]](0x2a, 0, 0, 0)); $p.AddRange($enc.GetBytes('abcdefgh')); $p.Add(0)
                $p.AddRange([byte[]](0xff, 0xf7, 0x08, 0x02, 0x00, 0x0f, 0x80, 0x15)); $p.AddRange((New-Object byte[] 10))
                $p.AddRange($enc.GetBytes('ijklmnopqrst')); $p.Add(0); $p.AddRange($enc.GetBytes('mysql_native_password')); $p.Add(0)
                $hdr = [byte[]](($p.Count -band 0xff), (($p.Count -shr 8) -band 0xff), 0, 0)
                Send-Bytes ($hdr + $p.ToArray())
                $null = Receive-Text
            }
            'redis' {
                while ($true) {
                    $r = Receive-Text
                    if ($null -eq $r) { break }
                    if ($r -match 'INFO') { $info = "# Server`r`nredis_version:4.0.9`r`nredis_mode:standalone`r`nos:Linux 4.15.0-generic x86_64`r`n"; Send-Text "`$$($info.Length)`r`n$info`r`n" }
                    elseif ($r -match 'PING') { Send-Text "+PONG`r`n" }
                    else { Send-Text "-ERR unknown command`r`n" }
                }
            }
            'docker' {
                $r = Receive-Text
                $h = "Api-Version: 1.41`r`nContent-Type: application/json`r`nDocker-Experimental: false`r`nOstype: linux`r`nServer: Docker/20.10.7 (linux)`r`n"
                if ($r -match '^GET /(v[\d.]+/)?version') { Send-Http '200 OK' $h '{"Platform":{"Name":"Docker Engine - Community"},"Version":"20.10.7","ApiVersion":"1.41","Os":"linux","Arch":"amd64","KernelVersion":"5.4.0"}' }
                else { Send-Http '404 Not Found' $h '{"message":"page not found"}' }
            }
            'vnc' {
                Send-Text "RFB 003.008`n"
                if ($null -ne (Receive-Text)) {
                    Send-Bytes ([byte[]](1, 1))          # 1 tipo de seguridad: None (sin contraseña)
                    if ($null -ne (Receive-Text)) { Send-Bytes ([byte[]](0, 0, 0, 0)) }
                }
            }
            'modbus' { $null = Receive-Text }   # un PLC no saluda: Nmap lo ve abierto por el puerto
        }
    }
    catch { }
    finally { try { $Client.Close() } catch { } }
}

$pool = [runspacefactory]::CreateRunspacePool(1, 64); $pool.Open()
$listeners = New-Object System.Collections.ArrayList
$failed = @()
foreach ($d in $devices) {
    foreach ($p in $d.Ports) {
        try {
            $l = New-Object System.Net.Sockets.TcpListener ([System.Net.IPAddress]::Parse($d.IP)), $p.P
            $l.Start()
            [void]$listeners.Add([pscustomobject]@{ Listener = $l; Kind = $p.K; Endpoint = "$($d.IP):$($p.P)"; Device = $d.Name; Open = $true })
        }
        catch { $failed += "$($d.IP):$($p.P) $($_.Exception.Message)" }
    }
}
[pscustomobject]@{
    Pid = $PID; Escuchando = @($listeners | ForEach-Object { "$($_.Device) $($_.Endpoint) ($($_.Kind))" }); Fallos = $failed
} | ConvertTo-Json | Set-Content -LiteralPath $ReadyFile -Encoding UTF8

$work = New-Object System.Collections.ArrayList
$deadline = (Get-Date).AddMinutes($MaxMinutes)
try {
    while (-not (Test-Path -LiteralPath $StopFile) -and (Get-Date) -lt $deadline) {
        if ($ClosePortsFile -and (Test-Path -LiteralPath $ClosePortsFile)) {
            $close = @(Get-Content -LiteralPath $ClosePortsFile)
            foreach ($x in $listeners) { if ($x.Open -and $x.Endpoint -in $close) { $x.Listener.Stop(); $x.Open = $false } }
        }
        $busy = $false
        foreach ($x in $listeners) {
            while ($x.Open -and $x.Listener.Pending()) {
                $c = $x.Listener.AcceptTcpClient()
                $ps = [powershell]::Create(); $ps.RunspacePool = $pool
                [void]$ps.AddScript($handler).AddArgument($c).AddArgument($x.Kind)
                [void]$work.Add([pscustomobject]@{ PS = $ps; Handle = $ps.BeginInvoke() })
                $busy = $true
            }
        }
        foreach ($w in @($work | Where-Object { $_.Handle.IsCompleted })) { try { [void]$w.PS.EndInvoke($w.Handle) } catch { }; $w.PS.Dispose(); $work.Remove($w) }
        if (-not $busy) { Start-Sleep -Milliseconds 15 }
    }
}
finally {
    foreach ($x in $listeners) { try { $x.Listener.Stop() } catch { } }
    foreach ($w in $work) { try { $w.PS.Stop(); $w.PS.Dispose() } catch { } }
    $pool.Close(); $pool.Dispose()
}
