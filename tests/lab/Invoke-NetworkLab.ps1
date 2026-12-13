<#
.SYNOPSIS
    Laboratorio de red simulado y aislado: prueba de punta a punta el análisis con Nmap y la captura de tráfico con
    Wireshark de Fer Toolkit contra dispositivos falsos (router, impresora, cámara, servidor de datos, PC con VNC, PLC).
.DESCRIPTION
    1. Levanta los dispositivos simulados (FakeDevices.ps1) en 127.0.0.11-16: solo accesibles desde este equipo.
    2. Descubre la red, la analiza con Nmap real y comprueba puertos, tipos de dispositivo y hallazgos con su gravedad.
    3. "Apaga" el VNC y vuelve a analizar: la comparación con el análisis anterior debe mostrar lo resuelto.
    4. Captura con Wireshark el tráfico de loopback mientras un cliente simulado inicia sesión en texto plano
       (HTTP Basic, FTP, Telnet): debe detectar las credenciales SIN copiarlas al informe. Repite filtrando una IP y
       analiza la captura como archivo.
    5. Informes, configuración y temporales van a una carpeta propia; al final comprueba que no quedó nada fuera
       (procesos, puertos, informes reales, configuración) y borra todo.
    El código de salida es el número de comprobaciones fallidas.
.EXAMPLE
    pwsh -File tests\lab\Invoke-NetworkLab.ps1 -KeepReports      # deja una copia de los informes en tests\results\laboratorio-red
#>
param([switch]$KeepReports)
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSVersion.Major -lt 7) { throw 'El laboratorio necesita PowerShell 7 (pwsh): usa trabajos en hilos.' }
$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$id = [guid]::NewGuid().ToString('N').Substring(0, 8)
$root = Join-Path ([IO.Path]::GetTempPath()) "fer-lab-$id"
$ctl = Join-Path $root 'control'
New-Item -ItemType Directory -Path $ctl -Force | Out-Null

$checks = New-Object System.Collections.ArrayList
function Test-Lab {
    param([string]$Area, [string]$Name, [scriptblock]$Test)
    $ok = $false; $why = ''
    try { $r = & $Test; $ok = [bool]$r; if (-not $ok) { $why = 'no se cumplió' } } catch { $why = $_.Exception.Message }
    [void]$checks.Add([pscustomobject]@{ Area = $Area; Comprobacion = $Name; Resultado = $(if ($ok) { 'OK' } else { 'FALLO' }); Detalle = $why })
    Write-Host ("  [{0}] {1}: {2}{3}" -f $(if ($ok) { 'OK' } else { 'XX' }), $Area, $Name, $(if ($why) { " ($why)" })) -ForegroundColor $(if ($ok) { 'Green' } else { 'Red' })
}
function Get-Rules { param($Dir) @((Get-Content (Join-Path $Dir 'audit.json') -Raw -Encoding UTF8 | ConvertFrom-Json).Hallazgos) }

# ---- foto de lo que NO debe cambiar ----
$realReports = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'FerToolkit-Informes'
$realConfig = Join-Path $env:APPDATA 'FerToolkit'
function Get-Snap { param($p) if (Test-Path -LiteralPath $p) { @(Get-ChildItem -LiteralPath $p -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object { "$($_.FullName)|$($_.Length)|$($_.LastWriteTimeUtc.Ticks)" }) -join "`n" } else { '(no existe)' } }
$before = @{ Informes = (Get-Snap $realReports); Config = (Get-Snap $realConfig) }
$procsBefore = @(Get-Process nmap, dumpcap, tshark -ErrorAction SilentlyContinue).Id

# ---- entorno aislado ----
$env:FER_REPORTS = Join-Path $root 'informes'
$env:FER_CONFIG = Join-Path $root 'config\config.json'
$env:FER_SCRIPTS = Join-Path $root 'scripts'
$env:FER_TOOLS = Join-Path $root 'tools'
Import-Module (Join-Path $repo 'FerToolkit.psd1') -Force
$tools = Get-FerNetTools
Write-Host "`n  LABORATORIO DE RED (simulado) - carpeta aislada: $root" -ForegroundColor Cyan
Write-Host "  Nmap: $($tools.NmapVersion)  Wireshark: $($tools.WiresharkVersion)  Npcap: $($tools.Npcap)  Administrador: $($tools.Administrador)`n" -ForegroundColor Gray
if (-not $tools.Nmap) { throw 'El laboratorio necesita Nmap instalado.' }

$server = $null
try {
    # ---- 1. dispositivos simulados ----
    $server = Start-Process (Get-Process -Id $PID).Path -ArgumentList '-NoProfile', '-File', (Join-Path $PSScriptRoot 'FakeDevices.ps1'),
    '-ReadyFile', (Join-Path $ctl 'ready.json'), '-StopFile', (Join-Path $ctl 'stop'), '-ClosePortsFile', (Join-Path $ctl 'close.txt'), '-MaxMinutes', '40' -PassThru -WindowStyle Hidden
    for ($i = 0; $i -lt 100 -and -not (Test-Path (Join-Path $ctl 'ready.json')); $i++) { Start-Sleep -Milliseconds 200 }
    $ready = Get-Content (Join-Path $ctl 'ready.json') -Raw | ConvertFrom-Json
    Test-Lab 'Laboratorio' 'los 12 servicios simulados escuchan' { @($ready.Escuchando).Count -eq 12 -and -not @($ready.Fallos).Count }
    $ready.Escuchando | ForEach-Object { Write-Host "      $_" -ForegroundColor DarkGray }

    # ---- 2. descubrir ----
    Write-Host "`n  Descubriendo la red 127.0.0.11-16..." -ForegroundColor Cyan
    $disc = Invoke-FerNetScan 127.0.0.11-16 -ScanProfile descubrir -Client 'Laboratorio' 6>$null
    Test-Lab 'Descubrir' 'encuentra los 6 dispositivos' { $disc.Dispositivos -eq 6 }

    # ---- 3. análisis con Nmap ----
    Write-Host "`n  Analizando con Nmap (perfil rápido, puertos del laboratorio)..." -ForegroundColor Cyan
    $ports = '21,23,80,502,554,2375,3306,5900,6379,9100'
    $scan = Invoke-FerNetScan 127.0.0.11-16 -ScanProfile rapido -Ports $ports -Client 'Laboratorio' -ForAI 6>$null
    $dev = @(Import-Csv (Join-Path $scan.Carpeta 'csv\nmap_Dispositivos.csv'))
    $prt = @(Import-Csv (Join-Path $scan.Carpeta 'csv\nmap_Puertos.csv'))
    $fnd = Get-Rules $scan.Carpeta
    $rule = { param($r) @($fnd | Where-Object Regla -eq $r) }
    Test-Lab 'Nmap' 'informe sin errores' { $scan.Estado -eq 'OK' }
    Test-Lab 'Nmap' '6 dispositivos y 12 puertos abiertos' { $scan.Dispositivos -eq 6 -and $scan.PuertosAbiertos -eq 12 }
    Test-Lab 'Nmap' 'identifica MySQL 5.5.62 y Redis' { ($prt | Where-Object Puerto -eq 3306).Producto -match 'MySQL' -and ($prt | Where-Object Puerto -eq 3306).Version -match '5\.5\.62' -and ($prt | Where-Object Puerto -eq 6379).Servicio -match 'redis' }
    Test-Lab 'Nmap' 'tipo: impresora (127.0.0.12)' { ($dev | Where-Object IP -eq '127.0.0.12').Tipo -eq 'Impresora' }
    Test-Lab 'Nmap' 'tipo: cámara (127.0.0.13)' { ($dev | Where-Object IP -eq '127.0.0.13').Tipo -match 'Cámara' }
    Test-Lab 'Nmap' 'tipo: industrial (127.0.0.16)' { ($dev | Where-Object IP -eq '127.0.0.16').Tipo -match 'Industrial' }
    Test-Lab 'Gravedad' 'API de Docker expuesta = Crítica' { (& $rule 'RED-DOCKER').Gravedad -contains 'Crítica' }
    Test-Lab 'Gravedad' 'FTP anónimo (script ftp-anon real) = Alta' { @(& $rule 'RED-SIN-PASSWORD' | Where-Object Hallazgo -match 'FTP anónimo').Count -eq 1 }
    Test-Lab 'Gravedad' 'VNC sin contraseña (script vnc-info real) = Alta' { @(& $rule 'RED-SIN-PASSWORD' | Where-Object Hallazgo -match 'VNC sin contraseña').Count -eq 1 }
    Test-Lab 'Gravedad' 'Telnet y FTP en texto plano = Alta' { @(& $rule 'RED-TEXTO-PLANO').Count -ge 2 }
    Test-Lab 'Gravedad' 'MySQL y Redis expuestos = Alta' { @(& $rule 'RED-BD-EXPUESTA').Count -eq 2 }
    Test-Lab 'Gravedad' 'Modbus (industrial) = Alta' { @(& $rule 'RED-INDUSTRIAL').Count -eq 1 }
    Test-Lab 'Gravedad' 'VNC = administración remota expuesta' { @(& $rule 'RED-ADMIN-REMOTA').Count -ge 1 }
    Test-Lab 'Riesgo' 'riesgo global Alto' { $scan.NivelRiesgo -eq 'Alto' }
    Test-Lab 'Informe' 'HTML, CSV, nmap.xml, resumen IA y sumas SHA256' { @('informe.html', 'nmap.xml', 'nmap.txt', 'resumen-ia.txt', 'SHA256SUMS.txt') | ForEach-Object { Test-Path (Join-Path $scan.Carpeta $_) } | Where-Object { -not $_ } | Measure-Object | ForEach-Object { $_.Count -eq 0 } }
    Test-Lab 'Informe' 'el resumen para IA no lleva las IP' { (Get-Content (Join-Path $scan.Carpeta 'resumen-ia.txt') -Raw) -notmatch '127\.0\.0\.1[1-6]' }

    # ---- 4. cambio en la red y comparación ----
    Write-Host "`n  Se apaga el VNC de 127.0.0.15 y se vuelve a analizar..." -ForegroundColor Cyan
    Set-Content (Join-Path $ctl 'close.txt') '127.0.0.15:5900'
    Start-Sleep -Milliseconds 500
    $scan2 = Invoke-FerNetScan 127.0.0.11-16 -ScanProfile rapido -Ports $ports -Client 'Laboratorio' 6>$null
    Test-Lab 'Comparación' 'detecta que el VNC ya no está (hallazgos resueltos)' { $scan2.Resueltos -ge 2 -and $scan2.Nuevos -eq 0 }
    Test-Lab 'Comparación' 'cambios.html enlazado en el informe' { (Test-Path $scan2.Cambios) -and ((Get-Content $scan2.Informe -Raw) -match 'cambios\.html') }
    Test-Lab 'Historial' 'el historial del destino tiene los 2 análisis rápidos' { @(Get-FerHistory -Client Laboratorio | Where-Object { $_.Tipo -eq 'red' -and $_.Equipo -eq 'RED_127.0.0.11-16' -and $_.Detalle -eq 'perfil rapido' }).Count -eq 2 }

    # ---- 5. tráfico ----
    $loop = if ($tools.Dumpcap) { @(& $tools.Dumpcap -D 2>$null) | Where-Object { $_ -match 'NPF_Loopback' } | ForEach-Object { ($_ -split '\.')[0] } | Select-Object -First 1 } else { $null }
    if (-not $loop) { Test-Lab 'Tráfico' 'Wireshark con captura de loopback (Npcap)' { $false } }
    else {
        $secretHttp = 'admin:Laboratorio-Clave-123'
        $b64 = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($secretHttp))
        $secretFtp = 'Ftp-Secreto-456'
        $client = {
            param($b64, $secretFtp)
            function Send-Lab($ip, $port, [string[]]$lines) {
                try {
                    $c = New-Object System.Net.Sockets.TcpClient; $c.Connect($ip, $port); $c.ReceiveTimeout = 1500; $s = $c.GetStream(); $buf = New-Object byte[] 4096
                    Start-Sleep -Milliseconds 100
                    foreach ($l in $lines) { $b = [Text.Encoding]::ASCII.GetBytes($l); $s.Write($b, 0, $b.Length); Start-Sleep -Milliseconds 150; try { if ($s.DataAvailable) { [void]$s.Read($buf, 0, 4096) } } catch { } }
                    $c.Close()
                }
                catch { }
            }
            for ($i = 0; $i -lt 3; $i++) {
                Send-Lab 127.0.0.12 80 @("GET /general/status.html HTTP/1.1`r`nHost: impresora.lab`r`nAuthorization: Basic $b64`r`nConnection: close`r`n`r`n")
                Send-Lab 127.0.0.12 21 @("USER tecnico`r`n", "PASS $secretFtp`r`n", "QUIT`r`n")
                Send-Lab 127.0.0.11 23 @("admin`r`n", "router123`r`n")
                Send-Lab 127.0.0.14 6379 @("PING`r`n")
                Start-Sleep -Milliseconds 700
            }
        }
        $capture = {
            param([int]$Sec, [string]$If, [string]$Filter)
            $p = @{ Seconds = $Sec; Interface = $If; NoCompare = $true; Client = 'Laboratorio' }
            if ($Filter) { $p.HostFilter = $Filter }
            Invoke-FerTrafficCapture @p 6>$null
        }
        Write-Host "`n  Capturando el tráfico de loopback con Wireshark mientras un cliente inicia sesión en texto plano..." -ForegroundColor Cyan
        $job = Start-ThreadJob -ScriptBlock { param($repo, $cap, $sec, $if) Import-Module (Join-Path $repo 'FerToolkit.psd1') -Force; & ([scriptblock]::Create($cap)) $sec $if '' } -ArgumentList $repo, $capture.ToString(), 15, $loop
        Start-Sleep -Seconds 3
        & $client $b64 $secretFtp
        $cap = Receive-Job $job -Wait -AutoRemoveJob
        Test-Lab 'Tráfico' 'captura y análisis sin errores' { $cap.Estado -eq 'OK' -and (Test-Path $cap.Captura) }
        $tf = Get-Rules $cap.Carpeta
        $data = (Get-Content (Join-Path $cap.Carpeta 'audit.json') -Raw -Encoding UTF8 | ConvertFrom-Json).Collectors[0].Data
        Test-Lab 'Tráfico' 'credenciales HTTP en claro = Crítica' { @($tf | Where-Object { $_.Regla -eq 'TRAF-CREDENCIALES' -and $_.Hallazgo -match 'HTTP' }).Count -ge 1 }
        Test-Lab 'Tráfico' 'credenciales FTP en claro = Crítica' { @($tf | Where-Object { $_.Regla -eq 'TRAF-CREDENCIALES' -and $_.Hallazgo -match 'FTP' }).Count -ge 1 }
        Test-Lab 'Tráfico' 'Telnet, FTP y HTTP en texto plano = Alta' { $t = ($tf | Where-Object Regla -eq 'RED-TEXTO-PLANO').Hallazgo -join ' '; $t -match 'Telnet' -and $t -match 'FTP' -and $t -match 'HTTP' }
        Test-Lab 'Tráfico' 'registra el host HTTP sin cifrar (impresora.lab)' { @($data.HTTP_SinCifrar).Host -contains 'impresora.lab' }
        $leak = @(Get-ChildItem $cap.Carpeta -Recurse -File | Where-Object Extension -ne '.pcapng' | Select-String -SimpleMatch -Pattern $secretHttp, $b64, $secretFtp, 'router123')
        Test-Lab 'Privacidad' 'ninguna contraseña llega al informe, CSV, JSON ni resumen' { $leak.Count -eq 0 }
        Test-Lab 'Privacidad' 'la contraseña SÍ está en captura.pcapng (por eso es confidencial)' { [bool](Select-String -LiteralPath $cap.Captura -SimpleMatch -Pattern $secretFtp -Encoding ascii) }

        Write-Host "`n  Captura filtrada a una sola IP (el router 127.0.0.11)..." -ForegroundColor Cyan
        $job = Start-ThreadJob -ScriptBlock { param($repo, $cap, $sec, $if) Import-Module (Join-Path $repo 'FerToolkit.psd1') -Force; & ([scriptblock]::Create($cap)) $sec $if '127.0.0.11' } -ArgumentList $repo, $capture.ToString(), 12, $loop
        Start-Sleep -Seconds 3
        & $client $b64 $secretFtp
        $cap2 = Receive-Job $job -Wait -AutoRemoveJob
        $d2 = (Get-Content (Join-Path $cap2.Carpeta 'audit.json') -Raw -Encoding UTF8 | ConvertFrom-Json).Collectors[0].Data
        Test-Lab 'Tráfico' 'con -HostFilter solo aparece el tráfico de esa IP' { @($d2.Conversaciones).Count -ge 1 -and -not @($d2.Conversaciones | Where-Object { $_.A -ne '127.0.0.11' -and $_.B -ne '127.0.0.11' }).Count }

        Write-Host "`n  Análisis de la primera captura como archivo..." -ForegroundColor Cyan
        $file = Invoke-FerTrafficAnalysis $cap.Captura -Client 'Laboratorio' -NoCompare 6>$null
        Test-Lab 'Tráfico' 'el análisis de archivo da los mismos hallazgos' { $file.Hallazgos -eq $cap.Hallazgos -and $file.Hallazgos -gt 0 }
    }
}
finally {
    # ---- 6. limpieza y comprobación de que nada quedó fuera ----
    New-Item -ItemType File -Path (Join-Path $ctl 'stop') -Force | Out-Null
    if ($server) { if (-not $server.WaitForExit(8000)) { Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue } }
    Get-Job -ErrorAction SilentlyContinue | Remove-Job -Force -ErrorAction SilentlyContinue
}
Write-Host "`n  Comprobando que no quedó nada fuera del laboratorio..." -ForegroundColor Cyan
Test-Lab 'Aislamiento' 'el servidor de dispositivos simulados terminó' { $server -and $server.HasExited }
Test-Lab 'Aislamiento' 'los puertos del laboratorio quedaron libres' {
    $busy = 0
    foreach ($ep in '127.0.0.11:23', '127.0.0.12:21', '127.0.0.12:80', '127.0.0.14:2375', '127.0.0.15:5900', '127.0.0.16:502') {
        $ip, $p = $ep -split ':'; try { $l = New-Object System.Net.Sockets.TcpListener ([System.Net.IPAddress]::Parse($ip)), ([int]$p); $l.Start(); $l.Stop() } catch { $busy++ }
    }
    $busy -eq 0
}
Test-Lab 'Aislamiento' 'no quedan procesos de nmap, dumpcap ni tshark' { -not @(Get-Process nmap, dumpcap, tshark -ErrorAction SilentlyContinue | Where-Object { $_.Id -notin $procsBefore }).Count }
Test-Lab 'Aislamiento' 'tus informes reales no cambiaron' { (Get-Snap $realReports) -eq $before.Informes }
Test-Lab 'Aislamiento' 'tu configuración real no cambió' { (Get-Snap $realConfig) -eq $before.Config }

$kept = $null
if ($KeepReports) {
    $kept = Join-Path $repo 'tests\results\laboratorio-red'
    Remove-Item $kept -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Path $kept -Force | Out-Null
    Copy-Item (Join-Path $env:FER_REPORTS '*') $kept -Recurse -Force
    Get-ChildItem $kept -Recurse -Filter *.pcapng | Remove-Item -Force   # las capturas no se conservan
    $checks | Export-Csv (Join-Path $kept 'comprobaciones.csv') -NoTypeInformation -Encoding UTF8
}
foreach ($v in 'FER_REPORTS', 'FER_CONFIG', 'FER_SCRIPTS', 'FER_TOOLS') { Remove-Item "env:$v" -ErrorAction SilentlyContinue }
Remove-Module FerToolkit -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
Test-Lab 'Aislamiento' 'la carpeta del laboratorio se borró' { -not (Test-Path -LiteralPath $root) }

$fail = @($checks | Where-Object Resultado -eq 'FALLO').Count
Write-Host ("`n  RESULTADO: {0} de {1} comprobaciones correctas.{2}" -f ($checks.Count - $fail), $checks.Count, $(if ($kept) { " Informes copiados en $kept" })) -ForegroundColor $(if ($fail) { 'Red' } else { 'Green' })
exit $fail
