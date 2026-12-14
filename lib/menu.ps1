# menu.ps1 - interfaz interactiva numerada de Fer Toolkit. Solo presenta opciones y llama a los comandos públicos:
# no contiene lógica de auditoría ni de ejecución (así el menú y la línea de comandos se comportan igual).

$script:S = @{
    Target = $null; Targets = @(); Client = ''; Transport = 'WinRM'; UseSSL = $false; SkipCert = $false; UseCurrentUser = $false
    Credential = $null; UserName = $null; KeyFile = $null
    Port = 0; TargetIP = $null   # Port 0 = el estándar (5985 WinRM, 5986 HTTPS, 22 SSH)
    Days = 14; SampleSeconds = 0; VirusTotal = $false; UseTools = $false; ForAI = $false; DefenderScan = $false; DriverUpdateCheck = $true; ThrottleLimit = 4
    Recent = @()
    # Clave de VirusTotal: SOLO en memoria durante la sesión del menú (SecureString). No está en SettingKeys: nunca se guarda.
    VtKey = $null
}
$script:SettingKeys = 'Days', 'SampleSeconds', 'VirusTotal', 'UseTools', 'ForAI', 'DefenderScan', 'DriverUpdateCheck', 'ThrottleLimit'

#region ---- base de la interfaz ----
function Import-FerConfig {
    $c = Read-FerSettings
    if (-not $c) { return }
    foreach ($k in $script:SettingKeys) { if ($null -ne $c.$k) { $script:S[$k] = $c.$k } }
    if ($c.Recent) { $script:S.Recent = @($c.Recent | ForEach-Object { if ($_ -is [string]) { [pscustomobject]@{ Equipo = $_; Cliente = '' } } else { $_ } }) }
}

function Save-FerConfig {
    $v = @{}
    foreach ($k in $script:SettingKeys) { $v[$k] = $script:S[$k] }
    $v.Recent = @($script:S.Recent | Select-Object -First 8)
    $cfg = Read-FerSettings
    if ($cfg -and $cfg.ReportsRoot) { $v.ReportsRoot = $cfg.ReportsRoot }
    try { Save-FerSettings -Values $v } catch { }
}

function Show-FerScreen {
    param([string]$Title)
    if (-not [Console]::IsInputRedirected) { try { Clear-Host } catch { } }
    $line = '=' * 62
    Write-Host ''
    Write-Host "  $line" -ForegroundColor DarkCyan
    Write-Host '        FER TOOLKIT  ·  Herramienta de soporte técnico' -ForegroundColor Cyan
    if ($Title) { Write-Host "        $Title" -ForegroundColor White }
    Write-Host "  $line" -ForegroundColor DarkCyan
    Show-FerTargetLine
    if ($script:S.VtKey -and $script:S.VirusTotal) { Write-Host '   VirusTotal: activado (clave en memoria)' -ForegroundColor DarkGray }
    else { Write-Host '   VirusTotal: no se usa' -ForegroundColor DarkGray }
    Write-Host ''
}

function Show-FerTargetLine {
    $s = $script:S
    $client = if ($s.Client) { "  · cliente: $($s.Client)" } else { '' }
    if (@($s.Targets).Count -gt 1) { Write-Host "   Destino: $(@($s.Targets).Count) equipos ($((@($s.Targets) | Select-Object -First 3) -join ', ')...)$client" -ForegroundColor Green; return }
    if (-not $s.Target) { Write-Host '   Equipo destino: (ninguno)  -> elige uno con la opción 1 del menú principal' -ForegroundColor Yellow; return }
    if (Test-FerIsLocal $s.Target) { Write-Host "   Equipo destino: $($s.Target)  (este equipo, sin conexión remota)$client" -ForegroundColor Green; return }
    $ip = if ($s.TargetIP -and $s.TargetIP -ne $s.Target) { "  IP $($s.TargetIP)" } else { '' }
    Write-Host "   Equipo destino: $($s.Target)$ip  ($(Get-FerConnectionText))$client" -ForegroundColor Green
}

function Get-FerEffectivePort {
    # Puerto que se usará de verdad: el elegido, o el estándar del tipo de conexión.
    $s = $script:S
    if ($s.Port) { return [int]$s.Port }
    if ($s.Transport -eq 'SSH') { 22 } elseif ($s.UseSSL) { 5986 } else { 5985 }
}

function Get-FerConnectionText {
    $s = $script:S
    $kind = if ($s.Transport -eq 'SSH') { 'SSH' } elseif ($s.UseSSL) { 'WinRM HTTPS' } else { 'WinRM HTTP' }
    $who = if ($s.Transport -eq 'SSH') { $(if ($s.UserName) { ', usuario ' + $s.UserName }) } elseif ($s.UseCurrentUser) { ', sesión actual' } elseif ($s.Credential) { ', usuario ' + $s.Credential.UserName }
    "$kind, puerto $(Get-FerEffectivePort)$(if ($s.Port) { ' (personalizado)' })$who"
}

function Split-FerHostPort {
    # "equipo:8585" o "192.168.1.10:8585" -> equipo + puerto. Una IPv6 (varios ':') no se toca.
    param([string]$Name)
    if ($Name -match '^([^:\[\]]+):(\d{1,5})$' -and [int]$Matches[2] -ge 1 -and [int]$Matches[2] -le 65535) { return @($Matches[1], [int]$Matches[2]) }
    @($Name, 0)
}

function Resolve-FerTargetIP {
    param([string]$Name)
    $ip = $null
    if ([System.Net.IPAddress]::TryParse($Name, [ref]$ip)) { return $Name }
    try { ([System.Net.Dns]::GetHostAddresses($Name) | Where-Object AddressFamily -eq 'InterNetwork' | Select-Object -First 1).IPAddressToString } catch { $null }
}

function Write-FerOption {
    param([string]$Key, [string]$Text, [string]$Note)
    Write-Host ('   [{0,2}] ' -f $Key) -NoNewline -ForegroundColor Cyan
    Write-Host $Text -NoNewline
    if ($Note) { Write-Host "  $Note" -NoNewline -ForegroundColor DarkGray }
    Write-Host ''
}

function Read-FerChoice {
    param([string[]]$Valid, [string]$Prompt = 'Elige una opción')
    while ($true) {
        $a = Read-Host "`n  $Prompt [$($Valid[0])-$($Valid[-1])]"
        if ($null -eq $a) { return '0' }
        $a = $a.Trim()
        if ($a -in $Valid) { return $a }
        Write-Host '   Opción no válida.' -ForegroundColor Yellow
    }
}

function Read-FerYesNo {
    param([string]$Question)
    $a = Read-Host "  $Question (S/N)"
    return ([string]$a -match '^(s|si|sí|y|yes)$')
}

function Read-FerText { param([string]$Prompt) $v = Read-Host "  $Prompt"; if ($null -eq $v) { '' } else { $v.Trim().Trim('"') } }
function Wait-FerKey { [void](Read-Host '  Pulsa Enter para continuar') }
function Invoke-FerSafe { param([scriptblock]$Action) try { & $Action } catch { Write-Host "`n   ERROR: $($_.Exception.Message)" -ForegroundColor Red } }
function Show-FerYesNo { param([bool]$v) if ($v) { 'SÍ' } else { 'NO' } }

function Test-FerVtKeyFormat {
    # Las claves de la API de VirusTotal son 64 caracteres hexadecimales. Se comprueba sin enviarla a ningún sitio.
    param([string]$Key)
    $Key -match '^[0-9a-fA-F]{64}$'
}

function ConvertTo-FerSecureString {
    # Texto -> SecureString carácter a carácter (sin ConvertTo-SecureString -AsPlainText, que PSScriptAnalyzer marca como error).
    param([string]$Text)
    $s = New-Object System.Security.SecureString
    foreach ($c in $Text.ToCharArray()) { $s.AppendChar($c) }
    $s.MakeReadOnly()
    $s
}

function Read-FerSecret {
    # Lee un secreto sin mostrarlo. Con la entrada redirigida (pruebas, scripts) -AsSecureString no lee líneas: se lee normal.
    param([string]$Prompt)
    if ([Console]::IsInputRedirected) {
        $v = Read-Host "  $Prompt"
        if (-not $v) { return $null }
        return (ConvertTo-FerSecureString $v.Trim())
    }
    $s = Read-FerMaskedLine $Prompt
    if (-not $s -or $s.Length -eq 0) { return $null }
    $s
}

function Request-FerVtKey {
    # Pide la clave de VirusTotal para esta sesión del menú. Enter = no usar VirusTotal. Devuelve $true si hay clave.
    param([switch]$Startup)
    if ($env:FER_VT_KEY -and (Test-FerVtKeyFormat $env:FER_VT_KEY)) {
        $script:S.VtKey = ConvertTo-FerSecureString $env:FER_VT_KEY
        $script:S.VirusTotal = $true
        if ($Startup) { Write-Host '   VirusTotal: se usará la clave de la variable FER_VT_KEY de esta sesión.' -ForegroundColor Green }
        return $true
    }
    if ($Startup) { Show-FerScreen 'VirusTotal' }
    Write-Host '   Fer Toolkit puede consultar en VirusTotal los HASHES de los ejecutables sospechosos (nunca envía archivos).' -ForegroundColor Gray
    Write-Host '   La clave se guarda solo en memoria mientras el menú esté abierto; no se escribe en disco.' -ForegroundColor Gray
    Write-Host '   Se consigue gratis en virustotal.com -> tu perfil -> API Key.' -ForegroundColor Gray
    Write-Host '   Para pegarla: Ctrl+V, Shift+Insert o clic derecho. Se verán asteriscos.' -ForegroundColor Gray
    Write-Host ''
    for ($i = 1; $i -le 3; $i++) {
        $sec = Read-FerSecret 'Clave API de VirusTotal (Enter = no usar VirusTotal)'
        if (-not $sec) {
            $script:S.VtKey = $null; $script:S.VirusTotal = $false
            Write-Host '   VirusTotal desactivado para esta sesión (puedes activarlo en Herramientas y ayuda).' -ForegroundColor Gray
            return $false
        }
        $plain = (New-Object System.Management.Automation.PSCredential 'vt', $sec).GetNetworkCredential().Password
        $ok = Test-FerVtKeyFormat $plain
        $plain = $null
        if ($ok) {
            $script:S.VtKey = $sec; $script:S.VirusTotal = $true
            Write-Host '   VirusTotal activado para esta sesión.' -ForegroundColor Green
            return $true
        }
        Write-Host '   La clave no es válida: debe tener 64 caracteres (0-9, a-f). Vuelve a pegarla o pulsa Enter para no usarla.' -ForegroundColor Yellow
    }
    $script:S.VtKey = $null; $script:S.VirusTotal = $false
    Write-Host '   VirusTotal desactivado para esta sesión.' -ForegroundColor Gray
    $false
}
function Get-FerRange { param([int]$From, [int]$To) @($From..$To | ForEach-Object { "$_" }) }
#endregion

#region ---- seleccionar destino ----
function Read-FerPort {
    # Pregunta el puerto; Enter = el sugerido. Se guarda 0 cuando es el estándar del tipo de conexión.
    param([int]$Suggested)
    $s = $script:S
    $s.Port = 0
    $std = Get-FerEffectivePort
    $def = if ($Suggested) { $Suggested } else { $std }
    for ($i = 0; $i -lt 3; $i++) {
        $v = Read-FerText "Puerto (Enter = $def$(if ($def -eq $std) { ', el estándar' }))"
        if (-not $v) { $v = "$def" }
        if ($v -match '^\d{1,5}$' -and [int]$v -ge 1 -and [int]$v -le 65535) {
            $s.Port = if ([int]$v -eq $std) { 0 } else { [int]$v }
            return
        }
        Write-Host '   Puerto no válido (1-65535).' -ForegroundColor Yellow
    }
}

function Read-FerConnection {
    param([int]$SuggestedPort)
    $s = $script:S
    $s.Credential = $null; $s.UseCurrentUser = $false; $s.UseSSL = $false; $s.SkipCert = $false; $s.UserName = $null; $s.KeyFile = $null; $s.Port = 0
    Write-Host "`n   Tipo de conexión:"
    Write-FerOption '1' 'WinRM (HTTP, puerto 5985)' '- el más común; después puedes indicar otro puerto'
    Write-FerOption '2' 'WinRM seguro (HTTPS, puerto 5986)'
    Write-FerOption '3' 'SSH' '- requiere PowerShell 7 y OpenSSH en el destino'
    $choice = Read-FerChoice '1', '2', '3'
    if ($choice -eq '2') { $s.UseSSL = $true }
    if ($choice -eq '3') { $s.Transport = 'SSH' } else { $s.Transport = 'WinRM' }
    Read-FerPort -Suggested $SuggestedPort
    switch ($choice) {
        '1' { $s.Transport = 'WinRM' }
        '2' { $s.Transport = 'WinRM'; $s.UseSSL = $true; $s.SkipCert = (Read-FerYesNo 'Certificado autofirmado: ¿omitir la validación?') }
        '3' {
            $s.Transport = 'SSH'
            $u = Read-FerText 'Usuario SSH (Enter = el actual)'; if ($u) { $s.UserName = $u }
            $k = Read-FerText 'Ruta de la clave privada (Enter = ninguna)'; if ($k) { $s.KeyFile = $k }
        }
    }
    if ($s.Transport -eq 'WinRM') {
        Write-Host "`n   Autenticación:"
        Write-FerOption '1' 'Escribir usuario y contraseña' '- equipos sueltos o dominio (DOMINIO\usuario)'
        Write-FerOption '2' 'Usar mi sesión actual' '- dominio, Kerberos'
        if ((Read-FerChoice '1', '2') -eq '2') { $s.UseCurrentUser = $true }
        else { $s.Credential = Get-Credential -Message 'Credenciales para el equipo destino' }
    }
}

function Set-FerTargets {
    param([string[]]$Names, [string]$Client, [int]$Port)
    $s = $script:S
    # "equipo:puerto" indica un puerto propio (el primero que aparezca se propone para toda la conexión)
    $clean = @()
    foreach ($n in @($Names | Where-Object { $_ })) { $hp = Split-FerHostPort $n.Trim(); $clean += $hp[0]; if ($hp[1] -and -not $Port) { $Port = $hp[1] } }
    $Names = @($clean | Select-Object -Unique)
    if (-not $Names.Count) { Write-Host '   No se indicó ningún equipo.' -ForegroundColor Yellow; return $false }
    $s.Targets = $Names
    $s.Target = $(if ($Names.Count -eq 1) { $Names[0] } else { $null })
    $s.Client = $Client
    $s.TargetIP = $null
    if ($Names.Count -eq 1 -and (Test-FerIsLocal $Names[0])) {
        $s.Target = 'localhost'; $s.Targets = @('localhost'); $s.Credential = $null; $s.UseCurrentUser = $false; $s.UseSSL = $false; $s.Transport = 'WinRM'; $s.Port = 0
        Write-Host '   Destino: este equipo (sin conexión remota).' -ForegroundColor Green
        return $true
    }
    if ($Names.Count -eq 1) {
        $s.TargetIP = Resolve-FerTargetIP $Names[0]
        if ($s.TargetIP) { Write-Host "   $($Names[0]) -> IP $($s.TargetIP)" -ForegroundColor Gray }
        else { Write-Host "   No se pudo resolver la IP de $($Names[0]) (se intentará igualmente)." -ForegroundColor Yellow }
    }
    if (@($Names | Where-Object { -not (Test-FerIsLocal $_) }).Count) { Read-FerConnection -SuggestedPort $Port }
    if ($Names.Count -eq 1) {
        $entry = [pscustomobject]@{ Equipo = $Names[0]; Cliente = $Client; Puerto = [int]$s.Port }
        $s.Recent = @(@($entry) + @($s.Recent | Where-Object { $_.Equipo -ne $Names[0] }) | Select-Object -First 8)
        Save-FerConfig
    }
    Write-Host "   Conexión: $(Get-FerConnectionText)" -ForegroundColor Green
    $true
}

function Select-FerTarget {
    $s = $script:S
    Show-FerScreen 'Elegir equipo(s) destino'
    Write-FerOption '1' 'Un equipo' '- nombre, IP o "local"; con otro puerto: IP:puerto'
    Write-FerOption '2' 'Varios equipos' '- escribir separados por coma'
    Write-FerOption '3' 'Lista desde archivo' '- .txt (uno por línea) o .csv (columna Equipo)'
    Write-FerOption '4' 'Equipos del dominio (Active Directory)' '- desde un equipo unido al dominio'
    $recent = @($s.Recent)
    for ($i = 0; $i -lt $recent.Count; $i++) {
        $rp = if ($recent[$i].Puerto) { ":$($recent[$i].Puerto)" } else { '' }
        Write-FerOption "$($i + 5)" "Reciente: $($recent[$i].Equipo)$rp" $(if ($recent[$i].Cliente) { "- $($recent[$i].Cliente)" })
    }
    Write-FerOption '0' 'Volver'
    $c = Read-FerChoice (@('0') + (Get-FerRange 1 (4 + $recent.Count)))
    if ($c -eq '0') { return }
    $names = @(); $client = $s.Client; $port = 0
    switch ($c) {
        '1' { $names = @(Read-FerText 'Equipo (nombre, IP o "local"; otro puerto: 192.168.1.10:8585)') }
        '2' { $names = @((Read-FerText 'Equipos separados por coma') -split '[,;\s]+') }
        '3' { $f = Read-FerText 'Ruta del archivo'; if ($f) { Invoke-FerSafe { $script:__r = Read-FerComputerList $f }; $names = @($script:__r); $script:__r = $null } }
        '4' {
            $days = Read-FerText 'Activos en los últimos días (Enter = 30)'; if ($days -notmatch '^\d+$') { $days = 30 }
            $ou = Read-FerText 'Unidad organizativa (Enter = todo el dominio)'
            Invoke-FerSafe { $script:__r = @(Get-FerADComputer -ActiveDays ([int]$days) -SearchBase $ou | ForEach-Object Equipo) }
            $names = @($script:__r); $script:__r = $null
            Write-Host "   Encontrados: $($names.Count) equipos." -ForegroundColor Gray
        }
        default { $r = $recent[[int]$c - 5]; $names = @($r.Equipo); $client = [string]$r.Cliente; if ($r.Puerto) { $port = [int]$r.Puerto } }
    }
    if ([int]$c -le 4) {
        $cl = Read-FerText "Cliente (para agrupar informes; Enter = $(if ($s.Client) { "'$($s.Client)'" } else { 'ninguno' }), '-' = ninguno)"
        if ($cl -eq '-') { $client = '' } elseif ($cl) { $client = $cl }
    }
    if (-not (Set-FerTargets -Names $names -Client $client -Port $port)) { Wait-FerKey; return }
    if ($s.Target -and -not (Test-FerIsLocal $s.Target)) {
        Write-Host ''
        if (Read-FerYesNo '¿Comprobar ahora los puertos del destino?') { Invoke-FerTargetCheck }
    }
    Wait-FerKey
}

function Invoke-FerTargetCheck {
    # Comprueba los puertos habituales y, si se eligió uno propio, también ese.
    $s = $script:S
    $p = @{ ComputerName = $s.Target }
    if ($s.Port) { $p.Port = [int]$s.Port }
    Write-Host "   Comprobando $($s.Target)$(if ($s.TargetIP -and $s.TargetIP -ne $s.Target) { " ($($s.TargetIP))" }), conexión elegida: $(Get-FerConnectionText)" -ForegroundColor Gray
    Invoke-FerSafe { Test-FerTarget @p | Format-List | Out-Host }
}

function Test-FerTargetReady {
    param([switch]$Single)
    if ($Single -and @($script:S.Targets).Count -gt 1) {
        Write-Host "`n   Esta opción trabaja con un solo equipo. Elige uno con la opción 1 del menú principal." -ForegroundColor Yellow
        Wait-FerKey; return $false
    }
    if ($script:S.Target -or @($script:S.Targets).Count) { return $true }
    Write-Host "`n   Primero elige un equipo destino (opción 1 del menú principal)." -ForegroundColor Yellow
    Wait-FerKey; return $false
}

function Get-FerConnSplat {
    $s = $script:S
    $c = @{ Transport = $s.Transport }
    if ($s.UseSSL) { $c.UseSSL = $true }
    if ($s.SkipCert) { $c.SkipCertCheck = $true }
    if ($s.UseCurrentUser) { $c.UseCurrentUser = $true } elseif ($s.Credential) { $c.Credential = $s.Credential }
    if ($s.UserName) { $c.UserName = $s.UserName }
    if ($s.KeyFile) { $c.KeyFilePath = $s.KeyFile }
    if ($s.Port) { $c.Port = [int]$s.Port }
    if ($s.Client) { $c.Client = $s.Client }
    $c
}
#endregion

#region ---- auditoria ----
function Start-FerAuditRun {
    param([string[]]$Modules, [switch]$ForceVirusTotal, [int]$Sample = -1, [switch]$Hayabusa, [switch]$Forensic, [switch]$NoTools)
    if (-not (Test-FerTargetReady)) { return }
    $s = $script:S
    $p = Get-FerConnSplat
    if ($Modules) { $p.Modules = $Modules }
    $p.Days = [int]$s.Days
    if ($s.UseTools -and -not $NoTools) { $p.UseTools = $true }
    if ($Hayabusa) { $p.Hayabusa = $true }
    if ($Forensic) { $p.Forensic = $true }
    if ($s.VirusTotal -or $ForceVirusTotal) {
        # Sin clave en memoria se pregunta ahora; si no se da, la auditoría sigue sin VirusTotal.
        if ($s.VtKey -or (Request-FerVtKey)) { $p.VirusTotal = $true; $p.VtKey = $s.VtKey }
        else { Write-Host '   Se audita sin VirusTotal.' -ForegroundColor Gray }
    }
    if ($s.ForAI) { $p.ForAI = $true }
    if ($s.DefenderScan) { $p.DefenderScan = $true }
    if (-not $s.DriverUpdateCheck) { $p.NoDriverUpdateCheck = $true }
    Write-Host ''
    if (@($s.Targets).Count -gt 1) {
        $p.ComputerName = @($s.Targets); $p.ThrottleLimit = [int]$s.ThrottleLimit
        $script:__r = $null
        Invoke-FerSafe { $script:__r = Invoke-FerAuditBatch @p }
        $r = $script:__r; $script:__r = $null
        if ($r) {
            Write-Host "`n   Equipos auditados: $($r.Correctos) de $($r.Equipos)" -ForegroundColor $(if ($r.Fallidos) { 'Yellow' } else { 'Green' })
            if ($r.Rarezas) { Write-Host "   Rarezas entre equipos: $($r.Rarezas)" -ForegroundColor Cyan }
            if (Read-FerYesNo '¿Abrir el índice del lote?') { Start-Process $r.Indice }
        }
        else { Wait-FerKey }
        return
    }
    $p.SampleSeconds = if ($Sample -ge 0) { $Sample } else { [int]$s.SampleSeconds }
    $p.ComputerName = $s.Target
    $p.PassThru = $true
    $script:__r = $null
    Invoke-FerSafe { $script:__r = Invoke-FerAudit @p }
    $r = $script:__r; $script:__r = $null
    if (-not $r) { Wait-FerKey; return }
    Write-Host ''
    Write-Host "   Hallazgos a revisar: $($r.Hallazgos)" -ForegroundColor $(if ($r.Hallazgos) { 'Yellow' } else { 'Green' })
    $rc = @{ 'Alto' = 'Red'; 'Medio' = 'Yellow'; 'Bajo' = 'Green'; 'Sin riesgo' = 'Green' }[[string]$r.NivelRiesgo]
    if ($rc) { Write-Host "   Riesgo: $($r.Riesgo)/100 ($($r.NivelRiesgo))$(if ($null -ne $r.RiesgoAnterior) { " - antes $($r.RiesgoAnterior)/100" })" -ForegroundColor $rc }
    if ($r.Cambios) { Write-Host "   Desde la auditoría anterior: $($r.Nuevos) nuevos, $($r.Resueltos) resueltos." -ForegroundColor Cyan }
    else { Write-Host '   Primera auditoría de este equipo (la próxima se comparará con esta).' -ForegroundColor Gray }
    Write-Host "   Limpieza del equipo remoto: $($r.Limpieza)" -ForegroundColor Gray
    Write-Host "   Carpeta: $($r.Carpeta)" -ForegroundColor Gray
    Write-Host ''
    Write-FerOption '1' 'Abrir el informe (HTML)'
    Write-FerOption '2' 'Ver el resumen aquí'
    Write-FerOption '3' 'Abrir la carpeta'
    Write-FerOption '4' 'Ver los cambios desde la auditoría anterior' $(if (-not $r.Cambios) { '- no hay anterior' })
    Write-FerOption '0' 'Volver'
    switch (Read-FerChoice '0', '1', '2', '3', '4') {
        '1' { Start-Process $r.Informe }
        '2' { Get-Content -LiteralPath (Join-Path $r.Carpeta 'resumen.txt') -Encoding UTF8 | ForEach-Object { Write-Host "   $_" }; Wait-FerKey }
        '3' { Start-Process $r.Carpeta }
        '4' { if ($r.Cambios) { Start-Process $r.Cambios } }
    }
}

function Show-FerAuditSettings {
    while ($true) {
        $s = $script:S
        Show-FerScreen 'Ajustes de auditoría'
        Write-FerOption '1' 'Días de historial (eventos, conectividad, forense)' "[$($s.Days)]"
        Write-FerOption '2' 'Muestreo de red en vivo, segundos (0 = ninguno)' "[$($s.SampleSeconds)]"
        Write-FerOption '3' 'Consultar VirusTotal (solo hashes)' "[$(Show-FerYesNo $s.VirusTotal)]"
        Write-FerOption '4' 'Usar Autoruns (requiere instalar herramientas)' "[$(Show-FerYesNo $s.UseTools)]"
        Write-FerOption '5' 'Generar resumen anonimizado para IA' "[$(Show-FerYesNo $s.ForAI)]"
        Write-FerOption '6' 'Escaneo de Defender sobre Descargas (puede poner en cuarentena)' "[$(Show-FerYesNo $s.DefenderScan)]"
        Write-FerOption '7' 'Buscar drivers pendientes en Windows Update' "[$(Show-FerYesNo $s.DriverUpdateCheck)]"
        Write-FerOption '8' 'Equipos a la vez en auditorías de lote' "[$($s.ThrottleLimit)]"
        Write-FerOption '0' 'Volver'
        switch (Read-FerChoice (Get-FerRange 0 8)) {
            '0' { Save-FerConfig; return }
            '1' { $v = Read-FerText 'Días (1-365)'; if ($v -match '^\d+$' -and [int]$v -ge 1 -and [int]$v -le 365) { $s.Days = [int]$v } }
            '2' { $v = Read-FerText 'Segundos (0-3600)'; if ($v -match '^\d+$' -and [int]$v -le 3600) { $s.SampleSeconds = [int]$v } }
            '3' { if ($s.VirusTotal) { $s.VirusTotal = $false } elseif ($s.VtKey) { $s.VirusTotal = $true } else { [void](Request-FerVtKey) } }
            '4' { $s.UseTools = -not $s.UseTools }
            '5' { $s.ForAI = -not $s.ForAI }
            '6' { $s.DefenderScan = -not $s.DefenderScan }
            '7' { $s.DriverUpdateCheck = -not $s.DriverUpdateCheck }
            '8' { $v = Read-FerText 'Equipos a la vez (1-16)'; if ($v -match '^\d+$' -and [int]$v -ge 1 -and [int]$v -le 16) { $s.ThrottleLimit = [int]$v } }
        }
    }
}

function Show-FerAuditMenu {
    while ($true) {
        Show-FerScreen 'AUDITORÍA  (solo lectura)'
        Write-FerOption '1' 'Auditoría completa' '- todos los módulos'
        Write-FerOption '2' 'Auditoría rápida' '- sistema, procesos, persistencia, seguridad, salud'
        Write-FerOption '3' 'Conectividad en el tiempo' '- caídas de red, historial + muestreo opcional'
        Write-FerOption '4' 'Descargas y virus' '- archivos, origen, firma, VirusTotal'
        Write-FerOption '5' 'Drivers'
        Write-FerOption '6' 'VPN y su configuración'
        Write-FerOption '7' 'Persistencia y eventos de seguridad'
        Write-FerOption '8' 'Salud del hardware' '- disco, batería, pantallazos azules, temperaturas'
        Write-FerOption '9' 'Configuraciones peligrosas' '- permisos de servicios, UAC, SMBv1, LAPS...'
        Write-FerOption '10' 'Active Directory' '- apunta al controlador de dominio'
        Write-FerOption '11' 'Eventos con reglas Sigma (Hayabusa)' '- requiere instalar herramientas'
        Write-FerOption '12' 'Recolección forense' '- evtx, prefetch, tareas, Amcache, SRUM -> ZIP'
        Write-FerOption '13' 'Personalizada' '- eliges los módulos'
        Write-FerOption '14' 'Ajustes de auditoría' "- días: $($script:S.Days), VirusTotal: $(Show-FerYesNo $script:S.VirusTotal)"
        Write-FerOption '15' 'Comprobación rápida (semáforo)' '- 13 controles básicos en unos 20 segundos'
        Write-FerOption '16' 'Inventario y licencias' '- hardware, Windows/Office, soporte, Windows 11'
        Write-FerOption '17' 'Cumplimiento CIS' '- línea base de buenas prácticas (como administrador)'
        Write-FerOption '0' 'Volver'
        switch (Read-FerChoice (Get-FerRange 0 17)) {
            '0' { return }
            '1' { Start-FerAuditRun }
            '2' { Start-FerAuditRun -Modules system, processes, persistence, security, health }
            '3' {
                $v = Read-FerText '¿Segundos de muestreo en vivo? (Enter = ajuste actual, 0 = solo historial)'
                if ($v -match '^\d+$') { Start-FerAuditRun -Modules connectivity -Sample ([int]$v) } else { Start-FerAuditRun -Modules connectivity }
            }
            '4' { Start-FerAuditRun -Modules downloads, processes, persistence -ForceVirusTotal }
            '5' { Start-FerAuditRun -Modules drivers }
            '6' { Start-FerAuditRun -Modules vpn }
            '7' { Start-FerAuditRun -Modules persistence, security }
            '8' { Start-FerAuditRun -Modules health }
            '9' { Start-FerAuditRun -Modules hardening }
            '10' { Start-FerAuditRun -Modules ad }
            '11' { Start-FerAuditRun -Modules system -Hayabusa -NoTools }
            '12' { Start-FerAuditRun -Modules system -Forensic -NoTools }
            '13' {
                $names = @($script:CollectorOrder)
                Write-Host ''
                for ($i = 0; $i -lt $names.Count; $i++) { Write-FerOption "$($i + 1)" $script:Collectors[$names[$i]].Title }
                $v = Read-FerText 'Números separados por coma (ej. 1,4,7)'
                $sel = @($v -split '[,\s]+' | Where-Object { $_ -match '^\d+$' -and [int]$_ -ge 1 -and [int]$_ -le $names.Count } | ForEach-Object { $names[[int]$_ - 1] } | Select-Object -Unique)
                if ($sel.Count) { Start-FerAuditRun -Modules $sel } else { Write-Host '   Nada seleccionado.' -ForegroundColor Yellow; Wait-FerKey }
            }
            '14' { Show-FerAuditSettings }
            '15' { Start-FerAuditRun -Modules system, hardening, inventory }
            '16' { Start-FerAuditRun -Modules inventory }
            '17' { Start-FerAuditRun -Modules compliance }
        }
    }
}
#endregion

#region ---- ejecutar ----
function Start-FerExecRun {
    param([hashtable]$Extra, [string]$What, [switch]$ReadOnly)
    if (-not (Test-FerTargetReady -Single)) { return }
    Write-Host ''
    if ($ReadOnly) { Write-Host "   Consulta en $($script:S.Target): $What (no cambia nada)" -ForegroundColor Gray }
    else {
        Write-Host "   Se va a ejecutar en $($script:S.Target): $What" -ForegroundColor Yellow
        Write-Host '   Esta acción MODIFICA el equipo remoto.' -ForegroundColor Yellow
        Write-Host '   Primero se creará un punto de restauración; si falla, no se ejecuta nada sin preguntarte.' -ForegroundColor Gray
        if (-not (Read-FerYesNo '¿Continuar?')) { Write-Host '   Cancelado.' -ForegroundColor Gray; Wait-FerKey; return }
    }
    $p = Get-FerConnSplat
    $p.ComputerName = $script:S.Target
    foreach ($k in $Extra.Keys) { $p[$k] = $Extra[$k] }
    $script:__r = $null
    Invoke-FerSafe { $script:__r = Invoke-FerExec @p }
    $r = $script:__r; $script:__r = $null
    if ($r -and $r.SinPuntoRestauracion) {
        Write-Host ''
        Write-Host "   No se pudo crear el punto de restauración en $($script:S.Target)." -ForegroundColor Red
        Write-Host "   $($r.PuntoRestauracion)" -ForegroundColor Yellow
        Write-Host '   No se ha ejecutado nada.' -ForegroundColor Yellow
        if (Read-FerYesNo '¿Ejecutar de todos modos SIN punto de restauración?') {
            $p.AllowNoRestorePoint = $true
            Invoke-FerSafe { $script:__r = Invoke-FerExec @p }
            $r = $script:__r; $script:__r = $null
        }
        else { Write-Host '   Cancelado.' -ForegroundColor Gray; Wait-FerKey; return }
    }
    if ($r) {
        Write-Host ''
        if (-not $ReadOnly) { Write-Host "   $($r.PuntoRestauracion)" -ForegroundColor $(if ($r.PuntoRestauracion -like '*creado n.º*') { 'Green' } else { 'Yellow' }) }
        Write-Host '   --- Salida ---' -ForegroundColor DarkCyan
        ($r.Salida -split "`r?`n") | Select-Object -First 80 | ForEach-Object { Write-Host "   $_" }
        Write-Host "   Estado: $($r.Estado)" -ForegroundColor $(if ($r.Estado -eq 'OK') { 'Green' } else { 'Yellow' })
        if ($r.Reinicio) {
            Write-Host "   $($r.Reinicio)" -ForegroundColor Yellow
            if ($r.Reinicio -like 'El equipo necesita*' -and (Read-FerYesNo '¿Programar el reinicio del equipo en 5 minutos?')) {
                $q = Get-FerConnSplat; $q.ComputerName = $script:S.Target; $q.Command = 'shutdown /r /t 300 /c "Fer Toolkit: reinicio programado por soporte tecnico"'; $q.NoRestorePoint = $true
                Invoke-FerSafe { [void](Invoke-FerExec @q) }
            }
        }
        Write-Host "   Log: $($r.Log)" -ForegroundColor Gray
    }
    Wait-FerKey
}

function Show-FerWingetMenu {
    Show-FerScreen 'Instalar con winget'
    Write-FerOption '1' 'Buscar un programa' '- muestra el Id para instalar'
    Write-FerOption '2' 'Instalar por Id' '- ej. 7zip.7zip, Google.Chrome, Adobe.Acrobat.Reader.64-bit'
    Write-FerOption '3' 'Actualizar todos los programas'
    Write-FerOption '4' 'Instalar un paquete de programas' '- varios de una vez (catalog\bundles.json)'
    Write-FerOption '0' 'Volver'
    switch (Read-FerChoice '0', '1', '2', '3', '4') {
        '1' { $q = Read-FerText 'Qué buscar'; if ($q -match '^[\w\.\-\+ ]{2,60}$') { Start-FerExecRun @{ WingetSearch = $q } "buscar '$q' en winget" -ReadOnly } elseif ($q) { Write-Host '   Texto no válido (letras, números, punto, guion; 2-60).' -ForegroundColor Yellow; Wait-FerKey } }
        '2' { $id = Read-FerText 'Id del paquete'; if ($id -match '^[A-Za-z0-9][\w\.\-\+]{1,99}$') { Start-FerExecRun @{ WingetInstall = $id } "instalar $id con winget" } elseif ($id) { Write-Host '   Id no válido.' -ForegroundColor Yellow; Wait-FerKey } }
        '3' { Start-FerExecRun @{ WingetUpgradeAll = $true } 'actualizar todos los programas con winget' }
        '4' {
            $b = @(Get-FerBundle)
            Write-Host ''
            for ($i = 0; $i -lt $b.Count; $i++) { Write-FerOption "$($i + 1)" $b[$i].Titulo "- $($b[$i].Programas)" }
            Write-FerOption '0' 'Volver'
            $c = Read-FerChoice (@('0') + (Get-FerRange 1 $b.Count))
            if ($c -ne '0') { $x = $b[[int]$c - 1]; Start-FerExecRun @{ WingetBundle = $x.Id } "instalar el paquete «$($x.Titulo)»: $($x.Programas)" }
        }
    }
}

function Show-FerWindowsUpdateMenu {
    Show-FerScreen 'Windows Update'
    Write-FerOption '1' 'Ver actualizaciones pendientes'
    Write-FerOption '2' 'Instalar actualizaciones'
    Write-FerOption '3' 'Instalar actualizaciones y drivers'
    Write-FerOption '4' 'Instalar excepto algunas KB' '- p. ej. una actualización que da problemas'
    Write-FerOption '5' 'Ver el historial' '- qué se instaló, cuándo y si falló'
    Write-FerOption '0' 'Volver'
    switch (Read-FerChoice '0', '1', '2', '3', '4', '5') {
        '1' { Start-FerExecRun @{ WindowsUpdateSearch = $true; IncludeDrivers = $true } 'buscar actualizaciones' -ReadOnly }
        '2' { Start-FerExecRun @{ WindowsUpdateInstall = $true } 'instalar actualizaciones de Windows (puede tardar)' }
        '3' { Start-FerExecRun @{ WindowsUpdateInstall = $true; IncludeDrivers = $true } 'instalar actualizaciones y drivers (puede tardar)' }
        '4' {
            $kbs = @((Read-FerText 'KB a excluir, separadas por coma (ej. KB5034441)') -split '[,;\s]+' | Where-Object { $_ })
            $bad = @($kbs | Where-Object { $_ -notmatch '^(KB)?\d{6,8}$' })
            if (-not $kbs.Count -or $bad.Count) { Write-Host "   KB no válidas: $($bad -join ', ')" -ForegroundColor Yellow; Wait-FerKey }
            else { Start-FerExecRun @{ WindowsUpdateInstall = $true; ExcludeKB = $kbs } "instalar actualizaciones excepto $($kbs -join ', ')" }
        }
        '5' { Start-FerExecRun @{ WindowsUpdateHistory = $true } 'historial de Windows Update' -ReadOnly }
    }
}

function Show-FerRecipesMenu {
    $recipes = @(Get-FerRecipe)
    Show-FerScreen 'Recetas de reparación'
    for ($i = 0; $i -lt $recipes.Count; $i++) { Write-FerOption "$($i + 1)" $recipes[$i].Descripcion $(if ($recipes[$i].Reinicio) { '- requiere reinicio' }) }
    $n = $recipes.Count
    Write-FerOption "$($n + 1)" 'Reparar Windows: DISM + SFC' '- 30-60 min'
    Write-FerOption "$($n + 2)" 'Solo DISM (RestoreHealth)'
    Write-FerOption "$($n + 3)" 'Solo SFC (/scannow)'
    Write-FerOption '0' 'Volver'
    $c = Read-FerChoice (Get-FerRange 0 ($n + 3))
    if ($c -eq '0') { return }
    $k = [int]$c
    if ($k -le $n) {
        $r = $recipes[$k - 1]
        if ($r.Aviso) { Write-Host "`n   Aviso: $($r.Aviso)" -ForegroundColor Yellow }
        Start-FerExecRun @{ Recipe = $r.Nombre } $r.Descripcion
    }
    elseif ($k -eq $n + 1) { Start-FerExecRun @{ Action = 'RepairWindows' } 'DISM /RestoreHealth + SFC /scannow (puede tardar 30-60 min)' }
    elseif ($k -eq $n + 2) { Start-FerExecRun @{ Action = 'Dism' } 'DISM /Online /Cleanup-Image /RestoreHealth' }
    else { Start-FerExecRun @{ Action = 'Sfc' } 'SFC /scannow' }
}

function Show-FerTweaksMenu {
    $all = @(Get-FerTweak)
    Show-FerScreen 'Ajustes del sistema (con deshacer)'
    Write-Host '   Se guarda el valor original de cada ajuste para poder deshacerlo uno a uno.' -ForegroundColor Gray
    Write-Host '   Los hallazgos del informe indican en «Remedio» qué ajuste los corrige.' -ForegroundColor Gray
    Write-Host ''
    for ($i = 0; $i -lt $all.Count; $i++) { Write-FerOption "$($i + 1)" $all[$i].Titulo "- $($all[$i].Categoria)$(if ($all[$i].Reinicio) { ', requiere reinicio' })" }
    Write-Host ''
    Write-FerOption 'D' 'Deshacer ajustes aplicados antes con Fer Toolkit'
    Write-FerOption '0' 'Volver'
    $v = Read-FerText 'Números separados por coma, D o 0'
    if (-not $v -or $v -eq '0') { return }
    $undo = $v -match '^[dD]$'
    if ($undo) { $v = Read-FerText 'Números de los ajustes a DESHACER, separados por coma' }
    $sel = @($v -split '[,\s]+' | Where-Object { $_ -match '^\d+$' -and [int]$_ -ge 1 -and [int]$_ -le $all.Count } | ForEach-Object { $all[[int]$_ - 1] } | Select-Object -Unique -Property Id, Titulo)
    if (-not $sel.Count) { Write-Host '   Nada seleccionado.' -ForegroundColor Yellow; Wait-FerKey; return }
    $ids = @($sel.Id)
    if ($undo) { Start-FerExecRun @{ UndoTweak = $ids } "deshacer: $(($sel.Titulo) -join '; ')" }
    else { Start-FerExecRun @{ Tweak = $ids } "aplicar: $(($sel.Titulo) -join '; ')" }
}

function Show-FerLibraryMenu {
    $lib = @(Get-FerScriptLibrary)
    $dir = Get-FerScriptsDir
    if (-not $lib.Count) {
        Write-Host "`n   No hay scripts. Copia tus .ps1 (p. ej. limpiar Office) a:`n   $dir" -ForegroundColor Yellow
        Write-Host '   En la ayuda del script (.NOTES) puedes poner: Categoria: Office / Sistema: sí / Timeout: 900' -ForegroundColor Gray
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        Wait-FerKey; return
    }
    Show-FerScreen 'Biblioteca de scripts'
    $i = 0; $cat = ''
    foreach ($s in $lib) {
        $i++
        if ($s.Categoria -ne $cat) { $cat = $s.Categoria; Write-Host "   [$cat]" -ForegroundColor DarkCyan }
        Write-FerOption "$i" $s.Nombre "- $($s.Descripcion)$(if ($s.Sistema) { ' (SYSTEM)' })$(if (-not $s.Valido) { ' (¡tiene errores de sintaxis!)' })"
    }
    Write-FerOption '0' 'Volver'
    $c = Read-FerChoice (@('0') + (Get-FerRange 1 $lib.Count))
    if ($c -eq '0') { return }
    $s = $lib[[int]$c - 1]
    if (-not $s.Valido) { Write-Host '   El script tiene errores de sintaxis: corrígelo antes de ejecutarlo.' -ForegroundColor Red; Wait-FerKey; return }
    $extra = @{ ScriptPath = $s.Ruta; TimeoutSec = $s.Timeout }
    if (@($s.Parametros).Count) {
        $vals = @{}
        foreach ($p in $s.Parametros) {
            $hint = if ($p.Obligatorio) { ' (obligatorio)' } elseif ($p.Defecto) { " (Enter = $($p.Defecto))" } else { ' (opcional)' }
            $vals[$p.Nombre] = Read-FerText "$($p.Nombre)$hint"
        }
        try { $extra.ScriptArgs = ConvertTo-FerScriptArgs -Meta $s -Values $vals } catch { Write-Host "   $($_.Exception.Message)" -ForegroundColor Yellow; Wait-FerKey; return }
    }
    if ($s.Sistema) { $extra.RunAsSystem = $true }
    Start-FerExecRun $extra "script $($s.Nombre)$(if ($s.Sistema) { ' como SYSTEM' })"
}

function Show-FerUndoMenu {
    if (-not (Test-FerTargetReady -Single)) { return }
    Show-FerScreen 'Deshacer: puntos de restauración'
    $p = Get-FerConnSplat; $p.ComputerName = $script:S.Target; $p.ListRestorePoints = $true
    $script:__r = $null
    Invoke-FerSafe { $script:__r = Invoke-FerExec @p }
    $r = $script:__r; $script:__r = $null
    $pts = @(); if ($r) { $pts = @($r.Datos) }
    if (-not $pts.Count) { Write-Host "   No se pudieron leer puntos de restauración. $(if ($r) { $r.Estado })" -ForegroundColor Yellow; Wait-FerKey; return }
    foreach ($x in $pts | Select-Object -First 15) { Write-FerOption "$($x.Numero)" "$($x.Fecha)  $($x.Descripcion)" "- $($x.Tipo)" }
    $v = Read-FerText 'Número del punto al que volver (Enter = cancelar)'
    if ($v -notmatch '^\d+$' -or -not ($pts | Where-Object { $_.Numero -eq [int]$v })) { return }
    $pt = $pts | Where-Object { $_.Numero -eq [int]$v } | Select-Object -First 1
    Write-Host "`n   Se restaurará $($script:S.Target) al punto n.º $v «$($pt.Descripcion)» ($($pt.Fecha))." -ForegroundColor Yellow
    Write-Host '   Los programas y drivers instalados después dejarán de funcionar. Los documentos no se tocan.' -ForegroundColor Yellow
    Write-Host '   El cambio se aplica al reiniciar el equipo.' -ForegroundColor Yellow
    $again = Read-FerText 'Para confirmar, vuelve a escribir el número del punto'
    if ($again -ne $v) { Write-Host '   No coincide. Cancelado.' -ForegroundColor Gray; Wait-FerKey; return }
    $now = Read-FerYesNo '¿Reiniciar el equipo automáticamente en 5 minutos para aplicarlo?'
    $q = @{ RestoreToPoint = [int]$v }; if ($now) { $q.RebootIfNeeded = $true }
    Start-FerExecRun $q "restaurar al punto n.º $v" -ReadOnly
}

function Show-FerExecMenu {
    while ($true) {
        Show-FerScreen 'EJECUTAR  (modifica el equipo remoto)'
        Write-Host '   Cada acción que cambia algo crea antes un punto de restauración en el equipo destino.' -ForegroundColor Gray
        Write-Host ''
        Write-FerOption '1' 'Ejecutar un script de mi biblioteca' "- $(Get-FerScriptsDir)"
        Write-FerOption '2' 'Ejecutar un script por ruta'
        Write-FerOption '3' 'Instalar un programa (.msi / .exe)'
        Write-FerOption '4' 'Instalar o actualizar con winget'
        Write-FerOption '5' 'Windows Update' '- buscar o instalar actualizaciones y drivers'
        Write-FerOption '6' 'Desplegar un paquete PSADT' '- PSAppDeployToolkit, silencioso'
        Write-FerOption '7' 'Recetas de reparación' '- red, Windows Update, impresión, temporales, WMI, DISM/SFC...'
        Write-FerOption '8' 'Ejecutar un comando suelto'
        Write-FerOption '9' 'Deshacer' '- volver a un punto de restauración'
        Write-FerOption '10' 'Ajustes del sistema' '- seguridad, red, rendimiento y privacidad, con deshacer uno a uno'
        Write-FerOption '0' 'Volver'
        switch (Read-FerChoice (Get-FerRange 0 10)) {
            '0' { return }
            '1' { if (Test-FerTargetReady -Single) { Show-FerLibraryMenu } }
            '2' {
                $v = Read-FerText 'Ruta del script .ps1'
                if ($v) { $a = Read-FerText 'Argumentos (opcional)'; $extra = @{ ScriptPath = $v }; if ($a) { $extra.ScriptArgs = @($a -split '\s+' | Where-Object { $_ }) }; Start-FerExecRun $extra "script $v" }
            }
            '3' {
                $v = Read-FerText 'Ruta del instalador (.msi o .exe)'
                if ($v) { $a = Read-FerText 'Argumentos silenciosos (ej. /S /quiet; vacío = ninguno)'; Start-FerExecRun @{ InstallerPath = $v; InstallerArgs = $a } "instalar $v" }
            }
            '4' { if (Test-FerTargetReady -Single) { Show-FerWingetMenu } }
            '5' { if (Test-FerTargetReady -Single) { Show-FerWindowsUpdateMenu } }
            '6' {
                $v = Read-FerText 'Carpeta del paquete PSADT'
                if ($v) {
                    Write-FerOption '1' 'Instalar'; Write-FerOption '2' 'Desinstalar'; Write-FerOption '3' 'Reparar'
                    $t = @{ '1' = 'Install'; '2' = 'Uninstall'; '3' = 'Repair' }[(Read-FerChoice '1', '2', '3')]
                    Start-FerExecRun @{ PsadtPath = $v; PsadtDeploymentType = $t } "PSADT $t de $v"
                }
            }
            '7' { if (Test-FerTargetReady -Single) { Show-FerRecipesMenu } }
            '8' { $v = Read-FerText 'Comando (se ejecuta con cmd /c)'; if ($v) { Start-FerExecRun @{ Command = $v } "comando: $v" } }
            '9' { Show-FerUndoMenu }
            '10' { if (Test-FerTargetReady -Single) { Show-FerTweaksMenu } }
        }
    }
}
#endregion

#region ---- informes e historial ----
function Select-FerRunDir {
    param([object[]]$Rows, [string]$Prompt = 'Elige uno')
    $rows = @($Rows | Select-Object -First 20)
    for ($i = 0; $i -lt $rows.Count; $i++) { Write-FerOption "$($i + 1)" "$($rows[$i].Fecha)  $($rows[$i].Equipo)  [$($rows[$i].Tipo)]" "- $($rows[$i].Estado), $($rows[$i].Hallazgos) hallazgos" }
    Write-FerOption '0' 'Volver'
    $c = Read-FerChoice (@('0') + (Get-FerRange 1 $rows.Count)) $Prompt
    if ($c -eq '0') { return $null }
    $rows[[int]$c - 1]
}

function Open-FerRunDir {
    param([string]$Dir)
    foreach ($f in 'informe.html', 'ejecucion.log') { $x = Join-Path $Dir $f; if (Test-Path -LiteralPath $x) { Start-Process $x; return } }
    Start-Process $Dir
}

function Show-FerReportsMenu {
    while ($true) {
        Show-FerScreen 'Informes e historial'
        Write-Host "   Carpeta de informes: $(Get-FerReportsRoot)" -ForegroundColor Gray
        Write-Host ''
        Write-FerOption '1' 'Últimos informes (todos los equipos)'
        Write-FerOption '2' 'Historial del equipo actual'
        Write-FerOption '3' 'Comparar las dos últimas auditorías del equipo actual'
        Write-FerOption '4' 'Comparar dos auditorías a elegir'
        Write-FerOption '5' 'Abrir la carpeta de informes'
        Write-FerOption '6' 'Rarezas entre equipos de un lote' '- lo que solo tienen uno o dos equipos'
        Write-FerOption '0' 'Volver'
        switch (Read-FerChoice (Get-FerRange 0 6)) {
            '6' {
                $lotes = @(Get-ChildItem -LiteralPath (Join-Path (Get-FerReportsRoot) '_lotes') -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 15)
                if (-not $lotes.Count) { Write-Host '   No hay lotes. Audita varios equipos a la vez (Equipos -> varios) para usar esta opción.' -ForegroundColor Yellow; Wait-FerKey; continue }
                for ($i = 0; $i -lt $lotes.Count; $i++) {
                    $n = @(Import-Csv -LiteralPath (Join-Path $lotes[$i].FullName 'indice.csv') -Encoding UTF8 -ErrorAction SilentlyContinue).Count
                    Write-FerOption "$($i + 1)" $lotes[$i].Name "- $n equipos"
                }
                Write-FerOption '0' 'Volver'
                $c = Read-FerChoice (@('0') + (Get-FerRange 1 $lotes.Count))
                if ($c -eq '0') { continue }
                $script:__r = $null
                Invoke-FerSafe { $script:__r = Invoke-FerStackAnalysis -BatchDir $lotes[[int]$c - 1].FullName }
                if ($script:__r) { Write-Host "   $($script:__r.Raros) elementos raros entre $($script:__r.Equipos) equipos." -ForegroundColor Cyan; Start-Process $script:__r.Informe }
                $script:__r = $null; Wait-FerKey
            }
            '0' { return }
            '1' {
                $rows = @(Get-FerHistory | Sort-Object Fecha -Descending)
                if (-not $rows.Count) { Write-Host '   Aún no hay informes.' -ForegroundColor Yellow; Wait-FerKey; continue }
                $r = Select-FerRunDir $rows; if ($r) { Open-FerRunDir $r.Carpeta }
            }
            '2' {
                if (-not (Test-FerTargetReady -Single)) { continue }
                $rows = @(Get-FerHistory -ComputerName $script:S.Target -Client $script:S.Client | Sort-Object Fecha -Descending)
                if (-not $rows.Count) { Write-Host "   No hay historial de $($script:S.Target)." -ForegroundColor Yellow; Wait-FerKey; continue }
                $r = Select-FerRunDir $rows; if ($r) { Open-FerRunDir $r.Carpeta }
            }
            '3' {
                if (-not (Test-FerTargetReady -Single)) { continue }
                $out = Join-Path ([IO.Path]::GetTempPath()) ("fer-cambios-$([guid]::NewGuid().ToString('N').Substring(0, 6)).html")
                $script:__r = $null
                Invoke-FerSafe { $script:__r = Compare-FerAudit -ComputerName $script:S.Target -Client $script:S.Client -OutFile $out }
                if ($script:__r) { Write-Host "   $($script:__r.NuevosHallazgos) nuevos, $($script:__r.HallazgosResueltos) resueltos." -ForegroundColor Cyan; Start-Process $out }
                $script:__r = $null; Wait-FerKey
            }
            '4' {
                $rows = @(Get-FerHistory | Where-Object { $_.Tipo -eq 'auditoria' } | Sort-Object Fecha -Descending)
                if ($rows.Count -lt 2) { Write-Host '   Hacen falta al menos dos auditorías.' -ForegroundColor Yellow; Wait-FerKey; continue }
                $a = Select-FerRunDir $rows 'Auditoría ANTERIOR'; if (-not $a) { continue }
                $b = Select-FerRunDir $rows 'Auditoría POSTERIOR'; if (-not $b) { continue }
                $out = Join-Path ([IO.Path]::GetTempPath()) ("fer-cambios-$([guid]::NewGuid().ToString('N').Substring(0, 6)).html")
                Invoke-FerSafe { [void](Compare-FerAudit -Reference $a.Carpeta -Difference $b.Carpeta -OutFile $out); Start-Process $out }
                Wait-FerKey
            }
            '5' { $d = Get-FerReportsRoot; if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }; Start-Process $d }
        }
    }
}
#endregion

#region ---- red y dispositivos ----
function Show-FerNetResult {
    param($R, [string]$What)
    if (-not $R) { Wait-FerKey; return }
    Write-Host ''
    if ($R.Error) { Write-Host "   Atención: $($R.Error)" -ForegroundColor Yellow }
    if ($null -ne $R.PSObject.Properties['Dispositivos'] -and $R.Dispositivos -ne $null) { Write-Host "   Dispositivos: $($R.Dispositivos)$(if ($R.PSObject.Properties['PuertosAbiertos']) { "  ·  Puertos abiertos: $($R.PuertosAbiertos)" })" -ForegroundColor Cyan }
    Write-Host "   Hallazgos a revisar: $($R.Hallazgos)" -ForegroundColor $(if ($R.Hallazgos) { 'Yellow' } else { 'Green' })
    $rc = @{ 'Alto' = 'Red'; 'Medio' = 'Yellow'; 'Bajo' = 'Green'; 'Sin riesgo' = 'Green' }[[string]$R.NivelRiesgo]
    if ($rc) { Write-Host "   Riesgo: $($R.Riesgo)/100 ($($R.NivelRiesgo))" -ForegroundColor $rc }
    if ($null -ne $R.Nuevos) { Write-Host "   Desde el análisis anterior de $($What): $($R.Nuevos) hallazgos nuevos, $($R.Resueltos) resueltos." -ForegroundColor Cyan }
    if ($R.PSObject.Properties['Captura'] -and $R.Captura) { Write-Host "   Captura (ábrela con Wireshark; contiene datos del cliente): $($R.Captura)" -ForegroundColor Gray }
    Write-Host "   Carpeta: $($R.Carpeta)" -ForegroundColor Gray
    Write-Host ''
    Write-FerOption '1' 'Abrir el informe (HTML)'
    Write-FerOption '2' 'Abrir la carpeta'
    Write-FerOption '3' 'Ver los cambios desde el análisis anterior' $(if (-not $R.Cambios) { '- no hay anterior' })
    Write-FerOption '0' 'Volver'
    switch (Read-FerChoice '0', '1', '2', '3') {
        '1' { Start-Process $R.Informe }
        '2' { Start-Process $R.Carpeta }
        '3' { if ($R.Cambios) { Start-Process $R.Cambios } }
    }
}

function Start-FerNetScanRun {
    param([switch]$Discover)
    $s = $script:S
    $def = if ($Discover) { Get-FerLocalSubnet } elseif ($s.Target -and -not (Test-FerIsLocal $s.Target)) { if ($s.TargetIP) { $s.TargetIP } else { $s.Target } } else { '' }
    Write-Host ''
    $prompt = if ($Discover) { 'Red a recorrer, p. ej. 192.168.1.0/24 o 192.168.1.1-100' } else { 'Dispositivo(s) o red: IP, nombre, rango 192.168.1.1-50 o red 192.168.1.0/24, separados por coma' }
    $v = Read-FerText "$prompt$(if ($def) { " (Enter = $def)" })"
    if (-not $v) { $v = $def }
    if (-not $v) { return }
    $p = @{ Target = @($v -split '[,;\s]+' | Where-Object { $_ }); ScanProfile = 'descubrir' }
    if (-not $Discover) {
        $profs = @((Get-FerCatalog netscan).profiles | Where-Object Id -ne 'descubrir')
        Write-Host "`n   Tipo de análisis:"
        for ($i = 0; $i -lt $profs.Count; $i++) { Write-FerOption "$($i + 1)" $profs[$i].Title "- $($profs[$i].Description)" }
        $p.ScanProfile = $profs[[int](Read-FerChoice (Get-FerRange 1 $profs.Count)) - 1].Id
        $ports = Read-FerText 'Puertos concretos (Enter = los del perfil; p. ej. 80,443,8000-8100)'
        if ($ports) { $p.Ports = $ports }
    }
    if ($s.Client) { $p.Client = $s.Client }
    if ($s.ForAI) { $p.ForAI = $true }
    Write-Host "`n   Analizando con Nmap; verás el progreso cada 30 s (Ctrl+C para cortar).`n" -ForegroundColor Gray
    $script:__r = $null
    Invoke-FerSafe { $script:__r = Invoke-FerNetScan @p }
    $r = $script:__r; $script:__r = $null
    Show-FerNetResult $r 'esta red'
}

function Start-FerTrafficRun {
    param([switch]$Local)
    $s = $script:S
    if (-not $Local) {
        if (-not (Test-FerTargetReady -Single)) { return }
        if (Test-FerIsLocal $s.Target) { $Local = $true }
    }
    Write-Host ''
    $sec = Read-FerText 'Segundos de captura (Enter = 60; máximo 3600)'
    $p = @{ Seconds = $(if ($sec -match '^\d+$' -and [int]$sec -ge 5 -and [int]$sec -le 3600) { [int]$sec } else { 60 }) }
    if ($Local) {
        $p.ComputerName = 'localhost'
        $f = Read-FerText 'Solo el tráfico de una IP, p. ej. una impresora o cámara (Enter = todo)'
        if ($f) { $p.HostFilter = $f }
        if ($s.Client) { $p.Client = $s.Client }
    }
    else { $p += Get-FerConnSplat; $p.ComputerName = $s.Target }
    if ($s.ForAI) { $p.ForAI = $true }
    Write-Host "`n   Capturando $($p.Seconds) s$(if (-not $Local) { " en $($s.Target)" }). Mientras tanto, reproduce el problema o usa la red con normalidad.`n" -ForegroundColor Gray
    $script:__r = $null
    Invoke-FerSafe { $script:__r = Invoke-FerTrafficCapture @p }
    $r = $script:__r; $script:__r = $null
    Show-FerNetResult $r 'este equipo'
}

function Start-FerTrafficFileRun {
    Write-Host ''
    $f = Read-FerText 'Ruta del archivo .pcap / .pcapng (Enter = cancelar)'
    if (-not $f) { return }
    $p = @{ Path = $f }
    if ($script:S.Client) { $p.Client = $script:S.Client }
    if ($script:S.ForAI) { $p.ForAI = $true }
    $script:__r = $null
    Invoke-FerSafe { $script:__r = Invoke-FerTrafficAnalysis @p }
    $r = $script:__r; $script:__r = $null
    Show-FerNetResult $r 'esta captura'
}

function Get-FerNetFrom {
    # Equipo desde el que se hacen el mapa y los diagnósticos: el destino elegido (si es uno) o este equipo.
    $s = $script:S
    if ($s.Target -and @($s.Targets).Count -le 1 -and -not (Test-FerIsLocal $s.Target)) { return $s.Target }
    'localhost'
}

function Get-FerNetFromSplat {
    $from = Get-FerNetFrom
    $p = @{ ComputerName = $from }
    if ($from -ne 'localhost') { $c = Get-FerConnSplat; $c.Remove('Client'); $p += $c }
    $p
}

function Show-FerNetConfigRun {
    $p = Get-FerNetFromSplat
    Write-Host "`n   Leyendo la configuración de red de $(if ($p.ComputerName -eq 'localhost') { 'este equipo' } else { $p.ComputerName })...`n" -ForegroundColor Gray
    Invoke-FerSafe {
        foreach ($i in @(Get-FerNetConfig @p)) {
            Write-Host "   $(if ($i.Principal) { '[PRINCIPAL] ' })$($i.Nombre) - $($i.Tipo) - $($i.Adaptador)" -ForegroundColor $(if ($i.Principal) { 'Cyan' } else { 'White' })
            $rows = [ordered]@{ 'IP' = $i.IPv4; 'IPv6' = $i.IPv6; 'Puerta de enlace' = $i.PuertaEnlace; 'DNS' = $i.DNS; 'DHCP' = $(if ($null -ne $i.DHCP) { Show-FerYesNo $i.DHCP }); 'MAC' = $i.MAC; 'Velocidad' = $i.Velocidad
                'Wi-Fi' = $(if ($i.SSID) { "'$($i.SSID)'  señal $($i.SenalPct)%  $($i.SeguridadWiFi)  $($i.Radio)  canal $($i.Canal)  BSSID $($i.BSSID)" }) }
            foreach ($k in $rows.Keys) { if ($rows[$k]) { Write-Host ("     {0,-17} {1}" -f $k, $rows[$k]) } }
            Write-Host ''
        }
    }
    Wait-FerKey
}

function Start-FerNetMapRun {
    $s = $script:S
    $p = Get-FerNetFromSplat
    $from = if ($p.ComputerName -eq 'localhost') { 'este equipo' } else { $p.ComputerName }
    Write-Host ''
    $sub = Read-FerText "Red a recorrer (Enter = la red de $from; o p. ej. 192.168.10.0/24)"
    if ($sub) { if ($sub -notmatch '^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$') { Write-Host '   Formato no válido (usa 192.168.1.0/24).' -ForegroundColor Yellow; Wait-FerKey; return }; $p.Subnet = $sub }
    if ($s.Client) { $p.Client = $s.Client }
    if ($s.ForAI) { $p.ForAI = $true }
    Write-Host "`n   Buscando dispositivos desde $from (ping, ARP, nombres, puertos habituales) y trazando la ruta a Internet. Suele tardar menos de un minuto.`n" -ForegroundColor Gray
    $script:__r = $null
    Invoke-FerSafe { $script:__r = Invoke-FerNetMap @p }
    $r = $script:__r; $script:__r = $null
    if (-not $r) { Wait-FerKey; return }
    Write-Host "   Red $($r.Red)  ·  IP del equipo $($r.IP)  ·  Puerta de enlace $($r.PuertaEnlace)" -ForegroundColor Cyan
    Write-Host ''
    $r.Lista | Format-Table @{ n = 'IP'; e = { $_.IP } }, @{ n = 'Nombre'; e = { ($_.Nombre -split '\.')[0] } }, @{ n = 'MAC'; e = { $_.MAC } }, @{ n = 'Fabricante'; e = { $_.Fabricante } }, @{ n = 'Tipo'; e = { $_.Tipo } }, @{ n = 'Puertos'; e = { $_.PuertosAbiertos } } -AutoSize | Out-String -Width 220 | Write-Host
    Write-Host "   Topología: $($r.Topologia)" -ForegroundColor Gray
    if (Read-FerYesNo '¿Abrir la topología?') { Start-Process $r.Topologia }
    Show-FerNetResult $r 'esta red'
}

function Start-FerNetDiagRun {
    param([ValidateSet('Ping', 'Traza', 'Puerto', 'DNS', 'Ruta', 'Conexiones')][string]$Tool)
    $p = Get-FerNetFromSplat
    $p.Tool = $Tool
    $from = if ($p.ComputerName -eq 'localhost') { 'este equipo' } else { $p.ComputerName }
    Write-Host ''
    if ($Tool -notin 'Ruta', 'Conexiones') {
        $def = if ($Tool -eq 'DNS') { 'google.com' } elseif ($Tool -eq 'Puerto') { '' } else { '1.1.1.1' }
        $d = Read-FerText "Destino (IP o nombre)$(if ($def) { " (Enter = $def)" })"
        if (-not $d) { $d = $def }
        if (-not $d) { return }
        if ($d -notmatch '^[A-Za-z0-9\.\-:_]+$') { Write-Host '   Destino no válido.' -ForegroundColor Yellow; Wait-FerKey; return }
        $p.Destination = $d
    }
    switch ($Tool) {
        'Ping' { $c = Read-FerText 'Número de pings (Enter = 10)'; if ($c -match '^\d+$' -and [int]$c -ge 1 -and [int]$c -le 500) { $p.Count = [int]$c } }
        'Puerto' { $c = Read-FerText 'Puertos separados por coma (Enter = 80,443)'; if ($c) { $pp = @($c -split '[,;\s]+' | Where-Object { $_ -match '^\d+$' -and [int]$_ -ge 1 -and [int]$_ -le 65535 } | ForEach-Object { [int]$_ }); if ($pp) { $p.Ports = $pp } } }
        'DNS' {
            $t = Read-FerText 'Tipo de registro: A, AAAA, MX, TXT, CNAME, NS, SOA, SRV (Enter = A)'; if ($t -and $t.ToUpper() -in 'A', 'AAAA', 'MX', 'TXT', 'CNAME', 'NS', 'SOA', 'PTR', 'SRV') { $p.DnsType = $t.ToUpper() }
            $sv = Read-FerText 'Servidor DNS a preguntar (Enter = el del equipo; p. ej. 1.1.1.1 para comparar)'; if ($sv -match '^[A-Za-z0-9\.\-:]+$') { $p.DnsServer = $sv }
        }
    }
    Write-Host "`n   $Tool desde $from$(if ($p.Destination) { " hacia $($p.Destination)" })...$(if ($Tool -eq 'Traza') { ' (puede tardar hasta un minuto)' })`n" -ForegroundColor Gray
    Invoke-FerSafe {
        $r = Invoke-FerNetDiag @p
        switch ($Tool) {
            'Ping' {
                $r.Respuestas | Format-Table N, Estado, Ms, TTL -AutoSize | Out-String | Write-Host
                $col = if ($r.PerdidaPct -ge 20) { 'Red' } elseif ($r.PerdidaPct -gt 0 -or $r.JitterMs -gt 30) { 'Yellow' } else { 'Green' }
                Write-Host "   $($r.Destino) ($($r.IP)): $($r.Recibidos)/$($r.Enviados) respuestas, pérdida $($r.PerdidaPct)%  ·  mín/media/máx $($r.MinMs)/$($r.MediaMs)/$($r.MaxMs) ms  ·  jitter $($r.JitterMs) ms" -ForegroundColor $col
            }
            'Traza' {
                $r.Saltos | Format-Table Salto, @{ n = 'IP'; e = { if ($_.IP) { $_.IP } else { '*' } } }, Nombre, @{ n = 'ms'; e = { $_.Ms } }, Min, Max, @{ n = 'Red'; e = { if (-not $_.IP) { '' } elseif ($_.CGNAT) { 'CGNAT' } elseif ($_.Privada) { 'privada' } else { 'pública' } } } -AutoSize | Out-String -Width 200 | Write-Host
                Write-Host "   $(if ($r.Alcanzado) { "Se llegó a $($r.Destino) ($($r.IP)) en $(@($r.Saltos).Count) saltos." } else { "No se llegó a $($r.Destino); la ruta se corta tras el último salto que responde." })" -ForegroundColor $(if ($r.Alcanzado) { 'Green' } else { 'Yellow' })
            }
            'Puerto' { $r | Format-Table Destino, IP, Puerto, Estado, Ms -AutoSize | Out-String -Width 200 | Write-Host }
            'DNS' { $r | Format-Table Nombre, Tipo, Dato, TTL, Servidor, Ms -AutoSize | Out-String -Width 220 | Write-Host }
            'Ruta' { $r | Format-Table -AutoSize | Out-String -Width 200 | Write-Host }
            'Conexiones' { $r | Format-Table -AutoSize | Out-String -Width 200 | Write-Host }
        }
    }
    Wait-FerKey
}

function Show-FerNetMenu {
    while ($true) {
        Show-FerScreen 'Red y dispositivos'
        $from = Get-FerNetFrom
        Write-Host "   Mapa y diagnóstico desde: $(if ($from -eq 'localhost') { "este equipo ($env:COMPUTERNAME)" } else { "$from (equipo destino)" })  ·  para otro, menú principal 1" -ForegroundColor Cyan
        $t = Get-FerNetTools
        Write-Host "   Nmap: $(if ($t.Nmap) { "sí $($t.NmapVersion)" } else { 'NO instalado' })  ·  Wireshark: $(if ($t.Tshark) { "sí $($t.WiresharkVersion)" } else { 'NO instalado' })  ·  Npcap: $(Show-FerYesNo $t.Npcap)  ·  Administrador: $(Show-FerYesNo $t.Administrador)" -ForegroundColor DarkGray
        if (-not $t.Administrador) { Write-Host '   Sin administrador Nmap no detecta sistema operativo, MAC ni UDP, y pktmon no captura. Para todo: PowerShell como administrador.' -ForegroundColor DarkGray }
        Write-Host ''
        Write-Host '   La red del equipo' -ForegroundColor DarkCyan
        Write-FerOption '1' 'Ver IP, puerta de enlace, DNS y Wi-Fi' '- de cada adaptador'
        Write-FerOption '2' 'Listar todos los dispositivos de la red y dibujar la topología' '- IP, nombre, MAC, fabricante, tipo; ruta hasta Internet'
        Write-Host '   Diagnóstico (desde ese equipo)' -ForegroundColor DarkCyan
        Write-FerOption '3' 'Ping' '- pérdida, latencia y jitter'
        Write-FerOption '4' 'Traza (tracert)' '- por qué routers pasa y dónde se corta'
        Write-FerOption '5' 'Probar puertos TCP' '- abierto, cerrado o filtrado'
        Write-FerOption '6' 'Consultar DNS' '- A, MX, TXT...; comparar con otro servidor'
        Write-FerOption '7' 'Tabla de rutas y conexiones abiertas'
        Write-Host '   Análisis avanzado (Nmap y Wireshark)' -ForegroundColor DarkCyan
        Write-FerOption '8' 'Analizar un dispositivo o una red con Nmap' '- puertos, servicios, versiones y vulnerabilidades'
        Write-FerOption '9' 'Descubrir los dispositivos de una red con Nmap' '- desde ESTE equipo; detecta sistema operativo'
        Write-FerOption '10' 'Capturar el tráfico de este equipo y analizarlo' '- Wireshark (dumpcap) o pktmon'
        Write-FerOption '11' 'Capturar el tráfico del equipo destino y analizarlo' '- pktmon por WinRM, como administrador'
        Write-FerOption '12' 'Analizar un archivo de captura' '- .pcap / .pcapng de Wireshark, pktmon, tcpdump, router'
        Write-FerOption '13' 'Instalar Nmap y Wireshark' '- con winget'
        Write-FerOption '0' 'Volver'
        switch (Read-FerChoice (Get-FerRange 0 13)) {
            '0' { return }
            '1' { Show-FerNetConfigRun }
            '2' { Start-FerNetMapRun }
            '3' { Start-FerNetDiagRun Ping }
            '4' { Start-FerNetDiagRun Traza }
            '5' { Start-FerNetDiagRun Puerto }
            '6' { Start-FerNetDiagRun DNS }
            '7' { Start-FerNetDiagRun Ruta; Start-FerNetDiagRun Conexiones }
            '8' { Start-FerNetScanRun }
            '9' { Start-FerNetScanRun -Discover }
            '10' { Start-FerTrafficRun -Local }
            '11' { Start-FerTrafficRun }
            '12' { Start-FerTrafficFileRun }
            '13' { Write-Host ''; Invoke-FerSafe { Install-FerNetTools | Format-List | Out-Host }; Wait-FerKey }
        }
    }
}
#endregion

#region ---- Microsoft 365 ----
function Show-FerM365Menu {
    while ($true) {
        Show-FerScreen 'MICROSOFT 365 / ENTRA ID  (solo lectura)'
        Write-Host '   Inicias sesión en la ventana de Microsoft: Fer Toolkit no ve la contraseña ni guarda el token.' -ForegroundColor Gray
        Write-Host ''
        Write-FerOption '1' 'Auditar un inquilino' '- MFA, acceso condicional, admins, invitados, apps, licencias'
        Write-FerOption '2' 'Auditar con código de dispositivo' '- para iniciar sesión desde otro equipo o el móvil'
        Write-FerOption '3' 'Instalar el módulo de Microsoft Graph' '- para tu usuario, una sola vez'
        Write-FerOption '4' 'Cerrar la sesión de Microsoft 365'
        Write-FerOption '0' 'Volver'
        switch (Read-FerChoice (Get-FerRange 0 4)) {
            '0' { return }
            { $_ -in '1', '2' } {
                $tenant = Read-FerText 'Dominio del inquilino (ej. cliente.onmicrosoft.com; Enter = el de la cuenta con la que entres)'
                $client = Read-FerText "Cliente (Enter = $(if ($script:S.Client) { $script:S.Client } else { 'ninguno' }))"
                if (-not $client) { $client = $script:S.Client }
                $p = @{ ForAI = [bool]$script:S.ForAI }
                if ($tenant) { $p.TenantId = $tenant }
                if ($client) { $p.Client = $client }
                if ($_ -eq '2') { $p.UseDeviceCode = $true }
                Write-Host ''
                Invoke-FerSafe { Invoke-FerM365Audit @p | Format-List Estado, Riesgo, NivelRiesgo, Hallazgos, Nuevos, Resueltos, Informe | Out-Host }
                Wait-FerKey
            }
            '3' { Write-Host ''; Invoke-FerSafe { Install-FerM365Tools }; Wait-FerKey }
            '4' { Invoke-FerSafe { if (Get-Command Disconnect-MgGraph -ErrorAction SilentlyContinue) { Disconnect-MgGraph | Out-Null }; Write-Host '   Sesión cerrada.' -ForegroundColor Green }; Wait-FerKey }
        }
    }
}
#endregion

#region ---- marca, MCP y RMM ----
function Show-FerBrandMenu {
    Write-Host ''
    $b = Get-FerBrand
    if ($b.Empresa) { $b | Format-List | Out-Host } else { Write-Host '   Sin marca: los informes salen con el estilo de Fer Toolkit.' -ForegroundColor Gray }
    $v = Read-FerText 'Nombre de tu empresa (Enter = no cambiar, "-" = quitar la marca)'
    if ($v -eq '-') { Invoke-FerSafe { Set-FerBrand -Clear -Confirm:$false; Write-Host '   Marca quitada.' -ForegroundColor Green }; Wait-FerKey; return }
    $p = @{}
    if ($v) { $p.Company = $v }
    $logo = Read-FerText 'Ruta del logo (png, jpg, gif o svg de hasta 512 KB; Enter = no cambiar)'
    if ($logo) { $p.Logo = $logo.Trim('"') }
    $color = Read-FerText 'Color principal (#RRGGBB; Enter = no cambiar)'
    if ($color) { $p.Color = $color }
    $contact = Read-FerText 'Contacto (teléfono, correo o web; Enter = no cambiar)'
    if ($contact) { $p.Contact = $contact }
    $footer = Read-FerText 'Pie de página (ej. Confidencial; Enter = no cambiar)'
    if ($footer) { $p.Footer = $footer }
    if ($p.Count) { Invoke-FerSafe { Set-FerBrand @p -Confirm:$false | Format-List | Out-Host; Write-Host '   Se aplicará en los próximos informes.' -ForegroundColor Green } }
    Wait-FerKey
}

function Show-FerMcpHelp {
    Write-Host ''
    @(
        'Fer Toolkit puede usarse desde un asistente de IA (Claude Desktop, Claude Code, VS Code...) con MCP.',
        'El servidor corre en ESTE equipo con tu sesión de Windows: la IA no ve contraseñas y recibe los',
        'resultados anonimizados. Puede usar TODAS las funciones: auditar, red, Microsoft 365, informes y también',
        'reparar, instalar, actualizar, ejecutar scripts o restaurar (eso lo marca como cambio y te pide confirmación).',
        ''
    ) | ForEach-Object { Write-Host "   $_" }
    Write-FerOption '1' 'Claude Desktop' '- JSON para claude_desktop_config.json'
    Write-FerOption '2' 'Claude Code' '- comando claude mcp add'
    Write-FerOption '3' 'VS Code' '- JSON para .vscode/mcp.json'
    Write-FerOption '0' 'Volver'
    $c = Read-FerChoice (Get-FerRange 0 3)
    if ($c -eq '0') { return }
    $ro = (Read-FerText '¿Limitar la IA a solo lectura (sin reparar, instalar ni cambiar nada)? (s/N)') -match '^[sSyY]'
    $client = @{ '1' = 'ClaudeDesktop'; '2' = 'ClaudeCode'; '3' = 'VSCode' }[$c]
    $txt = Get-FerMcpConfig -Client $client -ReadOnly:$ro
    Write-Host ''; Write-Host $txt -ForegroundColor Cyan; Write-Host ''
    try { Set-Clipboard -Value $txt; Write-Host '   Copiado al portapapeles.' -ForegroundColor Green } catch { }
    if ($client -eq 'ClaudeDesktop') { Write-Host "   Pégalo en: $env:APPDATA\Claude\claude_desktop_config.json y reinicia Claude Desktop." -ForegroundColor Gray }
    Wait-FerKey
}

function Show-FerRmmHelp {
    Write-Host ''
    @(
        'MODO DESATENDIDO: el RMM ejecuta rmm\FerToolkit-RMM.ps1 como SYSTEM, sin preguntas.',
        'Imprime un JSON y termina con: 0 = sin hallazgos, 1 = hallazgos de la gravedad elegida (alerta),',
        '2 = algún módulo falló, 3 = no se pudo auditar. El script descarga una versión fija y verifica su SHA256.',
        '',
        "Script ......... $(Join-Path $script:Root 'rmm\FerToolkit-RMM.ps1')",
        "Recetas ........ $(Join-Path $script:Root 'rmm\README.md')  (NinjaOne, Tactical RMM, Datto RMM, Intune)",
        '',
        'Ejemplo: FerToolkit-RMM.ps1 -Version 1.2.0 -Sha256 <hash> -Preset seguridad -FailOn Alta -CopyTo \\nas\fer'
    ) | ForEach-Object { Write-Host "   $_" }
    Write-Host ''
    if ((Read-FerText '¿Probar ahora el modo desatendido en este equipo (perfil rápido)? (s/N)') -match '^[sSyY]') {
        Invoke-FerSafe { Invoke-FerRmmAudit -Preset rapida -NoExit | ConvertTo-Json -Depth 4 | Out-Host }
    }
    Wait-FerKey
}
#endregion

#region ---- herramientas y ayuda ----
function Show-FerSettingsMenu {
    while ($true) {
        Show-FerScreen 'Herramientas y ayuda'
        Write-FerOption '1' 'Instalar / actualizar herramientas' '- Autoruns y Hayabusa, verificadas'
        Write-FerOption '2' 'Comprobar puertos del equipo destino'
        Write-FerOption '3' 'Abrir la carpeta de mis scripts'
        Write-FerOption '4' 'Cambiar la carpeta de informes' "- actual: $(Get-FerReportsRoot)"
        Write-FerOption '5' 'Cómo preparar un equipo para WinRM'
        Write-FerOption '6' 'Dónde guarda Fer Toolkit cada cosa'
        Write-FerOption '7' 'Clave de VirusTotal' "- $(if ($script:S.VtKey) { 'en memoria; cambiar o quitar' } else { 'sin clave; añadir' })"
        Write-FerOption '8' 'Elegir / cambiar equipo destino' '- IP, puerto WinRM/SSH y credenciales'
        Write-FerOption '9' 'Marca de los informes' "- $(if ((Get-FerBrand).Empresa) { (Get-FerBrand).Empresa } else { 'logo, colores y datos de tu empresa' })"
        Write-FerOption '10' 'Conectar con un asistente de IA (MCP)' '- Claude, VS Code...'
        Write-FerOption '11' 'Modo desatendido para RMM' '- NinjaOne, Tactical, Datto, Intune'
        Write-FerOption '0' 'Volver'
        switch (Read-FerChoice (Get-FerRange 0 11)) {
            '9' { Show-FerBrandMenu }
            '10' { Show-FerMcpHelp }
            '11' { Show-FerRmmHelp }
            '7' { Write-Host ''; [void](Request-FerVtKey); Wait-FerKey }
            '8' { Select-FerTarget }
            '0' { return }
            '1' { Invoke-FerSafe { Update-FerTools }; Wait-FerKey }
            '2' {
                # Sin equipo elegido, se elige aquí mismo (antes obligaba a volver al menú principal)
                if (-not $script:S.Target -and -not @($script:S.Targets).Count) { Select-FerTarget; if (-not $script:S.Target) { continue } }
                if (Test-FerTargetReady -Single) { Invoke-FerTargetCheck; Wait-FerKey }
            }
            '3' { $d = Get-FerScriptsDir; if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }; Start-Process $d }
            '4' {
                $d = Read-FerText 'Nueva carpeta de informes (Enter = cancelar)'
                if ($d) {
                    Invoke-FerSafe {
                        New-Item -ItemType Directory -Path $d -Force | Out-Null
                        $v = @{}; foreach ($k in $script:SettingKeys) { $v[$k] = $script:S[$k] }; $v.Recent = @($script:S.Recent); $v.ReportsRoot = (Resolve-Path -LiteralPath $d).Path
                        Save-FerSettings -Values $v
                        Write-Host "   Informes en: $($v.ReportsRoot) (los anteriores siguen en la carpeta antigua)." -ForegroundColor Green
                    }
                    Wait-FerKey
                }
            }
            '5' {
                Write-Host ''
                @(
                    'EN EL EQUIPO DESTINO (PowerShell como administrador):',
                    '   Enable-PSRemoting -Force',
                    '   (si la red es "Pública": Enable-PSRemoting -Force -SkipNetworkProfileCheck)',
                    '',
                    'EN TU EQUIPO, si el destino NO está en un dominio (como administrador):',
                    "   Set-Item WSMan:\localhost\Client\TrustedHosts -Value 'IP_o_nombre' -Concatenate -Force",
                    '',
                    'Para HTTPS (5986) hace falta un certificado y un listener HTTPS en el destino.',
                    'OTRO PUERTO (en el destino, como administrador; abre ese puerto en el firewall):',
                    '   dir WSMan:\localhost\Listener',
                    '   Set-Item WSMan:\localhost\Listener\<nombre_del_listener>\Port 8585',
                    '   Luego, en Fer Toolkit, al elegir el equipo indica el puerto (o escribe IP:8585).',
                    'En dominio: usa el nombre completo (FQDN) y la opción "Usar mi sesión actual".'
                ) | ForEach-Object { Write-Host "   $_" }
                Wait-FerKey
            }
            '6' {
                Write-Host ''
                @(
                    "Informes ........ $(Get-FerReportsRoot)\[Cliente\]EQUIPO\<fecha>_auditoria|_ejecucion",
                    "Historial ....... ...\EQUIPO\historial.csv  (cada auditoría se compara con la anterior)",
                    "Lotes ........... $(Get-FerReportsRoot)\_lotes\<fecha>\indice.html",
                    "Registro ........ $(Get-FerReportsRoot)\fertoolkit.log",
                    "Configuración ... $(Get-FerConfigPath)  (sin credenciales ni claves)",
                    "Herramientas .... $(Get-FerToolsDir)",
                    "Tus scripts ..... $(Get-FerScriptsDir)",
                    "Módulo .......... $script:Root"
                ) | ForEach-Object { Write-Host "   $_" }
                Wait-FerKey
            }
        }
    }
}
#endregion

function Start-FerToolkit {
    <#
    .SYNOPSIS
        Menú interactivo numerado de Fer Toolkit.
    .EXAMPLE
        fer
    #>
    [CmdletBinding()] param()
    Assert-FerRoot
    Import-FerConfig
    # Al iniciar se pide la clave de VirusTotal para toda la sesión (Enter = no usarlo). Al salir se olvida.
    [void](Request-FerVtKey -Startup)
    try {
    while ($true) {
        Show-FerScreen 'MENÚ PRINCIPAL'
        Write-FerOption '1' 'Elegir equipo(s) destino' '- uno, varios, lista o dominio'
        Write-FerOption '2' 'Auditoría' '- solo lectura'
        Write-FerOption '3' 'Ejecutar' '- scripts, instalar, actualizar, reparar, deshacer'
        Write-FerOption '4' 'Informes e historial' '- comparar con auditorías anteriores'
        Write-FerOption '5' 'Herramientas y ayuda'
        Write-FerOption '6' 'Red y dispositivos' '- IP, dispositivos de la red, topología, ping, traza, puertos, DNS, Nmap y Wireshark'
        Write-FerOption '7' 'Microsoft 365 / Entra ID' '- auditoría del inquilino, solo lectura'
        Write-FerOption '0' 'Salir'
        switch (Read-FerChoice (Get-FerRange 0 7)) {
            '7' { Show-FerM365Menu }
            '6' { Show-FerNetMenu }
            '0' { Save-FerConfig; Write-Host ''; return }
            '1' { Select-FerTarget }
            '2' { if (Test-FerTargetReady) { Show-FerAuditMenu } }
            '3' { if (Test-FerTargetReady -Single) { Show-FerExecMenu } }
            '4' { Show-FerReportsMenu }
            '5' { Show-FerSettingsMenu }
        }
    }
    }
    finally { $script:S.VtKey = $null }
}
