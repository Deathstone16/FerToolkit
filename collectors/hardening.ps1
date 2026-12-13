# Configuraciones peligrosas (solo lectura). Inspirado en las comprobaciones de PrivescCheck, implementado de forma nativa
# para no copiar herramientas de pentesting al cliente (los antivirus/EDR las marcan como HackTool).
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$lowSids = @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-4')   # Todos, Usuarios autenticados, Usuarios, INTERACTIVE
$fileRights = [System.Security.AccessControl.FileSystemRights]'WriteData, AppendData, ChangePermissions, TakeOwnership, Delete'
# En carpetas, AppendData solo permite crear subcarpetas (p. ej. C:\ para Usuarios autenticados): no sirve para plantar un .exe/.dll.
$dirRights = [System.Security.AccessControl.FileSystemRights]'WriteData, ChangePermissions, TakeOwnership'
$aclCache = @{}

function Get-LowWriter {
    # Devuelve qué grupo sin privilegios puede escribir en la ruta (vacío si ninguno).
    param([string]$Path, [switch]$Directory)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return '' }
    $k = "$Path|$Directory"
    if ($aclCache.ContainsKey($k)) { return $aclCache[$k] }
    $who = ''
    $acl = Get-Acl -LiteralPath $Path -ErrorAction SilentlyContinue
    $need = if ($Directory) { $dirRights } else { $fileRights }
    foreach ($a in @($acl.Access)) {
        if ([string]$a.AccessControlType -ne 'Allow') { continue }
        if (($a.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
        $sid = try { $a.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { [string]$a.IdentityReference }
        if ($sid -notin $lowSids) { continue }
        if (($a.FileSystemRights -band $need) -ne 0) { $who = [string]$a.IdentityReference; break }
    }
    $aclCache[$k] = $who
    $who
}
function Get-Reg([string]$Key, [string]$Name) { try { (Get-ItemProperty -LiteralPath $Key -Name $Name -ErrorAction Stop).$Name } catch { $null } }

# 1. Servicios: binario o carpeta modificables por usuarios sin privilegios
$svcRows = New-Object System.Collections.ArrayList
foreach ($s in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) {
    $exe = Get-ExePath $s.PathName
    if (-not $exe -or -not (Test-Path -LiteralPath $exe)) { continue }
    $fileW = Get-LowWriter $exe
    $dirW = Get-LowWriter (Split-Path $exe -Parent) -Directory
    $unq = ($s.PathName -notmatch '^\s*"') -and ($exe -match ' ') -and ($s.PathName -match '^\s*[A-Za-z]:\\')
    $unqW = ''
    if ($unq) {
        # Ruta sin comillas: se puede explotar si un usuario puede crear archivos en alguna carpeta intermedia.
        $parts = $exe -split ' '
        for ($i = 1; $i -lt $parts.Count; $i++) {
            $cand = ($parts[0..($i - 1)] -join ' ')
            $w = Get-LowWriter (Split-Path $cand -Parent) -Directory
            if ($w) { $unqW = "$(Split-Path $cand -Parent) ($w)"; break }
        }
    }
    if ($fileW -or $dirW -or $unqW) {
        [void]$svcRows.Add([pscustomobject]@{ Servicio = $s.Name; Cuenta = $s.StartName; Inicio = $s.StartMode; Ruta = $exe; BinarioModificablePor = $fileW; CarpetaModificablePor = $dirW; SinComillasExplotable = $unqW })
    }
}

# 2. Carpetas del PATH del sistema modificables (secuestro de DLL por procesos de SYSTEM)
$pathRows = @([Environment]::GetEnvironmentVariable('Path', 'Machine') -split ';' | Where-Object { $_ } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.Trim()) } | Select-Object -Unique | ForEach-Object {
        $w = Get-LowWriter $_ -Directory
        if ($w) { [pscustomobject]@{ Carpeta = $_; ModificablePor = $w } }
    })

# 3. Tareas programadas de SYSTEM cuyo ejecutable puede modificar un usuario
$taskRows = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.Principal.UserId -in 'SYSTEM', 'S-1-5-18', 'NT AUTHORITY\SYSTEM', 'LocalSystem' -or $_.Principal.UserId -like '*\SYSTEM' } | ForEach-Object {
        $t = $_
        foreach ($a in @($t.Actions)) {
            $exe = Get-ExePath $a.Execute
            if ($exe -and $exe -notmatch '^[A-Za-z]:\\Windows\\') {
                $w = Get-LowWriter $exe
                if ($w) { [pscustomobject]@{ Tarea = "$($t.TaskPath)$($t.TaskName)"; Ejecutable = $exe; ModificablePor = $w } }
            }
        }
    })

# 4. Ajustes del sistema
$lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
$wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$pol = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$aieLM = Get-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated'
$autoLogon = [string](Get-Reg $wl 'AutoAdminLogon') -eq '1'
$autoPwd = $null -ne (Get-Reg $wl 'DefaultPassword')
$wdigest = Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
$lmLevel = Get-Reg $lsa 'LmCompatibilityLevel'
$runAsPPL = Get-Reg $lsa 'RunAsPPL'
$enableLua = Get-Reg $pol 'EnableLUA'
$consent = Get-Reg $pol 'ConsentPromptBehaviorAdmin'
$tokenFilter = Get-Reg $pol 'LocalAccountTokenFilterPolicy'
$rdpOff = Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
$nla = Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication'
$llmnr = Get-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast'
$smb = Get-SmbServerConfiguration -ErrorAction SilentlyContinue
$cg = Get-CimInstance -Namespace root/Microsoft/Windows/DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue
$cgOn = [bool]($cg -and (@($cg.SecurityServicesRunning) -contains 1))
$secureBoot = try { Confirm-SecureBootUEFI -ErrorAction Stop } catch { $null }
$guest = Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.SID -like '*-501' } | Select-Object -First 1
$partOfDomain = [bool](Get-CimInstance Win32_ComputerSystem).PartOfDomain
$laps = ($null -ne (Get-Item 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS' -ErrorAction SilentlyContinue)) -or ($null -ne (Get-Item 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS' -ErrorAction SilentlyContinue)) -or ([string](Get-Reg 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd' 'AdmPwdEnabled') -eq '1')
$tamper = $null; try { $tamper = (Get-MpComputerStatus -ErrorAction Stop).IsTamperProtected } catch { }
$pwPol = $null
if ($isAdmin) {
    $cfg = Join-Path $env:TEMP ('fer-sec-' + [guid]::NewGuid().ToString('N') + '.inf')
    & secedit.exe /export /cfg $cfg /areas SECURITYPOLICY 2>&1 | Out-Null
    if (Test-Path -LiteralPath $cfg) {
        $ini = Get-Content -LiteralPath $cfg
        Remove-Item -LiteralPath $cfg -Force -ErrorAction SilentlyContinue
        $get = { param($n) $l = $ini | Where-Object { $_ -match "^\s*$n\s*=" } | Select-Object -First 1; if ($l) { [int](($l -split '=')[1].Trim()) } else { $null } }
        $pwPol = [pscustomobject]@{ LongitudMinima = (& $get 'MinimumPasswordLength'); IntentosAntesDeBloqueo = (& $get 'LockoutBadCount'); DiasMaximos = (& $get 'MaximumPasswordAge') }
    }
}

$settings = @(
    [pscustomobject]@{ Ajuste = 'UAC activado (EnableLUA)'; Valor = $enableLua; Riesgo = ([string]$enableLua -eq '0'); Recomendacion = 'Debe ser 1.' }
    [pscustomobject]@{ Ajuste = 'UAC pide confirmación a administradores'; Valor = $consent; Riesgo = ([string]$consent -eq '0'); Recomendacion = '0 eleva sin preguntar; usar 5 (predeterminado).' }
    [pscustomobject]@{ Ajuste = 'AlwaysInstallElevated (MSI como SYSTEM)'; Valor = $aieLM; Riesgo = ([string]$aieLM -eq '1'); Recomendacion = 'Debe estar desactivado: cualquier usuario instalaría MSI como SYSTEM.' }
    [pscustomobject]@{ Ajuste = 'Inicio de sesión automático con contraseña guardada'; Valor = "$autoLogon / contraseña en registro: $autoPwd"; Riesgo = ($autoLogon -and $autoPwd); Recomendacion = 'La contraseña queda legible en el registro (Winlogon\DefaultPassword).' }
    [pscustomobject]@{ Ajuste = 'WDigest guarda contraseñas en memoria'; Valor = $wdigest; Riesgo = ([string]$wdigest -eq '1'); Recomendacion = 'Debe ser 0 o no existir.' }
    [pscustomobject]@{ Ajuste = 'Nivel de autenticación LAN Manager'; Valor = $lmLevel; Riesgo = ($null -ne $lmLevel -and [int]$lmLevel -lt 3); Recomendacion = '5 = solo NTLMv2. Menos de 3 permite NTLMv1/LM.' }
    [pscustomobject]@{ Ajuste = 'LSA protegida (RunAsPPL)'; Valor = $runAsPPL; Riesgo = $false; Recomendacion = '1 o 2 dificulta el robo de credenciales (mimikatz).' }
    [pscustomobject]@{ Ajuste = 'Credential Guard en ejecución'; Valor = $cgOn; Riesgo = $false; Recomendacion = 'Recomendado en equipos de empresa.' }
    [pscustomobject]@{ Ajuste = 'Arranque seguro (Secure Boot)'; Valor = $secureBoot; Riesgo = $false; Recomendacion = 'Debe estar activo (vacío = BIOS heredada o sin permiso).' }
    [pscustomobject]@{ Ajuste = 'SMBv1 en el servidor'; Valor = $(if ($smb) { $smb.EnableSMB1Protocol } else { $null }); Riesgo = [bool]($smb -and $smb.EnableSMB1Protocol); Recomendacion = 'Debe estar desactivado (WannaCry).' }
    [pscustomobject]@{ Ajuste = 'Firma SMB obligatoria (servidor)'; Valor = $(if ($smb) { $smb.RequireSecuritySignature } else { $null }); Riesgo = $false; Recomendacion = 'Recomendado; obligatorio en controladores de dominio.' }
    [pscustomobject]@{ Ajuste = 'LLMNR desactivado por directiva'; Valor = $llmnr; Riesgo = $false; Recomendacion = 'EnableMulticast=0 evita ataques de envenenamiento (Responder).' }
    [pscustomobject]@{ Ajuste = 'Escritorio remoto con NLA'; Valor = "RDP activo: $([string]$rdpOff -eq '0') / NLA: $nla"; Riesgo = ([string]$rdpOff -eq '0' -and [string]$nla -eq '0'); Recomendacion = 'Con RDP activo, NLA debe estar activado (UserAuthentication=1).' }
    [pscustomobject]@{ Ajuste = 'Cuenta Invitado habilitada'; Valor = $(if ($guest) { $guest.Enabled } else { $null }); Riesgo = [bool]($guest -and $guest.Enabled); Recomendacion = 'Debe estar deshabilitada.' }
    [pscustomobject]@{ Ajuste = 'LAPS configurado'; Valor = $laps; Riesgo = ($partOfDomain -and -not $laps); Recomendacion = 'En dominio, sin LAPS la contraseña del admin local suele ser igual en todos los equipos.' }
    [pscustomobject]@{ Ajuste = 'Admin remoto con cuentas locales (LocalAccountTokenFilterPolicy)'; Valor = $tokenFilter; Riesgo = $false; Recomendacion = '1 es habitual para WinRM en grupos de trabajo; facilita movimiento lateral si las contraseñas se repiten.' }
    [pscustomobject]@{ Ajuste = 'Protección contra alteraciones de Defender'; Valor = $tamper; Riesgo = ($tamper -eq $false); Recomendacion = 'Debe estar activada.' }
)
if ($pwPol) {
    $settings += [pscustomobject]@{ Ajuste = 'Longitud mínima de contraseña local'; Valor = $pwPol.LongitudMinima; Riesgo = ($null -ne $pwPol.LongitudMinima -and $pwPol.LongitudMinima -lt 8); Recomendacion = 'Al menos 8 (mejor 12+).' }
    $settings += [pscustomobject]@{ Ajuste = 'Bloqueo tras intentos fallidos'; Valor = $pwPol.IntentosAntesDeBloqueo; Riesgo = ($pwPol.IntentosAntesDeBloqueo -eq 0); Recomendacion = '0 = nunca se bloquea (fuerza bruta). Recomendado 10 o menos.' }
}

foreach ($r in $svcRows) {
    if ($r.BinarioModificablePor) { Add-Flag "Servicio '$($r.Servicio)' ($($r.Cuenta)): su ejecutable lo puede modificar '$($r.BinarioModificablePor)' -> escalada a SYSTEM. $($r.Ruta)" }
    elseif ($r.SinComillasExplotable) { Add-Flag "Servicio '$($r.Servicio)': ruta sin comillas EXPLOTABLE, se pueden crear archivos en $($r.SinComillasExplotable)." }
    elseif ($r.CarpetaModificablePor) { Add-Flag "Servicio '$($r.Servicio)': su carpeta admite archivos de '$($r.CarpetaModificablePor)' (posible secuestro de DLL). $(Split-Path $r.Ruta -Parent)" }
}
foreach ($p in $pathRows) { Add-Flag "Carpeta del PATH del sistema modificable por '$($p.ModificablePor)': $($p.Carpeta) (secuestro de DLL)." }
foreach ($t in $taskRows) { Add-Flag "Tarea de SYSTEM '$($t.Tarea)' ejecuta un archivo modificable por '$($t.ModificablePor)': $($t.Ejecutable)" }
foreach ($s in $settings | Where-Object { $_.Riesgo }) { Add-Flag "Configuración: $($s.Ajuste) = $($s.Valor). $($s.Recomendacion)" }
if (-not $isAdmin) { Add-Flag 'Configuraciones: sin administrador no se leen la directiva de contraseñas ni algunos ajustes.' }

New-Result ([pscustomobject]@{
        Resumen   = [pscustomobject]@{ ServiciosExplotables = $svcRows.Count; CarpetasPathModificables = $pathRows.Count; TareasModificables = $taskRows.Count; AjustesDeRiesgo = @($settings | Where-Object { $_.Riesgo }).Count }
        Servicios = @($svcRows)
        RutasPath = $pathRows
        Tareas    = $taskRows
        Ajustes   = $settings
    })
