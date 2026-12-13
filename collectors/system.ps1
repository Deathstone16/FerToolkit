# Inventario y estado general del equipo (solo lectura)
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$bios = Get-CimInstance Win32_BIOS
$uptimeDays = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalDays, 1)

$info = [pscustomobject]@{
    Equipo = $env:COMPUTERNAME; Dominio = $cs.Domain; UnidoADominio = $cs.PartOfDomain
    Fabricante = $cs.Manufacturer; Modelo = $cs.Model; BIOS = $bios.SMBIOSBIOSVersion
    SO = $os.Caption; Version = $os.Version; Compilacion = $os.BuildNumber; Arquitectura = $os.OSArchitecture
    UltimoArranque = $os.LastBootUpTime; DiasEncendido = $uptimeDays
    RAM_GB = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1); UsuarioSesion = $env:USERNAME
    EsServidor = ($os.ProductType -ne 1)
}

$hotfixes = @(Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 20 HotFixID, Description, InstalledOn)
$disks = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
    [pscustomobject]@{ Unidad = $_.DeviceID; TotalGB = [math]::Round($_.Size / 1GB, 1); LibreGB = [math]::Round($_.FreeSpace / 1GB, 1); LibrePct = if ($_.Size) { [math]::Round(100 * $_.FreeSpace / $_.Size, 1) } else { 0 } }
})
$fw = @(Get-NetFirewallProfile | Select-Object Name, Enabled)
$mp = Get-MpComputerStatus
$defender = $null
if ($mp) {
    $defender = [pscustomobject]@{
        Antivirus = $mp.AntivirusEnabled; TiempoReal = $mp.RealTimeProtectionEnabled; Antispyware = $mp.AntispywareEnabled
        FirmasActualizadas = $mp.AntivirusSignatureLastUpdated; EdadFirmasDias = $mp.AntivirusSignatureAge
        UltimoRapido = $mp.QuickScanEndTime; UltimoCompleto = $mp.FullScanEndTime; Tamper = $mp.IsTamperProtected
    }
}
$av = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct | Select-Object displayName, productState)
$threats = @(Get-MpThreatDetection | Select-Object InitialDetectionTime, ThreatID, ProcessName, Resources, ActionSuccess)
$bl = @(Get-BitLockerVolume -ErrorAction SilentlyContinue 2>$null | Select-Object MountPoint, VolumeStatus, ProtectionStatus, EncryptionMethod)
# Por SID: el nombre del grupo cambia con el idioma de Windows (Administradores, Administrateurs...).
$admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' | Select-Object Name, ObjectClass, PrincipalSource)
$users = @(Get-LocalUser | Select-Object Name, Enabled, LastLogon, PasswordLastSet, PasswordRequired)
$rdpOn = ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server').fDenyTSConnections -eq 0)
$pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
$profiles = @(Get-UserProfiles | ForEach-Object { $_.Name })

$programs = @(
    foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*') {
        Get-ItemProperty $k | Where-Object { $_.DisplayName } | Select-Object @{n = 'Nombre'; e = { $_.DisplayName } }, @{n = 'Version'; e = { $_.DisplayVersion } }, @{n = 'Editor'; e = { $_.Publisher } }, @{n = 'Instalado'; e = { $_.InstallDate } }
    }
) | Sort-Object Nombre -Unique

# --- hallazgos ---
if ($defender -and -not $defender.TiempoReal) { Add-Flag 'Defender: protección en tiempo real DESACTIVADA (revisar si hay otro antivirus).' }
if (-not $mp) { Add-Flag 'Defender: no se pudo leer su estado (puede haber otro antivirus o estar deshabilitado).' }
if ($defender -and $defender.EdadFirmasDias -gt 7) { Add-Flag "Defender: firmas con $($defender.EdadFirmasDias) días de antigüedad." }
if ($threats.Count) { Add-Flag "Defender: $($threats.Count) detecciones registradas (ver tabla Threats)." }
foreach ($p in $fw) { if (-not $p.Enabled) { Add-Flag "Firewall de Windows desactivado en el perfil $($p.Name)." } }
if ($rdpOn) { Add-Flag 'Escritorio remoto (RDP) está HABILITADO en este equipo.' }
if ($pending) { Add-Flag 'Hay un reinicio pendiente (actualizaciones/instalaciones sin completar).' }
if ($uptimeDays -gt 30) { Add-Flag "El equipo lleva $uptimeDays días sin reiniciar." }
foreach ($d in $disks) { if ($d.LibrePct -lt 10) { Add-Flag "Disco $($d.Unidad) con solo $($d.LibrePct)% libre." } }
$last = $hotfixes | Where-Object { $_.InstalledOn } | Select-Object -First 1
if ($last -and ((Get-Date) - [datetime]$last.InstalledOn).TotalDays -gt 90) { Add-Flag "La última revisión de parche instalada es de hace más de 90 días ($($last.InstalledOn))." }
if ($admins.Count -gt 3) { Add-Flag "$($admins.Count) miembros en el grupo local de Administradores." }
foreach ($u in $users) {
    if (-not $u.Enabled -or $u.PasswordRequired) { continue }
    # PasswordRequired = False es el indicador PASSWD_NOTREQD: Windows lo pone en la cuenta creada al instalar aunque
    # tenga contraseña. Solo es grave si además nunca se le puso una (PasswordLastSet vacío).
    if ($u.PasswordLastSet) { Add-Flag "La cuenta local '$($u.Name)' tiene contraseña (cambiada el $(([datetime]$u.PasswordLastSet).ToString('yyyy-MM-dd'))) pero Windows le permitiría quedarse sin ella (indicador PASSWD_NOTREQD, habitual en la cuenta creada al instalar)." }
    else { Add-Flag "La cuenta local '$($u.Name)' está habilitada y no exige contraseña." }
}
foreach ($v in $bl) { if ($v.ProtectionStatus -eq 'Off' -and $v.MountPoint -eq $env:SystemDrive) { Add-Flag 'BitLocker sin protección en la unidad del sistema.' } }

New-Result ([pscustomobject]@{
    Info = $info; Defender = $defender; Antivirus = $av; Threats = $threats; Firewall = $fw; BitLocker = $bl
    Disks = $disks; Hotfixes = $hotfixes; Admins = $admins; Users = $users; Profiles = $profiles; Programs = $programs
})
