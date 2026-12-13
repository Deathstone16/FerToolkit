# Inventario de hardware y licencias (solo lectura): equipo, número de serie, CPU, placa, memoria, gráficos, monitores,
# discos, red, impresoras, TPM y arranque seguro; activación de Windows y Office (NUNCA se leen ni guardan claves de
# producto); fin de soporte del sistema y de Office (catalog\lifecycle.json) y aptitud para Windows 11.
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$now = Get-Date

function Get-InvLifecycle {
    # Fin de soporte de una compilación de Windows según el catálogo. Función pura (las pruebas la usan sin un equipo).
    param([int]$Build, [int]$ProductType, [string]$EditionId, $Catalog, [datetime]$Today)
    $row = $null; $end = ''
    if ($ProductType -ne 1) { $row = @($Catalog.server) | Where-Object { [int]$_.Build -eq $Build } | Select-Object -First 1; if ($row) { $end = [string]$row.End } }
    elseif ($EditionId -match 'EnterpriseS|IoTEnterpriseS') { $row = @($Catalog.ltsc) | Where-Object { [int]$_.Build -eq $Build } | Select-Object -First 1; if ($row) { $end = [string]$row.End } }
    else {
        $row = @($Catalog.windows) | Where-Object { [int]$_.Build -eq $Build } | Select-Object -First 1
        if ($row) { $end = if ($EditionId -match 'Enterprise|Education') { [string]$row.Enterprise } else { [string]$row.HomePro } }
    }
    if (-not $row) {
        $list = if ($ProductType -ne 1) { @($Catalog.server) } else { @($Catalog.windows) }
        $min = (@($list | ForEach-Object { [int]$_.Build }) | Measure-Object -Minimum -Maximum)
        if ($Build -lt $min.Minimum) { return [pscustomobject]@{ Version = "Compilación $Build"; FinSoporte = ''; DiasRestantes = $null; Estado = 'Sin soporte'; Nota = 'Versión anterior a todas las del catálogo.' } }
        return [pscustomobject]@{ Version = "Compilación $Build"; FinSoporte = ''; DiasRestantes = $null; Estado = 'Desconocido'; Nota = 'No está en catalog\lifecycle.json (versión nueva o Insider).' }
    }
    $d = [datetime]::ParseExact($end, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
    $left = [int][math]::Floor(($d - $Today).TotalDays)
    $state = if ($left -lt 0) { 'Sin soporte' } elseif ($left -le 120) { 'Termina pronto' } else { 'Con soporte' }
    [pscustomobject]@{ Version = [string]$row.Name; FinSoporte = $end; DiasRestantes = $left; Estado = $state; Nota = [string]$row.Note }
}

function Get-InvOfficeLifecycle {
    param([string]$Text, $Catalog, [datetime]$Today)
    foreach ($o in @($Catalog.office)) {
        if ($Text -match [string]$o.Match) {
            if (-not $o.End) { return [pscustomobject]@{ Producto = [string]$o.Name; FinSoporte = ''; Estado = 'Con soporte' } }
            $d = [datetime]::ParseExact([string]$o.End, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
            return [pscustomobject]@{ Producto = [string]$o.Name; FinSoporte = [string]$o.End; Estado = $(if ($d -lt $Today) { 'Sin soporte' } elseif (($d - $Today).TotalDays -le 120) { 'Termina pronto' } else { 'Con soporte' }) }
        }
    }
    $null
}

function ConvertFrom-InvWmiBytes { param($Bytes) if (-not $Bytes) { return '' }; (-join (@($Bytes) | Where-Object { $_ -gt 0 } | ForEach-Object { [char][int]$_ })).Trim() }
function Get-InvReg([string]$Key, [string]$Name) { try { (Get-ItemProperty -LiteralPath $Key -Name $Name -ErrorAction Stop).$Name } catch { $null } }

$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$bios = Get-CimInstance Win32_BIOS
$board = Get-CimInstance Win32_BaseBoard | Select-Object -First 1
$enc = Get-CimInstance Win32_SystemEnclosure | Select-Object -First 1
$cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$edition = [string](Get-InvReg $cv 'EditionID')
$display = [string](Get-InvReg $cv 'DisplayVersion')
$ubr = Get-InvReg $cv 'UBR'
$chassis = @{ 3 = 'Sobremesa'; 4 = 'Sobremesa'; 6 = 'Torre'; 7 = 'Torre'; 8 = 'Portátil'; 9 = 'Portátil'; 10 = 'Portátil'; 13 = 'Todo en uno'; 14 = 'Portátil'; 23 = 'Servidor en rack'; 30 = 'Tableta'; 31 = 'Convertible'; 32 = 'Convertible'; 35 = 'Mini PC' }
$chType = @($enc.ChassisTypes) | Select-Object -First 1
$uefi = $null -ne (Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -ErrorAction SilentlyContinue)
$secureBoot = [string](Get-InvReg 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled') -eq '1'

$tpm = $null
$t = Get-CimInstance -Namespace root/cimv2/Security/MicrosoftTpm -ClassName Win32_Tpm -ErrorAction SilentlyContinue
if ($t) { $tpm = [pscustomobject]@{ Presente = $true; Activado = $t.IsEnabled_InitialValue; Version = ([string]$t.SpecVersion -split ',')[0].Trim(); Fabricante = $t.ManufacturerIdTxt } }
elseif ($isAdmin) { $tpm = [pscustomobject]@{ Presente = $false; Activado = $false; Version = ''; Fabricante = '' } }

$cpus = @(Get-CimInstance Win32_Processor | ForEach-Object { [pscustomobject]@{ Procesador = ([string]$_.Name).Trim(); Nucleos = $_.NumberOfCores; Hilos = $_.NumberOfLogicalProcessors; MHz = $_.MaxClockSpeed; Socket = $_.SocketDesignation } })
$gpus = @(Get-CimInstance Win32_VideoController | ForEach-Object { [pscustomobject]@{ Grafica = $_.Name; Driver = $_.DriverVersion; FechaDriver = $_.DriverDate; Resolucion = $(if ($_.CurrentHorizontalResolution) { "$($_.CurrentHorizontalResolution)x$($_.CurrentVerticalResolution)" } else { '' }) } })
$monitors = @(Get-CimInstance -Namespace root/wmi -ClassName WmiMonitorID -ErrorAction SilentlyContinue | ForEach-Object {
        [pscustomobject]@{ Monitor = (ConvertFrom-InvWmiBytes $_.UserFriendlyName); Fabricante = (ConvertFrom-InvWmiBytes $_.ManufacturerName); NumeroSerie = (ConvertFrom-InvWmiBytes $_.SerialNumberID); Anio = $_.YearOfManufacture }
    })
$ram = @(Get-CimInstance Win32_PhysicalMemory | ForEach-Object { [pscustomobject]@{ Ranura = $_.DeviceLocator; GB = [math]::Round($_.Capacity / 1GB); MHz = $_.ConfiguredClockSpeed; Fabricante = $_.Manufacturer; Pieza = ([string]$_.PartNumber).Trim() } })
$slots = (Get-CimInstance Win32_PhysicalMemoryArray | Measure-Object -Property MemoryDevices -Sum).Sum
$disks = @(Get-CimInstance Win32_DiskDrive | ForEach-Object { [pscustomobject]@{ Disco = $_.Model; TamanoGB = [math]::Round($_.Size / 1GB); Interfaz = $_.InterfaceType; NumeroSerie = ([string]$_.SerialNumber).Trim() } })
$nics = @(Get-CimInstance Win32_NetworkAdapter -Filter 'PhysicalAdapter=True' | ForEach-Object { [pscustomobject]@{ Adaptador = $_.Name; MAC = $_.MACAddress; Conectado = ($_.NetConnectionStatus -eq 2); VelocidadMbps = $(if ($_.Speed) { [math]::Round([double]$_.Speed / 1e6) } else { $null }) } })
$printers = @(Get-CimInstance Win32_Printer | ForEach-Object { [pscustomobject]@{ Impresora = $_.Name; Puerto = $_.PortName; Driver = $_.DriverName; Red = $_.Network; Compartida = $_.Shared; Predeterminada = $_.Default } })

# Licencias: estado de activación (las claves NO se leen; PartialProductKey solo se usa para saber si hay licencia instalada)
$lsName = @{ 0 = 'Sin licencia'; 1 = 'Activado'; 2 = 'Periodo de gracia inicial'; 3 = 'Periodo de gracia adicional'; 4 = 'Gracia por no ser original'; 5 = 'Notificación (no activado)'; 6 = 'Periodo de gracia ampliado' }
$licenses = @(Get-CimInstance SoftwareLicensingProduct -Filter "PartialProductKey IS NOT NULL" -ErrorAction SilentlyContinue | ForEach-Object {
        [pscustomobject]@{
            Producto = $_.Name; Descripcion = $_.Description; Canal = $_.ProductKeyChannel; Estado = $lsName[[int]$_.LicenseStatus]
            Activado = ([int]$_.LicenseStatus -eq 1); MinutosGracia = $_.GracePeriodRemaining; EsWindows = ([string]$_.Name -match '^Windows')
        }
    })
$winLic = $licenses | Where-Object EsWindows | Select-Object -First 1

# Office: Click-to-Run (Microsoft 365 / 2016-2024) y MSI antiguos
$office = @()
$c2r = 'HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Configuration'
$ids = [string](Get-InvReg $c2r 'ProductReleaseIds')
if ($ids) {
    foreach ($id in $ids -split ',') {
        $lc = Get-InvOfficeLifecycle -Text $id -Catalog $Opts.Lifecycle -Today $now
        $office += [pscustomobject]@{ Producto = $id; Version = (Get-InvReg $c2r 'VersionToReport'); Canal = ([string](Get-InvReg $c2r 'CDNBaseUrl') -split '/')[-1]; Tipo = 'Click-to-Run'; Nombre = $(if ($lc) { $lc.Producto } else { '' }); FinSoporte = $(if ($lc) { $lc.FinSoporte } else { '' }); Soporte = $(if ($lc) { $lc.Estado } else { 'Desconocido' }) }
    }
}
foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*') {
    foreach ($p in @(Get-ItemProperty $k -ErrorAction SilentlyContinue | Where-Object { [string]$_.DisplayName -match '^Microsoft Office (Professional|Standard|Home|Hogar|Small Business|Pequeña|Profesional|Estándar).*(2007|2010|2013)' })) {
        $lc = Get-InvOfficeLifecycle -Text ([string]$p.DisplayName) -Catalog $Opts.Lifecycle -Today $now
        $office += [pscustomobject]@{ Producto = $p.DisplayName; Version = $p.DisplayVersion; Canal = ''; Tipo = 'MSI'; Nombre = $(if ($lc) { $lc.Producto } else { '' }); FinSoporte = $(if ($lc) { $lc.FinSoporte } else { '' }); Soporte = $(if ($lc) { $lc.Estado } else { 'Desconocido' }) }
    }
}
$office = @($office | Sort-Object Producto -Unique)

# Soporte del sistema y aptitud para Windows 11
$lifecycle = if ($Opts.Lifecycle) { Get-InvLifecycle -Build ([int]$os.BuildNumber) -ProductType ([int]$os.ProductType) -EditionId $edition -Catalog $Opts.Lifecycle -Today $now } else { $null }
$ramGB = [math]::Round($cs.TotalPhysicalMemory / 1GB)
$sysGB = [math]::Round(((Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$($env:SystemDrive)'").Size) / 1GB)
$win11 = $null
if ([int]$os.ProductType -eq 1 -and [int]$os.BuildNumber -lt 22000) {
    $why = @()
    if (-not $uefi) { $why += 'arranque BIOS heredado (hace falta UEFI)' }
    elseif (-not $secureBoot) { $why += 'Secure Boot desactivado (se puede activar en la UEFI)' }
    if ($tpm -and (-not $tpm.Presente -or $tpm.Version -notmatch '^2')) { $why += 'sin TPM 2.0' }
    if ($ramGB -lt 4) { $why += "solo $ramGB GB de RAM" }
    if ($sysGB -lt 64) { $why += "disco de $sysGB GB" }
    $win11 = [pscustomobject]@{ Apto = (-not $why.Count); Motivos = ($why -join '; '); TPMComprobado = ($null -ne $tpm); Nota = 'Comprueba también que el procesador esté en la lista de Microsoft.' }
}

# Hallazgos (prefijos «Soporte:» y «Licencia:» para las reglas de gravedad)
if ($lifecycle) {
    if ($lifecycle.Estado -eq 'Sin soporte') { Add-Flag "Soporte: $($lifecycle.Version) ($edition) sin soporte de Microsoft desde $($lifecycle.FinSoporte): ya no recibe parches de seguridad. $($lifecycle.Nota)".Trim() }
    elseif ($lifecycle.Estado -eq 'Termina pronto') { Add-Flag "Soporte: $($lifecycle.Version) ($edition) deja de tener soporte el $($lifecycle.FinSoporte) (quedan $($lifecycle.DiasRestantes) días)." }
}
if ($win11 -and -not $win11.Apto) { Add-Flag "Soporte: el equipo no cumple los requisitos de Windows 11: $($win11.Motivos)." }
if ($winLic -and -not $winLic.Activado) { Add-Flag "Licencia: Windows no está activado ($($winLic.Estado), canal $($winLic.Canal))." }
elseif (-not $winLic -and @($licenses).Count -eq 0 -and $null -ne (Get-CimInstance SoftwareLicensingService -ErrorAction SilentlyContinue)) { Add-Flag 'Licencia: no se encontró ninguna licencia de Windows instalada.' }
# Microsoft 365 Apps se activa con su propio sistema (licencia por suscripción): sus entradas antiguas aparecen «sin activar» sin serlo.
foreach ($l in $licenses | Where-Object { -not $_.EsWindows -and -not $_.Activado -and [string]$_.Producto -notmatch 'O365|Subscription|Mondo|Grace' }) { Add-Flag "Licencia: $($l.Producto) no está activado ($($l.Estado))." }
foreach ($o in $office | Where-Object Soporte -eq 'Sin soporte') { Add-Flag "Soporte: $($o.Nombre) ($($o.Producto)) sin soporte desde $($o.FinSoporte): sin parches de seguridad." }
foreach ($o in $office | Where-Object Soporte -eq 'Termina pronto') { Add-Flag "Soporte: $($o.Nombre) ($($o.Producto)) deja de tener soporte el $($o.FinSoporte)." }
if ($tpm -and $tpm.Presente -and -not $tpm.Activado) { Add-Flag 'Inventario: el TPM está presente pero desactivado (BitLocker y Windows Hello lo necesitan).' }
if (-not $isAdmin) { Add-Flag 'Inventario: sin administrador no se lee el TPM.' }

New-Result ([pscustomobject]@{
        Resumen    = [pscustomobject]@{
            Equipo = $env:COMPUTERNAME; Tipo = $(if ($chassis.ContainsKey([int]$chType)) { $chassis[[int]$chType] } else { '' }); Fabricante = $cs.Manufacturer; Modelo = $cs.Model
            Sistema = $os.Caption; Edicion = $edition; VersionWindows = $display; Compilacion = "$($os.BuildNumber).$ubr"
            Soporte = $(if ($lifecycle) { $lifecycle.Estado } else { '' }); FinSoporte = $(if ($lifecycle) { $lifecycle.FinSoporte } else { '' })
            WindowsActivado = $(if ($winLic) { $winLic.Activado } else { $null }); CanalLicencia = $(if ($winLic) { $winLic.Canal } else { '' })
            Procesador = $(if ($cpus.Count) { $cpus[0].Procesador } else { '' }); RAM_GB = $ramGB; RanurasRAM = "$($ram.Count) de $slots ocupadas"
            UEFI = $uefi; SecureBoot = $secureBoot; TPM = $(if ($tpm) { "$($tpm.Presente) $($tpm.Version)".Trim() } else { 'sin permiso para leerlo' })
            AptoWindows11 = $(if ($win11) { $win11.Apto } else { $null }); Instalado = $(try { $os.InstallDate.ToString('yyyy-MM-dd') } catch { '' })
        }
        # Fuera del Resumen a propósito: el resumen para IA no debe llevar números de serie.
        Identificacion = [pscustomobject]@{ NumeroSerie = ([string]$bios.SerialNumber).Trim(); Placa = "$($board.Manufacturer) $($board.Product)".Trim(); NumeroSeriePlaca = ([string]$board.SerialNumber).Trim()
            BIOS = [string]$bios.SMBIOSBIOSVersion; FechaBIOS = $(if ($bios.ReleaseDate) { ([datetime]$bios.ReleaseDate).ToString('yyyy-MM-dd') } else { '' }) }
        Procesador = $cpus
        Memoria    = $ram
        Graficos   = $gpus
        Monitores  = $monitors
        Discos     = $disks
        Red        = $nics
        Impresoras = $printers
        Licencias  = @($licenses | Select-Object Producto, Descripcion, Canal, Estado, Activado, MinutosGracia)
        Office     = $office
        CicloDeVida = $lifecycle
        Windows11  = $win11
        TPM        = $tpm
    })
