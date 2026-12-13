# Salud del hardware (solo lectura): discos (SMART/fiabilidad), batería, pantallazos azules, apagados inesperados,
# errores de hardware WHEA, errores de disco, cuelgues de aplicaciones e índice de estabilidad.
$days = [int]$Opts.Days; if ($days -le 0) { $days = 14 }
$since = (Get-Date).AddDays(-$days)
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
function Get-Ev([hashtable]$H) { @(Get-WinEvent -FilterHashtable $H -ErrorAction SilentlyContinue) }

# Discos físicos
$disks = @(Get-PhysicalDisk -ErrorAction SilentlyContinue | ForEach-Object {
        $rc = $null
        if ($isAdmin) { $rc = $_ | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue }
        [pscustomobject]@{
            Disco = $_.FriendlyName; Tipo = [string]$_.MediaType; Bus = [string]$_.BusType; TamanoGB = [math]::Round($_.Size / 1GB)
            Salud = [string]$_.HealthStatus; Estado = (@($_.OperationalStatus) -join ', ')
            TemperaturaC = $rc.Temperature; TemperaturaMaxC = $rc.TemperatureMax; DesgastePct = $rc.Wear
            ErroresLecturaSinCorregir = $rc.ReadErrorsUncorrected; ErroresEscrituraSinCorregir = $rc.WriteErrorsUncorrected; HorasEncendido = $rc.PowerOnHours
        }
    })

# Batería (portátiles)
$battery = $null
if (Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue) {
    $x = Join-Path $env:TEMP ('fer-bat-' + [guid]::NewGuid().ToString('N') + '.xml')
    & powercfg.exe /batteryreport /xml /output $x 2>$null | Out-Null
    if (Test-Path -LiteralPath $x) {
        try {
            [xml]$b = Get-Content -LiteralPath $x -Raw
            $bat = @($b.BatteryReport.Batteries.Battery)[0]
            $design = [double]$bat.DesignCapacity; $full = [double]$bat.FullChargeCapacity
            $battery = [pscustomobject]@{
                Fabricante = $bat.Manufacturer; Modelo = $bat.Id; Quimica = $bat.Chemistry; CapacidadDisenoMWh = $design; CapacidadActualMWh = $full
                SaludPct = $(if ($design -gt 0) { [math]::Round(100 * $full / $design) } else { $null }); Ciclos = $bat.CycleCount
            }
        }
        finally { Remove-Item -LiteralPath $x -Force -ErrorAction SilentlyContinue }
    }
}

# Eventos
$bsod = Get-Ev @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WER-SystemErrorReporting', 'BugCheck'; Id = 1001; StartTime = $since }
$bsodRows = @($bsod | ForEach-Object { $c = ''; if ($_.Message -match '0x[0-9a-fA-F]{8}') { $c = $Matches[0] }; [pscustomobject]@{ Fecha = $_.TimeCreated; Codigo = $c } })
$kp41 = Get-Ev @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Power'; Id = 41; StartTime = $since }
$whea = Get-Ev @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WHEA-Logger'; StartTime = $since }
$diskEv = Get-Ev @{ LogName = 'System'; ProviderName = 'disk', 'Ntfs', 'volmgr', 'stornvme', 'storahci', 'iaStorA', 'iaStorAC', 'iaStorAVC'; Level = 1, 2, 3; StartTime = $since }
$diskRows = @($diskEv | Group-Object ProviderName, Id | ForEach-Object { [pscustomobject]@{ Origen = $_.Group[0].ProviderName; Evento = $_.Group[0].Id; Veces = $_.Count; Ultimo = ($_.Group | Sort-Object TimeCreated -Descending | Select-Object -First 1).TimeCreated; Mensaje = ([string]$_.Group[0].Message -split "`n")[0] } })
$crash = Get-Ev @{ LogName = 'Application'; ProviderName = 'Application Error'; Id = 1000; StartTime = $since }
$hang = Get-Ev @{ LogName = 'Application'; ProviderName = 'Application Hang'; Id = 1002; StartTime = $since }
$appRows = @(@($crash | ForEach-Object { [pscustomobject]@{ App = [string]$_.Properties[0].Value; Tipo = 'Cierre inesperado' } }) + @($hang | ForEach-Object { [pscustomobject]@{ App = [string]$_.Properties[0].Value; Tipo = 'No responde' } }) |
    Group-Object App, Tipo | Sort-Object Count -Descending | Select-Object -First 25 | ForEach-Object { [pscustomobject]@{ Aplicacion = $_.Group[0].App; Tipo = $_.Group[0].Tipo; Veces = $_.Count } })

$dumps = @()
if ($isAdmin) { $dumps = @(Get-ChildItem -LiteralPath (Join-Path $env:SystemRoot 'Minidump') -Filter *.dmp -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object Name, LastWriteTime, @{ n = 'KB'; e = { [math]::Round($_.Length / 1KB) } }) }

$stability = $null
$sm = Get-CimInstance Win32_ReliabilityStabilityMetrics -ErrorAction SilentlyContinue | Sort-Object TimeGenerated -Descending | Select-Object -First 1
if ($sm) { $stability = [math]::Round([double]$sm.SystemStabilityIndex, 1) }

$thermal = @()
if ($isAdmin) {
    $thermal = @(Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction SilentlyContinue | ForEach-Object {
            [pscustomobject]@{ Zona = $_.InstanceName; TemperaturaC = [math]::Round($_.CurrentTemperature / 10 - 273.15, 1) }
        })
}
$ram = @(Get-CimInstance Win32_PhysicalMemory -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Ranura = $_.DeviceLocator; GB = [math]::Round($_.Capacity / 1GB); MHz = $_.ConfiguredClockSpeed; Fabricante = $_.Manufacturer; Pieza = ([string]$_.PartNumber).Trim() } })

# Hallazgos
foreach ($d in $disks) {
    if ($d.Salud -and $d.Salud -notin 'Healthy', '0') { Add-Flag "Disco '$($d.Disco)' con estado de salud: $($d.Salud) ($($d.Estado)). Hacer copia de seguridad." }
    if ($d.DesgastePct -ge 80) { Add-Flag "Disco '$($d.Disco)' con $($d.DesgastePct)% de desgaste (SSD cerca del fin de vida)." }
    if ($d.ErroresLecturaSinCorregir -gt 0 -or $d.ErroresEscrituraSinCorregir -gt 0) { Add-Flag "Disco '$($d.Disco)' con errores sin corregir (lectura $($d.ErroresLecturaSinCorregir), escritura $($d.ErroresEscrituraSinCorregir))." }
    if ($d.TemperaturaC -ge 65) { Add-Flag "Disco '$($d.Disco)' a $($d.TemperaturaC) °C." }
}
if ($battery -and $null -ne $battery.SaludPct -and $battery.SaludPct -lt 60) { Add-Flag "Batería al $($battery.SaludPct)% de su capacidad original ($($battery.Ciclos) ciclos): conviene cambiarla." }
if ($bsodRows.Count) { Add-Flag "Pantallazos azules: $($bsodRows.Count) en $days días (último código $($bsodRows[0].Codigo))." }
if ($kp41.Count) { Add-Flag "Apagados inesperados (Kernel-Power 41): $($kp41.Count) en $days días (corte de luz, fuente, batería o cuelgue)." }
if ($whea.Count) { Add-Flag "Errores de hardware WHEA: $($whea.Count) en $days días (CPU, RAM o PCIe; revisar)." }
if ($diskEv.Count) { Add-Flag "Errores de disco o sistema de archivos: $($diskEv.Count) eventos en $days días (ver tabla ErroresDisco)." }
$topApp = $appRows | Select-Object -First 1
if (@($crash).Count + @($hang).Count -ge 10) { Add-Flag "Aplicaciones: $(@($crash).Count) cierres inesperados y $(@($hang).Count) bloqueos en $days días (más frecuente: $($topApp.Aplicacion))." }
if ($null -ne $stability -and $stability -lt 5) { Add-Flag "Índice de estabilidad de Windows bajo: $stability de 10." }
foreach ($t in $thermal) { if ($t.TemperaturaC -ge 85) { Add-Flag "Zona térmica $($t.Zona) a $($t.TemperaturaC) °C." } }
if (-not $isAdmin) { Add-Flag 'Salud: sin administrador no se leen contadores SMART, minidumps ni temperaturas.' }

New-Result ([pscustomobject]@{
        Resumen       = [pscustomobject]@{ Dias = $days; Discos = $disks.Count; PantallazosAzules = $bsodRows.Count; ApagadosInesperados = @($kp41).Count; ErroresWHEA = @($whea).Count; ErroresDisco = @($diskEv).Count; CierresApps = @($crash).Count; IndiceEstabilidad = $stability; BateriaSaludPct = $(if ($battery) { $battery.SaludPct } else { $null }) }
        Discos        = $disks
        Bateria       = $battery
        PantallazosAzules = $bsodRows
        Minidumps     = $dumps
        ErroresDisco  = $diskRows
        Aplicaciones  = $appRows
        Temperaturas  = $thermal
        Memoria       = $ram
    })
