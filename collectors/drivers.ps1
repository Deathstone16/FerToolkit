# Drivers: versión, fecha, firma, dispositivos con error y actualizaciones de driver pendientes en Windows Update (solo lectura)
$now = Get-Date
$drv = @(Get-CimInstance Win32_PnPSignedDriver | Where-Object { $_.DeviceName } | ForEach-Object {
    $age = $null
    if ($_.DriverDate) { $age = [math]::Round(($now - $_.DriverDate).TotalDays / 365.25, 1) }
    [pscustomobject]@{
        Dispositivo = $_.DeviceName; Clase = $_.DeviceClass; Fabricante = $_.Manufacturer; Version = $_.DriverVersion
        Fecha = $_.DriverDate; AntiguedadAnios = $age; Firmado = $_.IsSigned; Firmante = $_.Signer; Inf = $_.InfName
    }
} | Sort-Object Clase, Dispositivo)

$problems = @(Get-CimInstance Win32_PnPEntity -Filter 'ConfigManagerErrorCode <> 0' | Select-Object Name, PNPClass, ConfigManagerErrorCode, Status, DeviceID)

# Actualizaciones de driver pendientes (API de Windows Update). Puede no estar disponible en sesiones remotas.
$pending = @(); $wuState = 'Omitido'
if ($Opts.DriverUpdateCheck) {
    try {
        $session = New-Object -ComObject Microsoft.Update.Session
        $searcher = $session.CreateUpdateSearcher()
        $res = $searcher.Search("IsInstalled=0 and Type='Driver'")
        $pending = @($res.Updates | ForEach-Object { [pscustomobject]@{ Titulo = $_.Title; Fabricante = $_.DriverManufacturer; Modelo = $_.DriverModel; Version = $_.DriverVerVersion; Fecha = $_.DriverVerDate } })
        $wuState = 'Consultado'
    }
    catch { $wuState = "No disponible: $($_.Exception.Message)" }
}

$critical = 'Display', 'Net', 'Bluetooth', 'MEDIA', 'HDC', 'SCSIAdapter', 'Firmware', 'System', 'Bios', 'Biometric'
$unsigned = @($drv | Where-Object { $_.Firmado -eq $false })
$old = @($drv | Where-Object { $_.AntiguedadAnios -ge 4 -and $_.Clase -in $critical -and $_.Fabricante -ne 'Microsoft' })

if ($unsigned.Count) { Add-Flag "Drivers: $($unsigned.Count) sin firma digital (ej.: $(($unsigned | Select-Object -First 3 -ExpandProperty Dispositivo) -join '; '))." }
if ($problems.Count) { Add-Flag "Drivers: $($problems.Count) dispositivos con error (ej.: $(($problems | Select-Object -First 3 -ExpandProperty Name) -join '; '))." }
if ($pending.Count) { Add-Flag "Drivers: Windows Update ofrece $($pending.Count) actualizaciones de driver pendientes." }
if ($old.Count) { Add-Flag "Drivers críticos con 4 o más años de antigüedad: $($old.Count) (ver tabla; no implica que haya versión nueva)." }

New-Result ([pscustomobject]@{
    Resumen = [pscustomobject]@{ Total = $drv.Count; SinFirma = $unsigned.Count; ConError = $problems.Count; ActualizacionesPendientes = $pending.Count; WindowsUpdate = $wuState }
    Problems = $problems; PendingUpdates = $pending; OldCritical = $old; Unsigned = $unsigned; All = $drv
})
