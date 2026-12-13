# Eventos de seguridad: inicios de sesión fallidos, RDP, borrado de logs, cuentas/servicios/tareas nuevos, detecciones de Defender (solo lectura; requiere administrador)
$days = [int]$Opts.Days; if ($days -le 0) { $days = 14 }
$since = (Get-Date).AddDays(-$days)

function Get-Ev { param($Filter, $Max = 5000) @(Get-WinEvent -FilterHashtable $Filter -MaxEvents $Max) }
$secLogOk = [bool](Get-WinEvent -ListLog Security -ErrorAction SilentlyContinue)

$failed = @(); $rdp = @(); $cleared = @(); $newUsers = @(); $adminAdds = @(); $newTasks = @()
if ($secLogOk) {
    $failed = Get-Ev @{ LogName = 'Security'; Id = 4625; StartTime = $since }
    $logons = Get-Ev @{ LogName = 'Security'; Id = 4624; StartTime = $since } 8000
    $rdp = @($logons | Where-Object { $_.Properties.Count -gt 18 -and $_.Properties[8].Value -eq 10 })
    $cleared = Get-Ev @{ LogName = 'Security'; Id = 1102; StartTime = $since } 50
    $newUsers = Get-Ev @{ LogName = 'Security'; Id = 4720; StartTime = $since } 200
    $adminAdds = Get-Ev @{ LogName = 'Security'; Id = 4728, 4732, 4756; StartTime = $since } 200
    $newTasks = Get-Ev @{ LogName = 'Security'; Id = 4698; StartTime = $since } 200
}
$newSvc = Get-Ev @{ LogName = 'System'; Id = 7045; StartTime = $since } 500
$defEvents = Get-Ev @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116, 1117; StartTime = $since } 500

$failedBySource = @($failed | Where-Object { $_.Properties.Count -gt 19 } | Group-Object { "$($_.Properties[19].Value)" } | Sort-Object Count -Descending | Select-Object -First 15 @{n = 'Origen'; e = { $_.Name } }, Count)
$failedByUser = @($failed | Where-Object { $_.Properties.Count -gt 5 } | Group-Object { "$($_.Properties[5].Value)" } | Sort-Object Count -Descending | Select-Object -First 15 @{n = 'Usuario'; e = { $_.Name } }, Count)
$rdpRows = @($rdp | Select-Object -First 100 | ForEach-Object { [pscustomobject]@{ Hora = $_.TimeCreated; Usuario = $_.Properties[5].Value; Origen = $_.Properties[18].Value } })
$svcRows = @($newSvc | ForEach-Object { [pscustomobject]@{ Hora = $_.TimeCreated; Servicio = $_.Properties[0].Value; Ruta = $_.Properties[1].Value; Cuenta = $_.Properties[4].Value } })
$defRows = @($defEvents | Select-Object -First 100 | ForEach-Object { [pscustomobject]@{ Hora = $_.TimeCreated; Id = $_.Id; Mensaje = (($_.Message -split "`n")[0..2] -join ' ').Trim() } })

if (-not $secLogOk) { Add-Flag 'Eventos de seguridad: no se pudo leer el registro Security (se requiere administrador).' }
if ($failed.Count -ge 50) { Add-Flag "Seguridad: $($failed.Count) inicios de sesión fallidos en $days días (origen principal: $($failedBySource[0].Origen))." }
if ($rdp.Count) { Add-Flag "Seguridad: $($rdp.Count) inicios de sesión por escritorio remoto (RDP) en $days días." }
if ($cleared.Count) { Add-Flag "Seguridad: el registro de eventos Security fue BORRADO $($cleared.Count) vez/veces (evento 1102)." }
if ($newUsers.Count) { Add-Flag "Seguridad: $($newUsers.Count) cuentas de usuario creadas en $days días." }
if ($adminAdds.Count) { Add-Flag "Seguridad: $($adminAdds.Count) altas en grupos de seguridad (posibles administradores) en $days días." }
foreach ($s in $svcRows | Select-Object -First 10) { if ($s.Ruta -match $RiskyPath) { Add-Flag "Servicio nuevo instalado desde ruta riesgosa: $($s.Servicio) -> $($s.Ruta)" } }
if ($defEvents.Count) { Add-Flag "Defender registró $($defEvents.Count) eventos de detección/acción en $days días." }

New-Result ([pscustomobject]@{
    Resumen = [pscustomobject]@{ Dias = $days; LogonsFallidos = $failed.Count; LogonsRDP = $rdp.Count; LogsBorrados = $cleared.Count; UsuariosNuevos = $newUsers.Count; AltasEnGrupos = $adminAdds.Count; TareasNuevas = $newTasks.Count; ServiciosNuevos = $newSvc.Count }
    FailedBySource = $failedBySource; FailedByUser = $failedByUser; Rdp = $rdpRows; NewServices = $svcRows; DefenderEvents = $defRows
})
