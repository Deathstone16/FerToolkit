# Persistencia: Run/RunOnce (todos los usuarios), carpetas Inicio, tareas, servicios, WMI, IFEO, Winlogon (solo lectura)
function Test-Item {
    param($Origin, $Name, $Command)
    $exe = Get-ExePath ([string]$Command)
    $t = Get-FileTrust $exe
    [pscustomobject]@{ Origen = $Origin; Nombre = $Name; Comando = $Command; Ruta = $exe; Firma = $t.Signature; Firmante = $t.Signer; SHA256 = $t.SHA256; Revisar = $t.Review }
}

$runRel = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
$roots = @('HKLM:\') + @(Get-ChildItem 'Registry::HKEY_USERS' | Where-Object { $_.PSChildName -match '^S-1-5-21-' -and $_.PSChildName -notlike '*_Classes' } | ForEach-Object { "Registry::HKEY_USERS\$($_.PSChildName)\" })
$run = @(foreach ($r in $roots) {
    foreach ($rel in $runRel) {
        $item = Get-ItemProperty -Path ($r + $rel)
        if ($item) { foreach ($p in $item.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' }) { Test-Item ($r + $rel) $p.Name $p.Value } }
    }
})

$startup = @(
    foreach ($d in @(Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup') + @(Get-UserProfiles | ForEach-Object { Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' })) {
        Get-ChildItem -LiteralPath $d -File -Force | Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object { Test-Item 'Carpeta Inicio' $_.Name $_.FullName }
    }
)

$tasks = @(Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object {
    $task = $_
    foreach ($a in $task.Actions) {
        $cmd = ("$($a.Execute) $($a.Arguments)").Trim()
        $exe = Get-ExePath $cmd
        $t = Get-FileTrust $exe
        [pscustomobject]@{
            Tarea = "$($task.TaskPath)$($task.TaskName)"; Estado = [string]$task.State; Usuario = $task.Principal.UserId
            Comando = $cmd; Ruta = $exe; Firma = $t.Signature; Firmante = $t.Signer; SHA256 = $t.SHA256
            Revisar = ($t.Review -or ($cmd -match '(?i)powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|-enc|bitsadmin|certutil'))
        }
    }
})

$services = @(Get-CimInstance Win32_Service | ForEach-Object {
    $exe = Get-ExePath $_.PathName
    $t = Get-FileTrust $exe
    [pscustomobject]@{
        Servicio = $_.Name; Mostrar = $_.DisplayName; Estado = $_.State; Inicio = $_.StartMode; Cuenta = $_.StartName
        Comando = $_.PathName; Ruta = $exe; Firma = $t.Signature; Firmante = $t.Signer; SHA256 = $t.SHA256; Revisar = $t.Review
        SinComillas = ($_.PathName -match '^[A-Za-z]:\\[^"]*\s[^"]*\.exe' -and $_.PathName -notmatch '^"')
    }
})

$wmi = @(Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer | ForEach-Object {
    [pscustomobject]@{ Clase = $_.CimClass.CimClassName; Nombre = $_.Name; DeWindows = ($_.Name -eq 'SCM Event Log Consumer' -and $_.CimClass.CimClassName -eq 'NTEventLogEventConsumer') }
})

$ifeo = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' | ForEach-Object {
    $d = (Get-ItemProperty $_.PSPath).Debugger
    if ($d) { [pscustomobject]@{ Programa = $_.PSChildName; Debugger = $d } }
})
$wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$winlogon = [pscustomobject]@{ Shell = $wl.Shell; Userinit = $wl.Userinit }
$appinit = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows').AppInit_DLLs

# --- hallazgos ---
foreach ($i in $run + $startup) { if ($i.Revisar) { Add-Flag "Persistencia sin firma válida [$($i.Origen)] $($i.Nombre) -> $($i.Comando)" } }
foreach ($t in $tasks) { if ($t.Revisar) { Add-Flag "Tarea programada a revisar: $($t.Tarea) -> $($t.Comando)" } }
foreach ($s in $services) {
    if ($s.Revisar -and $s.Ruta) { Add-Flag "Servicio sin firma válida: $($s.Servicio) ($($s.Firma)) -> $($s.Ruta)" }
}
$wmiOther = @($wmi | Where-Object { -not $_.DeWindows })
if ($wmiOther.Count) { Add-Flag "$($wmiOther.Count) consumidores de eventos WMI: confirmar que son legítimos (poco comunes fuera de software de gestión)." }
foreach ($x in $ifeo) { Add-Flag "IFEO Debugger en $($x.Programa): $($x.Debugger) (técnica de persistencia/secuestro)." }
if ($wl.Shell -and $wl.Shell -ne 'explorer.exe') { Add-Flag "Winlogon Shell modificado: $($wl.Shell)" }
if ($wl.Userinit -and $wl.Userinit -notmatch '^C:\\Windows\\system32\\userinit\.exe,?$') { Add-Flag "Winlogon Userinit inusual: $($wl.Userinit)" }
if ($appinit) { Add-Flag "AppInit_DLLs configurado: $appinit" }

New-Result ([pscustomobject]@{
    RunKeys = $run; Startup = $startup; Tasks = $tasks
    Services = ($services | Where-Object { $_.Revisar -or $_.SinComillas -or $_.Cuenta -notmatch 'LocalSystem|LocalService|NetworkService|NT AUTHORITY|NT SERVICE' })
    WmiConsumers = $wmi; IFEO = $ifeo; Winlogon = $winlogon
})
