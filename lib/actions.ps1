# actions.ps1 - acciones del modo EJECUTAR: recetas de reparación, winget, Windows Update, PSADT y deshacer.
# Los bloques *Block se ejecutan en la sesión remota; los *Body se ejecutan como SYSTEM (Invoke-FerSystemTask).

#region ---- recetas de reparación (inspiradas en las "tweaks/fixes" de winutil) ----
$script:Recipes = [ordered]@{
    FlushDns = @{
        Title = 'Vaciar la caché DNS'; Reboot = $false; Warning = ''
        Block = { param($o) ipconfig /flushdns 2>&1 | Out-String; try { Clear-DnsClientCache -ErrorAction Stop; 'Clear-DnsClientCache: OK' } catch { "Clear-DnsClientCache: $($_.Exception.Message)" } }
    }
    ResetNetwork = @{
        Title = 'Restablecer la pila de red (Winsock y TCP/IP)'; Reboot = $true
        Warning = 'Requiere reinicio. Si el equipo tiene IP fija, solo se restablece Winsock para no perder la configuración ni tu acceso remoto.'
        Block = {
            param($o)
            '== Configuración actual (copia por si hay que restaurar algo) =='
            ipconfig /all 2>&1 | Out-String
            $static = @(Get-NetIPInterface -AddressFamily IPv4 -Dhcp Disabled -ConnectionState Connected -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceAlias -notmatch 'Loopback' })
            '== netsh winsock reset =='
            netsh winsock reset 2>&1 | Out-String
            if ($static.Count) {
                "== TCP/IP NO restablecido: hay IP fija en: $(($static | ForEach-Object InterfaceAlias) -join ', ') =="
            }
            else {
                '== netsh int ip reset =='
                netsh int ip reset 2>&1 | Out-String
            }
            ipconfig /flushdns 2>&1 | Out-String
            'FER_REBOOT=1'
        }
    }
    ResetWindowsUpdate = @{
        Title = 'Restablecer los componentes de Windows Update'; Reboot = $false
        Warning = 'Se detienen los servicios de actualización y se renombran SoftwareDistribution y catroot2 (se borra el historial local de Windows Update).'
        Block = {
            param($o)
            $svcs = 'wuauserv', 'bits', 'cryptsvc', 'msiserver', 'usosvc'
            $ts = Get-Date -Format 'yyyyMMddHHmmss'
            try {
                foreach ($s in $svcs) { try { Stop-Service -Name $s -Force -ErrorAction Stop; "Detenido: $s" } catch { "No se pudo detener ${s}: $($_.Exception.Message)" } }
                foreach ($d in (Join-Path $env:SystemRoot 'SoftwareDistribution'), (Join-Path $env:SystemRoot 'System32\catroot2')) {
                    Get-ChildItem -LiteralPath (Split-Path $d -Parent) -Directory -Filter ((Split-Path $d -Leaf) + '.fer-*.bak') -ErrorAction SilentlyContinue |
                        ForEach-Object { Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue; "Borrada copia anterior: $($_.Name)" }
                    if (Test-Path -LiteralPath $d) {
                        try { Rename-Item -LiteralPath $d -NewName ((Split-Path $d -Leaf) + ".fer-$ts.bak") -ErrorAction Stop; "Renombrada: $d" }
                        catch { "No se pudo renombrar ${d}: $($_.Exception.Message)" }
                    }
                }
            }
            finally {
                foreach ($s in 'cryptsvc', 'bits', 'wuauserv') { try { Start-Service -Name $s -ErrorAction Stop; "Iniciado: $s" } catch { "No se pudo iniciar ${s}: $($_.Exception.Message)" } }
            }
        }
    }
    ResetSpooler = @{
        Title = 'Reparar la cola de impresión (vaciar trabajos atascados)'; Reboot = $false; Warning = 'Se pierden los trabajos de impresión pendientes.'
        Block = {
            param($o)
            $dir = Join-Path $env:SystemRoot 'System32\spool\PRINTERS'
            Stop-Service -Name Spooler -Force -ErrorAction Stop
            try {
                $f = @(Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction SilentlyContinue)
                $f | Remove-Item -Force -ErrorAction SilentlyContinue
                "Trabajos eliminados: $($f.Count)"
            }
            finally { Start-Service -Name Spooler; "Servicio Spooler: $((Get-Service Spooler).Status)" }
        }
    }
    CleanTemp = @{
        Title = 'Limpiar archivos temporales (más de 2 días)'; Reboot = $false; Warning = ''
        Block = {
            param($o)
            $limit = (Get-Date).AddDays(-2)
            $drive = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'"
            $before = $drive.FreeSpace
            $dirs = @(Join-Path $env:SystemRoot 'Temp')
            $dirs += @(Get-ChildItem -LiteralPath (Join-Path $env:SystemDrive 'Users') -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.FullName 'AppData\Local\Temp' } | Where-Object { Test-Path -LiteralPath $_ })
            $n = 0; $bytes = 0; $fail = 0
            foreach ($d in $dirs) {
                foreach ($f in @(Get-ChildItem -LiteralPath $d -File -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -lt $limit })) {
                    try { $len = $f.Length; Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop; $n++; $bytes += $len } catch { $fail++ }
                }
            }
            $after = (Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'").FreeSpace
            "Carpetas revisadas: $($dirs.Count)"
            "Archivos borrados: $n ($([math]::Round($bytes / 1MB, 1)) MB); en uso u omitidos: $fail"
            "Espacio libre en ${env:SystemDrive}: $([math]::Round($before / 1GB, 2)) GB -> $([math]::Round($after / 1GB, 2)) GB"
        }
    }
    ComponentCleanup = @{
        Title = 'Liberar espacio de WinSxS (DISM StartComponentCleanup)'; Reboot = $false; Warning = 'Puede tardar 10-30 minutos.'
        Block = { param($o) $x = (& dism.exe /Online /Cleanup-Image /StartComponentCleanup 2>&1 | Out-String) -replace "`0", ''; $x; "FER_EXIT=$LASTEXITCODE" }
    }
    RepairWmi = @{
        Title = 'Verificar y reparar el repositorio WMI'; Reboot = $false; Warning = 'Solo se repara si la verificación detecta un problema (salvagerepository).'
        Block = {
            param($o)
            $v = (& winmgmt.exe /verifyrepository 2>&1 | Out-String); $code = $LASTEXITCODE
            "Verificación (código $code): $v"
            if ($code -ne 0) { "Reparando: $(& winmgmt.exe /salvagerepository 2>&1 | Out-String)"; "FER_EXIT=$LASTEXITCODE" } else { 'Repositorio coherente: no se cambia nada.'; 'FER_EXIT=0' }
        }
    }
    TimeSync = @{
        Title = 'Sincronizar la hora (w32tm)'; Reboot = $false; Warning = ''
        Block = {
            param($o)
            $s = Get-Service w32time
            if ($s.StartType -eq 'Disabled') { Set-Service w32time -StartupType Manual }
            if ($s.Status -ne 'Running') { Start-Service w32time }
            & w32tm.exe /resync /force 2>&1 | Out-String
            "FER_EXIT=$LASTEXITCODE"
            & w32tm.exe /query /status 2>&1 | Out-String
        }
    }
    GpUpdate = @{
        Title = 'Aplicar directivas de grupo (gpupdate /force)'; Reboot = $false; Warning = 'Útil en equipos de dominio.'
        Block = { param($o) (& cmd.exe /c 'echo N| gpupdate /force /wait:300' 2>&1 | Out-String); "FER_EXIT=$LASTEXITCODE" }
    }
}

function Get-FerRecipe {
    <#
    .SYNOPSIS
        Lista las recetas de reparación disponibles para Invoke-FerExec -Recipe.
    #>
    [CmdletBinding()] param()
    foreach ($k in $script:Recipes.Keys) {
        $r = $script:Recipes[$k]
        [pscustomobject]@{ Nombre = $k; Descripcion = $r.Title; Reinicio = [bool]$r.Reboot; Aviso = $r.Warning }
    }
}
#endregion

#region ---- winget (como SYSTEM) ----
$script:WingetBody = {
    $w = Get-ChildItem -Path (Join-Path $env:ProgramFiles 'WindowsApps') -Filter 'Microsoft.DesktopAppInstaller_*__8wekyb3d8bbwe' -Directory -ErrorAction SilentlyContinue |
        Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'winget.exe') } |
        Sort-Object { try { [version](($_.Name -split '_')[1]) } catch { [version]'0.0' } } -Descending | Select-Object -First 1
    $exe = $null
    if ($w) { $exe = Join-Path $w.FullName 'winget.exe' } else { $c = Get-Command winget.exe -ErrorAction SilentlyContinue; if ($c) { $exe = $c.Source } }
    if (-not $exe) { 'winget no está instalado en el equipo (App Installer). Instálalo desde https://aka.ms/getwinget'; 'FER_EXIT=-1'; return }
    "winget: $exe"
    $common = @('--source', 'winget', '--accept-source-agreements', '--disable-interactivity')
    switch ($A.Mode) {
        'Search' { & $exe search --query $A.Query @common 2>&1; "FER_EXIT=$LASTEXITCODE" }
        'Install' {
            & $exe install --id $A.Id --exact --silent --scope machine --accept-package-agreements @common 2>&1
            $code = $LASTEXITCODE
            if ($code -eq -1978335216) {
                'No hay instalador para todo el equipo; se reintenta sin --scope machine...'
                & $exe install --id $A.Id --exact --silent --accept-package-agreements @common 2>&1
                $code = $LASTEXITCODE
            }
            "FER_EXIT=$code"
        }
        'UpgradeAll' { & $exe upgrade --all --silent --include-unknown --accept-package-agreements @common 2>&1; "FER_EXIT=$LASTEXITCODE" }
        default { "Modo desconocido: $($A.Mode)"; 'FER_EXIT=-1' }
    }
}

function Get-FerWingetMessage {
    param([int]$Code)
    $known = @{ 0 = 'OK'; -1978335189 = 'No hay actualización aplicable'; -1978335212 = 'No se encontró el paquete'; -1978335216 = 'Sin instalador aplicable'
        -1978335135 = 'El paquete ya está instalado'; -1978334967 = 'Hay que reiniciar para terminar'; -1978335226 = 'El instalador falló'; -1 = 'winget no disponible' }
    $hex = '0x{0:X8}' -f $Code
    if ($known.ContainsKey($Code)) { "$($known[$Code]) ($hex)" } else { "código $hex" }
}
#endregion

#region ---- Windows Update ----
$script:WUSearchBlock = {
    param([bool]$IncludeDrivers)
    $s = New-Object -ComObject Microsoft.Update.Session
    $s.ClientApplicationID = 'FerToolkit'
    $crit = if ($IncludeDrivers) { 'IsInstalled=0 and IsHidden=0' } else { "IsInstalled=0 and IsHidden=0 and Type='Software'" }
    $r = $s.CreateUpdateSearcher().Search($crit)
    foreach ($u in $r.Updates) {
        [pscustomobject]@{
            Titulo = $u.Title; KB = (@($u.KBArticleIDs) -join ','); Tipo = $(if ($u.Type -eq 2) { 'Driver' } else { 'Software' })
            TamanoMB = [math]::Round($u.MaxDownloadSize / 1MB, 1); PuedeReiniciar = ($u.InstallationBehavior.RebootBehavior -ne 0)
            Interactiva = [bool]$u.InstallationBehavior.CanRequestUserInput
        }
    }
}

$script:WUInstallBody = {
    $s = New-Object -ComObject Microsoft.Update.Session
    $s.ClientApplicationID = 'FerToolkit'
    $crit = if ($A.IncludeDrivers) { 'IsInstalled=0 and IsHidden=0' } else { "IsInstalled=0 and IsHidden=0 and Type='Software'" }
    $found = $s.CreateUpdateSearcher().Search($crit).Updates
    $col = New-Object -ComObject Microsoft.Update.UpdateColl
    # -ExcludeKB (como en PSWindowsUpdate -NotKBArticleID): actualizaciones problemáticas conocidas que no se instalan.
    $skip = @($A.ExcludeKB | Where-Object { $_ } | ForEach-Object { ([string]$_) -replace '^KB', '' })
    foreach ($u in $found) {
        if ($u.InstallationBehavior.CanRequestUserInput) { "Omitida (pide interacción): $($u.Title)"; continue }
        $kbs = @($u.KBArticleIDs | ForEach-Object { [string]$_ })
        if ($skip.Count -and @($kbs | Where-Object { $_ -in $skip }).Count) { "Excluida por -ExcludeKB: $($u.Title)"; continue }
        if (-not $u.EulaAccepted) { $u.AcceptEula() }
        [void]$col.Add($u)
    }
    if ($col.Count -eq 0) { 'No hay actualizaciones para instalar.'; 'FER_EXIT=0'; return }
    "Descargando $($col.Count) actualizaciones..."
    $d = $s.CreateUpdateDownloader(); $d.Updates = $col
    $dr = $d.Download()
    "Resultado de la descarga: $($dr.ResultCode) (2 = OK)"
    $inst = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $col) { if ($u.IsDownloaded) { [void]$inst.Add($u) } else { "No descargada: $($u.Title)" } }
    if ($inst.Count -eq 0) { 'Ninguna actualización se pudo descargar.'; 'FER_EXIT=1'; return }
    $i = $s.CreateUpdateInstaller(); $i.Updates = $inst
    $ir = $i.Install()
    $names = @{ 0 = 'No iniciada'; 1 = 'En curso'; 2 = 'OK'; 3 = 'OK con errores'; 4 = 'ERROR'; 5 = 'Cancelada' }
    for ($k = 0; $k -lt $inst.Count; $k++) { '{0}: {1}' -f $names[[int]$ir.GetUpdateResult($k).ResultCode], $inst.Item($k).Title }
    if ($ir.RebootRequired) { 'Se requiere REINICIO para terminar de instalar.'; 'FER_REBOOT=1' }
    if ([int]$ir.ResultCode -in 2, 3) { 'FER_EXIT=0' } else { "FER_EXIT=$([int]$ir.ResultCode)" }
}
#endregion

#region ---- Historial de Windows Update (como Get-WUHistory de PSWindowsUpdate) ----
$script:WUHistoryBlock = {
    param([int]$Max)
    $s = New-Object -ComObject Microsoft.Update.Session
    $searcher = $s.CreateUpdateSearcher()
    $n = $searcher.GetTotalHistoryCount()
    if (-not $n) { return }
    $names = @{ 0 = 'No iniciada'; 1 = 'En curso'; 2 = 'OK'; 3 = 'OK con errores'; 4 = 'ERROR'; 5 = 'Cancelada' }
    $ops = @{ 1 = 'Instalación'; 2 = 'Desinstalación'; 3 = 'Otra' }
    foreach ($h in $searcher.QueryHistory(0, [math]::Min($n, $Max))) {
        if (-not $h.Title) { continue }
        $kb = if ($h.Title -match 'KB(\d{6,8})') { "KB$($Matches[1])" } else { '' }
        [pscustomobject]@{
            Fecha = $h.Date.ToLocalTime().ToString('yyyy-MM-dd HH:mm'); Operacion = $ops[[int]$h.Operation]; Resultado = $names[[int]$h.ResultCode]
            KB = $kb; Titulo = $h.Title; CodigoError = $(if ($h.HResult) { '0x{0:X8}' -f $h.HResult } else { '' })
        }
    }
}
#endregion

#region ---- Script de la biblioteca como SYSTEM (como "Run As SYSTEM" de Tactical RMM) ----
$script:ScriptSystemBody = {
    $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $argv = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $A.Script) + @($A.Args | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ })
    & $psExe @argv 2>&1 | Out-String -Width 300
    "FER_EXIT=$LASTEXITCODE"
}
#endregion

#region ---- PSAppDeployToolkit (como SYSTEM, modo silencioso) ----
$script:PsadtBody = {
    $t0 = Get-Date
    $d = $A.Dir
    $launcher = 'Invoke-AppDeployToolkit.exe', 'Deploy-Application.exe', 'Invoke-AppDeployToolkit.ps1', 'Deploy-Application.ps1' |
        ForEach-Object { Join-Path $d $_ } | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (-not $launcher) { 'No se encontró Invoke-AppDeployToolkit.exe ni Deploy-Application.exe en la carpeta del paquete.'; 'FER_EXIT=-1'; return }
    "Lanzador: $(Split-Path $launcher -Leaf) | Tipo: $($A.DeploymentType) | Modo: Silent"
    if ($launcher -like '*.exe') {
        $p = Start-Process -FilePath $launcher -ArgumentList @('-DeploymentType', $A.DeploymentType, '-DeployMode', 'Silent') -WorkingDirectory $d -Wait -PassThru
    }
    else {
        $p = Start-Process -FilePath powershell.exe -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f $launcher), '-DeploymentType', $A.DeploymentType, '-DeployMode', 'Silent') -WorkingDirectory $d -Wait -PassThru
    }
    $code = $p.ExitCode
    "Código de salida: $code"
    $log = @("$env:WINDIR\Logs\Software", "$env:WINDIR\Logs\PSAppDeployToolkit") | Where-Object { Test-Path -LiteralPath $_ } |
        ForEach-Object { Get-ChildItem -LiteralPath $_ -Filter *.log -File -Recurse -ErrorAction SilentlyContinue } |
        Where-Object { $_.LastWriteTime -ge $t0 } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($log) { "== Últimas líneas de $($log.FullName) =="; Get-Content -LiteralPath $log.FullName -Tail 40 }
    if ($code -in 3010, 1641) { 'FER_REBOOT=1' }
    "FER_EXIT=$code"
}

function Get-FerPsadtLauncher {
    param([string]$Path)
    foreach ($n in 'Invoke-AppDeployToolkit.exe', 'Deploy-Application.exe', 'Invoke-AppDeployToolkit.ps1', 'Deploy-Application.ps1') {
        $f = Join-Path $Path $n
        if (Test-Path -LiteralPath $f) { return $n }
    }
    $null
}

function Get-FerPsadtMessage {
    param([int]$Code)
    if ($Code -eq 0) { return 'OK' }
    if ($Code -in 3010, 1641) { return "OK, requiere reinicio ($Code)" }
    if ($Code -eq 1618) { return 'Hay otra instalación en curso (1618)' }
    if ($Code -ge 60000 -and $Code -lt 69000) { return "Error del toolkit PSADT ($Code)" }
    if ($Code -ge 69000 -and $Code -lt 70000) { return "Error del toolkit PSADT v4 ($Code)" }
    if ($Code -ge 70000) { return "Error definido por el paquete ($Code)" }
    "Código $Code"
}
#endregion

#region ---- deshacer: puntos de restauración ----
$script:ListRPBlock = {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) { throw 'Para ver los puntos de restauración la sesión tiene que ser de administrador.' }
    Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop | Sort-Object SequenceNumber -Descending | ForEach-Object {
        $when = $_.CreationTime
        try { $when = [Management.ManagementDateTimeConverter]::ToDateTime([string]$_.CreationTime).ToString('yyyy-MM-dd HH:mm') } catch { }
        $tipo = switch ([int]$_.RestorePointType) { 0 { 'Instalación' } 1 { 'Desinstalación' } 10 { 'Driver' } 12 { 'Cambio de configuración' } 13 { 'Cancelado' } default { [string]$_.RestorePointType } }
        [pscustomobject]@{ Numero = [int]$_.SequenceNumber; Fecha = $when; Descripcion = $_.Description; Tipo = $tipo }
    }
}

$script:RestoreRPBlock = {
    param([uint32]$Seq)
    $pt = Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop | Where-Object { $_.SequenceNumber -eq $Seq }
    if (-not $pt) { throw "No existe el punto de restauración n.º $Seq en este equipo." }
    $r = Invoke-CimMethod -Namespace root/default -ClassName SystemRestore -MethodName Restore -Arguments @{ SequenceNumber = $Seq } -ErrorAction Stop
    if ($r.ReturnValue -ne 0) { throw "Windows rechazó la restauración (código $($r.ReturnValue))." }
    "Restauración al punto n.º $Seq «$($pt.Description)» preparada. Se aplica al REINICIAR el equipo."
    'Los programas instalados después de ese punto dejarán de funcionar; tus documentos no se tocan.'
    'FER_REBOOT=1'
}

$script:RebootBlock = {
    param([int]$Seconds, [string]$Message)
    & shutdown.exe /r /t $Seconds /c $Message /d p:4:1 2>&1 | Out-String
    "Reinicio programado en $Seconds s (se cancela con: shutdown /a)."
}
#endregion
