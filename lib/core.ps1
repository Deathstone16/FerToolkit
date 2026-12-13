# core.ps1 - conexión, ejecución remota, carpeta temporal y recolectores

#region ---- utilidades privadas ----
function Write-FerLog {
    param([string]$Message, [string]$Level = 'INFO')
    $color = switch ($Level) { 'ERROR' { 'Red' } 'WARN' { 'Yellow' } 'OK' { 'Green' } default { 'Gray' } }
    Write-Host ("[{0}] {1}" -f $Level, $Message) -ForegroundColor $color
    if ($script:LogFile) {
        $dir = Split-Path $script:LogFile -Parent
        if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        $line = "{0:yyyy-MM-dd HH:mm:ss} {1} [{2}] {3}" -f (Get-Date), $env:USERNAME, $Level, $Message
        # Varios trabajos en paralelo (lote) pueden escribir a la vez: se reintenta y nunca se rompe la auditoría por el log.
        for ($i = 0; $i -lt 5; $i++) {
            try { [IO.File]::AppendAllText($script:LogFile, $line + [Environment]::NewLine, (New-Object System.Text.UTF8Encoding $false)); break }
            catch { Start-Sleep -Milliseconds (50 * ($i + 1)) }
        }
    }
}

function Test-FerIsLocal {
    param([string]$Name)
    # 'local' es el atajo que ofrece el menú; también se acepta el FQDN del propio equipo.
    if (-not $Name) { return $false }
    $n = $Name.Trim()
    if ($n -in '.', 'local', 'localhost', '127.0.0.1', '::1', $env:COMPUTERNAME) { return $true }
    return ($n -like "$env:COMPUTERNAME.*")
}

function New-FerConnection {
    param(
        [string]$ComputerName, [pscredential]$Credential, [string]$Transport = 'WinRM', [switch]$UseSSL,
        [string]$Authentication, [switch]$UseCurrentUser, [switch]$SkipCertCheck,
        [string]$UserName, [string]$KeyFilePath, [int]$Port, [int]$TimeoutSec = 3600
    )
    if (Test-FerIsLocal $ComputerName) { Write-FerLog 'Destino local: se ejecuta sin sesión remota.'; return $null }
    if ($script:TestSessionFactory) { Write-FerLog "PRUEBAS: sesión simulada para $ComputerName"; return (& $script:TestSessionFactory) }

    $soArgs = @{ OpenTimeout = 30000; OperationTimeout = ($TimeoutSec * 1000); IdleTimeout = [math]::Max($TimeoutSec * 1000, 60000) }
    if ($SkipCertCheck) { $soArgs.SkipCACheck = $true; $soArgs.SkipCNCheck = $true; $soArgs.SkipRevocationCheck = $true }
    $so = New-PSSessionOption @soArgs

    if ($Transport -eq 'SSH') {
        if ($PSVersionTable.PSVersion.Major -lt 7) { throw 'El transporte SSH requiere PowerShell 7 o superior (pwsh).' }
        $p = @{ HostName = $ComputerName; ErrorAction = 'Stop' }
        if ($UserName) { $p.UserName = $UserName }
        if ($KeyFilePath) { $p.KeyFilePath = $KeyFilePath }
        if ($Port) { $p.Port = $Port }
        Write-FerLog "Conectando por SSH a $ComputerName$(if ($Port) { ":$Port" }) ..."
        return New-PSSession @p
    }

    $p = @{ ComputerName = $ComputerName; SessionOption = $so; ErrorAction = 'Stop' }
    if ($UseSSL) { $p.UseSSL = $true }
    if ($Authentication) { $p.Authentication = $Authentication }
    # Puerto WinRM no estándar (por defecto 5985 HTTP / 5986 HTTPS): algunos clientes lo cambian o lo redirigen en el router.
    if ($Port) { $p.Port = $Port }
    if (-not $UseCurrentUser) {
        if (-not $Credential) { $Credential = Get-Credential -Message "Credenciales para $ComputerName" }
        if (-not $Credential) { throw 'No se proporcionaron credenciales.' }
        $p.Credential = $Credential
    }
    Write-FerLog "Conectando por WinRM a $ComputerName (puerto $(if ($Port) { $Port } elseif ($UseSSL) { 5986 } else { 5985 })) ..."
    return New-PSSession @p
}

function Invoke-FerRemote {
    param($Session, [scriptblock]$ScriptBlock, [object[]]$ArgumentList)
    $p = @{ ScriptBlock = $ScriptBlock; ErrorAction = 'Stop' }
    if ($ArgumentList) { $p.ArgumentList = $ArgumentList }
    if ($Session) { $p.Session = $Session }
    Invoke-Command @p
}

function New-FerStage {
    param($Session)
    $id = [guid]::NewGuid().ToString('N').Substring(0, 8)
    Invoke-FerRemote -Session $Session -ArgumentList @($id) -ScriptBlock {
        param($id)
        $p = Join-Path $env:ProgramData ('FerToolkit-' + $id)
        New-Item -ItemType Directory -Path $p -Force | Out-Null
        # ProgramData deja a los usuarios crear archivos en subcarpetas: se cierra la carpeta a SYSTEM, Administradores
        # y la cuenta de la sesión, para que nadie pueda cambiar lo que Fer Toolkit ejecuta (p. ej. como SYSTEM).
        $acl = New-Object System.Security.AccessControl.DirectorySecurity
        $acl.SetAccessRuleProtection($true, $false)
        $me = [Security.Principal.WindowsIdentity]::GetCurrent().User
        foreach ($sid in @((New-Object Security.Principal.SecurityIdentifier 'S-1-5-18'), (New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'), $me) | Select-Object -Unique) {
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
        }
        Set-Acl -LiteralPath $p -AclObject $acl -ErrorAction Stop
        $p
    }
}

function Remove-FerStage {
    param($Session, [string]$Path)
    if (-not $Path) { return $true }
    Invoke-FerRemote -Session $Session -ArgumentList @($Path) -ScriptBlock {
        param($p)
        if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue }
        -not (Test-Path -LiteralPath $p)
    }
}

function Copy-FerToTarget {
    param($Session, [string]$Source, [string]$Destination)
    $p = @{ LiteralPath = $Source; Destination = $Destination; Force = $true; ErrorAction = 'Stop' }
    if (Test-Path -LiteralPath $Source -PathType Container) { $p.Recurse = $true }
    if ($Session) { $p.ToSession = $Session }
    Copy-Item @p
}

function Copy-FerFromTarget {
    param($Session, [string]$Source, [string]$Destination)
    $p = @{ LiteralPath = $Source; Destination = $Destination; Force = $true; ErrorAction = 'Stop' }
    if ($Session) { $p.FromSession = $Session }
    Copy-Item @p
}

function Assert-FerRoot {
    # Si Fer Toolkit se actualiza con una ventana abierta, la versión cargada en memoria apunta a una carpeta
    # que el instalador ya borró: se avisa claro en vez de fallar archivo por archivo.
    if (-not (Test-Path -LiteralPath (Join-Path $script:Root 'FerToolkit.psd1'))) {
        throw "Fer Toolkit se actualizó mientras esta ventana estaba abierta (la versión $((Split-Path $script:Root -Leaf)) ya no está en el disco). Cierra esta ventana y abre una nueva, o escribe: Import-Module FerToolkit -Force; fer"
    }
}

function Get-FerCollectorBlock {
    param([string]$File)
    Assert-FerRoot
    $common = Get-Content -LiteralPath (Join-Path $script:Root 'collectors\common.ps1') -Raw -Encoding UTF8 -ErrorAction Stop
    $body = Get-Content -LiteralPath (Join-Path $script:Root "collectors\$File") -Raw -Encoding UTF8 -ErrorAction Stop
    [scriptblock]::Create("param(`$Opts)`n$common`n$body")
}

function Invoke-FerCollector {
    param($Session, [string]$Id, [hashtable]$Opts)
    $def = $script:Collectors[$Id]
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        $sb = Get-FerCollectorBlock $def.File
        $r = Invoke-FerRemote -Session $Session -ScriptBlock $sb -ArgumentList @($Opts)
        [pscustomobject]@{ Id = $Id; Title = $def.Title; Ok = $true; Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1); Data = $r.Data; Flags = @($r.Flags); Error = $null }
    }
    catch {
        [pscustomobject]@{ Id = $Id; Title = $def.Title; Ok = $false; Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1); Data = $null; Flags = @(); Error = $_.Exception.Message }
    }
}
#endregion

#region ---- contexto de trabajo: sesión + identidad + carpeta temporal (se abre y se cierra siempre igual) ----
$script:ConnectionKeys = 'Credential', 'Transport', 'UseSSL', 'Authentication', 'UseCurrentUser', 'SkipCertCheck', 'UserName', 'KeyFilePath', 'Port', 'TimeoutSec'

function Get-FerConnectionArgs {
    # Extrae de los parámetros de un comando público solo los que describen la conexión.
    param([Parameter(Mandatory)][string]$ComputerName, [hashtable]$Bound, [int]$TimeoutSec = 3600)
    $c = @{ ComputerName = $ComputerName; TimeoutSec = $TimeoutSec }
    foreach ($k in $script:ConnectionKeys) {
        if ($Bound -and $Bound.ContainsKey($k)) {
            $v = $Bound[$k]
            if ($v -is [System.Management.Automation.SwitchParameter]) { $v = $v.IsPresent }
            $c[$k] = $v
        }
    }
    $c
}

function Open-FerContext {
    param([Parameter(Mandatory)][hashtable]$Connection)
    $s = New-FerConnection @Connection
    $ctx = [pscustomobject]@{ Target = $Connection.ComputerName; Session = $s; Stage = $null; HostName = $null; Domain = ''; Cleanup = 'No se copió nada al equipo remoto' }
    $id = Get-FerRemoteIdentity -Session $s
    if ($id -and $id.Name) { $ctx.HostName = $id.Name; $ctx.Domain = $id.Domain }
    elseif (Test-FerIsLocal $Connection.ComputerName) { $ctx.HostName = $env:COMPUTERNAME }
    else { $ctx.HostName = ($Connection.ComputerName -split '\.')[0] }
    $ctx
}

function Get-FerContextStage {
    # La carpeta temporal remota se crea solo si hace falta (patrón de inicialización perezosa).
    param([Parameter(Mandatory)]$Context)
    if (-not $Context.Stage) {
        $Context.Stage = New-FerStage -Session $Context.Session
        $Context.Cleanup = "Se copiaron archivos a $($Context.Stage)"
    }
    $Context.Stage
}

function Close-FerContext {
    # Siempre se llama desde un finally: borra la carpeta temporal y cierra la sesión aunque algo haya fallado.
    param($Context)
    if (-not $Context) { return }
    if ($Context.Stage) {
        try {
            $gone = Remove-FerStage -Session $Context.Session -Path $Context.Stage
            $Context.Cleanup = if ($gone) { "Carpeta temporal $($Context.Stage) eliminada del equipo remoto" } else { "ATENCIÓN: no se pudo eliminar $($Context.Stage) (borrar manualmente)" }
        }
        catch { $Context.Cleanup = "ATENCIÓN: error al limpiar $($Context.Stage): $($_.Exception.Message)" }
        Write-FerLog $Context.Cleanup $(if ($Context.Cleanup -like 'ATENCI*') { 'WARN' } else { 'OK' })
    }
    if ($Context.Session) { Remove-PSSession $Context.Session -ErrorAction SilentlyContinue }
}
#endregion
