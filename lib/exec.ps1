# exec.ps1 - modo EJECUTAR (cambia el equipo remoto).
#
# Diseño (patrón Estrategia): cada acción está registrada en $script:ExecActions con la misma forma:
#   Describe  {param($P)}        -> texto para confirmación, log e historial
#   Validate  {param($P)}        -> lanza un error ANTES de conectar si falta algo (opcional)
#   ReadOnly  $true/$false       -> las de solo lectura no crean punto de restauración
#   NoRP      $true              -> no crear punto (p. ej. restaurar a un punto anterior)
#   Run       {param($Ctx, $P)}  -> hace el trabajo y devuelve New-FerExecOutcome
# Invoke-FerExec aplica a todas por igual: conexión, punto de restauración, reinicio, registro e historial.
# Para añadir una acción nueva basta con añadir una entrada aquí y su conjunto de parámetros.

# Punto de restauración por CIM (root/default:SystemRestore): funciona en PowerShell 5.1 (WinRM) y 7 (SSH), donde
# Checkpoint-Computer no existe. Windows limita a 1 punto cada 24 h: se quita el límite solo mientras se crea.
$script:RestorePointBlock = {
    param([string]$Desc)
    $r = [ordered]@{ Created = $false; Message = '' }
    try {
        if ((Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).ProductType -ne 1) {
            $r.Message = 'Windows Server no tiene Restaurar sistema (usa una copia de seguridad o snapshot de la VM).'
            return [pscustomobject]$r
        }
        $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        if (-not $isAdmin) { $r.Message = 'la sesión no es de administrador.'; return [pscustomobject]$r }
        $key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore'
        $prev = (Get-ItemProperty -Path $key -Name SystemRestorePointCreationFrequency -ErrorAction SilentlyContinue).SystemRestorePointCreationFrequency
        $before = @(Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction SilentlyContinue | Sort-Object SequenceNumber)
        $lastSeq = if ($before.Count) { $before[-1].SequenceNumber } else { 0 }
        try {
            Set-ItemProperty -Path $key -Name SystemRestorePointCreationFrequency -Value 0 -Type DWord -ErrorAction Stop
            [void](Invoke-CimMethod -Namespace root/default -ClassName SystemRestore -MethodName Enable -Arguments @{ Drive = "$env:SystemDrive\" } -ErrorAction Stop)
            $cr = Invoke-CimMethod -Namespace root/default -ClassName SystemRestore -MethodName CreateRestorePoint -ErrorAction Stop `
                -Arguments @{ Description = $Desc; RestorePointType = [uint32]12; EventType = [uint32]100 }
        }
        finally {
            if ($null -eq $prev) { Remove-ItemProperty -Path $key -Name SystemRestorePointCreationFrequency -ErrorAction SilentlyContinue }
            else { Set-ItemProperty -Path $key -Name SystemRestorePointCreationFrequency -Value $prev -Type DWord -ErrorAction SilentlyContinue }
        }
        if ($cr.ReturnValue -ne 0) { $r.Message = "Windows rechazó la creación (código $($cr.ReturnValue)); ¿Protección del sistema desactivada por directiva o sin espacio?"; return [pscustomobject]$r }
        $new = Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction SilentlyContinue | Where-Object { $_.SequenceNumber -gt $lastSeq } | Sort-Object SequenceNumber | Select-Object -Last 1
        if ($new) { $r.Created = $true; $r.Message = "creado n.º $($new.SequenceNumber) «$($new.Description)»" }
        else { $r.Message = 'Windows respondió OK pero el punto no aparece en la lista.' }
    }
    catch { $r.Message = "error: $($_.Exception.Message)" }
    [pscustomobject]$r
}

function New-FerExecOutcome {
    # Artifacts: archivos extra que la acción guarda junto a su log (nombre = contenido), p. ej. los valores originales de un ajuste.
    param([string]$Output = '', [int]$ExitCode = 0, [bool]$Reboot = $false, [string]$Status = 'OK', $Data = $null, [hashtable]$Artifacts = @{})
    [pscustomobject]@{ Output = $Output; ExitCode = $ExitCode; Reboot = $Reboot; Status = $Status; Data = $Data; Artifacts = $Artifacts }
}

function New-FerSubStage {
    # Subcarpeta del área temporal para una tarea como SYSTEM más (cada tarea necesita su propio done.txt).
    param($Ctx, [string]$Suffix)
    $stage = Get-FerContextStage $Ctx
    $sub = Join-Path $stage ((Split-Path $stage -Leaf) + "-$Suffix")
    Invoke-FerRemote -Session $Ctx.Session -ArgumentList @($sub) -ScriptBlock { param($p) New-Item -ItemType Directory -Path $p -Force | Out-Null }
    $sub
}

function Format-FerTweakOutcome {
    param([object[]]$Rows, [string]$Verb)
    $bad = @($Rows | Where-Object { $_.Resultado -ne 'OK' })
    $txt = ($Rows | Format-Table Ajuste, Valor, Antes, Despues, Resultado -AutoSize | Out-String -Width 220)
    $status = if ($bad.Count) { "$($bad.Count) de $(@($Rows).Count) valores no se pudieron $Verb" } else { 'OK' }
    @{ Text = $txt; Status = $status; Data = @($Rows | Select-Object Ajuste, Ruta, Valor, Antes, Despues, Resultado) }
}

function ConvertTo-FerTaskOutcome {
    # Resultado de una tarea con marcadores FER_EXIT / FER_REBOOT -> resultado de ejecución.
    param($Parsed, [scriptblock]$Message)
    $status = 'OK'
    if ($Parsed.ExitCode -ne 0) { $status = if ($Message) { & $Message $Parsed.ExitCode } else { "Terminó con código $($Parsed.ExitCode)" } }
    New-FerExecOutcome -Output $Parsed.Output -ExitCode $Parsed.ExitCode -Reboot $Parsed.Reboot -Status $status
}

$script:ExecActions = @{
    Script           = @{
        Describe = { param($P) "ejecutar script $($P.ScriptPath)$(if ($P.RunAsSystem) { ' como SYSTEM' })" }
        Validate = { param($P) if (-not (Test-Path -LiteralPath $P.ScriptPath -PathType Leaf)) { throw "No existe el script: $($P.ScriptPath)" } }
        Run      = {
            param($Ctx, $P)
            if ($P.RunAsSystem) {
                $dest = Join-Path (Get-FerContextStage $Ctx) (Split-Path $P.ScriptPath -Leaf)
                Copy-FerToTarget -Session $Ctx.Session -Source $P.ScriptPath -Destination $dest
                return ConvertTo-FerTaskOutcome (Invoke-FerSystemTask -Session $Ctx.Session -StageDir (New-FerSubStage $Ctx 'script') -Body $script:ScriptSystemBody -Arguments @{ Script = $dest; Args = @(ConvertTo-FerFileArgs $P.ScriptArgs) } -TimeoutSec $P.TimeoutSec) { param($c) "El script terminó con código $c" }
            }
            if ($Ctx.Session) {
                if ($P.ScriptArgs -is [System.Collections.IDictionary]) {
                    # Argumentos con nombre: -FilePath solo admite posicionales, así que se envía el texto y se llama con splatting.
                    $text = [IO.File]::ReadAllText($P.ScriptPath)
                    $o = Invoke-Command -Session $Ctx.Session -ErrorAction Stop -ArgumentList @($text, $P.ScriptArgs) -ScriptBlock { param($t, $named) & ([scriptblock]::Create($t)) @named } 2>&1 | Out-String
                    return New-FerExecOutcome -Output $o
                }
                $ic = @{ Session = $Ctx.Session; FilePath = $P.ScriptPath; ErrorAction = 'Stop' }
                if ($P.ScriptArgs) { $ic.ArgumentList = $P.ScriptArgs }
                return New-FerExecOutcome -Output (Invoke-Command @ic 2>&1 | Out-String)
            }
            # En local (Invoke-Command -FilePath exige sesión) se usa un proceso aparte, igual que en el remoto:
            # así el script no comparte variables con Fer Toolkit y su código de salida se recoge.
            $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
            $o = & $psExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $P.ScriptPath @(ConvertTo-FerFileArgs $P.ScriptArgs) 2>&1 | Out-String
            $c = $LASTEXITCODE
            New-FerExecOutcome -Output $o -ExitCode $c -Status $(if ($c -eq 0) { 'OK' } else { "El script terminó con código $c" })
        }
    }
    Command          = @{
        Describe = { param($P) "ejecutar comando: $($P.Command)" }
        Run      = {
            param($Ctx, $P)
            $r = Invoke-FerRemote -Session $Ctx.Session -ArgumentList @($P.Command) -ScriptBlock { param($c) $o = (& cmd.exe /c $c 2>&1 | Out-String) -replace "`0", ''; [pscustomobject]@{ O = $o; C = $LASTEXITCODE } }
            New-FerExecOutcome -Output $r.O -ExitCode $r.C -Status $(if ($r.C -eq 0) { 'OK' } else { "El comando terminó con código $($r.C)" })
        }
    }
    Install          = @{
        Describe = { param($P) "instalar $($P.InstallerPath)" }
        Validate = { param($P) if (-not (Test-Path -LiteralPath $P.InstallerPath -PathType Leaf)) { throw "No existe el instalador: $($P.InstallerPath)" } }
        Run      = {
            param($Ctx, $P)
            $dest = Join-Path (Get-FerContextStage $Ctx) (Split-Path $P.InstallerPath -Leaf)
            Copy-FerToTarget -Session $Ctx.Session -Source $P.InstallerPath -Destination $dest
            $res = Invoke-FerRemote -Session $Ctx.Session -ArgumentList @($dest, $P.InstallerArgs) -ScriptBlock {
                param($path, $extra)
                if ([IO.Path]::GetExtension($path).ToLower() -eq '.msi') { $p = Start-Process msiexec.exe -ArgumentList "/i `"$path`" /qn /norestart $extra" -Wait -PassThru }
                elseif ($extra) { $p = Start-Process -FilePath $path -ArgumentList $extra -Wait -PassThru }
                else { $p = Start-Process -FilePath $path -Wait -PassThru }
                [pscustomobject]@{ ExitCode = $p.ExitCode }
            }
            $c = [int]$res.ExitCode
            New-FerExecOutcome -Output "Código de salida del instalador: $c (0 = OK, 3010/1641 = OK con reinicio)" -ExitCode $c -Reboot ($c -in 3010, 1641) `
                -Status $(if ($c -in 0, 3010, 1641) { 'OK' } else { "Instalador terminó con código $c" })
        }
    }
    Action           = @{
        Describe = { param($P) "reparación de Windows: $($P.Action)" }
        Run      = {
            param($Ctx, $P)
            $doDism = $P.Action -in 'Dism', 'RepairWindows'; $doSfc = $P.Action -in 'Sfc', 'RepairWindows'
            $r = Invoke-FerRemote -Session $Ctx.Session -ArgumentList @($doDism, $doSfc) -ScriptBlock {
                param($doDism, $doSfc)
                $log = New-Object System.Collections.ArrayList; $code = 0
                if ($doDism) { $o = (& dism.exe /Online /Cleanup-Image /RestoreHealth 2>&1 | Out-String); $code = $LASTEXITCODE; [void]$log.Add("== DISM /RestoreHealth (código $code) =="); [void]$log.Add(($o -replace "`0", '')) }
                if ($doSfc) { $o = (& sfc.exe /scannow 2>&1 | Out-String); [void]$log.Add("== SFC /scannow (código $LASTEXITCODE) =="); [void]$log.Add(($o -replace "`0", '')) }
                [pscustomobject]@{ O = ($log -join "`r`n"); C = $code }
            }
            New-FerExecOutcome -Output $r.O -ExitCode $r.C -Status $(if ($r.C -in 0, 3010) { 'OK' } else { "DISM terminó con código $($r.C)" })
        }
    }
    Recipe           = @{
        Describe = { param($P) "receta: $($script:Recipes[$P.Recipe].Title)" }
        Run      = {
            param($Ctx, $P)
            $text = Invoke-FerRemote -Session $Ctx.Session -ScriptBlock $script:Recipes[$P.Recipe].Block -ArgumentList @(@{ }) | Out-String
            ConvertTo-FerTaskOutcome (ConvertFrom-FerTaskOutput -Text $text)
        }
    }
    WingetInstall    = @{
        Describe = { param($P) "winget: instalar $($P.WingetInstall)" }
        Run      = { param($Ctx, $P) ConvertTo-FerTaskOutcome (Invoke-FerSystemTask -Session $Ctx.Session -StageDir (Get-FerContextStage $Ctx) -Body $script:WingetBody -Arguments @{ Mode = 'Install'; Id = $P.WingetInstall } -TimeoutSec $P.TimeoutSec) { param($c) "winget: $(Get-FerWingetMessage $c)" } }
    }
    WingetUpgradeAll = @{
        Describe = { param($P) 'winget: actualizar todos los programas' }
        Run      = { param($Ctx, $P) ConvertTo-FerTaskOutcome (Invoke-FerSystemTask -Session $Ctx.Session -StageDir (Get-FerContextStage $Ctx) -Body $script:WingetBody -Arguments @{ Mode = 'UpgradeAll' } -TimeoutSec $P.TimeoutSec) { param($c) "winget: $(Get-FerWingetMessage $c)" } }
    }
    WingetSearch     = @{
        ReadOnly = $true
        Describe = { param($P) "winget: buscar '$($P.WingetSearch)'" }
        Run      = { param($Ctx, $P) ConvertTo-FerTaskOutcome (Invoke-FerSystemTask -Session $Ctx.Session -StageDir (Get-FerContextStage $Ctx) -Body $script:WingetBody -Arguments @{ Mode = 'Search'; Query = $P.WingetSearch } -TimeoutSec 600) { param($c) "winget: $(Get-FerWingetMessage $c)" } }
    }
    WUSearch         = @{
        ReadOnly = $true
        Describe = { param($P) "Windows Update: buscar actualizaciones$(if ($P.IncludeDrivers) { ' (con drivers)' })" }
        Run      = {
            param($Ctx, $P)
            $list = @(Invoke-FerRemote -Session $Ctx.Session -ScriptBlock $script:WUSearchBlock -ArgumentList @([bool]$P.IncludeDrivers))
            $txt = if ($list.Count) { ($list | Format-Table Tipo, KB, TamanoMB, Titulo -AutoSize | Out-String -Width 220) } else { 'No hay actualizaciones pendientes.' }
            New-FerExecOutcome -Output "$($list.Count) actualizaciones pendientes`r`n$txt" -Data $list
        }
    }
    WUInstall        = @{
        Describe = { param($P) "Windows Update: instalar actualizaciones$(if ($P.IncludeDrivers) { ' y drivers' })$(if ($P.ExcludeKB) { " excepto $($P.ExcludeKB -join ', ')" })" }
        Run      = { param($Ctx, $P) ConvertTo-FerTaskOutcome (Invoke-FerSystemTask -Session $Ctx.Session -StageDir (Get-FerContextStage $Ctx) -Body $script:WUInstallBody -Arguments @{ IncludeDrivers = [bool]$P.IncludeDrivers; ExcludeKB = @($P.ExcludeKB) } -TimeoutSec $P.TimeoutSec) { param($c) "Windows Update terminó con código $c" } }
    }
    WUHistory        = @{
        ReadOnly = $true
        Describe = { param($P) 'Windows Update: historial de instalaciones' }
        Run      = {
            param($Ctx, $P)
            $list = @(Invoke-FerRemote -Session $Ctx.Session -ScriptBlock $script:WUHistoryBlock -ArgumentList @(300))
            $failed = @($list | Where-Object { $_.Resultado -in 'ERROR', 'OK con errores', 'Cancelada' })
            $txt = if ($list.Count) { $list | Format-Table Fecha, Resultado, KB, Titulo -AutoSize | Out-String -Width 220 } else { 'Windows Update no tiene historial.' }
            New-FerExecOutcome -Output "$($list.Count) entradas, $($failed.Count) con error`r`n$txt" -Data $list
        }
    }
    Tweak            = @{
        Describe = { param($P) "ajustes del sistema: $($P.Tweak -join ', ')" }
        Validate = { param($P) [void](Get-FerTweakEntries -Id $P.Tweak) }
        Run      = {
            param($Ctx, $P)
            $rows = @(Invoke-FerRemote -Session $Ctx.Session -ScriptBlock $script:TweakBlock -ArgumentList @('Apply', @(Get-FerTweakEntries -Id $P.Tweak)))
            $f = Format-FerTweakOutcome -Rows $rows -Verb 'aplicar'
            $reboot = [bool]@((Get-FerCatalog tweaks).tweaks | Where-Object { $_.Id -in $P.Tweak -and $_.Reboot }).Count
            # Los originales se guardan en la carpeta de esta ejecución: -UndoTweak los busca ahí.
            $orig = @($rows | Select-Object @{ n = 'Tweak'; e = { $_.Ajuste } }, @{ n = 'Path'; e = { $_.Ruta } }, @{ n = 'Name'; e = { $_.Valor } }, Existed, OldType, OldValue, KeyCreated, Resultado)
            New-FerExecOutcome -Output $f.Text -Status $f.Status -Data $f.Data -Reboot $reboot -Artifacts @{ 'ajustes-originales.json' = (ConvertTo-Json -InputObject $orig -Depth 4) }
        }
    }
    UndoTweak        = @{
        Describe = { param($P) "deshacer ajustes: $($P.UndoTweak -join ', ')" }
        Validate = { param($P) [void](Get-FerTweakEntries -Id $P.UndoTweak) }
        Run      = {
            param($Ctx, $P)
            $hostDir = Get-FerHostDir -HostName $Ctx.HostName -Client $P.Client -ReportsRoot $P.ReportsRoot
            $found = Find-FerTweakOriginals -HostDir $hostDir -Id $P.UndoTweak
            $entries = foreach ($t in $P.UndoTweak) { $found[$t].Rows }
            $rows = @(Invoke-FerRemote -Session $Ctx.Session -ScriptBlock $script:TweakBlock -ArgumentList @('Undo', @($entries)))
            $f = Format-FerTweakOutcome -Rows $rows -Verb 'deshacer'
            $from = ($P.UndoTweak | ForEach-Object { "$_ <- $(Split-Path $found[$_].Run -Leaf)" }) -join '; '
            $done = @($P.UndoTweak | Where-Object { $id = $_; -not @($rows | Where-Object { $_.Ajuste -eq $id -and $_.Resultado -like 'ERROR*' }).Count })
            New-FerExecOutcome -Output "Valores originales tomados de: $from`r`n$($f.Text)" -Status $f.Status -Data $f.Data `
                -Reboot ([bool]@((Get-FerCatalog tweaks).tweaks | Where-Object { $_.Id -in $P.UndoTweak -and $_.Reboot }).Count) `
                -Artifacts @{ 'ajustes-deshechos.json' = (ConvertTo-Json -InputObject @($done) -Compress) }
        }
    }
    WingetBundle     = @{
        Describe = { param($P) "winget: instalar el paquete '$($P.WingetBundle)'" }
        Validate = { param($P) if ($P.WingetBundle -notin @((Get-FerCatalog bundles).bundles.Id)) { throw "No existe el paquete '$($P.WingetBundle)'. Disponibles: $(@((Get-FerCatalog bundles).bundles.Id) -join ', ')." } }
        Run      = {
            param($Ctx, $P)
            $b = @((Get-FerCatalog bundles).bundles) | Where-Object Id -eq $P.WingetBundle
            $i = 0; $rows = @(); $log = New-Object System.Collections.ArrayList; $reboot = $false
            foreach ($id in $b.Packages) {
                $i++
                try {
                    $r = Invoke-FerSystemTask -Session $Ctx.Session -StageDir (New-FerSubStage $Ctx "w$i") -Body $script:WingetBody -Arguments @{ Mode = 'Install'; Id = $id } -TimeoutSec $P.TimeoutSec
                    $code = $r.ExitCode; $msg = Get-FerWingetMessage $code; if ($r.Reboot) { $reboot = $true }
                    [void]$log.Add("== $id : $msg ==`r`n$($r.Output)")
                }
                catch { $code = -2; $msg = "ERROR: $($_.Exception.Message)"; [void]$log.Add("== $id : $msg ==") }
                # "ya instalado" y "sin actualización" no son fallos al instalar un paquete de programas.
                $rows += [pscustomobject]@{ Programa = $id; Resultado = $msg; Codigo = $code; Ok = ($code -in 0, -1978335135, -1978335189, -1978334967) }
            }
            $bad = @($rows | Where-Object { -not $_.Ok })
            $head = ($rows | Format-Table Programa, Resultado -AutoSize | Out-String -Width 200)
            New-FerExecOutcome -Output "$head`r`n$($log -join "`r`n")" -Data $rows -Reboot $reboot -ExitCode $bad.Count `
                -Status $(if ($bad.Count) { "$($bad.Count) de $($rows.Count) programas fallaron: $(($bad.Programa) -join ', ')" } else { 'OK' })
        }
    }
    Psadt            = @{
        Describe = { param($P) "PSADT: $($P.PsadtDeploymentType) de $($P.PsadtPath)" }
        Validate = {
            param($P)
            if (-not (Test-Path -LiteralPath $P.PsadtPath -PathType Container)) { throw "No existe la carpeta del paquete: $($P.PsadtPath)" }
            if (-not (Get-FerPsadtLauncher $P.PsadtPath)) { throw 'La carpeta no es un paquete PSADT (falta Invoke-AppDeployToolkit.exe o Deploy-Application.exe).' }
        }
        Run      = {
            param($Ctx, $P)
            $dst = Join-Path (Get-FerContextStage $Ctx) 'paquete'
            Copy-FerToTarget -Session $Ctx.Session -Source $P.PsadtPath -Destination $dst
            ConvertTo-FerTaskOutcome (Invoke-FerSystemTask -Session $Ctx.Session -StageDir $Ctx.Stage -Body $script:PsadtBody -Arguments @{ Dir = $dst; DeploymentType = $P.PsadtDeploymentType } -TimeoutSec $P.TimeoutSec) { param($c) "PSADT: $(Get-FerPsadtMessage $c)" }
        }
    }
    ListRP           = @{
        ReadOnly = $true
        Describe = { param($P) 'listar puntos de restauración' }
        Run      = {
            param($Ctx, $P)
            $list = @(Invoke-FerRemote -Session $Ctx.Session -ScriptBlock $script:ListRPBlock)
            $txt = if ($list.Count) { $list | Format-Table Numero, Fecha, Tipo, Descripcion -AutoSize | Out-String -Width 200 } else { 'No hay puntos de restauración.' }
            New-FerExecOutcome -Output $txt -Data $list
        }
    }
    RestoreRP        = @{
        NoRP     = $true
        Describe = { param($P) "restaurar el sistema al punto n.º $($P.RestoreToPoint)" }
        Run      = { param($Ctx, $P) ConvertTo-FerTaskOutcome (ConvertFrom-FerTaskOutput -Text (Invoke-FerRemote -Session $Ctx.Session -ScriptBlock $script:RestoreRPBlock -ArgumentList @([uint32]$P.RestoreToPoint) | Out-String)) }
    }
}

function Invoke-FerExec {
    <#
    .SYNOPSIS
        Modo EJECUTAR (cambia el equipo remoto): scripts, comandos, instaladores, winget, Windows Update, PSADT,
    recetas de reparación, DISM/SFC y deshacer con puntos de restauración.
    .DESCRIPTION
        Antes de cualquier cambio crea un punto de restauración en el destino. Si no se puede crear, no ejecuta
    nada salvo que se pase -AllowNoRestorePoint (-NoRestorePoint omite el paso). Las acciones de solo lectura
    (buscar en winget o Windows Update, listar puntos) no crean punto. -RebootIfNeeded reinicia solo si la acción lo pide.
    .EXAMPLE
        Invoke-FerExec PC1 -ScriptPath C:\scripts\LimpiarOffice.ps1
    .EXAMPLE
        Invoke-FerExec PC1 -Recipe ResetWindowsUpdate
    .EXAMPLE
        Invoke-FerExec PC1 -WingetInstall 7zip.7zip
    .EXAMPLE
        Invoke-FerExec PC1 -WindowsUpdateInstall -IncludeDrivers -RebootIfNeeded
    .EXAMPLE
        Invoke-FerExec PC1 -Tweak DisableWDigest, DisableLLMNR
    .EXAMPLE
        Invoke-FerExec PC1 -UndoTweak DisableLLMNR
    .EXAMPLE
        Invoke-FerExec PC1 -WingetBundle oficina
    .EXAMPLE
        Invoke-FerExec PC1 -WindowsUpdateInstall -ExcludeKB KB5034441
    .EXAMPLE
        Invoke-FerExec PC1 -WindowsUpdateHistory
    .EXAMPLE
        Invoke-FerExec PC1 -ScriptPath C:\scripts\Reparar.ps1 -RunAsSystem
    .EXAMPLE
        Invoke-FerExec PC1 -PsadtPath D:\Paquetes\Adobe -PsadtDeploymentType Install
    .EXAMPLE
        Invoke-FerExec PC1 -ListRestorePoints
    .EXAMPLE
        Invoke-FerExec PC1 -RestoreToPoint 42 -RebootIfNeeded
    .EXAMPLE
        Invoke-FerExec PC1 -Command 'ipconfig /flushdns' -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Script')]
    param(
        [Parameter(Mandatory, Position = 0)][string]$ComputerName,
        [pscredential]$Credential,
        [ValidateSet('WinRM', 'SSH')][string]$Transport = 'WinRM',
        [switch]$UseSSL,
        [ValidateSet('Default', 'Basic', 'Negotiate', 'NegotiateWithImplicitCredential', 'Credssp', 'Digest', 'Kerberos')][string]$Authentication,
        [switch]$UseCurrentUser, [switch]$SkipCertCheck, [string]$UserName, [string]$KeyFilePath, [ValidateRange(1, 65535)][int]$Port,
        [Parameter(ParameterSetName = 'Script', Mandatory)][string]$ScriptPath,
        # Lista (posicional) o hashtable (con nombre, p. ej. @{ Usuario = 'ana' }).
        [Parameter(ParameterSetName = 'Script')]$ScriptArgs,
        [Parameter(ParameterSetName = 'Script')][switch]$RunAsSystem,
        [Parameter(ParameterSetName = 'Tweak', Mandatory)][string[]]$Tweak,
        [Parameter(ParameterSetName = 'UndoTweak', Mandatory)][string[]]$UndoTweak,
        [Parameter(ParameterSetName = 'WingetBundle', Mandatory)][ValidatePattern('^[a-z0-9\-]+$')][string]$WingetBundle,
        [Parameter(ParameterSetName = 'WUHistory', Mandatory)][switch]$WindowsUpdateHistory,
        [Parameter(ParameterSetName = 'WUInstall')][ValidatePattern('^(KB)?\d{6,8}$')][string[]]$ExcludeKB,
        [Parameter(ParameterSetName = 'Command', Mandatory)][string]$Command,
        [Parameter(ParameterSetName = 'Install', Mandatory)][string]$InstallerPath,
        [Parameter(ParameterSetName = 'Install')][string]$InstallerArgs,
        [Parameter(ParameterSetName = 'Action', Mandatory)][ValidateSet('Dism', 'Sfc', 'RepairWindows')][string]$Action,
        [Parameter(ParameterSetName = 'Recipe', Mandatory)][ValidateSet('FlushDns', 'ResetNetwork', 'ResetWindowsUpdate', 'ResetSpooler', 'CleanTemp', 'ComponentCleanup', 'RepairWmi', 'TimeSync', 'GpUpdate')][string]$Recipe,
        [Parameter(ParameterSetName = 'WingetInstall', Mandatory)][ValidatePattern('^[A-Za-z0-9][\w\.\-\+]{1,99}$')][string]$WingetInstall,
        [Parameter(ParameterSetName = 'WingetSearch', Mandatory)][ValidatePattern('^[\w\.\-\+ ]{2,60}$')][string]$WingetSearch,
        [Parameter(ParameterSetName = 'WingetUpgradeAll', Mandatory)][switch]$WingetUpgradeAll,
        [Parameter(ParameterSetName = 'WUSearch', Mandatory)][switch]$WindowsUpdateSearch,
        [Parameter(ParameterSetName = 'WUInstall', Mandatory)][switch]$WindowsUpdateInstall,
        [Parameter(ParameterSetName = 'WUSearch')][Parameter(ParameterSetName = 'WUInstall')][switch]$IncludeDrivers,
        [Parameter(ParameterSetName = 'Psadt', Mandatory)][string]$PsadtPath,
        [Parameter(ParameterSetName = 'Psadt')][ValidateSet('Install', 'Uninstall', 'Repair')][string]$PsadtDeploymentType = 'Install',
        [Parameter(ParameterSetName = 'ListRP', Mandatory)][switch]$ListRestorePoints,
        [Parameter(ParameterSetName = 'RestoreRP', Mandatory)][ValidateRange(1, [int]::MaxValue)][int]$RestoreToPoint,
        [switch]$NoRestorePoint, [switch]$AllowNoRestorePoint,
        [switch]$RebootIfNeeded, [ValidateRange(0, 86400)][int]$RebootDelaySec = 300,
        [string]$Client, [string]$ReportsRoot,
        [int]$TimeoutSec = 7200
    )
    $set = $PSCmdlet.ParameterSetName
    $handler = $script:ExecActions[$set]
    $P = @{} + $PSBoundParameters
    $P.TimeoutSec = $TimeoutSec
    if ($set -eq 'Psadt') { $P.PsadtDeploymentType = $PsadtDeploymentType }
    $desc = & $handler.Describe $P
    if (-not $PSCmdlet.ShouldProcess($ComputerName, $desc)) { return }
    if ($handler.Validate) { & $handler.Validate $P }
    if (-not $ReportsRoot) { $ReportsRoot = Get-FerReportsRoot }
    $P.ReportsRoot = $ReportsRoot
    $script:LogFile = Join-Path $ReportsRoot 'fertoolkit.log'
    Write-FerLog "EJECUTAR en $ComputerName : $desc"

    $ts = Get-Date
    $ctx = $null; $outcome = $null; $status = 'OK'; $rebootNote = ''
    $rpInfo = if ($handler.ReadOnly) { 'Punto de restauración: no necesario (acción de solo lectura).' } elseif ($handler.NoRP) { 'Punto de restauración: no se crea para esta acción.' } else { 'Punto de restauración: omitido (-NoRestorePoint).' }
    try {
        $ctx = Open-FerContext -Connection (Get-FerConnectionArgs -ComputerName $ComputerName -Bound $PSBoundParameters -TimeoutSec $TimeoutSec)
        if (-not $handler.ReadOnly -and -not $handler.NoRP -and -not $NoRestorePoint) {
            $rpDesc = 'Fer Toolkit antes de ' + $desc; if ($rpDesc.Length -gt 60) { $rpDesc = $rpDesc.Substring(0, 60) }
            $rp = Invoke-FerRemote -Session $ctx.Session -ScriptBlock $script:RestorePointBlock -ArgumentList @($rpDesc)
            $rpInfo = "Punto de restauración: $($rp.Message)"
            Write-FerLog $rpInfo $(if ($rp.Created) { 'OK' } else { 'WARN' })
            if (-not $rp.Created -and -not $AllowNoRestorePoint) { throw [System.OperationCanceledException]::new("SIN PUNTO DE RESTAURACIÓN: no se ejecutó nada. $($rp.Message)") }
        }
        $outcome = & $handler.Run $ctx $P
        $status = $outcome.Status
        if ($outcome.Reboot) {
            if ($RebootIfNeeded) {
                $rebootNote = (Invoke-FerRemote -Session $ctx.Session -ScriptBlock $script:RebootBlock -ArgumentList @($RebootDelaySec, "Fer Toolkit: reinicio tras '$desc'") | Out-String).Trim()
                Write-FerLog "Reinicio programado en $ComputerName ($RebootDelaySec s)." 'WARN'
            }
            else { $rebootNote = 'El equipo necesita reiniciarse para terminar (no se reinició: usa -RebootIfNeeded o reinícialo tú).' }
        }
    }
    catch [System.OperationCanceledException] { $status = $_.Exception.Message; Write-FerLog $status 'WARN' }
    catch { $status = "ERROR: $($_.Exception.Message)"; Write-FerLog $status 'ERROR' }
    finally { Close-FerContext $ctx }

    $hostName = if ($ctx -and $ctx.HostName) { $ctx.HostName } elseif (Test-FerIsLocal $ComputerName) { $env:COMPUTERNAME } else { ($ComputerName -split '\.')[0] }
    $hostDir = Get-FerHostDir -HostName $hostName -Client $Client -ReportsRoot $ReportsRoot
    $dir = New-FerRunDir -HostDir $hostDir -Kind ejecucion -When $ts
    $logPath = Join-Path $dir 'ejecucion.log'
    $out = if ($outcome) { [string]$outcome.Output } else { '' }
    $body = @("Equipo: $ComputerName ($hostName)", "Acción: $desc", "Inicio: $($ts.ToString('s'))", "Fin: $((Get-Date).ToString('s'))", "Estado: $status", $rpInfo)
    if ($rebootNote) { $body += "Reinicio: $rebootNote" }
    if ($ctx) { $body += "Limpieza: $($ctx.Cleanup)" }
    ($body + '' + $out) -join "`r`n" | Set-Content -LiteralPath $logPath -Encoding UTF8
    if ($outcome -and $outcome.PSObject.Properties['Artifacts'] -and $outcome.Artifacts) {
        foreach ($k in $outcome.Artifacts.Keys) { Set-Content -LiteralPath (Join-Path $dir $k) -Value $outcome.Artifacts[$k] -Encoding UTF8 }
    }
    if ($outcome -and $outcome.Data) { @($outcome.Data) | Export-Csv -LiteralPath (Join-Path $dir 'datos.csv') -NoTypeInformation -Encoding UTF8 }
    Add-FerHistory -HostDir $hostDir -Kind ejecucion -Status $(if ($status -eq 'OK') { 'OK' } else { $status }) -Findings 0 -Detail $desc -RunDir $dir
    Write-FerLog "Ejecución terminada ($status). Log: $logPath" $(if ($status -eq 'OK') { 'OK' } else { 'WARN' })
    [pscustomobject]@{
        Target = $ComputerName; Equipo = $hostName; Accion = $desc; Estado = $status; PuntoRestauracion = $rpInfo
        SinPuntoRestauracion = ($status -like 'SIN PUNTO DE RESTAURACIÓN*'); Reinicio = $rebootNote
        Log = $logPath; Salida = $out; Datos = $(if ($outcome) { $outcome.Data } else { $null })
    }
}
