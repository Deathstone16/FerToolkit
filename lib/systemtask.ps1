# systemtask.ps1 - ejecuta un bloque como SYSTEM en el equipo destino mediante una tarea programada temporal.
# Motivo: Windows Update (descarga/instalación), winget y PSADT fallan o se comportan distinto en una sesión
# de red (WinRM). Es el mismo método que usan PSWindowsUpdate (Invoke-WUJob) y las herramientas RMM.
# La tarea, su script y sus archivos viven en la carpeta temporal de Fer Toolkit y se eliminan al terminar.

$script:TaskWrapper = @'
# Fer Toolkit - tarea temporal (se elimina al terminar)
$ErrorActionPreference = 'Continue'
$QBase = Split-Path -Parent $MyInvocation.MyCommand.Path
$A = Get-Content -LiteralPath (Join-Path $QBase 'args.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$QCode = 0
$QOut = try { & {
__BODY__
} 2>&1 | Out-String -Width 300 } catch { $QCode = 1; 'ERROR: ' + ($_ | Out-String) }
[IO.File]::WriteAllText((Join-Path $QBase 'out.txt'), [string]$QOut, (New-Object System.Text.UTF8Encoding $false))
[IO.File]::WriteAllText((Join-Path $QBase 'done.txt'), [string]$QCode)
'@

function Get-FerTaskScriptText {
    param([Parameter(Mandatory)][scriptblock]$Body)
    $script:TaskWrapper.Replace('__BODY__', $Body.ToString())
}

$script:SystemTaskBlock = {
    param([string]$Stage, [string]$Text, [string]$Json, [int]$TimeoutSec)
    $ErrorActionPreference = 'Stop'
    # Sin administrador no se puede crear una tarea como SYSTEM: antes se esperaba hasta agotar el tiempo límite.
    $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $admin) { throw 'Esta acción se ejecuta como SYSTEM y necesita una sesión de administrador en el equipo (abre PowerShell como administrador o usa una cuenta administradora del destino).' }
    $ps1 = Join-Path $Stage 'task.ps1'
    $done = Join-Path $Stage 'done.txt'
    $out = Join-Path $Stage 'out.txt'
    [IO.File]::WriteAllText($ps1, $Text, (New-Object System.Text.UTF8Encoding $true))
    [IO.File]::WriteAllText((Join-Path $Stage 'args.json'), $Json, (New-Object System.Text.UTF8Encoding $false))
    $name = 'FerToolkit-' + (Split-Path $Stage -Leaf)
    $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $act = New-ScheduledTaskAction -Execute $psExe -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}"' -f $ps1)
    $pri = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
    $set = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Seconds $TimeoutSec) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $name -Action $act -Principal $pri -Settings $set -Force | Out-Null
    if (-not (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue)) { throw 'No se pudo crear la tarea temporal como SYSTEM.' }
    try {
        Start-ScheduledTask -TaskName $name
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while (-not (Test-Path -LiteralPath $done)) {
            if ($sw.Elapsed.TotalSeconds -gt $TimeoutSec) {
                Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
                throw "La tarea como SYSTEM superó el tiempo límite ($TimeoutSec s)."
            }
            Start-Sleep -Seconds 2
            $t = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
            if ($t -and [string]$t.State -eq 'Ready' -and $sw.Elapsed.TotalSeconds -gt 15) {
                Start-Sleep -Seconds 3
                if (-not (Test-Path -LiteralPath $done)) {
                    $info = Get-ScheduledTaskInfo -TaskName $name -ErrorAction SilentlyContinue
                    throw ('La tarea terminó sin dejar resultado (código 0x{0:X}).' -f [int64]$info.LastTaskResult)
                }
            }
        }
        $txt = ''
        if (Test-Path -LiteralPath $out) { $txt = [IO.File]::ReadAllText($out) }
        [pscustomobject]@{ Code = [int]([IO.File]::ReadAllText($done).Trim()); Output = $txt }
    }
    finally { Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue }
}

function ConvertFrom-FerTaskOutput {
    # Separa los marcadores FER_EXIT / FER_REBOOT del texto y limpia la animación de progreso de winget.
    param([string]$Text, [int]$Code = 0)
    if ($null -eq $Text) { $Text = '' }
    $exit = $Code
    $m = [regex]::Matches($Text, 'FER_EXIT=(-?\d+)')
    if ($m.Count) { $exit = [int]$m[$m.Count - 1].Groups[1].Value }
    $reboot = $Text -match 'FER_REBOOT=1'
    $lines = $Text -split "`r?`n" | Where-Object {
        $_ -notmatch '^\s*FER_(EXIT|REBOOT)=' -and $_ -notmatch '^\s*[-\\|/]\s*$' -and $_ -notmatch '^\s*[█▒░\s]+\s*[\d.,]*\s*(KB|MB|GB|%)?\s*(/\s*[\d.,]+\s*(KB|MB|GB))?\s*$'
    }
    [pscustomobject]@{ ExitCode = $exit; Reboot = [bool]$reboot; Output = (($lines -join "`r`n").Trim()) }
}

function Invoke-FerSystemTask {
    param($Session, [Parameter(Mandatory)][string]$StageDir, [Parameter(Mandatory)][scriptblock]$Body, [hashtable]$Arguments, [int]$TimeoutSec = 7200)
    if (-not $Arguments) { $Arguments = @{} }
    $text = Get-FerTaskScriptText -Body $Body
    $json = $Arguments | ConvertTo-Json -Depth 5 -Compress
    $r = Invoke-FerRemote -Session $Session -ScriptBlock $script:SystemTaskBlock -ArgumentList @($StageDir, $text, $json, $TimeoutSec)
    ConvertFrom-FerTaskOutput -Text $r.Output -Code $r.Code
}
