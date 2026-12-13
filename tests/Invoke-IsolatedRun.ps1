<#
.SYNOPSIS
    Prueba de extremo a extremo en un entorno aislado: instala Fer Toolkit en una carpeta temporal y lo usa como un técnico,
    comprobando que no escribe NADA fuera de esa carpeta.
.DESCRIPTION
    1. Toma una "foto" de todo lo que Fer Toolkit podría tocar en este equipo: carpetas del usuario (Documentos, AppData,
       módulos, acceso directo), %TEMP%\fer-*, C:\ProgramData\FerToolkit-*, tareas programadas FerToolkit-*, claves de
       registro de prueba, los valores reales de HKLM que tocan los ajustes y la directiva de ejecución.
    2. Copia el repositorio a %TEMP%\fer-aislado-<id> y redirige APPDATA, LOCALAPPDATA, TEMP/TMP y todas las FER_* allí.
    3. En un Windows PowerShell 5.1 nuevo: instala con install.ps1 (sin acceso directo ni cambio de directiva) y recorre
       auditoría, segunda auditoría (comparación y riesgo), ajustes aplicar/deshacer (registro redirigido), rarezas entre
       equipos, biblioteca de scripts, ejecución, lote y desinstalación. Luego el menú con entradas simuladas.
    4. Vuelve a hacer la foto y falla si algo cambió fuera del entorno aislado. Borra el entorno (salvo -Keep).
    El código de salida es el número de pasos fallidos.
.EXAMPLE
    .\tests\Invoke-IsolatedRun.ps1
.EXAMPLE
    .\tests\Invoke-IsolatedRun.ps1 -Keep    # conserva la carpeta para revisar los informes
#>
[CmdletBinding()]
param([switch]$Keep, [int]$TimeoutSec = 900)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$id = [guid]::NewGuid().ToString('N').Substring(0, 8)
$box = Join-Path ([IO.Path]::GetTempPath()) "fer-aislado-$id"
$regTest = "HKCU:\Software\FerToolkit-Aislado-$id"
$psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

function Get-FerFootprint {
    # Todo lo que Fer Toolkit podría dejar en el equipo real (fuera del entorno aislado).
    $docs = [Environment]::GetFolderPath('MyDocuments')
    $paths = @(
        (Join-Path $docs 'FerToolkit-Informes'), (Join-Path $docs 'FerToolkit-Scripts'),
        (Join-Path $docs 'WindowsPowerShell\Modules\FerToolkit'), (Join-Path $docs 'PowerShell\Modules\FerToolkit'),
        (Join-Path $env:APPDATA 'FerToolkit'), (Join-Path $env:LOCALAPPDATA 'FerToolkit'),
        (Join-Path ([Environment]::GetFolderPath('Desktop')) 'Fer Toolkit.lnk')
    )
    $files = foreach ($p in $paths) {
        if (Test-Path -LiteralPath $p) {
            Get-Item -LiteralPath $p -Force | ForEach-Object { "$($_.FullName)|$($_.LastWriteTimeUtc.Ticks)" }
            Get-ChildItem -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object { "$($_.FullName)|$($_.LastWriteTimeUtc.Ticks)" }
        }
    }
    $hklm = foreach ($t in (Get-Content (Join-Path $repo 'catalog\tweaks.json') -Raw -Encoding UTF8 | ConvertFrom-Json).tweaks) {
        foreach ($r in $t.Registry) {
            $v = try { (Get-Item -LiteralPath $r.Path -ErrorAction Stop).GetValue($r.Name, '(no existe)') } catch { '(sin acceso o no existe)' }
            "$($r.Path)\$($r.Name)=$v"
        }
    }
    [pscustomobject]@{
        Archivos     = @($files | Where-Object { $_ -notlike "*$box*" } | Sort-Object)
        TempFer      = @(Get-ChildItem ([IO.Path]::GetTempPath()) -Filter 'fer-*' -Force -ErrorAction SilentlyContinue | Where-Object { $_.FullName -ne $box } | ForEach-Object Name | Sort-Object)
        ProgramData  = @(Get-ChildItem $env:ProgramData -Directory -Filter 'FerToolkit-*' -ErrorAction SilentlyContinue | ForEach-Object Name | Sort-Object)
        Tareas       = @(Get-ScheduledTask -TaskName 'FerToolkit-*' -ErrorAction SilentlyContinue | ForEach-Object TaskName | Sort-Object)
        RegistroHKCU = @(Get-ChildItem 'HKCU:\Software' -ErrorAction SilentlyContinue | Where-Object PSChildName -like 'FerToolkit*' | ForEach-Object PSChildName | Sort-Object)
        HKLM         = @($hklm)
        Directiva    = [string](Get-ExecutionPolicy -Scope CurrentUser)
    }
}

function Compare-FerFootprint($Before, $After) {
    foreach ($k in 'Archivos', 'TempFer', 'ProgramData', 'Tareas', 'RegistroHKCU', 'HKLM', 'Directiva') {
        $d = @(Compare-Object @($Before.$k) @($After.$k) -ErrorAction SilentlyContinue)
        foreach ($x in $d) { [pscustomobject]@{ Zona = $k; Cambio = $(if ($x.SideIndicator -eq '=>') { 'nuevo' } else { 'desaparecido' }); Elemento = [string]$x.InputObject } }
    }
}

# ---------- escenario que corre DENTRO del entorno aislado (Windows PowerShell 5.1) ----------
$scenario = @'
param([string]$Box, [string]$RegTest)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$log = Join-Path $Box 'pasos.txt'
function Step([string]$Name, [scriptblock]$Body) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try { $d = & $Body 6>$null; Add-Content $log ("OK|{0}|{1:N1}|{2}" -f $Name, $sw.Elapsed.TotalSeconds, ([string]$d -replace '[\r\n|]+', ' ')) -Encoding UTF8 }
    catch { Add-Content $log ("FALLO|{0}|{1:N1}|{2}" -f $Name, $sw.Elapsed.TotalSeconds, ($_.Exception.Message -replace '[\r\n|]+', ' ')) -Encoding UTF8 }
}
function Assert([bool]$Cond, [string]$Msg) { if (-not $Cond) { throw $Msg } }
$mods = Join-Path $Box 'modulos'

Step 'El entorno está aislado (TEMP, APPDATA, FER_*)' {
    Assert ([IO.Path]::GetTempPath().StartsWith($Box)) "TEMP no está redirigido: $([IO.Path]::GetTempPath())"
    foreach ($v in 'APPDATA', 'LOCALAPPDATA', 'FER_REPORTS', 'FER_CONFIG', 'FER_TOOLS', 'FER_SCRIPTS') { Assert ((Get-Item "env:$v").Value.StartsWith($Box)) "$v no está redirigido" }
    "TEMP=$([IO.Path]::GetTempPath())"
}
Step 'Instalar con install.ps1 (carpeta de módulos aislada)' {
    & (Join-Path $Box 'repo\install.ps1') -Source (Join-Path $Box 'repo') -ModulesPath $mods -NoShortcut -NoExecutionPolicy | Out-Null
    $env:PSModulePath = "$mods;" + $env:PSModulePath
    Import-Module FerToolkit -Force
    $m = Get-Module FerToolkit
    Assert ($m.ModuleBase.StartsWith($mods)) "se cargó desde $($m.ModuleBase)"
    Assert (Test-Path (Join-Path $m.ModuleBase 'catalog\tweaks.json')) 'falta catalog en la instalación'
    "v$($m.Version) en $($m.ModuleBase)"
}
Step 'Auditoría real del equipo' {
    $script:A1 = Invoke-FerAudit localhost -Modules system, processes, persistence, hardening, security -Days 1 -NoDriverUpdateCheck -PassThru
    Assert ($script:A1.Estado -eq 'OK') "estado $($script:A1.Estado)"
    Assert ($script:A1.Carpeta.StartsWith($env:FER_REPORTS)) 'informe fuera del entorno'
    Assert ((Get-Content (Join-Path $script:A1.Carpeta 'informe.html') -Raw) -match '<h2>Riesgo</h2>') 'el informe no tiene riesgo'
    "$($script:A1.Hallazgos) hallazgos, riesgo $($script:A1.Riesgo)/100 ($($script:A1.NivelRiesgo))"
}
Step 'Segunda auditoría: comparación y riesgo anterior' {
    Start-Sleep -Seconds 1
    $a2 = Invoke-FerAudit localhost -Modules system, processes, persistence, hardening, security -Days 1 -NoDriverUpdateCheck
    Assert ($a2.Anterior -eq $script:A1.Carpeta) 'no encontró la auditoría anterior'
    Assert ($null -ne $a2.RiesgoAnterior) 'no trae el riesgo anterior'
    Assert (Test-Path $a2.Cambios) 'no generó cambios.html'
    "nuevos $($a2.Nuevos), resueltos $($a2.Resueltos), riesgo $($a2.RiesgoAnterior) -> $($a2.Riesgo)"
}
Step 'Ajustes: aplicar y deshacer (registro redirigido)' {
    & (Get-Module FerToolkit) { param($r) $script:TestRegistryRoot = $r } $RegTest
    $k = "$RegTest\SYSTEM\CurrentControlSet\Control\Session Manager\Power"
    New-Item $k -Force | Out-Null; New-ItemProperty $k -Name HiberbootEnabled -PropertyType DWord -Value 1 -Force | Out-Null
    $a = Invoke-FerExec localhost -Tweak DisableFastStartup, DisableLLMNR -NoRestorePoint -Confirm:$false
    Assert ($a.Estado -eq 'OK') "aplicar: $($a.Estado)"
    Assert ((Get-ItemProperty $k).HiberbootEnabled -eq 0) 'no se aplicó'
    Start-Sleep -Seconds 1
    $u = Invoke-FerExec localhost -UndoTweak DisableFastStartup, DisableLLMNR -NoRestorePoint -Confirm:$false
    Assert ($u.Estado -eq 'OK') "deshacer: $($u.Estado)"
    Assert ((Get-ItemProperty $k).HiberbootEnabled -eq 1) 'no se restauró'
    Assert (-not (Test-Path "$RegTest\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient")) 'quedó la clave creada'
    'aplicados y deshechos 2 ajustes'
}
Step 'Ajustes sin punto de restauración: no se aplica nada' {
    $r = Invoke-FerExec localhost -Tweak DisableLLMNR -Confirm:$false
    $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $admin) { Assert $r.SinPuntoRestauracion 'debía bloquearse'; Assert (-not (Test-Path "$RegTest\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient")) 'se aplicó sin punto' }
    & (Get-Module FerToolkit) { $script:TestRegistryRoot = $null }
    if ($admin) { 'administrador: omitido' } else { 'bloqueado correctamente' }
}
Step 'Rarezas entre equipos (con una copia modificada de la auditoría real)' {
    $fake = Join-Path $Box 'equipo-falso\20260101-000000_auditoria'
    New-Item -ItemType Directory $fake -Force | Out-Null
    $j = Get-Content (Join-Path $script:A1.Carpeta 'audit.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $j.HostName = 'EQUIPO-FALSO'
    $p = $j.Collectors | Where-Object Id -eq 'persistence'
    $p.Data.Services = @($p.Data.Services) + [pscustomobject]@{ Servicio = 'minero-raro'; Ruta = 'C:\ProgramData\x\minero.exe'; Firmante = '' }
    $j | ConvertTo-Json -Depth 12 | Set-Content (Join-Path $fake 'audit.json') -Encoding UTF8
    $s = Invoke-FerStackAnalysis -AuditDir $script:A1.Carpeta, $fake -OutDir (Join-Path $Box 'apilado')
    Assert (@($s.Detalle | Where-Object Elemento -match 'minero-raro').Count -eq 1) 'no detectó el servicio raro'
    "$($s.Raros) elementos raros entre $($s.Equipos) equipos"
}
Step 'Biblioteca de scripts y ejecución con argumentos con nombre' {
    New-Item -ItemType Directory $env:FER_SCRIPTS -Force | Out-Null
    $f = Join-Path $env:FER_SCRIPTS 'Saludo.ps1'
    Set-Content $f "<#`n.SYNOPSIS`n    Saluda.`n.NOTES`n    Categoria: Pruebas`n#>`nparam([Parameter(Mandatory)]`$Nombre)`n`"hola `$Nombre`"" -Encoding UTF8
    $l = @(Get-FerScriptLibrary)
    Assert ($l.Count -eq 1 -and $l[0].Categoria -eq 'Pruebas') 'metadatos incorrectos'
    $r = Invoke-FerExec localhost -ScriptPath $f -ScriptArgs @{ Nombre = 'Fer' } -NoRestorePoint -Confirm:$false
    Assert ($r.Salida -match 'hola Fer') "salida: $($r.Salida)"
    'OK'
}
Step 'Lote de dos destinos' {
    $b = Invoke-FerAuditBatch -ComputerName localhost, 127.0.0.1 -Modules system -Days 1 -ThrottleLimit 2
    Assert ($b.Correctos -eq 2) (($b.Resultados | ForEach-Object Error) -join '; ')
    Assert ($b.Indice.StartsWith($env:FER_REPORTS)) 'índice fuera del entorno'
    "índice: $($b.Indice)"
}
Step 'Desinstalar (conserva informes)' {
    $base = (Get-Module FerToolkit).ModuleBase
    Remove-Module FerToolkit -Force
    & (Join-Path $base 'uninstall.ps1') -ModulesPath $mods -KeepShortcut -Confirm:$false | Out-Null
    Assert (-not (Test-Path (Join-Path $mods 'FerToolkit'))) 'el módulo sigue instalado'
    Assert (@(Get-ChildItem $env:FER_REPORTS -Recurse -Filter informe.html).Count -ge 3) 'se borraron informes'
    'desinstalado'
}
'@

# ---------- preparación ----------
Write-Host "Entorno aislado: $box" -ForegroundColor Cyan
$before = Get-FerFootprint
New-Item -ItemType Directory -Path $box -Force | Out-Null
foreach ($d in 'appdata', 'localappdata', 'temp', 'informes', 'scripts', 'tools') { New-Item -ItemType Directory -Path (Join-Path $box $d) -Force | Out-Null }
$copy = Join-Path $box 'repo'; New-Item -ItemType Directory $copy -Force | Out-Null
foreach ($i in 'FerToolkit.psd1', 'FerToolkit.psm1', 'FerToolkit.cmd', 'README.md', 'install.ps1', 'uninstall.ps1', 'lib', 'collectors', 'catalog', 'tools') {
    Copy-Item -LiteralPath (Join-Path $repo $i) -Destination $copy -Recurse -Force
}
Get-ChildItem (Join-Path $copy 'tools') -Exclude 'manifest.json' -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force
$scn = Join-Path $box 'escenario.ps1'
[IO.File]::WriteAllText($scn, $scenario, (New-Object System.Text.UTF8Encoding $true))

$vars = @{
    APPDATA = (Join-Path $box 'appdata'); LOCALAPPDATA = (Join-Path $box 'localappdata'); TEMP = (Join-Path $box 'temp'); TMP = (Join-Path $box 'temp')
    FER_REPORTS = (Join-Path $box 'informes'); FER_CONFIG = (Join-Path $box 'appdata\FerToolkit\config.json'); FER_TOOLS = (Join-Path $box 'tools'); FER_SCRIPTS = (Join-Path $box 'scripts')
}
function Invoke-Isolated([string[]]$ArgumentList, [string]$StdIn, [string]$Name) {
    # Las variables se ponen solo mientras se lanza el proceso hijo (que las hereda) y se restauran después.
    $saved = @{}; foreach ($k in $vars.Keys) { $saved[$k] = [Environment]::GetEnvironmentVariable($k, 'Process'); [Environment]::SetEnvironmentVariable($k, $vars[$k], 'Process') }
    $savedPath = $env:PSModulePath; Remove-Item env:PSModulePath   # PowerShell 7 no debe pasar su PSModulePath a 5.1
    $out = Join-Path $box "$Name.out.txt"; $err = Join-Path $box "$Name.err.txt"
    try {
        $sp = @{ FilePath = $psExe; ArgumentList = $ArgumentList; RedirectStandardOutput = $out; RedirectStandardError = $err; PassThru = $true; WindowStyle = 'Hidden' }
        if ($StdIn) { $sp.RedirectStandardInput = $StdIn }
        $p = Start-Process @sp
    }
    finally {
        $env:PSModulePath = $savedPath
        foreach ($k in $vars.Keys) { [Environment]::SetEnvironmentVariable($k, $saved[$k], 'Process') }
    }
    if (-not $p.WaitForExit($TimeoutSec * 1000)) { $p.Kill(); throw "$Name superó $TimeoutSec s." }
    [pscustomobject]@{ Out = (Get-Content $out -Raw -Encoding UTF8); Err = (Get-Content $err -Raw -Encoding UTF8) }
}

# ---------- ejecución ----------
$res = Invoke-Isolated -Name 'escenario' -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$scn`"", '-Box', "`"$box`"", '-RegTest', "`"$regTest`""
$steps = @(if (Test-Path (Join-Path $box 'pasos.txt')) {
        Get-Content (Join-Path $box 'pasos.txt') -Encoding UTF8 | ForEach-Object { $a = $_ -split '\|', 4; [pscustomobject]@{ Resultado = $a[0]; Paso = $a[1]; Segundos = $a[2]; Detalle = $a[3] } }
    })
if ($res.Err) { $steps += [pscustomobject]@{ Resultado = 'FALLO'; Paso = 'Errores en la salida del escenario'; Segundos = ''; Detalle = ($res.Err -replace '\s+', ' ').Substring(0, [math]::Min(300, ($res.Err -replace '\s+', ' ').Length)) } }

# Menú: se reinstala (el escenario terminó desinstalando) y se recorre con entradas simuladas.
$menuLauncher = Join-Path $box 'menu.ps1'
[IO.File]::WriteAllText($menuLauncher, @"
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding `$false
& '$copy\install.ps1' -Source '$copy' -ModulesPath '$box\modulos' -NoShortcut -NoExecutionPolicy | Out-Null
`$env:PSModulePath = '$box\modulos;' + `$env:PSModulePath
Import-Module FerToolkit -Force
Start-FerToolkit
"@, (New-Object System.Text.UTF8Encoding $true))
$keys = Join-Path $box 'teclas.txt'
Set-Content $keys -Encoding ASCII -Value @('', '1', '1', 'local', 'Cliente Aislado', '', '2', '13', '1', '0', '0', '3', '10', '2', 'N', '', '0', '4', '2', '0', '0', '0', '', '', '0', '0')
$sw = [Diagnostics.Stopwatch]::StartNew()
$m = Invoke-Isolated -Name 'menu' -StdIn $keys -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$menuLauncher`""
$ok = $m.Out -match 'VirusTotal desactivado para esta sesión' -and $m.Out -match 'MENÚ PRINCIPAL' -and $m.Out -match 'Riesgo: \d+/100' -and $m.Out -match 'Ajustes del sistema' -and $m.Out -match 'Cancelado' -and -not $m.Err
$steps += [pscustomobject]@{ Resultado = $(if ($ok) { 'OK' } else { 'FALLO' }); Paso = 'Menú: auditoría con cliente, ajustes (cancelado) e historial'; Segundos = '{0:N1}' -f $sw.Elapsed.TotalSeconds; Detalle = $(if ($ok) { 'recorrido completo' } else { "salida inesperada; ver $box\menu.out.txt $($m.Err)" }) }
if (-not (Test-Path (Join-Path $box 'informes\Cliente Aislado'))) { $steps += [pscustomobject]@{ Resultado = 'FALLO'; Paso = 'Menú: informe del cliente en el entorno'; Segundos = ''; Detalle = 'no se creó la carpeta del cliente' } }

# ---------- comprobación de aislamiento ----------
# La clave de registro de prueba es del propio escenario (sus pasos ya comprueban que deshacer la deja vacía): se borra antes de la foto.
Remove-Item -LiteralPath $regTest -Recurse -Force -ErrorAction SilentlyContinue
$after = Get-FerFootprint
$leaks = @(Compare-FerFootprint $before $after)
$steps += [pscustomobject]@{ Resultado = $(if ($leaks.Count) { 'FALLO' } else { 'OK' }); Paso = 'Nada cambió fuera del entorno aislado'; Segundos = ''
    Detalle = $(if ($leaks.Count) { ($leaks | ForEach-Object { "$($_.Zona): $($_.Cambio) $($_.Elemento)" }) -join '; ' } else { "comprobados $($after.Archivos.Count) archivos del usuario, %TEMP%, ProgramData, tareas, registro, $($after.HKLM.Count) valores de HKLM y la directiva" })
}

Remove-Item -LiteralPath $regTest -Recurse -Force -ErrorAction SilentlyContinue
$steps | Format-Table Resultado, Paso, Segundos, Detalle -AutoSize -Wrap | Out-String -Width 220 | Write-Host
$failed = @($steps | Where-Object Resultado -ne 'OK').Count
if ($Keep) { Write-Host "Entorno conservado en: $box" -ForegroundColor Yellow }
else { Remove-Item -LiteralPath $box -Recurse -Force -ErrorAction SilentlyContinue; Write-Host "Entorno borrado: $(-not (Test-Path $box))" -ForegroundColor Gray }
Write-Host ("{0} de {1} pasos correctos." -f ($steps.Count - $failed), $steps.Count) -ForegroundColor $(if ($failed) { 'Red' } else { 'Green' })
exit $failed
