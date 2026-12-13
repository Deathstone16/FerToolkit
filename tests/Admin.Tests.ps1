# Pruebas que necesitan ADMINISTRADOR. Se omiten si la sesión no lo es. Ejecútalas en una máquina virtual de pruebas:
#   (PowerShell como administrador)  .\tests\Run-Tests.ps1 -Tag Admin
# Efectos reales en el equipo: crea un punto de restauración, vacía la caché DNS y registra/borra una tarea programada temporal.
BeforeDiscovery {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:IsAdmin = Test-IsAdmin
}

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    Import-Module $script:ModulePsd1 -Force
    $script:Env = New-FerTestEnv 'fer-admin'
    $script:Root = Join-Path $script:Env 'informes'
}
AfterAll { Remove-FerTestEnv $script:Env }

Describe 'Con administrador' -Tag Admin -Skip:(-not $script:IsAdmin) {
    It 'crea un punto de restauración real antes de ejecutar y aparece en la lista' {
        $r = Invoke-FerExec localhost -Recipe FlushDns -ReportsRoot $script:Root -Confirm:$false 6>$null
        $r.Estado | Should -Be 'OK'
        $r.PuntoRestauracion | Should -Match 'creado n\.º (\d+)'
        $n = [int]([regex]::Match($r.PuntoRestauracion, 'n\.º (\d+)').Groups[1].Value)
        $l = Invoke-FerExec localhost -ListRestorePoints -ReportsRoot $script:Root -Confirm:$false 6>$null
        @($l.Datos | Where-Object Numero -eq $n).Count | Should -Be 1
    }
    It 'deja como estaba la frecuencia de puntos de restauración del registro' {
        $key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore'
        $before = (Get-ItemProperty $key -Name SystemRestorePointCreationFrequency -ErrorAction SilentlyContinue).SystemRestorePointCreationFrequency
        [void](Invoke-FerExec localhost -Recipe FlushDns -ReportsRoot $script:Root -Confirm:$false 6>$null)
        (Get-ItemProperty $key -Name SystemRestorePointCreationFrequency -ErrorAction SilentlyContinue).SystemRestorePointCreationFrequency | Should -Be $before
    }
    It 'ejecuta como SYSTEM con una tarea temporal (búsqueda en winget) y la elimina' {
        $r = Invoke-FerExec localhost -WingetSearch '7zip' -ReportsRoot $script:Root -Confirm:$false 6>$null
        $r.Salida | Should -Match '7zip'
        @(Get-ScheduledTask -TaskName 'FerToolkit-*' -ErrorAction SilentlyContinue).Count | Should -Be 0
    }
    It 'aplica y deshace un ajuste REAL de HKLM (rutas largas) con punto de restauración' {
        $k = 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem'
        $had = (Get-Item $k).GetValueNames() -contains 'LongPathsEnabled'
        $before = (Get-Item $k).GetValue('LongPathsEnabled', $null)
        $a = Invoke-FerExec localhost -Tweak EnableLongPaths -ReportsRoot $script:Root -Confirm:$false 6>$null
        $a.Estado | Should -Be 'OK' -Because $a.Salida
        $a.PuntoRestauracion | Should -Match 'creado'
        (Get-Item $k).GetValue('LongPathsEnabled') | Should -Be 1
        Start-Sleep -Seconds 1
        $u = Invoke-FerExec localhost -UndoTweak EnableLongPaths -NoRestorePoint -ReportsRoot $script:Root -Confirm:$false 6>$null
        $u.Estado | Should -Be 'OK' -Because $u.Salida
        ((Get-Item $k).GetValueNames() -contains 'LongPathsEnabled') | Should -Be $had
        (Get-Item $k).GetValue('LongPathsEnabled', $null) | Should -Be $before
    }
    It 'un script de la biblioteca con «Sistema: sí» se ejecuta como SYSTEM' {
        $s = Join-Path $script:Env 'quien.ps1'
        Set-Content $s 'param($x) "usuario=$([Security.Principal.WindowsIdentity]::GetCurrent().Name) x=$x"; exit 0' -Encoding UTF8
        $r = Invoke-FerExec localhost -ScriptPath $s -ScriptArgs @{ x = 'ok' } -RunAsSystem -NoRestorePoint -ReportsRoot $script:Root -Confirm:$false 6>$null
        $r.Salida | Should -Match 'usuario=NT AUTHORITY\\(SYSTEM|SISTEMA) x=ok'
        @(Get-ScheduledTask -TaskName 'FerToolkit-*' -ErrorAction SilentlyContinue).Count | Should -Be 0
    }
    It 'consulta Windows Update (solo lectura)' {
        $r = Invoke-FerExec localhost -WindowsUpdateSearch -ReportsRoot $script:Root -Confirm:$false 6>$null
        $r.Estado | Should -Be 'OK'
        $r.Salida | Should -Match 'actualizaciones pendientes'
    }
    It 'auditoría con Hayabusa en vivo y forense con Amcache/SRUM' -Tag Network {
        $env:FER_TOOLS = Get-SharedToolsDir
        if (-not (Test-Path (Join-Path $env:FER_TOOLS 'hayabusa'))) { Update-FerTools -Only hayabusa 6>$null }
        $r = Invoke-FerAudit localhost -Modules system, hardening, health -Hayabusa -Forensic -Days 2 -NoDriverUpdateCheck -ReportsRoot $script:Root -PassThru 6>$null
        ($r.Detalle.Collectors | Where-Object Id -eq 'hayabusa').Error | Should -BeNullOrEmpty
        $f = $r.Detalle.Collectors | Where-Object Id -eq 'forensic'
        @($f.Data.Contenido | Where-Object { $_.Elemento -eq 'Amcache.hve' -and $_.Estado -eq 'OK' }).Count | Should -Be 1
        ($r.Detalle.Collectors | Where-Object Id -eq 'hardening').Data.Ajustes | Where-Object Ajuste -match 'contraseña' | Should -Not -BeNullOrEmpty
    }
}
