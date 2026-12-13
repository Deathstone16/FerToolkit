# Pruebas de "remoto simulado": PowerShell 7 abre una sesión remota REAL (PSSession) contra Windows PowerShell 5.1 de
# este mismo equipo (New-PSSession -UseWindowsPowerShell). Así se prueba todo el camino remoto (envío del recolector,
# copia de archivos a/desde la sesión, carpeta temporal y su limpieza) sin necesitar WinRM ni administrador.
# Lo único que no cubre es la autenticación/red de WinRM o SSH reales.
BeforeDiscovery { $script:CanRun = $PSVersionTable.PSVersion.Major -ge 7 }

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    Import-Module $script:ModulePsd1 -Force
    $script:Env = New-FerTestEnv 'fer-remote'
    $script:Root = Join-Path $script:Env 'informes'
    if ($PSVersionTable.PSVersion.Major -ge 7) {
        & (Get-Module FerToolkit) { $script:TestSessionFactory = { New-PSSession -UseWindowsPowerShell -ErrorAction Stop } }
    }
    $script:Target = 'PC-REMOTO-SIM'
}
AfterAll {
    if (Get-Module FerToolkit) { & (Get-Module FerToolkit) { $script:TestSessionFactory = $null } }
    Get-PSSession | Remove-PSSession -ErrorAction SilentlyContinue
    Remove-FerTestEnv $script:Env
}

Describe 'Sesión remota simulada' -Tag Remote -Skip:(-not $script:CanRun) {
    It 'la carpeta temporal remota se crea con permisos cerrados y se borra' {
        InModuleScope FerToolkit {
            $s = New-PSSession -UseWindowsPowerShell
            try {
                $p = New-FerStage -Session $s
                $acl = Invoke-Command -Session $s -ArgumentList $p -ScriptBlock { param($p) $a = Get-Acl -LiteralPath $p; [pscustomobject]@{ Protected = $a.AreAccessRulesProtected; Sids = @($a.Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }) } }
                $acl.Protected | Should -BeTrue
                $acl.Sids | Should -Contain 'S-1-5-18'
                $acl.Sids | Should -Contain 'S-1-5-32-544'
                $acl.Sids | Should -Not -Contain 'S-1-5-32-545'   # Usuarios
                $acl.Sids | Should -Not -Contain 'S-1-1-0'        # Todos
                Remove-FerStage -Session $s -Path $p | Should -BeTrue
            }
            finally { Remove-PSSession $s }
        }
    }
    It 'copia archivos y carpetas a la sesión y de vuelta' {
        InModuleScope FerToolkit -Parameters @{ Root = $script:Env } {
            param($Root)
            $s = New-PSSession -UseWindowsPowerShell
            try {
                $stage = New-FerStage -Session $s
                $src = Join-Path $Root 'paquete'; New-Item -ItemType Directory (Join-Path $src 'sub') -Force | Out-Null
                Set-Content (Join-Path $src 'sub\a.txt') 'contenido-á'
                Copy-FerToTarget -Session $s -Source $src -Destination (Join-Path $stage 'paquete')
                $back = Join-Path $Root 'devuelto.txt'
                Copy-FerFromTarget -Session $s -Source (Join-Path $stage 'paquete\sub\a.txt') -Destination $back
                (Get-Content $back) | Should -Be 'contenido-á'
                Remove-FerStage -Session $s -Path $stage | Out-Null
            }
            finally { Remove-PSSession $s }
        }
    }
    It 'auditoría remota: recolectores en la sesión, informe local y limpieza del remoto' {
        $r = Invoke-FerAudit $script:Target -Modules system, persistence, hardening, health -Days 1 -NoDriverUpdateCheck -Forensic -ReportsRoot $script:Root -PassThru 6>$null
        $r.Estado | Should -Be 'OK' -Because (($r.Detalle.Collectors | Where-Object { -not $_.Ok } | ForEach-Object { "$($_.Id): $($_.Error)" }) -join '; ')
        # El historial se guarda con el nombre REAL del equipo (no el que se escribió)
        $r.Equipo | Should -Be $env:COMPUTERNAME
        $r.Limpieza | Should -Match 'eliminad|borrad|limpi'
        @(Get-ChildItem $r.Carpeta -Filter 'forense*.zip').Count | Should -Be 1
        @(Get-ChildItem 'C:\ProgramData' -Directory -Filter 'FerToolkit-*' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -gt (Get-Date).AddMinutes(-10) }) | Should -BeNullOrEmpty
    }
    It 'auditoría remota con Autoruns (copia la herramienta al remoto y verifica su hash)' -Tag Network {
        $env:FER_TOOLS = Get-SharedToolsDir
        try {
            if (-not (Test-Path (Join-Path $env:FER_TOOLS 'autorunsc64.exe'))) { Update-FerTools -Only autoruns 6>$null }
            $r = Invoke-FerAudit $script:Target -Modules system -UseTools -Days 1 -NoDriverUpdateCheck -ReportsRoot $script:Root -NoCompare -PassThru 6>$null
            $a = $r.Detalle.Collectors | Where-Object Id -eq 'autoruns'
            $a.Error | Should -BeNullOrEmpty
            @($a.Data.Entries).Count | Should -BeGreaterThan 10
        }
        finally { $env:FER_TOOLS = Join-Path $script:Env 'tools' }
    }
    It 'ejecutar en remoto: script con argumentos y comando' {
        $s = Join-Path $script:Env 'remoto.ps1'
        Set-Content $s 'param($a) "remoto=$a en $env:COMPUTERNAME con PS $($PSVersionTable.PSVersion.Major)"' -Encoding UTF8
        $r = Invoke-FerExec $script:Target -ScriptPath $s -ScriptArgs 'ok' -NoRestorePoint -ReportsRoot $script:Root -Confirm:$false 6>$null
        $r.Salida | Should -Match 'remoto=ok en .+ con PS 5'
        $r = Invoke-FerExec $script:Target -Command 'echo desde-sesion' -NoRestorePoint -ReportsRoot $script:Root -Confirm:$false 6>$null
        $r.Salida | Should -Match 'desde-sesion'
    }
    It 'ejecutar en remoto: script de la biblioteca con argumentos con nombre' {
        $s = Join-Path $script:Env 'nombrados.ps1'
        Set-Content $s 'param([Parameter(Mandatory)]$Usuario, $Modo = "rapido") "usuario=$Usuario modo=$Modo"' -Encoding UTF8
        $r = Invoke-FerExec $script:Target -ScriptPath $s -ScriptArgs @{ Usuario = 'ana' } -NoRestorePoint -ReportsRoot $script:Root -Confirm:$false 6>$null
        $r.Salida | Should -Match 'usuario=ana modo=rapido'
    }
    It 'ajustes en remoto: aplicar y deshacer a través de la sesión (registro redirigido a HKCU)' {
        $reg = 'HKCU:\Software\FerToolkit-Test-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        & (Get-Module FerToolkit) { param($r) $script:TestRegistryRoot = $r } $reg
        try {
            $key = "$reg\SYSTEM\CurrentControlSet\Control\Session Manager\Power"
            New-Item -Path $key -Force | Out-Null
            New-ItemProperty -Path $key -Name HiberbootEnabled -PropertyType DWord -Value 1 -Force | Out-Null
            $a = Invoke-FerExec $script:Target -Tweak DisableFastStartup -NoRestorePoint -ReportsRoot $script:Root -Confirm:$false 6>$null
            $a.Estado | Should -Be 'OK' -Because $a.Salida
            (Get-ItemProperty $key).HiberbootEnabled | Should -Be 0
            Start-Sleep -Seconds 1
            $u = Invoke-FerExec $script:Target -UndoTweak DisableFastStartup -NoRestorePoint -ReportsRoot $script:Root -Confirm:$false 6>$null
            $u.Estado | Should -Be 'OK' -Because $u.Salida
            (Get-ItemProperty $key).HiberbootEnabled | Should -Be 1
            (Get-Item $key).GetValueKind('HiberbootEnabled') | Should -Be 'DWord'
        }
        finally {
            & (Get-Module FerToolkit) { $script:TestRegistryRoot = $null }
            Remove-Item -LiteralPath $reg -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    It 'lote remoto: los trabajos en paralelo también usan la sesión simulada' {
        $b = Invoke-FerAuditBatch -ComputerName 'SIM-1', 'SIM-2' -Modules system -Days 1 -UseCurrentUser -ReportsRoot $script:Root 6>$null
        $b.Correctos | Should -Be 2 -Because (($b.Resultados | ForEach-Object Error) -join '; ')
    }
}
