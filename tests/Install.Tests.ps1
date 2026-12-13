# Pruebas del instalador y desinstalador, en carpetas temporales (no tocan tus módulos, escritorio ni política).
BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Env = New-FerTestEnv 'fer-install'
    $script:Mods = @((Join-Path $script:Env 'WindowsPowerShell\Modules'), (Join-Path $script:Env 'PowerShell\Modules'))
    $script:Version = (Import-PowerShellDataFile $script:ModulePsd1).ModuleVersion
}
AfterAll { Remove-FerTestEnv $script:Env }

Describe 'Instalador' -Tag Install {
    It 'instala desde la carpeta del repositorio en los dos PowerShell y comprueba que carga' {
        & (Join-Path $script:RepoRoot 'install.ps1') -Source $script:RepoRoot -ModulesPath $script:Mods -NoShortcut -NoExecutionPolicy 6>$null
        foreach ($m in $script:Mods) {
            $d = Join-Path $m "FerToolkit\$script:Version"
            foreach ($f in 'FerToolkit.psd1', 'FerToolkit.psm1', 'FerToolkit.cmd', 'lib\core.ps1', 'lib\menu.ps1', 'collectors\common.ps1', 'collectors\ad.ps1', 'tools\manifest.json') {
                Test-Path (Join-Path $d $f) | Should -BeTrue -Because $f
            }
            # No se copian las pruebas ni dependencias de desarrollo
            Test-Path (Join-Path $d 'tests') | Should -BeFalse
            @(Get-ChildItem $d -Recurse -File | Where-Object { (Get-Item $_.FullName -Stream Zone.Identifier -ErrorAction SilentlyContinue) }).Count | Should -Be 0
        }
    }
    It 'el módulo instalado funciona en un proceso nuevo (auditoría mínima)' {
        $psd1 = Join-Path $script:Mods[0] "FerToolkit\$script:Version\FerToolkit.psd1"
        $rep = Join-Path $script:Env 'informes-inst'
        $o = & powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '$psd1'; (Invoke-FerAudit localhost -Modules vpn -ReportsRoot '$rep' 6>`$null).Estado"
        ($o | Select-Object -Last 1) | Should -Be 'OK'
    }
    It 'actualizar reemplaza la versión anterior sin dejar restos' {
        $old = Join-Path $script:Mods[0] 'FerToolkit\0.9.0'; New-Item -ItemType Directory $old -Force | Out-Null
        & (Join-Path $script:RepoRoot 'install.ps1') -Source $script:RepoRoot -ModulesPath $script:Mods -NoShortcut -NoExecutionPolicy 6>$null
        Test-Path $old | Should -BeFalse
        @(Get-ChildItem (Join-Path $script:Mods[0] 'FerToolkit') -Directory).Name | Should -Be @($script:Version)
    }
    It 'instala desde un ZIP como el que descarga de GitHub (carpeta fer-toolkit-main dentro)' {
        $stage = Join-Path $script:Env 'zipsrc\fer-toolkit-main'
        New-Item -ItemType Directory $stage -Force | Out-Null
        foreach ($i in 'FerToolkit.psd1', 'FerToolkit.psm1', 'FerToolkit.cmd', 'README.md', 'install.ps1', 'uninstall.ps1', 'lib', 'collectors', 'catalog', 'mcp', 'rmm', 'tools') { Copy-Item (Join-Path $script:RepoRoot $i) $stage -Recurse -Force }
        $zip = Join-Path $script:Env 'fer-toolkit-main.zip'
        Compress-Archive -Path (Join-Path $script:Env 'zipsrc\*') -DestinationPath $zip -Force
        $mods2 = @(Join-Path $script:Env 'zipmods')
        & (Join-Path $script:RepoRoot 'install.ps1') -Source $zip -ModulesPath $mods2 -NoShortcut -NoExecutionPolicy 6>$null
        Test-Path (Join-Path $mods2[0] "FerToolkit\$script:Version\lib\exec.ps1") | Should -BeTrue
    }
    It 'funciona como "irm | iex" (texto ejecutado en la sesión) y no cambia la configuración de la sesión' {
        $text = Get-Content (Join-Path $script:RepoRoot 'install.ps1') -Raw
        $o = & powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "`$env:FER_REPO = 'OWNER/fer-toolkit'; try { Invoke-Expression ([IO.File]::ReadAllText('$((Join-Path $script:RepoRoot 'install.ps1'))')) } catch { 'ERROR: ' + `$_.Exception.Message }; 'EAP=' + `$ErrorActionPreference"
        ($o -join ' ') | Should -Match 'FER_REPO'
        ($o | Select-Object -Last 1) | Should -Be 'EAP=Continue'
        $text | Should -Match 'param\('
    }
    It 'sin repositorio configurado da un mensaje claro en vez de descargar algo incorrecto' {
        $tmpScript = Join-Path $script:Env 'solo-install.ps1'
        Copy-Item (Join-Path $script:RepoRoot 'install.ps1') $tmpScript
        { & $tmpScript -Repo 'OWNER/fer-toolkit' -ModulesPath @(Join-Path $script:Env 'x') -NoShortcut -NoExecutionPolicy 6>$null } | Should -Throw '*FER_REPO*'
    }
}

Describe 'Desinstalador' -Tag Install {
    It 'borra el módulo y conserva informes y configuración' {
        New-Item -ItemType Directory $env:FER_REPORTS -Force | Out-Null
        Set-Content (Join-Path $env:FER_REPORTS 'no-borrar.txt') 'x'
        & (Join-Path $script:RepoRoot 'uninstall.ps1') -ModulesPath $script:Mods -KeepShortcut -Confirm:$false 6>$null
        foreach ($m in $script:Mods) { Test-Path (Join-Path $m 'FerToolkit') | Should -BeFalse }
        Test-Path (Join-Path $env:FER_REPORTS 'no-borrar.txt') | Should -BeTrue
    }
}
