# Pruebas de lo integrado a partir de otras herramientas: catálogos (WinUtil), gravedad y riesgo (PingCastle/PrivescCheck),
# ajustes con deshacer (WinUtil), paquetes winget, biblioteca con metadatos (Tactical RMM), forense declarativo
# (Velociraptor/KAPE), rarezas entre equipos (Kansa) e historial / exclusión de KB (PSWindowsUpdate).
# Los ajustes del registro se prueban redirigidos a HKCU:\Software\FerToolkit-Test-*: no tocan HKLM ni necesitan administrador.
BeforeDiscovery { . (Join-Path $PSScriptRoot 'TestHelpers.ps1') }
BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    Import-Module $script:ModulePsd1 -Force
    $script:Env = New-FerTestEnv 'fer-feat'

    function New-StackAudit([string]$Dir, [string]$HostName, [object[]]$Services, [object[]]$RunKeys, [switch]$NoPersistence) {
        New-Item -ItemType Directory $Dir -Force | Out-Null
        $cols = @([pscustomobject]@{ Id = 'system'; Title = 'Sistema'; Ok = $true; Flags = @(); Data = [pscustomobject]@{ Programs = @([pscustomobject]@{ Nombre = 'Office' }); Admins = @([pscustomobject]@{ Name = 'PC\Administrador' }) } })
        if (-not $NoPersistence) {
            $cols += [pscustomobject]@{ Id = 'persistence'; Title = 'Persistencia'; Ok = $true; Flags = @(); Data = [pscustomobject]@{ Services = $Services; RunKeys = $RunKeys; Tasks = @(); Startup = @() } }
        }
        [pscustomobject]@{ Target = $HostName; HostName = $HostName; Started = (Get-Date).ToString('s'); Collectors = $cols } | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $Dir 'audit.json') -Encoding UTF8
    }
}
AfterAll { Remove-FerTestEnv $script:Env }

Describe 'Gravedad de los hallazgos (rules.json)' -Tag Unit {
    It 'aplica la primera regla que coincide, con su categoría y su remedio' {
        InModuleScope FerToolkit {
            $f = Get-FerFinding -Text 'Configuración: WDigest guarda contraseñas en memoria = 1. Desactivar.' -Module hardening
            $f.Gravedad | Should -Be 'Alta'; $f.Regla | Should -Be 'CFG-WDIGEST'; $f.Ajuste | Should -Be 'DisableWDigest'
            (Get-FerFinding -Text 'VirusTotal: 12 motores marcan como malicioso C:\x.exe' -Module virustotal).Gravedad | Should -Be 'Crítica'
            (Get-FerFinding -Text 'Seguridad: el registro de eventos Security fue BORRADO 1 vez/veces' -Module security).Gravedad | Should -Be 'Crítica'
        }
    }
    It 'sin regla usa la gravedad por defecto del módulo, y la genérica para módulos desconocidos' {
        InModuleScope FerToolkit {
            $f = Get-FerFinding -Text 'texto sin regla' -Module network
            $f.Gravedad | Should -Be 'Baja'; $f.Categoria | Should -Be 'Red'; $f.Regla | Should -Be ''
            (Get-FerFinding -Text 'texto sin regla' -Module 'no-existe').Categoria | Should -Be 'Otros'
        }
    }
    It 'los avisos de "sin administrador" son informativos y no suman riesgo' {
        InModuleScope FerToolkit {
            $f = Get-FerFinding -Text 'Salud: sin administrador no se leen contadores SMART, minidumps ni temperaturas.' -Module health
            $f.Gravedad | Should -Be 'Info'
            (Get-FerRiskScore @($f)).Global | Should -Be 0
        }
    }
    It 'la entrada sin firma de Autoruns no se confunde con la regla general de firmas' {
        InModuleScope FerToolkit { (Get-FerFinding -Text 'Autoruns: entrada sin firma verificada [Logon] x -> y' -Module autoruns).Gravedad | Should -Be 'Baja' }
    }
}

Describe 'Puntuación de riesgo' -Tag Unit {
    It 'el global es la peor categoría, cada categoría tiene tope 100 y los niveles se calculan bien' {
        InModuleScope FerToolkit {
            $many = 1..10 | ForEach-Object { [pscustomobject]@{ Gravedad = 'Crítica'; Categoria = 'Amenazas' } }
            $one = [pscustomobject]@{ Gravedad = 'Media'; Categoria = 'Red' }
            $r = Get-FerRiskScore @($many + $one)
            $r.Global | Should -Be 100; $r.Nivel | Should -Be 'Alto'; $r.Criticos | Should -Be 10
            ($r.Categorias | Where-Object Categoria -eq 'Red').Riesgo | Should -Be 5
            $r.Categorias[0].Categoria | Should -Be 'Amenazas'
            (Get-FerRiskScore @()).Nivel | Should -Be 'Sin riesgo'
            Get-FerRiskLevel 25 | Should -Be 'Medio'; Get-FerRiskLevel 24 | Should -Be 'Bajo'; Get-FerRiskLevel 60 | Should -Be 'Alto'
        }
    }
    It 'Get-FerFindings ordena de más a menos grave' {
        InModuleScope FerToolkit {
            $c = @([pscustomobject]@{ Id = 'system'; Flags = @('El equipo lleva 40 días sin reiniciar.', 'Defender: protección en tiempo real DESACTIVADA (revisar).') },
                [pscustomobject]@{ Id = 'security'; Flags = @('Seguridad: el registro de eventos Security fue BORRADO 1 vez/veces') })
            (Get-FerFindings $c).Gravedad | Should -Be @('Crítica', 'Alta', 'Baja')
        }
    }
    It 'el HTML de riesgo escapa el texto y muestra el remedio con el título del ajuste' {
        InModuleScope FerToolkit {
            $f = @(Get-FerFinding -Text '<script>x</script> WDigest' -Module hardening)
            $h = ConvertTo-FerRiskHtml -Risk (Get-FerRiskScore $f) -Findings $f
            $h | Should -Not -Match '<script>x'
            $h | Should -Match 'DisableWDigest'
            $h | Should -Match 'WDigest\)'
        }
    }
}

Describe 'Validación de catálogos' -Tag Unit {
    It 'rechaza ajustes fuera de HKLM, tipos no admitidos, repetidos y sin valores' {
        InModuleScope FerToolkit {
            $v = $script:CatalogValidators.tweaks
            $ok = [pscustomobject]@{ Id = 'A1'; Title = 't'; Registry = @([pscustomobject]@{ Path = 'HKLM:\SOFTWARE\X'; Name = 'n'; Type = 'DWord'; Value = 1 }) }
            { & $v ([pscustomobject]@{ tweaks = @($ok) }) } | Should -Not -Throw
            $hkcu = [pscustomobject]@{ Id = 'B1'; Title = 't'; Registry = @([pscustomobject]@{ Path = 'HKCU:\Software\X'; Name = 'n'; Type = 'DWord'; Value = 1 }) }
            { & $v ([pscustomobject]@{ tweaks = @($hkcu) }) } | Should -Throw '*solo se admite HKLM*'
            $bin = [pscustomobject]@{ Id = 'C1'; Title = 't'; Registry = @([pscustomobject]@{ Path = 'HKLM:\X'; Name = 'n'; Type = 'Binary'; Value = 1 }) }
            { & $v ([pscustomobject]@{ tweaks = @($bin) }) } | Should -Throw '*tipo*'
            { & $v ([pscustomobject]@{ tweaks = @($ok, $ok) }) } | Should -Throw '*repetido*'
            { & $v ([pscustomobject]@{ tweaks = @([pscustomobject]@{ Id = 'D1'; Title = 't'; Registry = @() }) }) } | Should -Throw '*valores*'
        }
    }
    It 'rechaza reglas con expresiones no válidas o gravedades desconocidas, y paquetes con Id peligrosos' {
        InModuleScope FerToolkit {
            $d = [pscustomobject]@{ '*' = [pscustomobject]@{ Severity = 'Media'; Category = 'x' } }
            { & $script:CatalogValidators.rules ([pscustomobject]@{ rules = @([pscustomobject]@{ Id = 'R'; Pattern = '(['; Severity = 'Alta' }); defaults = $d }) } | Should -Throw '*patrón*'
            { & $script:CatalogValidators.rules ([pscustomobject]@{ rules = @([pscustomobject]@{ Id = 'R'; Pattern = 'x'; Severity = 'Grave' }); defaults = $d }) } | Should -Throw '*gravedad*'
            { & $script:CatalogValidators.bundles ([pscustomobject]@{ bundles = @([pscustomobject]@{ Id = 'x'; Packages = @('a & calc') }) }) } | Should -Throw '*winget*'
        }
    }
    It 'Get-FerTweakEntries rechaza ajustes desconocidos antes de conectar' {
        { Invoke-FerExec -ComputerName localhost -Tweak NoExiste -NoRestorePoint } | Should -Throw '*desconocidos*'
    }
}

Describe 'Ajustes del sistema: aplicar y deshacer (registro redirigido)' -Tag Unit {
    BeforeAll {
        $script:RegRoot = 'HKCU:\Software\FerToolkit-Test-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        & (Get-Module FerToolkit) { param($r) $script:TestRegistryRoot = $r } $script:RegRoot
        # LongPathsEnabled ya existe con otro valor (como String) para comprobar que se restaura con su tipo.
        $fs = "$script:RegRoot\SYSTEM\CurrentControlSet\Control\FileSystem"
        New-Item -Path $fs -Force | Out-Null
        New-ItemProperty -Path $fs -Name LongPathsEnabled -PropertyType String -Value 'original' -Force | Out-Null
        $script:Fs = $fs
        $script:Llmnr = "$script:RegRoot\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"
        $script:Ip = @{ ComputerName = 'localhost'; NoRestorePoint = $true; ReportsRoot = (Join-Path $script:Env 'informes-ajustes') }
    }
    AfterAll {
        & (Get-Module FerToolkit) { $script:TestRegistryRoot = $null }
        Remove-Item -LiteralPath $script:RegRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
    It 'sin punto de restauración (y sin admin) no se aplica nada' -Skip:(Test-IsAdmin) {
        $r = Invoke-FerExec -ComputerName localhost -Tweak DisableLLMNR -ReportsRoot $script:Ip.ReportsRoot
        $r.SinPuntoRestauracion | Should -BeTrue
        Test-Path -LiteralPath $script:Llmnr | Should -BeFalse
    }
    It 'aplica, guarda los originales y los valores quedan como dice el catálogo' {
        $r = Invoke-FerExec @script:Ip -Tweak DisableLLMNR, EnableLongPaths
        $r.Estado | Should -Be 'OK'
        (Get-ItemProperty -LiteralPath $script:Llmnr).EnableMulticast | Should -Be 0
        (Get-Item -LiteralPath $script:Fs).GetValueKind('LongPathsEnabled') | Should -Be 'DWord'
        (Get-ItemProperty -LiteralPath $script:Fs).LongPathsEnabled | Should -Be 1
        $orig = Get-Content (Join-Path (Split-Path $r.Log) 'ajustes-originales.json') -Raw | ConvertFrom-Json
        ($orig | Where-Object Name -eq 'LongPathsEnabled').OldValue | Should -Be 'original'
        ($orig | Where-Object Name -eq 'EnableMulticast').Existed | Should -BeFalse
        Test-Path (Join-Path (Split-Path $r.Log) 'datos.csv') | Should -BeTrue
    }
    It 'aplicar dos veces y deshacer devuelve el valor de ANTES de la primera vez' {
        Start-Sleep -Seconds 1
        [void](Invoke-FerExec @script:Ip -Tweak EnableLongPaths)
        Start-Sleep -Seconds 1
        $u = Invoke-FerExec @script:Ip -UndoTweak EnableLongPaths, DisableLLMNR
        $u.Estado | Should -Be 'OK'
        $u.Salida | Should -Match 'Valores originales tomados de'
        (Get-Item -LiteralPath $script:Fs).GetValueKind('LongPathsEnabled') | Should -Be 'String'
        (Get-ItemProperty -LiteralPath $script:Fs).LongPathsEnabled | Should -Be 'original'
        # La clave de LLMNR la creó Fer Toolkit y quedó vacía: se borra.
        Test-Path -LiteralPath $script:Llmnr | Should -BeFalse
    }
    It 'deshacer otra vez falla con un mensaje claro y no cambia nada' {
        Start-Sleep -Seconds 1
        $u = Invoke-FerExec @script:Ip -UndoTweak EnableLongPaths
        $u.Estado | Should -Match 'pendiente de deshacer'
        (Get-ItemProperty -LiteralPath $script:Fs).LongPathsEnabled | Should -Be 'original'
    }
    It 'Read-FerJsonArray devuelve los elementos sueltos también con uno solo (defecto real en Windows PowerShell 5.1)' {
        InModuleScope FerToolkit -Parameters @{ Root = $script:Env } {
            param($Root)
            $f = Join-Path $Root 'lista.json'
            ConvertTo-Json -InputObject @([pscustomobject]@{ A = 1 }, [pscustomobject]@{ A = 2 }) | Set-Content $f -Encoding UTF8
            $r = @(Read-FerJsonArray $f); $r.Count | Should -Be 2; $r[1].A | Should -Be 2
            ConvertTo-Json -InputObject @('Uno') -Compress | Set-Content $f -Encoding UTF8
            @(Read-FerJsonArray $f) | Should -Be @('Uno')
            @(Read-FerJsonArray (Join-Path $Root 'no-existe.json')).Count | Should -Be 0
        }
    }
    It 'el historial registra las ejecuciones de ajustes' {
        $h = @(Get-FerHistory -ReportsRoot $script:Ip.ReportsRoot | Where-Object Detalle -match 'ajustes')
        $h.Count | Should -BeGreaterOrEqual 3
    }
}

Describe 'Paquetes de winget, historial y exclusión de KB (tareas como SYSTEM simuladas)' -Tag Unit {
    BeforeAll { $script:Ip = @{ ComputerName = 'localhost'; NoRestorePoint = $true; ReportsRoot = (Join-Path $script:Env 'informes-winget') } }
    It 'instala cada programa del paquete en su propia tarea y resume el resultado' {
        Mock -ModuleName FerToolkit New-FerSubStage { 'C:\no-se-usa' }
        Mock -ModuleName FerToolkit Invoke-FerSystemTask {
            $code = switch ($Arguments.Id) { '7zip.7zip' { -1978335135 } 'VideoLAN.VLC' { -1978335226 } default { 0 } }
            [pscustomobject]@{ ExitCode = $code; Reboot = $false; Output = "instalado $($Arguments.Id)" }
        }
        $r = Invoke-FerExec @script:Ip -WingetBundle oficina
        Should -Invoke -ModuleName FerToolkit Invoke-FerSystemTask -Times 4 -Exactly
        $r.Estado | Should -Be '1 de 4 programas fallaron: VideoLAN.VLC'
        ($r.Datos | Where-Object Programa -eq '7zip.7zip').Ok | Should -BeTrue
        $r.Salida | Should -Match 'ya está instalado'
    }
    It 'rechaza un paquete que no existe antes de conectar' {
        { Invoke-FerExec @script:Ip -WingetBundle no-existe } | Should -Throw '*No existe el paquete*'
    }
    It '-ExcludeKB llega a la tarea de Windows Update y valida el formato' {
        Mock -ModuleName FerToolkit Invoke-FerSystemTask { [pscustomobject]@{ ExitCode = 0; Reboot = $false; Output = ($Arguments.ExcludeKB -join ',') } }
        $r = Invoke-FerExec @script:Ip -WindowsUpdateInstall -ExcludeKB KB5034441, 5034123
        $r.Salida | Should -Be 'KB5034441,5034123'
        $r.Accion | Should -Match 'excepto KB5034441'
        { Invoke-FerExec @script:Ip -WindowsUpdateInstall -ExcludeKB 'x; calc' } | Should -Throw
    }
    It 'el cuerpo de la instalación omite las KB excluidas (con y sin prefijo KB)' {
        InModuleScope FerToolkit {
            $b = $script:WUInstallBody.ToString()
            $b | Should -Match 'ExcludeKB'
            $b | Should -Match "-replace '\^KB'"
        }
    }
}

Describe 'Biblioteca de scripts con metadatos' -Tag Unit {
    BeforeAll {
        $script:Lib = Join-Path $script:Env 'biblioteca'
        New-Item -ItemType Directory -Path (Join-Path $script:Lib 'office') -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $script:Lib 'office\Limpiar-Office.ps1') -Encoding UTF8 -Value @'
<#
.SYNOPSIS
    Quita restos de Office.
.NOTES
    Categoria: Office
    Sistema: sí
    Timeout: 900
    Reinicio: no
#>
param([Parameter(Mandatory)][string]$Version, [string]$Modo = 'rapido')
"version=$Version modo=$Modo"
exit 4
'@
        Set-Content -LiteralPath (Join-Path $script:Lib 'Roto.ps1') -Value 'param( { ' -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $script:Lib 'Simple.ps1') -Value 'param($a, $b) "a=$a b=$b"' -Encoding UTF8
    }
    It 'lee categoría, descripción, SYSTEM, timeout y parámetros de la ayuda del script' {
        $l = @(Get-FerScriptLibrary -Path $script:Lib)
        $l.Count | Should -Be 3
        $o = $l | Where-Object Nombre -eq 'Limpiar-Office'
        $o.Categoria | Should -Be 'Office'; $o.Descripcion | Should -Be 'Quita restos de Office.'
        $o.Sistema | Should -BeTrue; $o.Reinicio | Should -BeFalse; $o.Timeout | Should -Be 900
        ($o.Parametros | Where-Object Nombre -eq 'Version').Obligatorio | Should -BeTrue
        ($o.Parametros | Where-Object Nombre -eq 'Modo').Defecto | Should -Be 'rapido'
        ($l | Where-Object Nombre -eq 'Roto').Valido | Should -BeFalse
        ($l | Where-Object Nombre -eq 'Simple').Categoria | Should -Be 'Sin categoría'
    }
    It 'exige los parámetros obligatorios y convierte los argumentos con nombre' {
        InModuleScope FerToolkit -Parameters @{ Lib = $script:Lib } {
            param($Lib)
            $m = Get-FerScriptMetadata -Path (Join-Path $Lib 'office\Limpiar-Office.ps1')
            { ConvertTo-FerScriptArgs -Meta $m -Values @{ Modo = 'x' } } | Should -Throw '*obligatorio -Version*'
            $a = ConvertTo-FerScriptArgs -Meta $m -Values @{ Version = '2016'; Modo = '' }
            $a.Keys | Should -Be @('Version')
            ConvertTo-FerFileArgs @{ Version = '2016'; Modo = 'total' } | Should -Be @('-Modo', 'total', '-Version', '2016')
            ConvertTo-FerFileArgs @('x', 2) | Should -Be @('x', '2')
        }
    }
    It 'ejecuta localmente con argumentos con nombre y recoge el código de salida' {
        $r = Invoke-FerExec -ComputerName localhost -NoRestorePoint -ReportsRoot (Join-Path $script:Env 'informes-lib') -ScriptPath (Join-Path $script:Lib 'office\Limpiar-Office.ps1') -ScriptArgs @{ Version = '2019' }
        $r.Salida | Should -Match 'version=2019 modo=rapido'
        $r.Estado | Should -Be 'El script terminó con código 4'
    }
    It 'como SYSTEM copia el script y pasa los argumentos a la tarea' {
        Mock -ModuleName FerToolkit New-FerSubStage { 'C:\no-se-usa' }
        Mock -ModuleName FerToolkit Copy-FerToTarget { }
        Mock -ModuleName FerToolkit Invoke-FerSystemTask { [pscustomobject]@{ ExitCode = 0; Reboot = $false; Output = "$($Arguments.Script)|$($Arguments.Args -join ' ')" } }
        $r = Invoke-FerExec -ComputerName localhost -NoRestorePoint -ReportsRoot (Join-Path $script:Env 'informes-lib') -ScriptPath (Join-Path $script:Lib 'Simple.ps1') -ScriptArgs @{ a = 1 } -RunAsSystem
        $r.Accion | Should -Match 'como SYSTEM'
        $r.Salida | Should -Match 'Simple\.ps1\|-a 1$'
        Should -Invoke -ModuleName FerToolkit Copy-FerToTarget -Times 1 -Exactly
    }
}

Describe 'Forense declarativo (forensic.json)' -Tag Unit {
    It 'recoge por objetivos, recorre perfiles con * y nunca copia lo excluido' {
        $src = Join-Path $script:Env 'fx-src'
        foreach ($u in 'ana', 'luis') {
            $d = Join-Path $src "Users\$u\Recent"; New-Item -ItemType Directory $d -Force | Out-Null
            Set-Content (Join-Path $d "$u.lnk") 'x'; Set-Content (Join-Path $d 'NTUSER.DAT') 'secreto'
        }
        $old = Join-Path $src 'Users\ana\Recent\viejo.lnk'; Set-Content $old 'x'; (Get-Item $old).LastWriteTime = (Get-Date).AddDays(-90)
        $cat = [pscustomobject]@{
            Logs = @(); Locked = @(); Exclude = '(?i)\\NTUSER\.DAT$'
            Files = @([pscustomobject]@{ Name = 'Recientes'; Folder = 'recientes'; Path = "$src\Users\*\Recent"; Filter = '*'; Recurse = $false; AdminOnly = $false; OnlyRecent = $true },
                [pscustomobject]@{ Name = 'No existe'; Folder = 'nada'; Path = "$src\no-existe"; Filter = '*'; Recurse = $false; AdminOnly = $false; OnlyRecent = $false })
        }
        $stage = Join-Path $script:Env 'fx-stage'; New-Item -ItemType Directory $stage -Force | Out-Null
        $r = & (Get-Module FerToolkit) { param($s, $c) & $script:ForensicBlock $s 14 @('files') $c } $stage $cat
        ($r.Log | Where-Object Elemento -eq 'Recientes').Detalle | Should -Match '^2 archivos \(2 excluidos'
        ($r.Log | Where-Object Elemento -eq 'No existe').Detalle | Should -Be 'no existe'
        $x = Join-Path $script:Env 'fx-out'; Expand-Archive $r.Zip $x
        Test-Path (Join-Path $x 'recientes\luis\luis.lnk') | Should -BeTrue
        @(Get-ChildItem $x -Recurse -Filter 'NTUSER.DAT').Count | Should -Be 0
        @(Get-ChildItem $x -Recurse -Filter 'viejo.lnk').Count | Should -Be 0
        Test-Path (Join-Path $x 'SHA256SUMS.txt') | Should -BeTrue
    }
    It 'Invoke-FerForensic solo acepta las partes conocidas' {
        { InModuleScope FerToolkit { Invoke-FerForensic -Parts prefetch } } | Should -Throw
    }
}

Describe 'Rarezas entre equipos (stacking)' -Tag Unit {
    BeforeAll {
        $script:SDirs = @()
        $common = [pscustomobject]@{ Servicio = 'Spooler'; Ruta = 'C:\Windows\System32\spoolsv.exe'; Firmante = 'Microsoft' }
        for ($i = 1; $i -le 5; $i++) {
            $svc = @($common); $run = @([pscustomobject]@{ Nombre = 'OneDrive'; Ruta = "C:\Users\user$i\AppData\Local\OneDrive.exe" })
            if ($i -eq 3) { $svc += [pscustomobject]@{ Servicio = 'xmrig'; Ruta = 'C:\ProgramData\x\x.exe'; Firmante = '' } }
            $d = Join-Path $script:Env "stk\PC$i\20260101-10000$($i)_auditoria"
            New-StackAudit $d "PC$i" $svc $run
            $script:SDirs += $d
        }
        # PC1 auditado otra vez: cuenta una sola vez.
        $again = Join-Path $script:Env 'stk\PC1\20260102-100000_auditoria'; New-StackAudit $again 'PC1' @($common) @(); $script:SDirs += $again
    }
    It 'encuentra lo que solo tiene un equipo y normaliza las rutas de perfil' {
        $r = Invoke-FerStackAnalysis -AuditDir $script:SDirs -OutDir (Join-Path $script:Env 'stk-out')
        $r.Equipos | Should -Be 5
        $r.MaxEquipos | Should -Be 1
        $svc = @($r.Detalle | Where-Object Grupo -like 'Servicios*')
        $svc.Count | Should -Be 1
        $svc[0].Elemento | Should -Match 'xmrig'; $svc[0].Donde | Should -Be 'PC3'; $svc[0].De | Should -Be 5
        # OneDrive en el perfil de cada usuario es el mismo elemento en 4 equipos (PC1 tiene la auditoría nueva, sin él): no es raro.
        @($r.Detalle | Where-Object Elemento -match 'OneDrive').Count | Should -Be 0
        Get-Content $r.Informe -Raw | Should -Match 'xmrig'
        Test-Path $r.Csv | Should -BeTrue
    }
    It 'no apila un módulo que solo se ejecutó en un equipo' {
        $a = Join-Path $script:Env 'stk2\A'; $b = Join-Path $script:Env 'stk2\B'
        New-StackAudit $a 'A' @([pscustomobject]@{ Servicio = 'raro'; Ruta = 'c:\r.exe' }) @()
        New-StackAudit $b 'B' @() @() -NoPersistence
        $r = Invoke-FerStackAnalysis -AuditDir $a, $b -OutDir (Join-Path $script:Env 'stk2-out')
        @($r.Detalle | Where-Object Elemento -match 'raro').Count | Should -Be 0
        Get-Content $r.Informe -Raw | Should -Match 'no se puede comparar'
    }
    It 'pide al menos dos equipos distintos' {
        { Invoke-FerStackAnalysis -AuditDir $script:SDirs[0], $script:SDirs[5] -OutDir (Join-Path $script:Env 'stk3') } | Should -Throw '*al menos 2*'
    }
    It 'con -BatchDir usa el índice del lote y escapa el HTML' {
        $bd = Join-Path $script:Env 'stk-lote'; New-Item -ItemType Directory $bd -Force | Out-Null
        $x = Join-Path $script:Env 'stk-xss\X'; New-StackAudit $x 'X' @([pscustomobject]@{ Servicio = '<img src=x onerror=alert(1)>'; Ruta = 'c:\a.exe' }) @()
        @($script:SDirs[0..4] + $x | ForEach-Object { [pscustomobject]@{ Equipo = 'e'; Estado = 'OK'; Carpeta = $_ } }) + [pscustomobject]@{ Equipo = 'f'; Estado = 'ERROR'; Carpeta = '' } |
            Export-Csv (Join-Path $bd 'indice.csv') -NoTypeInformation -Encoding UTF8
        $r = Invoke-FerStackAnalysis -BatchDir $bd
        $r.Equipos | Should -Be 6
        $r.Informe | Should -Be (Join-Path $bd 'apilado.html')
        $h = Get-Content $r.Informe -Raw
        $h | Should -Not -Match '<img'
        $h | Should -Match '&lt;img'
    }
}

Describe 'Puerto de conexión personalizado' -Tag Unit {
    It 'separa equipo:puerto y no toca nombres sin puerto ni IPv6' {
        InModuleScope FerToolkit {
            Split-FerHostPort '192.168.1.10:8585' | Should -Be @('192.168.1.10', 8585)
            Split-FerHostPort 'PC-CLIENTE:5995' | Should -Be @('PC-CLIENTE', 5995)
            Split-FerHostPort 'PC-CLIENTE' | Should -Be @('PC-CLIENTE', 0)
            Split-FerHostPort 'fe80::1' | Should -Be @('fe80::1', 0)
            Split-FerHostPort 'pc:99999' | Should -Be @('pc:99999', 0)
        }
    }
    It 'el menú muestra el puerto real (estándar o personalizado) y lo pasa a los comandos' {
        InModuleScope FerToolkit {
            $s = $script:S; $old = @{} + $s
            try {
                $s.Transport = 'WinRM'; $s.UseSSL = $false; $s.Port = 0; $s.Credential = $null; $s.UseCurrentUser = $true; $s.Client = ''
                Get-FerConnectionText | Should -Be 'WinRM HTTP, puerto 5985, sesión actual'
                (Get-FerConnSplat).ContainsKey('Port') | Should -BeFalse
                $s.UseSSL = $true; Get-FerEffectivePort | Should -Be 5986
                $s.UseSSL = $false; $s.Port = 8585
                Get-FerConnectionText | Should -Match 'puerto 8585 \(personalizado\)'
                (Get-FerConnSplat).Port | Should -Be 8585
                $s.Transport = 'SSH'; $s.Port = 0; Get-FerEffectivePort | Should -Be 22
            }
            finally { foreach ($k in @($old.Keys)) { $s[$k] = $old[$k] } }
        }
    }
    It 'el puerto llega a New-PSSession (WinRM y SSH) y forma parte de la conexión de los comandos' {
        InModuleScope FerToolkit {
            Get-FerConnectionArgs -ComputerName 'pc' -Bound @{ Port = 8585; Transport = 'WinRM' } | ForEach-Object { $_.Port | Should -Be 8585 }
            Mock New-PSSession { 'sesion' }
            Mock Write-FerLog { }
            New-FerConnection -ComputerName 'pc-remoto' -UseCurrentUser -Port 8585 | Out-Null
            Should -Invoke New-PSSession -Times 1 -ParameterFilter { $Port -eq 8585 -and $ComputerName -eq 'pc-remoto' }
            New-FerConnection -ComputerName 'pc-remoto' -UseCurrentUser | Out-Null
            Should -Invoke New-PSSession -Times 1 -ParameterFilter { -not $PSBoundParameters.ContainsKey('Port') }
            if ($PSVersionTable.PSVersion.Major -ge 7) {
                New-FerConnection -ComputerName 'pc-remoto' -Transport SSH -Port 2222 | Out-Null
                Should -Invoke New-PSSession -Times 1 -ParameterFilter { $HostName -eq 'pc-remoto' -and $Port -eq 2222 }
            }
        }
        foreach ($c in 'Invoke-FerAudit', 'Invoke-FerAuditBatch', 'Invoke-FerExec', 'Test-FerTarget') { (Get-Command $c).Parameters.ContainsKey('Port') | Should -BeTrue -Because $c }
    }
    It 'Test-FerTarget comprueba también el puerto personalizado' {
        $l = New-Object System.Net.Sockets.TcpListener ([System.Net.IPAddress]::Loopback), 0
        $l.Start()
        try {
            $port = $l.LocalEndpoint.Port
            $r = Test-FerTarget 127.0.0.1 -Port $port 6>$null 3>$null
            $r."Puerto_$port" | Should -BeTrue
        }
        finally { $l.Stop() }
    }
}

Describe 'Clave de VirusTotal del menú' -Tag Unit {
    It 'valida el formato sin enviarla a ningún sitio y la convierte a SecureString' {
        InModuleScope FerToolkit {
            Test-FerVtKeyFormat ('a1' * 32) | Should -BeTrue
            Test-FerVtKeyFormat ('a1' * 31) | Should -BeFalse
            Test-FerVtKeyFormat (('a1' * 31) + 'zz') | Should -BeFalse
            Test-FerVtKeyFormat '' | Should -BeFalse
            $s = ConvertTo-FerSecureString 'secreto'
            $s | Should -BeOfType [securestring]
            (New-Object System.Management.Automation.PSCredential 'x', $s).GetNetworkCredential().Password | Should -Be 'secreto'
        }
    }
    It 'la lectura oculta acepta Ctrl+V, Shift+Insert, teclas sueltas, Retroceso y Esc' {
        InModuleScope FerToolkit {
            function New-Key([char]$Ch, [ConsoleKey]$K, [switch]$Shift, [switch]$Ctrl) { New-Object System.ConsoleKeyInfo $Ch, $K, $Shift, $false, $Ctrl }
            function Get-Plain($s) { (New-Object System.Management.Automation.PSCredential 'x', $s).GetNetworkCredential().Password }
            $clip = { "  $('a1' * 32)`r`n" }   # el portapapeles suele traer espacios o salto de línea
            Mock Write-Host { }

            # Ctrl+V en la consola clásica
            $script:Q = [Collections.Queue]@((New-Key ([char]22) V -Ctrl), (New-Key ([char]13) Enter))
            Get-Plain (Read-FerMaskedLine 'x' -KeySource { $script:Q.Dequeue() } -ClipboardSource $clip) | Should -Be ('a1' * 32)

            # Shift+Insert
            $script:Q = [Collections.Queue]@((New-Key ([char]0) Insert -Shift), (New-Key ([char]13) Enter))
            Get-Plain (Read-FerMaskedLine 'x' -KeySource { $script:Q.Dequeue() } -ClipboardSource $clip) | Should -Be ('a1' * 32)

            # Pegado de Windows Terminal / clic derecho: llegan teclas sueltas. Retroceso borra una; Esc borra todo.
            $script:Q = [Collections.Queue]@((New-Key 'z' Z), (New-Key ([char]27) Escape), (New-Key 'a' A), (New-Key 'b' B), (New-Key 'c' C),
                (New-Key ([char]8) Backspace), (New-Key ' ' Spacebar), (New-Key ([char]13) Enter))
            Get-Plain (Read-FerMaskedLine 'x' -KeySource { $script:Q.Dequeue() } -ClipboardSource { '' }) | Should -Be 'ab'

            # Nunca muestra la clave: solo asteriscos
            Should -Invoke Write-Host -ParameterFilter { "$Object" -match 'a1a1' } -Times 0
        }
    }
    It 'nunca está entre las claves que se guardan en la configuración' {
        InModuleScope FerToolkit { $script:SettingKeys | Should -Not -Contain 'VtKey' }
    }
    It 'la auditoría del menú pasa la clave en memoria a Invoke-FerAudit' {
        InModuleScope FerToolkit {
            $script:S.Target = 'localhost'; $script:S.VirusTotal = $true; $script:S.VtKey = ConvertTo-FerSecureString ('a1' * 32)
            Mock Invoke-FerAudit { $script:Got = $VtKey; $null }
            Mock Wait-FerKey { }
            Start-FerAuditRun -Modules system
            (New-Object System.Management.Automation.PSCredential 'x', $script:Got).GetNetworkCredential().Password | Should -Be ('a1' * 32)
            $script:S.VtKey = $null; $script:S.VirusTotal = $false; $script:S.Target = $null
        }
    }
}

Describe 'Riesgo en comparación e historial' -Tag Unit {
    It 'la comparación muestra el riesgo antes y después, y tolera auditorías antiguas sin riesgo' {
        $a = Join-Path $script:Env 'rk\A'; $b = Join-Path $script:Env 'rk\B'; $c = Join-Path $script:Env 'rk\C'
        foreach ($p in @(@($a, 40), @($b, 10), @($c, $null))) {
            New-Item -ItemType Directory $p[0] -Force | Out-Null
            $o = [ordered]@{ Target = 'PC'; Started = (Get-Date).ToString('s'); Collectors = @([pscustomobject]@{ Id = 'system'; Title = 'S'; Ok = $true; Flags = @(); Data = $null }) }
            if ($null -ne $p[1]) { $o.Riesgo = [pscustomobject]@{ Global = $p[1]; Nivel = 'x'; Categorias = @() } }
            [pscustomobject]$o | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $p[0] 'audit.json') -Encoding UTF8
        }
        $r = Compare-FerAudit $a $b -OutFile (Join-Path $script:Env 'rk.html')
        $r.RiesgoAntes | Should -Be 40; $r.RiesgoDespues | Should -Be 10
        Get-Content (Join-Path $script:Env 'rk.html') -Raw | Should -Match 'riesgo <b>40</b> → <b>10</b>'
        (Compare-FerAudit $c $b -OutFile (Join-Path $script:Env 'rk2.html')).RiesgoAntes | Should -BeNullOrEmpty
    }
    It 'el historial guarda el riesgo y sigue funcionando con un historial antiguo sin esa columna' {
        InModuleScope FerToolkit -Parameters @{ Root = $script:Env } {
            param($Root)
            $hd = Join-Path $Root 'hist-viejo\PCV'; New-Item -ItemType Directory $hd -Force | Out-Null
            '"Fecha","Tipo","Estado","Hallazgos","Detalle","Carpeta"', '"2025-01-01 10:00:00","auditoria","OK","3","system","x"' | Set-Content (Join-Path $hd 'historial.csv') -Encoding UTF8
            Add-FerHistory -HostDir $hd -Kind auditoria -Status OK -Findings 1 -Detail 'system' -RunDir 'y' -Risk 15
            $h = @(Get-FerHistory -ReportsRoot (Join-Path $Root 'hist-viejo'))
            $h.Count | Should -Be 2
            ($h | Where-Object Hallazgos -eq 3).Riesgo | Should -BeNullOrEmpty
        }
    }
}
