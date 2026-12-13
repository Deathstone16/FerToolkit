# Pruebas de integración: auditorías y ejecuciones REALES contra este mismo equipo (sin conexión remota).
# Todo se escribe en una carpeta temporal que se borra al final. Solo lectura, salvo el comando "echo" del modo ejecutar.
BeforeDiscovery {
    $script:Modules = @('system', 'processes', 'persistence', 'network', 'connectivity', 'downloads', 'drivers', 'vpn', 'security', 'health', 'hardening', 'ad', 'inventory', 'compliance')
}

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    Import-Module $script:ModulePsd1 -Force
    $script:Env = New-FerTestEnv 'fer-int'
    $script:Root = Join-Path $script:Env 'informes'
    # Primera auditoría completa: la usan varias pruebas
    $script:First = Invoke-FerAudit localhost -Days 2 -NoDriverUpdateCheck -ReportsRoot $script:Root -PassThru 6>$null
    $script:Json = Get-Content (Join-Path $script:First.Carpeta 'audit.json') -Raw -Encoding UTF8 | ConvertFrom-Json
}
AfterAll { Remove-FerTestEnv $script:Env }

Describe 'Auditoría local completa' -Tag Integration {
    It 'termina y guarda la carpeta en <Informes>\EQUIPO\<fecha>_auditoria' {
        $script:First.Equipo | Should -Be $env:COMPUTERNAME
        $script:First.Carpeta | Should -BeLike (Join-Path $script:Root "$($env:COMPUTERNAME.ToUpper())\*_auditoria")
        $script:First.Limpieza | Should -Not -BeNullOrEmpty
    }
    It 'el recolector <_> funciona en este equipo' -ForEach $script:Modules {
        $c = $script:Json.Collectors | Where-Object Id -eq $_
        $c | Should -Not -BeNullOrEmpty
        $c.Error | Should -BeNullOrEmpty
        $c.Ok | Should -BeTrue
    }
    It 'genera todos los archivos del informe y sus sumas de control' {
        foreach ($f in 'audit.json', 'informe.html', 'resumen.txt', 'SHA256SUMS.txt') { Test-Path (Join-Path $script:First.Carpeta $f) | Should -BeTrue -Because $f }
        @(Get-ChildItem (Join-Path $script:First.Carpeta 'csv') -Filter *.csv).Count | Should -BeGreaterThan 5
        foreach ($line in Get-Content (Join-Path $script:First.Carpeta 'SHA256SUMS.txt')) {
            $h, $rel = $line -split '  ', 2
            (Get-FileHash (Join-Path $script:First.Carpeta $rel)).Hash | Should -Be $h -Because $rel
        }
    }
    It 'el informe HTML es válido y trae buscador y orden de columnas' {
        $html = Get-Content (Join-Path $script:First.Carpeta 'informe.html') -Raw -Encoding UTF8
        $html | Should -Match '^<!DOCTYPE html>'
        $html | Should -Match "id='q'"
        $html | Should -Match '</html>\s*$'
    }
    It 'registra la auditoría en historial.csv' {
        $h = @(Get-FerHistory -ComputerName localhost -ReportsRoot $script:Root)
        $h.Count | Should -BeGreaterOrEqual 1
        $h[-1].Tipo | Should -Be 'auditoria'
        $h[-1].Carpeta | Should -Be $script:First.Carpeta
    }
    It 'la primera auditoría no tiene anterior con la que comparar' {
        $script:First.Anterior | Should -BeNullOrEmpty
        $script:First.Cambios | Should -BeNullOrEmpty
    }
    It 'calcula la gravedad de cada hallazgo y la puntuación de riesgo (informe, resumen, historial)' {
        $script:Json.Riesgo | Should -Not -BeNullOrEmpty
        [int]$script:Json.Riesgo.Global | Should -BeIn (0..100)
        $script:First.Riesgo | Should -Be ([int]$script:Json.Riesgo.Global)
        @($script:Json.Hallazgos).Count | Should -Be $script:First.Hallazgos
        foreach ($f in $script:Json.Hallazgos) { $f.Gravedad | Should -BeIn 'Crítica', 'Alta', 'Media', 'Baja', 'Info' }
        $html = Get-Content (Join-Path $script:First.Carpeta 'informe.html') -Raw -Encoding UTF8
        $html | Should -Match '<h2>Riesgo</h2>'
        Get-Content (Join-Path $script:First.Carpeta 'resumen.txt') -Raw -Encoding UTF8 | Should -Match 'RIESGO GLOBAL: \d+/100'
        (@(Get-FerHistory -ComputerName localhost -ReportsRoot $script:Root))[-1].Riesgo | Should -Be $script:First.Riesgo
    }
    It 'no deja carpetas temporales de Fer Toolkit en el equipo auditado' {
        @(Get-ChildItem 'C:\ProgramData' -Directory -Filter 'FerToolkit-*' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -gt (Get-Date).AddMinutes(-30) }) | Should -BeNullOrEmpty
    }
}

Describe 'Segunda auditoría: comparación automática con la anterior' -Tag Integration {
    BeforeAll {
        Start-Sleep -Seconds 1
        $script:Second = Invoke-FerAudit local -Modules system, processes, network -Days 1 -ReportsRoot $script:Root -ForAI 6>$null
    }
    It 'encuentra la auditoría anterior del mismo equipo aunque se escriba distinto (localhost / local)' {
        $script:Second.Anterior | Should -Be $script:First.Carpeta
    }
    It 'genera cambios.html y lo enlaza desde el informe' {
        Test-Path $script:Second.Cambios | Should -BeTrue
        (Get-Content $script:Second.Informe -Raw -Encoding UTF8) | Should -Match 'cambios\.html'
        $script:Second.Nuevos | Should -Not -BeNullOrEmpty
    }
    It 'el resumen para IA no contiene el nombre del equipo ni el usuario' {
        $ai = Get-Content (Join-Path (Split-Path $script:Second.Informe) 'resumen-ia.txt') -Raw -Encoding UTF8
        $ai | Should -Not -Match ([regex]::Escape($env:COMPUTERNAME))
        $ai | Should -Not -Match ('(?<![A-Za-z0-9])' + [regex]::Escape($env:USERNAME) + '(?![A-Za-z0-9])')
    }
    It 'Compare-FerAudit -ComputerName compara las dos últimas' {
        $c = Compare-FerAudit -ComputerName localhost 6>$null
        $c | Should -Not -BeNullOrEmpty
        @($c.Modulos).Count | Should -BeGreaterThan 0
    }
}

Describe 'Auditoría con cliente y recolección forense' -Tag Integration {
    It 'guarda bajo la carpeta del cliente y genera el ZIP forense verificado' {
        $r = Invoke-FerAudit localhost -Modules system -Forensic -Days 1 -Client 'Cliente Prueba' -ReportsRoot $script:Root -PassThru 6>$null
        $r.Carpeta | Should -BeLike (Join-Path $script:Root 'Cliente Prueba\*\*_auditoria')
        $f = $r.Detalle.Collectors | Where-Object Id -eq 'forensic'
        $f.Error | Should -BeNullOrEmpty
        $zip = Get-ChildItem $r.Carpeta -Filter 'forense*.zip' | Select-Object -First 1
        $zip | Should -Not -BeNullOrEmpty
        $tmp = Join-Path $script:Env 'zip'; Expand-Archive $zip.FullName $tmp -Force
        Test-Path (Join-Path $tmp 'MANIFIESTO.csv') | Should -BeTrue
        # Nunca se recogen secretos
        @(Get-ChildItem $tmp -Recurse -File | Where-Object { $_.Name -match '^(SAM|SECURITY)$|ConsoleHost_history|Login Data|Cookies' }) | Should -BeNullOrEmpty
        $h = @(Get-FerHistory -ReportsRoot $script:Root | Where-Object Cliente -eq 'Cliente Prueba')
        $h.Count | Should -Be 1
    }
}

Describe 'Modo ejecutar en este equipo' -Tag Integration {
    It 'sin administrador NO ejecuta y explica por qué (no hay punto de restauración)' -Skip:(Test-IsAdmin) {
        $r = Invoke-FerExec localhost -Command 'echo no-debe-ejecutarse' -ReportsRoot $script:Root -Confirm:$false 6>$null
        $r.SinPuntoRestauracion | Should -BeTrue
        $r.Salida | Should -BeNullOrEmpty
        $r.PuntoRestauracion | Should -Match 'administrador'
    }
    It 'con -NoRestorePoint ejecuta el comando y guarda log e historial' {
        $r = Invoke-FerExec localhost -Command 'echo hola-fer' -NoRestorePoint -ReportsRoot $script:Root -Confirm:$false 6>$null
        $r.Estado | Should -Be 'OK'
        $r.Salida | Should -Match 'hola-fer'
        Test-Path $r.Log | Should -BeTrue
        @(Get-FerHistory -ComputerName localhost -ReportsRoot $script:Root | Where-Object Tipo -eq 'ejecucion').Count | Should -BeGreaterThan 0
    }
    It 'un comando que falla devuelve su código' {
        $r = Invoke-FerExec localhost -Command 'exit /b 3' -NoRestorePoint -ReportsRoot $script:Root -Confirm:$false 6>$null
        $r.Estado | Should -Match 'código 3'
    }
    It 'ejecuta un script con argumentos' {
        $s = Join-Path $script:Env 'prueba.ps1'
        Set-Content $s 'param($a, $b) "suma=$([int]$a + [int]$b)"' -Encoding UTF8
        $r = Invoke-FerExec localhost -ScriptPath $s -ScriptArgs 2, 3 -NoRestorePoint -ReportsRoot $script:Root -Confirm:$false 6>$null
        $r.Salida | Should -Match 'suma=5'
    }
    It 'lee el historial real de Windows Update (solo lectura, sin punto de restauración)' {
        $r = Invoke-FerExec localhost -WindowsUpdateHistory -ReportsRoot $script:Root -Confirm:$false 6>$null
        $r.Estado | Should -Be 'OK' -Because $r.Salida
        $r.PuntoRestauracion | Should -Match 'solo lectura'
        $r.Salida | Should -Match '\d+ entradas, \d+ con error'
        foreach ($x in @($r.Datos)) { $x.Resultado | Should -BeIn 'No iniciada', 'En curso', 'OK', 'OK con errores', 'ERROR', 'Cancelada' }
    }
    It 'lista los puntos de restauración (solo lectura); sin administrador lo explica' {
        $r = Invoke-FerExec localhost -ListRestorePoints -ReportsRoot $script:Root -Confirm:$false 6>$null
        if (Test-IsAdmin) { $r.Estado | Should -Be 'OK' } else { $r.Estado | Should -Match 'administrador' }
    }
}

Describe 'Lote de varios equipos' -Tag Integration {
    It 'audita en paralelo, genera el índice y no se pisan los historiales' {
        $b = Invoke-FerAuditBatch -ComputerName localhost, 127.0.0.1 -Modules system, vpn -Days 1 -ReportsRoot $script:Root -ThrottleLimit 2 6>$null
        $b.Equipos | Should -Be 2
        $b.Correctos | Should -Be 2 -Because (($b.Resultados | ForEach-Object Error) -join '; ')
        Test-Path $b.Indice | Should -BeTrue
        $b.Indice | Should -BeLike (Join-Path $script:Root '_lotes\*\indice.html')
        $html = Get-Content $b.Indice -Raw -Encoding UTF8
        foreach ($r in $b.Resultados) {
            $rel = '../../' + ($r.Carpeta.Substring($script:Root.Length).TrimStart('\') -replace '\\', '/') + '/informe.html'
            $html | Should -Match ([regex]::Escape($rel))
            Test-Path (Join-Path (Split-Path $b.Indice) ($rel -replace '/', '\')) | Should -BeTrue -Because 'el enlace relativo debe abrir el informe'
        }
        $csv = Import-Csv (Join-Path $script:Root "$($env:COMPUTERNAME.ToUpper())\historial.csv")
        @($csv | Where-Object Detalle -eq 'system,vpn').Count | Should -Be 2
        # El índice trae el riesgo; las rarezas necesitan 2 equipos DISTINTOS (aquí es el mismo dos veces): no se generan y el lote no falla.
        $html | Should -Match '<th>Riesgo</th>'
        $b.Rarezas | Should -BeNullOrEmpty
    }
}

Describe 'Herramientas externas (descarga real)' -Tag Integration, Network {
    BeforeAll {
        $env:FER_TOOLS = Get-SharedToolsDir
        if (-not (Test-Path (Join-Path $env:FER_TOOLS 'hayabusa'))) { Update-FerTools -Only hayabusa 6>$null }
    }
    It 'Hayabusa analiza un registro de eventos exportado y devuelve detecciones con formato Fer Toolkit' {
        $evtx = Join-Path $script:Env 'evtx'; New-Item -ItemType Directory $evtx -Force | Out-Null
        & wevtutil.exe epl System (Join-Path $evtx 'System.evtx') '/q:*[System[TimeCreated[timediff(@SystemTime) <= 604800000]]]' 2>$null
        Test-Path (Join-Path $evtx 'System.evtx') | Should -BeTrue
        $out = Join-Path $script:Env 'hb'; New-Item -ItemType Directory $out -Force | Out-Null
        $stage = Join-Path $script:Env 'hbstage'; New-Item -ItemType Directory $stage -Force | Out-Null
        $r = InModuleScope FerToolkit -Parameters @{ E = $evtx; O = $out; S = $stage } { param($E, $O, $S) Invoke-FerHayabusa -Session $null -StageDir $S -Days 7 -OutDir $O -EvtxDir $E }
        $r.Error | Should -BeNullOrEmpty
        $r.Ok | Should -BeTrue
        $r.Data | Should -Not -BeNullOrEmpty
    }
}
