# Pruebas unitarias: funciones internas con datos simulados (mocks). No se conectan a nada ni cambian el sistema.
BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    Import-Module $script:ModulePsd1 -Force
    $script:Env = New-FerTestEnv 'fer-unit'
}
AfterAll { Remove-FerTestEnv $script:Env }

Describe 'Anonimización para IA (Protect-FerText)' -Tag Unit {
    It 'sustituye equipo, usuarios, correos, MAC e IP, de forma consistente' {
        InModuleScope FerToolkit {
            $t = 'PC-JUAN 192.168.1.20 juan.perez juan.perez@empresa.com AA-BB-CC-DD-EE-FF 192.168.1.20 10.0.0.1'
            $r = Protect-FerText -Text $t -Target 'PC-JUAN' -Users 'juan.perez'
            $r | Should -Not -Match 'PC-JUAN|juan|empresa|AA-BB|192\.168|10\.0\.0\.1'
            $r | Should -Match 'HOST'
            ([regex]::Matches($r, 'IP-1')).Count | Should -Be 2
            $r | Should -Match 'IP-2'
            $r | Should -Match 'EMAIL'
            $r | Should -Match 'MAC'
        }
    }
    It 'no toca localhost ni cuentas genéricas' {
        InModuleScope FerToolkit {
            $r = Protect-FerText -Text '127.0.0.1 Administrador' -Target 'X1' -Users 'Administrador'
            $r | Should -Be '127.0.0.1 Administrador'
        }
    }
    It 'no sustituye un usuario dentro de otra palabra' {
        InModuleScope FerToolkit { Protect-FerText -Text 'anaconda ana' -Users 'ana' | Should -Be 'anaconda USER-1' }
    }
}

Describe 'Informes HTML' -Tag Unit {
    It 'ConvertTo-FerFlatRow aplana fechas, listas, nulos y fechas de PowerShell 5.1' {
        InModuleScope FerToolkit {
            $r = ConvertTo-FerFlatRow ([pscustomobject]@{ A = [datetime]'2026-01-02 03:04:05'; B = @(1, 2); C = $null; D = '/Date(0)/'; E = 5 })
            $r.A | Should -Be '2026-01-02 03:04:05'
            $r.B | Should -Be '1, 2'
            $r.C | Should -Be ''
            $r.D | Should -Match '^19(69|70)-'
            $r.E | Should -Be '5'
            (ConvertTo-FerFlatRow 'texto').Valor | Should -Be 'texto'
        }
    }
    It 'escapa el HTML de los datos (un nombre de archivo malicioso no inyecta código)' {
        InModuleScope FerToolkit {
            $evil = '<script>alert(1)</script>'
            $R = [pscustomobject]@{
                Target = $evil; HostName = 'PC1'; Client = $evil; Started = (Get-Date); Finished = (Get-Date); Operator = 'op'; Modules = 'x'; Days = 1; Cleanup = 'ok'
                Collectors = @([pscustomobject]@{ Id = 'x'; Title = $evil; Ok = $true; Seconds = 1; Error = $null; Flags = @($evil); Data = [pscustomobject]@{ T = @([pscustomobject]@{ Ruta = $evil }) } })
            }
            $html = ConvertTo-FerHtml $R
            # El único <script> permitido es el del propio informe (ordenar/filtrar)
            ([regex]::Matches($html, '<script>alert')).Count | Should -Be 0
            $html | Should -Match '&lt;script&gt;alert'
            $html | Should -Match "id='q'"
        }
    }
    It 'Add-FerCompareLink inserta el resumen de cambios y regenera SHA256SUMS' {
        InModuleScope FerToolkit -Parameters @{ Root = $script:Env } {
            param($Root)
            $d = Join-Path $Root 'cmp-link'; New-Item -ItemType Directory $d -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $d 'informe.html') -Value '<html><!--FER-CAMBIOS--></html>' -Encoding UTF8
            Add-FerCompareLink -OutDir $d -Compare ([pscustomobject]@{ Antes = 'ayer'; NuevosHallazgos = 3; HallazgosResueltos = 1; TablasConCambios = 2 })
            $t = Get-Content (Join-Path $d 'informe.html') -Raw
            $t | Should -Match "cambios\.html"
            $t | Should -Match '<b>3</b> hallazgos nuevos'
            (Get-Content (Join-Path $d 'SHA256SUMS.txt') -Raw) | Should -Match ((Get-FileHash (Join-Path $d 'informe.html')).Hash)
        }
    }
}

Describe 'VirusTotal (simulado, sin conexión)' -Tag Unit {
    BeforeAll { InModuleScope FerToolkit { Mock Start-Sleep { } ; Mock Write-Progress { } } }
    It 'clasifica malicioso / sin detecciones' {
        InModuleScope FerToolkit {
            Mock Invoke-RestMethod { [pscustomobject]@{ data = [pscustomobject]@{ attributes = [pscustomobject]@{ meaningful_name = 'x.exe'; last_analysis_stats = [pscustomobject]@{ malicious = 5; suspicious = 0; harmless = 1; undetected = 60 } } } } }
            $r = Invoke-FerVtLookup -Candidates @([pscustomobject]@{ Hash = ('a' * 64); Origen = 'o'; Ruta = 'r' }) -ApiKey 'k'
            $r[0].Estado | Should -Be 'Probable amenaza'   # 5 motores, sin firma
            $r[0].Maliciosos | Should -Be 5
            $r[0].Total | Should -Be 66
        }
    }
    It 'distingue 404 (desconocido) y se detiene con 401 (clave mala)' {
        InModuleScope FerToolkit {
            $mk = { param($code) $resp = [pscustomobject]@{ StatusCode = $code }; $ex = New-Object System.Exception 'http'; $ex | Add-Member -NotePropertyName Response -NotePropertyValue $resp -Force; $ex }
            Mock Invoke-RestMethod { throw (& $mk 404) }
            $r = Invoke-FerVtLookup -Candidates @([pscustomobject]@{ Hash = 'h1' }) -ApiKey 'k'
            $r[0].Estado | Should -Be 'Desconocido para VT'
            Mock Invoke-RestMethod { throw (& $mk 401) }
            $r = Invoke-FerVtLookup -Candidates @([pscustomobject]@{ Hash = 'h1' }, [pscustomobject]@{ Hash = 'h2' }) -ApiKey 'k'
            @($r).Count | Should -Be 1
            $r[0].Estado | Should -Be 'Clave rechazada'
            # 1 llamada del caso 404 + 1 del caso 401 (el segundo hash del 401 ya no se consulta)
            Should -Invoke Invoke-RestMethod -Times 2 -Exactly
        }
    }
    It 'Get-FerVtCandidates no repite hashes y prioriza lo no firmado' {
        InModuleScope FerToolkit {
            $res = @(
                [pscustomobject]@{ Id = 'downloads'; Ok = $true; Data = [pscustomobject]@{ Files = @([pscustomobject]@{ Riesgoso = $true; SHA256 = 'H1'; Firma = 'NotSigned'; Ruta = 'a.exe' }, [pscustomobject]@{ Riesgoso = $true; SHA256 = 'H2'; Firma = 'Valid'; Ruta = 'b.exe' }) } },
                [pscustomobject]@{ Id = 'processes'; Ok = $true; Data = [pscustomobject]@{ Processes = @([pscustomobject]@{ Revisar = $true; SHA256 = 'H1'; Ruta = 'a.exe' }) } }
            )
            $c = Get-FerVtCandidates $res
            ($c.Hash -join ',') | Should -Be 'H1,H2'
        }
    }
    It 'New-FerVtCollector genera hallazgos para maliciosos y sospechosos' {
        InModuleScope FerToolkit {
            $c = New-FerVtCollector @([pscustomobject]@{ Maliciosos = 12; Sospechosos = 0; Ruta = 'a'; Origen = 'o'; Hash = 'h'; Estado = 'Malicioso' }, [pscustomobject]@{ Maliciosos = 0; Sospechosos = 1; Ruta = 'b'; Origen = 'o'; Hash = 'h2'; Estado = 'Sospechoso' })
            @($c.Flags).Count | Should -Be 2
            $c.Data.Resumen.Maliciosos | Should -Be 1
        }
    }
    It 'la clave se toma de FER_VT_KEY sin guardarla' {
        InModuleScope FerToolkit {
            $env:FER_VT_KEY = 'clave-de-prueba'
            try { Get-FerVtKey | Should -Be 'clave-de-prueba' } finally { Remove-Item env:FER_VT_KEY }
        }
    }
}

Describe 'Tareas como SYSTEM: texto y salida' -Tag Unit {
    It 'el script de la tarea contiene el cuerpo y es sintácticamente válido' {
        InModuleScope FerToolkit {
            foreach ($b in $script:WingetBody, $script:WUInstallBody, $script:PsadtBody) {
                $t = Get-FerTaskScriptText -Body $b
                $t | Should -Not -Match '__BODY__'
                $e = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($t, [ref]$null, [ref]$e)
                $e | Should -BeNullOrEmpty
            }
        }
    }
    It 'ConvertFrom-FerTaskOutput lee los marcadores y limpia la animación de winget' {
        InModuleScope FerToolkit {
            $txt = "Encontrado 7-Zip`r`n  -  `r`n  ██████▒▒▒▒  1.2 MB / 2.0 MB`r`nInstalado`r`nFER_REBOOT=1`r`nFER_EXIT=3010"
            $p = ConvertFrom-FerTaskOutput -Text $txt
            $p.ExitCode | Should -Be 3010
            $p.Reboot | Should -BeTrue
            $p.Output | Should -Be "Encontrado 7-Zip`r`nInstalado"
            (ConvertFrom-FerTaskOutput -Text $null -Code 5).ExitCode | Should -Be 5
        }
    }
    It 'ConvertTo-FerTaskOutcome traduce el código con el mensaje de la acción' {
        InModuleScope FerToolkit {
            $o = ConvertTo-FerTaskOutcome ([pscustomobject]@{ ExitCode = -1978335212; Reboot = $false; Output = '' }) { param($c) "winget: $(Get-FerWingetMessage $c)" }
            $o.Status | Should -Match '^winget: '
            $o.Status | Should -Not -Match '-1978335212$'
            (ConvertTo-FerTaskOutcome ([pscustomobject]@{ ExitCode = 0; Reboot = $true; Output = 'ok' })).Status | Should -Be 'OK'
        }
    }
    It 'Get-FerPsadtLauncher reconoce PSADT 4 y 3' {
        InModuleScope FerToolkit -Parameters @{ Root = $script:Env } {
            param($Root)
            $v4 = Join-Path $Root 'psadt4'; New-Item -ItemType Directory $v4 -Force | Out-Null; New-Item (Join-Path $v4 'Invoke-AppDeployToolkit.exe') -ItemType File -Force | Out-Null
            $v3 = Join-Path $Root 'psadt3'; New-Item -ItemType Directory $v3 -Force | Out-Null; New-Item (Join-Path $v3 'Deploy-Application.exe') -ItemType File -Force | Out-Null
            $no = Join-Path $Root 'nopsadt'; New-Item -ItemType Directory $no -Force | Out-Null
            Get-FerPsadtLauncher $v4 | Should -Match 'Invoke-AppDeployToolkit'
            Get-FerPsadtLauncher $v3 | Should -Match 'Deploy-Application'
            Get-FerPsadtLauncher $no | Should -BeNullOrEmpty
        }
    }
}

Describe 'Modo ejecutar: validación y punto de restauración (simulado)' -Tag Unit {
    BeforeEach {
        InModuleScope FerToolkit {
            Mock Open-FerContext { [pscustomobject]@{ Target = 'PC-SIM'; Session = $null; Stage = $null; HostName = 'PC-SIM'; Domain = 'WORKGROUP'; Cleanup = 'sin sesión' } }
            Mock Close-FerContext { }
        }
    }
    It 'si no se puede crear el punto NO ejecuta la acción' {
        InModuleScope FerToolkit -Parameters @{ Root = $script:Env } {
            param($Root)
            Mock Invoke-FerRemote { if ([string]$ArgumentList[0] -like 'Fer Toolkit antes*') { [pscustomobject]@{ Created = $false; Message = 'sin espacio' } } else { [pscustomobject]@{ O = 'EJECUTADO'; C = 0 } } }
            $r = Invoke-FerExec PC-SIM -Command 'echo hola' -ReportsRoot (Join-Path $Root 'r1') -Confirm:$false
            $r.SinPuntoRestauracion | Should -BeTrue
            $r.Salida | Should -BeNullOrEmpty
            Should -Invoke Invoke-FerRemote -Times 1 -Exactly
            (Get-Content $r.Log -Raw) | Should -Match 'SIN PUNTO DE RESTAURACI'
        }
    }
    It 'con -AllowNoRestorePoint ejecuta aunque falle el punto' {
        InModuleScope FerToolkit -Parameters @{ Root = $script:Env } {
            param($Root)
            Mock Invoke-FerRemote { if ([string]$ArgumentList[0] -like 'Fer Toolkit antes*') { [pscustomobject]@{ Created = $false; Message = 'sin espacio' } } else { [pscustomobject]@{ O = 'EJECUTADO'; C = 0 } } }
            $r = Invoke-FerExec PC-SIM -Command 'echo hola' -AllowNoRestorePoint -ReportsRoot (Join-Path $Root 'r2') -Confirm:$false
            $r.Estado | Should -Be 'OK'
            $r.Salida | Should -Be 'EJECUTADO'
            $r.PuntoRestauracion | Should -Match 'sin espacio'
        }
    }
    It 'con punto creado ejecuta y lo deja en el log y el historial' {
        InModuleScope FerToolkit -Parameters @{ Root = $script:Env } {
            param($Root)
            Mock Invoke-FerRemote { if ([string]$ArgumentList[0] -like 'Fer Toolkit antes*') { [pscustomobject]@{ Created = $true; Message = 'creado n.º 7 «x»' } } else { [pscustomobject]@{ O = 'EJECUTADO'; C = 0 } } }
            $root = Join-Path $Root 'r3'
            $r = Invoke-FerExec PC-SIM -Command 'echo hola' -Client 'Cliente Uno' -ReportsRoot $root -Confirm:$false
            $r.Estado | Should -Be 'OK'
            $r.Log | Should -BeLike (Join-Path $root 'Cliente Uno\PC-SIM\*_ejecucion\ejecucion.log')
            $h = @(Get-FerHistory -ComputerName PC-SIM -Client 'Cliente Uno' -ReportsRoot $root)
            $h.Count | Should -Be 1
            $h[0].Tipo | Should -Be 'ejecucion'
            $h[0].Cliente | Should -Be 'Cliente Uno'
        }
    }
    It 'las acciones de solo lectura no crean punto de restauración' {
        InModuleScope FerToolkit -Parameters @{ Root = $script:Env } {
            param($Root)
            Mock Invoke-FerRemote { @([pscustomobject]@{ Numero = 3; Fecha = 'hoy'; Tipo = 'x'; Descripcion = 'd' }) }
            $r = Invoke-FerExec PC-SIM -ListRestorePoints -ReportsRoot (Join-Path $Root 'r4') -Confirm:$false
            $r.PuntoRestauracion | Should -Match 'no necesario'
            @($r.Datos).Count | Should -Be 1
            Should -Invoke Invoke-FerRemote -Times 1 -Exactly
        }
    }
    It 'reinicio: solo se programa con -RebootIfNeeded' {
        InModuleScope FerToolkit -Parameters @{ Root = $script:Env } {
            param($Root)
            Mock Invoke-FerRemote {
                if ([string]$ArgumentList[0] -like 'Fer Toolkit antes*') { [pscustomobject]@{ Created = $true; Message = 'creado n.º 1' } }
                elseif ($ArgumentList.Count -eq 2 -and $ArgumentList[0] -is [int]) { 'REINICIO PROGRAMADO' }
                else { [pscustomobject]@{ O = 'x'; C = 0 } }
            }
            Mock ConvertTo-FerTaskOutcome { New-FerExecOutcome -Output 'ok' -Reboot $true }
            $r = Invoke-FerExec PC-SIM -Recipe FlushDns -ReportsRoot (Join-Path $Root 'r5') -Confirm:$false
            $r.Reinicio | Should -Match 'necesita reiniciarse'
            $r = Invoke-FerExec PC-SIM -Recipe FlushDns -RebootIfNeeded -ReportsRoot (Join-Path $Root 'r5') -Confirm:$false
            $r.Reinicio | Should -Be 'REINICIO PROGRAMADO'
        }
    }
    It '-WhatIf no conecta ni escribe nada' {
        InModuleScope FerToolkit -Parameters @{ Root = $script:Env } {
            param($Root)
            Mock Invoke-FerRemote { throw 'no debería llamarse' }
            $root = Join-Path $Root 'r6'
            Invoke-FerExec PC-SIM -Command 'echo' -ReportsRoot $root -WhatIf | Should -BeNullOrEmpty
            Should -Invoke Open-FerContext -Times 0 -Exactly
            Test-Path $root | Should -BeFalse
        }
    }
    It 'valida antes de conectar: script inexistente, PSADT inválido' {
        InModuleScope FerToolkit -Parameters @{ Root = $script:Env } {
            param($Root)
            { Invoke-FerExec PC-SIM -ScriptPath 'C:\no\existe.ps1' -Confirm:$false } | Should -Throw '*No existe el script*'
            { Invoke-FerExec PC-SIM -PsadtPath $Root -Confirm:$false } | Should -Throw '*no es un paquete PSADT*'
            Should -Invoke Open-FerContext -Times 0 -Exactly
        }
    }
    It 'winget rechaza Ids y búsquedas con caracteres peligrosos' {
        { Invoke-FerExec PC-SIM -WingetInstall '7zip.7zip & calc' -WhatIf } | Should -Throw
        { Invoke-FerExec PC-SIM -WingetInstall '"; rm -rf' -WhatIf } | Should -Throw
        { Invoke-FerExec PC-SIM -WingetSearch 'chrome|calc' -WhatIf } | Should -Throw
        { Invoke-FerExec PC-SIM -WingetInstall 'Google.Chrome' -WhatIf } | Should -Not -Throw
    }
}

Describe 'Almacenamiento, historial y configuración' -Tag Unit {
    It 'la carpeta del equipo va en mayúsculas y bajo el cliente, con nombres seguros' {
        InModuleScope FerToolkit {
            Get-FerHostDir -HostName 'pc-1' -Client 'Gestoría López' -ReportsRoot 'C:\R' | Should -Be 'C:\R\Gestoría López\PC-1'
            Get-FerHostDir -HostName 'pc:1' -ReportsRoot 'C:\R' | Should -Be 'C:\R\PC_1'
            ConvertTo-FerSafeName '..\..\x' | Should -Not -Match '\\'
            ConvertTo-FerSafeName '' | Should -Be 'sin-nombre'
        }
    }
    It 'New-FerRunDir no reutiliza una carpeta existente' {
        InModuleScope FerToolkit -Parameters @{ Root = $script:Env } {
            param($Root)
            $hd = Join-Path $Root 'runs'; $w = Get-Date
            $a = New-FerRunDir -HostDir $hd -Kind auditoria -When $w
            $b = New-FerRunDir -HostDir $hd -Kind auditoria -When $w
            $a | Should -Not -Be $b
            $b | Should -Match '-2$'
        }
    }
    It 'Get-FerPreviousAudit devuelve la anterior con audit.json' {
        InModuleScope FerToolkit -Parameters @{ Root = $script:Env } {
            param($Root)
            $hd = Join-Path $Root 'prev'
            $old = New-FerRunDir -HostDir $hd -Kind auditoria -When ([datetime]'2026-01-01'); Set-Content (Join-Path $old 'audit.json') '{}'
            $bad = New-FerRunDir -HostDir $hd -Kind auditoria -When ([datetime]'2026-01-02')
            $new = New-FerRunDir -HostDir $hd -Kind auditoria -When ([datetime]'2026-01-03')
            Get-FerPreviousAudit -HostDir $hd -Exclude $new | Should -Be $old
        }
    }
    It 'la configuración solo guarda las claves permitidas (nunca credenciales ni claves de API)' {
        InModuleScope FerToolkit {
            Save-FerSettings -Values @{ Days = 7; VtKey = 'SECRETO'; Credential = 'x'; Password = 'y'; Recent = @(@{ Equipo = 'PC1'; Cliente = 'C' }) }
            $raw = Get-Content (Get-FerConfigPath) -Raw
            $raw | Should -Not -Match 'SECRETO|Credential|Password'
            (Read-FerSettings).Days | Should -Be 7
            (Read-FerSettings).Recent[0].Equipo | Should -Be 'PC1'
        }
    }
    It 'la carpeta de informes respeta FER_REPORTS y después la configuración' {
        InModuleScope FerToolkit {
            Get-FerReportsRoot | Should -Be $env:FER_REPORTS
            $saved = $env:FER_REPORTS; Remove-Item env:FER_REPORTS
            try {
                Save-FerSettings -Values @{ ReportsRoot = 'D:\Informes-Fer Toolkit' }
                Get-FerReportsRoot | Should -Be 'D:\Informes-Fer Toolkit'
            }
            finally { $env:FER_REPORTS = $saved; Save-FerSettings -Values @{} }
        }
    }
    It 'Read-FerComputerList lee txt y csv' {
        InModuleScope FerToolkit -Parameters @{ Root = $script:Env } {
            param($Root)
            $t = Join-Path $Root 'l.txt'; "PC1`r`n# comentario`r`n`r`n PC2 `r`nPC1" | Set-Content $t
            (Read-FerComputerList $t) -join ',' | Should -Be 'PC1,PC2'
            $c = Join-Path $Root 'l.csv'; @([pscustomobject]@{ Equipo = 'A1'; Usuario = 'x' }, [pscustomobject]@{ Equipo = 'A2'; Usuario = 'y' }) | Export-Csv $c -NoTypeInformation
            (Read-FerComputerList $c) -join ',' | Should -Be 'A1,A2'
        }
    }
    It 'Get-FerConnectionArgs convierte los switches para enviarlos a otro proceso' {
        InModuleScope FerToolkit {
            $a = Get-FerConnectionArgs -ComputerName 'PC1' -Bound @{ UseSSL = [switch]$true; Transport = 'WinRM'; Days = 3 }
            $a.UseSSL | Should -BeOfType [bool]
            $a.ContainsKey('Days') | Should -BeFalse
            $a.ComputerName | Should -Be 'PC1'
        }
    }
    It 'Test-FerIsLocal reconoce el propio equipo' {
        InModuleScope FerToolkit {
            foreach ($n in 'localhost', '.', '127.0.0.1', $env:COMPUTERNAME, 'local') { Test-FerIsLocal $n | Should -BeTrue -Because $n }
            Test-FerIsLocal 'OTRO-PC-QUE-NO-EXISTE' | Should -BeFalse
        }
    }
}

Describe 'Comparación entre auditorías' -Tag Unit {
    BeforeAll {
        function New-FakeAudit([string]$Dir, [string[]]$Flags, [object[]]$Procs, [string]$Os, [bool]$WithHealth) {
            New-Item -ItemType Directory $Dir -Force | Out-Null
            $cols = @(
                [pscustomobject]@{ Id = 'system'; Title = 'Sistema'; Ok = $true; Flags = $Flags; Data = [pscustomobject]@{ Info = [pscustomobject]@{ SO = $Os; Uptime = (Get-Random) }; Procesos = $Procs } }
            )
            if ($WithHealth) { $cols += [pscustomobject]@{ Id = 'health'; Title = 'Salud'; Ok = $true; Flags = @('disco gastado'); Data = $null } }
            [pscustomobject]@{ Target = 'PC1'; Started = (Get-Date).ToString('s'); Collectors = $cols } | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $Dir 'audit.json') -Encoding UTF8
        }
    }
    It 'detecta hallazgos nuevos/resueltos, filas nuevas/desaparecidas y cambios de valor, ignorando columnas volátiles' {
        $a = Join-Path $script:Env 'cmpA'; $b = Join-Path $script:Env 'cmpB'
        New-FakeAudit $a @('f1', 'f2') @([pscustomobject]@{ Nombre = 'x.exe'; PID = 1 }, [pscustomobject]@{ Nombre = 'y.exe'; PID = 2 }) 'Win10' $false
        New-FakeAudit $b @('f2', 'f3') @([pscustomobject]@{ Nombre = 'x.exe'; PID = 99 }, [pscustomobject]@{ Nombre = 'z.exe'; PID = 3 }) 'Win11' $true
        $r = Compare-FerAudit $a $b -OutFile (Join-Path $script:Env 'cmp.html')
        $r.NuevosHallazgos | Should -Be 1
        $r.HallazgosResueltos | Should -Be 1
        $sys = $r.Modulos | Where-Object Id -eq 'system'
        $t = $sys.Tablas | Where-Object Tabla -eq 'Procesos'
        @($t.Nuevas).Nombre | Should -Be 'z.exe'
        @($t.Desaparecidas).Nombre | Should -Be 'y.exe'
        ($sys.Cambios | Where-Object Campo -eq 'SO').Despues | Should -Be 'Win11'
        $sys.Cambios | Where-Object Campo -eq 'Uptime' | Should -BeNullOrEmpty
        # El módulo health solo está en la segunda: no cuenta como hallazgo nuevo
        ($r.Modulos | Where-Object Id -eq 'health').SoloEnUno | Should -BeTrue
        Test-Path (Join-Path $script:Env 'cmp.html') | Should -BeTrue
    }
    It 'falla con un mensaje claro si falta audit.json' {
        { Compare-FerAudit $script:Env $script:Env } | Should -Throw '*audit.json*'
    }
}

Describe 'Lotes' -Tag Unit {
    It 'el índice del lote escapa nombres y enlaza a cada informe con ruta relativa' {
        InModuleScope FerToolkit -Parameters @{ Root = $script:Env } {
            param($Root)
            $rr = Join-Path $Root 'lote'
            $res = @(
                [pscustomobject]@{ Target = 'pc1'; Equipo = '<b>PC1</b>'; Estado = 'OK'; Hallazgos = 2; Nuevos = 1; Carpeta = (Join-Path $rr 'PC1\20260101-000000_auditoria'); Limpieza = 'ok'; Error = $null },
                [pscustomobject]@{ Target = 'PC2'; Equipo = $null; Estado = 'ERROR'; Hallazgos = 0; Nuevos = $null; Carpeta = $null; Error = 'sin conexión' }
            )
            $html = ConvertTo-FerBatchHtml -Results $res -ReportsRoot $rr -Started (Get-Date)
            $html | Should -Not -Match '<b>PC1</b>'
            $html | Should -Match '<td>PC2</td>'
            $html | Should -Match '\.\./\.\./PC1/20260101-000000_auditoria/informe\.html'
            $html | Should -Match 'sin conexi(ó|&#243;)n'
        }
    }
}

Describe 'Herramientas descargadas' -Tag Unit {
    It 'Assert-FerToolFile rechaza un archivo modificado después de descargarlo' {
        InModuleScope FerToolkit {
            $d = Get-FerToolsDir; New-Item -ItemType Directory $d -Force | Out-Null
            $f = Join-Path $d 'falsa.exe'; Set-Content $f 'original'
            Save-FerToolHash -Name 'falsa.exe' -Hash (Get-FileHash $f).Hash
            { Assert-FerToolFile -Name 'falsa.exe' } | Should -Not -Throw
            Set-Content $f 'manipulado'
            { Assert-FerToolFile -Name 'falsa.exe' } | Should -Throw
        }
    }
    It 'ConvertFrom-FerHayabusaCsv traduce columnas y marca crítico/alto' {
        InModuleScope FerToolkit {
            $rows = @(
                [pscustomobject]@{ Timestamp = '2026-01-01 10:00:00'; Level = 'crit'; RuleTitle = 'Mimikatz'; Computer = 'PC1'; Channel = 'Sec'; EventID = '4688'; Details = 'd' },
                [pscustomobject]@{ Timestamp = '2026-01-01 11:00:00'; Level = 'med'; RuleTitle = 'Algo'; Computer = 'PC1'; Channel = 'Sys'; EventID = '7045'; Details = 'd' }
            )
            $r = ConvertFrom-FerHayabusaCsv -Rows $rows -Days 14
            @($r.Data.Detecciones).Count | Should -Be 2
            @($r.Flags | Where-Object { $_ -match 'Mimikatz' }).Count | Should -BeGreaterThan 0
            @($r.Flags | Where-Object { $_ -match 'Algo' }).Count | Should -Be 0
        }
    }
}
