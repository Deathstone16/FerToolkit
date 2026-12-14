# Pruebas de las novedades de la 1.2: inventario y ciclo de vida, línea base CIS, comprobación rápida, MITRE,
# KEV/EPSS, SIEM (jsonl), marca, Active Directory a fondo, Microsoft 365 (Graph simulado), modo RMM y servidor MCP.
# Todo con datos simulados salvo las de integración (este equipo) y la del MCP (arranca el servidor de verdad).
BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    Import-Module $script:ModulePsd1 -Force
    $script:Env = New-FerTestEnv 'fer-v12'
    # Carga solo las funciones (no el cuerpo) de un recolector, para probar su lógica sin tocar el sistema.
    function Import-CollectorFunctions([string]$Name) {
        $path = Join-Path $script:RepoRoot "collectors\$Name.ps1"
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$null)
        $defs = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)
        $vars = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Parent -eq $ast.EndBlock -and $n.Left.Extent.Text -match '^\$AdLowPriv' }, $false)
        (@($vars) + @($defs) | ForEach-Object { $_.Extent.Text }) -join "`n"
    }
    $script:GraphDir = Join-Path $PSScriptRoot 'fixtures\graph'
}
AfterAll { Remove-FerTestEnv $script:Env }

Describe 'Catálogos 1.2' -Tag Unit {
    It 'lifecycle y baseline son válidos' {
        InModuleScope FerToolkit {
            (Get-FerCatalog lifecycle -NoCache).windows.Count | Should -BeGreaterThan 5
            @((Get-FerCatalog baseline -NoCache).controls).Count | Should -BeGreaterThan 50
        }
    }
    It 'todas las reglas tienen Id único y patrón válido, y las nuevas llevan MITRE' {
        $r = Get-Content (Join-Path $script:RepoRoot 'catalog\rules.json') -Raw | ConvertFrom-Json
        $ids = @($r.rules.Id); ($ids | Select-Object -Unique).Count | Should -Be $ids.Count
        foreach ($x in $r.rules) { { [regex]::new($x.Pattern) } | Should -Not -Throw }
        foreach ($id in 'AD-DCSYNC', 'AD-ESC', 'VULN-KEV', 'M365-SIN-MFA') { ($r.rules | Where-Object Id -eq $id).Mitre | Should -Match '^T\d{4}' }
    }
}

Describe 'Ciclo de vida e inventario' -Tag Unit {
    BeforeAll { . ([scriptblock]::Create((Import-CollectorFunctions 'inventory'))); $script:Lc = InModuleScope FerToolkit { Get-FerCatalog lifecycle } }
    It 'Windows 10 22H2 Pro está sin soporte en 2026' {
        $r = Get-InvLifecycle -Build 19045 -ProductType 1 -EditionId 'Professional' -Catalog $script:Lc -Today ([datetime]'2026-06-01')
        $r.Estado | Should -Be 'Sin soporte'
    }
    It 'Windows 11 24H2 Pro tiene soporte en 2026' {
        (Get-InvLifecycle -Build 26100 -ProductType 1 -EditionId 'Professional' -Catalog $script:Lc -Today ([datetime]'2026-06-01')).Estado | Should -Be 'Con soporte'
    }
    It 'una compilación desconocida no falla' {
        (Get-InvLifecycle -Build 99999 -ProductType 1 -EditionId 'Core' -Catalog $script:Lc -Today (Get-Date)).Estado | Should -Be 'Desconocido'
    }
    It 'Office 2016 está sin soporte y Microsoft 365 no caduca' {
        (Get-InvOfficeLifecycle -Text 'Microsoft Office Professional Plus 2016' -Catalog $script:Lc -Today ([datetime]'2026-06-01')).Estado | Should -Be 'Sin soporte'
        (Get-InvOfficeLifecycle -Text 'O365ProPlusRetail' -Catalog $script:Lc -Today ([datetime]'2026-06-01')).Estado | Should -Be 'Con soporte'
    }
}

Describe 'Línea base CIS' -Tag Unit {
    BeforeAll { . ([scriptblock]::Create((Import-CollectorFunctions 'compliance'))) }
    It 'evalúa los operadores' -ForEach @(
        @{ Op = 'eq'; E = 1; A = 1; R = $true }, @{ Op = 'eq'; E = 1; A = 0; R = $false }, @{ Op = 'ge'; E = 14; A = 24; R = $true }
        @{ Op = 'le'; E = 900; A = 0; R = $true }, @{ Op = 'range'; E = @(1, 365); A = 0; R = $false }, @{ Op = 'ne'; E = 0; A = 5; R = $true }
        @{ Op = 'bits'; E = 3; A = 7; R = $true }, @{ Op = 'bits'; E = 3; A = 1; R = $false }
    ) { Test-CisValue -Op $Op -Expected $E -Actual $A | Should -Be $R }
    It 'un valor no leído no pasa' { Test-CisValue -Op 'eq' -Expected 1 -Actual $null | Should -BeFalse }
    It 'el hallazgo CIS se clasifica en Cumplimiento y no sube el riesgo global' {
        InModuleScope FerToolkit {
            $c = [pscustomobject]@{ Id = 'compliance'; Ok = $true; Flags = @('CIS-1.1.1 Historial de contraseñas: actual 0, recomendado >= 24 (prioridad alta) [T1110].'); Data = $null }
            $f = @(Get-FerFindings -Collectors @($c))
            $f[0].Categoria | Should -Be 'Cumplimiento'
            $f[0].Mitre | Should -Be 'T1110'
            (Get-FerRiskScore -Findings $f).Global | Should -Be 0
        }
    }
}

Describe 'Active Directory a fondo (lógica)' -Tag Unit {
    BeforeAll { . ([scriptblock]::Create((Import-CollectorFunctions 'ad'))); $script:Dom = 'S-1-5-21-1-2-3' }
    It 'detecta DCSync de una cuenta no prevista y no de los admins del dominio' {
        $aces = @(
            [pscustomobject]@{ Sid = "$script:Dom-512"; Rights = 'ExtendedRight'; ObjectType = '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'; Allow = $true }
            [pscustomobject]@{ Sid = "$script:Dom-1105"; Rights = 'ExtendedRight'; ObjectType = '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'; Allow = $true }
            [pscustomobject]@{ Sid = "$script:Dom-1105"; Rights = 'ExtendedRight'; ObjectType = '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'; Allow = $true }
            [pscustomobject]@{ Sid = "$script:Dom-1106"; Rights = 'ExtendedRight'; ObjectType = '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'; Allow = $true }
        )
        Find-AdDcSyncPrincipal -Aces $aces -DomainSid $script:Dom | Should -Be @("$script:Dom-1105")
    }
    It 'ESC1: sujeto libre + autenticación + usuarios del dominio' {
        $risk = Find-AdTemplateRisk -Aces @([pscustomobject]@{ Sid = "$script:Dom-513"; Rights = 'ExtendedRight'; ObjectType = '0e10c968-78fb-11d2-90d4-00c04f79dc55'; Allow = $true }) -DomainSid $script:Dom
        $risk.Enroll | Should -BeTrue
        Test-AdEsc1 -NameFlag 1 -EnrollFlag 0 -RaSignatures 0 -Eku @('1.3.6.1.5.5.7.3.2') -LowPrivEnroll $risk.Enroll | Should -BeTrue
        Test-AdEsc1 -NameFlag 1 -EnrollFlag 2 -RaSignatures 0 -Eku @('1.3.6.1.5.5.7.3.2') -LowPrivEnroll $true | Should -BeFalse   # requiere aprobación
        Test-AdEsc1 -NameFlag 0 -EnrollFlag 0 -RaSignatures 0 -Eku @('1.3.6.1.5.5.7.3.2') -LowPrivEnroll $true | Should -BeFalse   # sujeto del AD
        Test-AdEsc1 -NameFlag 1 -EnrollFlag 0 -RaSignatures 0 -Eku @('1.3.6.1.5.5.7.3.3') -LowPrivEnroll $true | Should -BeFalse   # solo firma de código
    }
    It 'ESC4: usuarios autenticados pueden modificar la plantilla' {
        (Find-AdTemplateRisk -Aces @([pscustomobject]@{ Sid = 'S-1-5-11'; Rights = 'WriteDacl'; ObjectType = ''; Allow = $true }) -DomainSid $script:Dom).Modify | Should -BeTrue
        (Find-AdTemplateRisk -Aces @([pscustomobject]@{ Sid = "$script:Dom-512"; Rights = 'GenericAll'; ObjectType = ''; Allow = $true }) -DomainSid $script:Dom).Modify | Should -BeFalse
    }
    It 'confianza externa saliente sin filtrado de SID' {
        Test-AdTrustRisk -Direction 3 -Attributes 0 | Should -BeTrue
        Test-AdTrustRisk -Direction 3 -Attributes 4 | Should -BeFalse
        Test-AdTrustRisk -Direction 3 -Attributes 8 | Should -BeFalse
        Test-AdTrustRisk -Direction 1 -Attributes 0 | Should -BeFalse
    }
    It 'los hallazgos nuevos de AD se clasifican' -ForEach @(
        @{ T = 'AD: 1 cuentas no previstas pueden hacer DCSync (copiar todas las contraseñas): X.'; S = 'Crítica' }
        @{ T = 'AD: plantilla de certificado vulnerable (ESC1 Web): permite hacerse pasar por un administrador.'; S = 'Crítica' }
        @{ T = 'AD: el grupo Account Operators tiene 2 miembros (debería estar vacío): a, b.'; S = 'Alta' }
        @{ T = 'AD: el controlador no exige firma LDAP (LDAPServerIntegrity = 1): permite ataques de retransmisión NTLM.'; S = 'Alta' }
    ) {
        InModuleScope FerToolkit -Parameters @{ T = $T; S = $S } {
            param($T, $S)
            (Get-FerFindings -Collectors @([pscustomobject]@{ Id = 'ad'; Ok = $true; Flags = @($T); Data = $null }))[0].Gravedad | Should -Be $S
        }
    }
}

Describe 'KEV y EPSS (sin internet)' -Tag Unit {
    BeforeAll {
        & (Get-Module FerToolkit) {
            $script:OldFetcher = $script:VulnIntelFetcher
            $script:VulnIntelFetcher = { param($Url)
                if ($Url -match 'cisa') { [pscustomobject]@{ vulnerabilities = @([pscustomobject]@{ cveID = 'CVE-2017-7921'; vendorProject = 'Hikvision'; product = 'Cámaras'; dateAdded = '2021-11-03'; knownRansomwareCampaignUse = 'Unknown'; requiredAction = 'Actualizar' }) } }
                else { [pscustomobject]@{ data = @([pscustomobject]@{ cve = 'CVE-2017-7921'; epss = '0.94'; percentile = '0.99' }, [pscustomobject]@{ cve = 'CVE-2020-0001'; epss = '0.20'; percentile = '0.95' }) } }
            }
        }
    }
    AfterAll { & (Get-Module FerToolkit) { $script:VulnIntelFetcher = $script:OldFetcher } }
    It 'prioriza: KEV = Inmediata, EPSS alto = Alta, resto = Normal' {
        $r = Get-FerVulnIntel -Cve 'CVE-2017-7921', 'CVE-2020-0001', 'CVE-2019-9999'
        ($r | Where-Object CVE -eq 'CVE-2017-7921').Prioridad | Should -Be 'Inmediata'
        ($r | Where-Object CVE -eq 'CVE-2020-0001').Prioridad | Should -Be 'Alta'
        ($r | Where-Object CVE -eq 'CVE-2019-9999').Prioridad | Should -Be 'Normal'
    }
    It 'con -Offline usa la copia guardada' { (Get-FerVulnIntel -Cve 'CVE-2017-7921' -Offline).EnKEV | Should -BeTrue }
    It 'el recolector genera hallazgos críticos para CVE en KEV' {
        InModuleScope FerToolkit {
            $col = [pscustomobject]@{ Id = 'nmap'; Ok = $true; Flags = @('Vulnerabilidad: 192.0.2.5:80 CVE-2017-7921'); Data = $null }
            $v = New-FerVulnIntelCollector -Collectors @($col)
            @($v.Flags) -match 'KEV' | Should -Not -BeNullOrEmpty
            (Get-FerFindings -Collectors @($v) | Where-Object { $_.Hallazgo -match 'KEV' }).Gravedad | Should -Be 'Crítica'
        }
    }
}

Describe 'Comprobación rápida, marca, resumen ejecutivo y SIEM' -Tag Unit {
    It 'el semáforo marca FALLA con antivirus apagado y PASA con firewall activo' {
        InModuleScope FerToolkit {
            $sys = [pscustomobject]@{ Id = 'system'; Ok = $true; Data = [pscustomobject]@{
                    Defender = [pscustomobject]@{ TiempoReal = $false; EdadFirmasDias = 1 }
                    Firewall = @([pscustomobject]@{ Name = 'Domain'; Enabled = $true }, [pscustomobject]@{ Name = 'Private'; Enabled = $true }, [pscustomobject]@{ Name = 'Public'; Enabled = $true })
                } }
            $q = @(Get-FerQuickCheck -Collectors @($sys))
            ($q | Where-Object Control -match 'Antivirus en tiempo').Estado | Should -Be 'FALLA'
            ($q | Where-Object Control -match 'Firewall').Estado | Should -Be 'PASA'
        }
    }
    It 'Set-FerBrand guarda la marca sin tocar otros ajustes y rechaza colores no válidos' {
        InModuleScope FerToolkit { Save-FerSettings -Values @{ Days = 21 } }
        $logo = Join-Path $script:Env 'logo.svg'
        '<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"/>' | Set-Content -LiteralPath $logo
        Set-FerBrand -Company 'Soporte Ejemplo' -Logo $logo -Color '#123456' -Confirm:$false | Out-Null
        (Get-FerBrand).Empresa | Should -Be 'Soporte Ejemplo'
        (Get-Content $env:FER_CONFIG -Raw | ConvertFrom-Json).Days | Should -Be 21
        { Set-FerBrand -Color 'rojo' -Confirm:$false } | Should -Throw
        InModuleScope FerToolkit { Get-FerBrandLogoUri (Get-FerBrand) | Should -Match '^data:image/svg\+xml;base64,' }
    }
    It 'el informe HTML lleva marca, resumen ejecutivo y semáforo; hallazgos.jsonl es JSON por línea' {
        InModuleScope FerToolkit {
            $out = Join-Path $env:FER_REPORTS 'prueba-informe'; New-Item -ItemType Directory -Path $out -Force | Out-Null
            $cols = @([pscustomobject]@{ Id = 'hardening'; Title = 'Configuraciones'; Ok = $true; Seconds = 1; Error = $null; Flags = @('SMBv1 habilitado en el servidor.'); Data = $null })
            $f = @(Get-FerFindings -Collectors $cols)
            $R = [pscustomobject]@{ Riesgo = (Get-FerRiskScore -Findings $f); Hallazgos = $f; Target = 'PC-01'; HostName = 'PC-01'; Domain = ''; Client = 'Cliente'; Mode = 'Prueba'
                Started = (Get-Date).ToString('s'); Finished = (Get-Date).ToString('s'); Modules = @('hardening'); Operator = 'x'; Cleanup = ''; Collectors = $cols; Vt = @()
                QuickCheck = @([pscustomobject]@{ Control = 'Firewall activo'; Estado = 'PASA'; Detalle = 'ok'; QueHacer = '' }) }
            Write-FerReports -R $R -OutDir $out
            $h = Get-Content (Join-Path $out 'informe.html') -Raw
            $h | Should -Match 'Soporte Ejemplo'
            $h | Should -Match 'Resumen ejecutivo'
            $h | Should -Match 'attack\.mitre\.org'
            $lines = @(Get-Content (Join-Path $out 'hallazgos.jsonl'))
            $lines.Count | Should -Be $f.Count
            ($lines[0] | ConvertFrom-Json).herramienta | Should -Be 'FerToolkit'
        }
    }
}

Describe 'Microsoft 365 (Graph simulado)' -Tag Unit {
    BeforeAll {
        & (Get-Module FerToolkit) {
            param($dir)
            $script:OldGraph = $script:GraphRunner
            $script:GraphFixtures = $dir
            $script:GraphRunner = { param([string]$Uri)
                $map = [ordered]@{ 'users\?page=2' = 'users2'; '/organization' = 'organization'; 'identitySecurityDefaults' = 'securitydefaults'; 'conditionalAccess' = 'conditionalaccess'
                    'directoryRoles' = 'directoryroles'; 'userRegistrationDetails' = 'registration'; '/users' = 'users'; 'authorizationPolicy' = 'authorization'
                    '/applications' = 'applications'; 'subscribedSkus' = 'skus'; 'secureScores' = 'securescore'; 'riskyUsers' = '403' }
                foreach ($k in $map.Keys) {
                    if ($Uri -match $k) {
                        if ($map[$k] -eq '403') { throw 'Response status code does not indicate success: 403 (Forbidden). RequestFromNonPremiumTenant' }
                        return (Get-Content (Join-Path $script:GraphFixtures "$($map[$k]).json") -Raw -Encoding UTF8 | ConvertFrom-Json)
                    }
                }
                throw "404 NotFound $Uri"
            }
        } $script:GraphDir
    }
    AfterAll { & (Get-Module FerToolkit) { $script:GraphRunner = $script:OldGraph } }
    It 'detecta MFA no obligatorio, admins sin MFA, demasiados admins, consentimiento, licencias y limita P2 sin fallar' {
        $r = Invoke-FerM365Audit -NoConnect -Client 'Ejemplo' -NoCompare
        $r.Estado | Should -Be 'OK'
        $r.NivelRiesgo | Should -Be 'Alto'
        $j = Get-Content (Join-Path $r.Carpeta 'audit.json') -Raw | ConvertFrom-Json
        $txt = @($j.Hallazgos.Hallazgo) -join "`n"
        $txt | Should -Match 'ni Security Defaults ni'
        $txt | Should -Match '1 administradores sin MFA'
        $txt | Should -Match '6 administradores globales'
        $txt | Should -Match 'consentir permisos'
        $txt | Should -Match 'O365_BUSINESS_PREMIUM x2'
        $txt | Should -Match 'Secure Score de Microsoft bajo \(25 %\)'
        $txt | Should -Match 'vigencia de más de 2 años'
        $txt | Should -Match '1 usuarios habilitados sin iniciar sesión'
        $r.Carpeta | Should -Match 'M365_ejemplo\.onmicrosoft\.com'
        @($j.Collectors[0].Data.Limitaciones).Count | Should -Be 1
    }
    It 'la paginación de Graph une las páginas' {
        InModuleScope FerToolkit { @((Invoke-FerGraphGet '/users?$top=999').Items).Count | Should -Be 3 }
    }
}

Describe 'Modo desatendido (RMM)' -Tag Unit {
    It 'códigos de salida' {
        InModuleScope FerToolkit {
            $hi = @([pscustomobject]@{ Gravedad = 'Alta' }); $lo = @([pscustomobject]@{ Gravedad = 'Baja' })
            Get-FerRmmExitCode -Findings $hi -Status 'OK' -FailOn 'Alta' | Should -Be 1
            Get-FerRmmExitCode -Findings $lo -Status 'OK' -FailOn 'Alta' | Should -Be 0
            Get-FerRmmExitCode -Findings $lo -Status 'OK' -FailOn 'Baja' | Should -Be 1
            Get-FerRmmExitCode -Findings $hi -Status 'OK' -FailOn 'Nunca' | Should -Be 0
            Get-FerRmmExitCode -Findings $lo -Status 'Con errores' -FailOn 'Alta' | Should -Be 2
            Get-FerRmmExitCode -Findings @() -Status 'Fallo' -FailOn 'Alta' | Should -Be 3
        }
    }
    It 'el script de arranque es ASCII y se niega a ejecutar sin hash' {
        $f = Join-Path $script:RepoRoot 'rmm\FerToolkit-RMM.ps1'
        [IO.File]::ReadAllBytes($f) | Where-Object { $_ -gt 127 } | Should -BeNullOrEmpty
        $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $f -Version 1.2.0
        $LASTEXITCODE | Should -Be 3
        ($out -join '' | ConvertFrom-Json).error | Should -Match 'Sha256'
    }
}

Describe 'Modo desatendido en este equipo' -Tag Integration {
    It 'devuelve el resumen y copia el informe' {
        $copy = Join-Path $script:Env 'nas'
        $r = Invoke-FerRmmAudit -Preset rapida -FailOn Nunca -CopyTo $copy -NoExit
        $r.codigoSalida | Should -BeIn 0, 2
        $r.semaforo.pasa + $r.semaforo.aviso + $r.semaforo.falla | Should -BeGreaterThan 5
        Test-Path -LiteralPath (Join-Path $r.copiadoA 'informe.html') | Should -BeTrue
    }
}

Describe 'Servidor MCP' -Tag Unit, MCP {
    BeforeAll {
        $script:Server = Join-Path $script:RepoRoot 'mcp\FerToolkit.Mcp.ps1'
        $script:Shell = if (Get-Command pwsh -ErrorAction SilentlyContinue) { 'pwsh' } else { 'powershell' }
        function Invoke-Mcp([string[]]$Lines, [hashtable]$Env = @{}) {
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = (Get-Command $script:Shell).Source
            $psi.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$script:Server`""
            $psi.UseShellExecute = $false; $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
            $psi.StandardOutputEncoding = [Text.Encoding]::UTF8
            foreach ($k in 'FER_REPORTS', 'FER_CONFIG', 'FER_TOOLS', 'FER_SCRIPTS') { $psi.EnvironmentVariables[$k] = [Environment]::GetEnvironmentVariable($k) }
            foreach ($k in $Env.Keys) { $psi.EnvironmentVariables[$k] = $Env[$k] }
            $p = [Diagnostics.Process]::Start($psi)
            $err = $p.StandardError.ReadToEndAsync()
            $w = New-Object IO.StreamWriter($p.StandardInput.BaseStream, (New-Object Text.UTF8Encoding($false)))
            foreach ($l in $Lines) { $w.WriteLine($l) }
            $w.Close()
            $out = $p.StandardOutput.ReadToEnd()
            if (-not $p.WaitForExit(120000)) { $p.Kill(); throw 'El servidor MCP no terminó.' }
            [void]$err.Result
            @($out -split "`r?`n" | Where-Object { $_ } | ForEach-Object { $_ | ConvertFrom-Json })
        }
        $script:Init = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"pester","version":"1"}}}'
    }
    It 'responde a initialize, tools/list y ping, y solo escribe JSON en stdout' {
        $r = Invoke-Mcp @($script:Init, '{"jsonrpc":"2.0","method":"notifications/initialized"}', '{"jsonrpc":"2.0","id":2,"method":"tools/list"}', '{"jsonrpc":"2.0","id":3,"method":"ping"}')
        $r.Count | Should -Be 3
        $r[0].result.serverInfo.name | Should -Be 'fer-toolkit'
        $r[0].result.protocolVersion | Should -Be '2025-06-18'
        $names = @($r[1].result.tools.name)
        foreach ($n in 'fer_mapa_red', 'fer_diagnostico_red', 'fer_red_configuracion') { ($r[1].result.tools | Where-Object name -eq $n).annotations.readOnlyHint | Should -BeTrue }
        foreach ($n in 'fer_auditar', 'fer_auditar_lote', 'fer_analizar_red', 'fer_m365_auditar', 'fer_ejecutar_receta', 'fer_programas_instalar', 'fer_windows_update_instalar', 'fer_ejecutar_script', 'fer_restaurar', 'fer_marca_configurar') { $names | Should -Contain $n }
        # Cada función pública de Fer Toolkit (salvo el menú y la propia configuración del MCP) tiene su herramienta.
        $names.Count | Should -BeGreaterOrEqual 40
        # Las que cambian algo van marcadas como destructivas y avisan en la descripción.
        foreach ($t in $r[1].result.tools | Where-Object { -not $_.annotations.readOnlyHint }) { $t.annotations.destructiveHint | Should -BeTrue; $t.description | Should -Match '^CAMBIA EL EQUIPO' }
        ($r[1].result.tools | Where-Object name -eq 'fer_auditar').annotations.readOnlyHint | Should -BeTrue
    }
    It 'con FER_MCP_SOLO_LECTURA=1 no ofrece nada que cambie el equipo' {
        $r = Invoke-Mcp @($script:Init, '{"jsonrpc":"2.0","id":2,"method":"tools/list"}') @{ FER_MCP_SOLO_LECTURA = '1' }
        @($r[1].result.tools | Where-Object { -not $_.annotations.readOnlyHint }).Count | Should -Be 0
        @($r[1].result.tools.name) | Should -Not -Contain 'fer_ejecutar_comando'
        @($r[1].result.tools.name) | Should -Contain 'fer_auditar'
    }
    It 'ejecuta un comando en este equipo y lo deja en el historial con identificador opaco' {
        $r = Invoke-Mcp @($script:Init,
            '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fer_ejecutar_comando","arguments":{"equipo":"localhost","comando":"echo prueba-mcp","sinPuntoRestauracion":true}}}',
            '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fer_catalogo","arguments":{"tipo":"recetas"}}}')
        $o = $r[1].result.content[0].text | ConvertFrom-Json
        $o.estado | Should -Be 'OK'
        $o.salida | Should -Match 'prueba-mcp'
        $o.informe | Should -Match '^R-[0-9a-f]{12}$'
        @($r[2].result.content[0].text | ConvertFrom-Json).Nombre | Should -Contain 'FlushDns'
        $r2 = Invoke-Mcp @($script:Init, ('{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fer_leer_informe","arguments":{"informe":"' + $o.informe + '"}}}'))
        $r2[1].result.isError | Should -BeFalse
        ($r2[1].result.content[0].text | ConvertFrom-Json).resumen | Should -Match 'prueba-mcp'
    }
    It 'no lee fuera de la carpeta de informes y devuelve errores JSON-RPC' {
        $r = Invoke-Mcp @($script:Init,
            '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fer_leer_informe","arguments":{"informe":"..\\..\\..\\Windows\\System32"}}}',
            '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fer_inventada","arguments":{}}}',
            '{"jsonrpc":"2.0","id":4,"method":"inventado"}', 'esto no es json')
        $r[1].result.isError | Should -BeTrue
        $r[1].result.content[0].text | Should -Match 'carpeta de informes'
        $r[2].error.code | Should -Be -32602
        $r[3].error.code | Should -Be -32601
        $r[4].error.code | Should -Be -32700
    }
    It 'Get-FerMcpConfig genera la configuración de cada cliente' {
        (Get-FerMcpConfig -Client ClaudeDesktop | ConvertFrom-Json).mcpServers.'fer-toolkit'.args | Should -Contain '-File'
        Get-FerMcpConfig -Client ClaudeCode -ReadOnly | Should -Match '^claude mcp add fer-toolkit -e FER_MCP_SOLO_LECTURA=1 -- '
        Get-FerMcpConfig -Client ClaudeCode | Should -Not -Match 'FER_MCP_SOLO_LECTURA'
        (Get-FerMcpConfig -Client VSCode | ConvertFrom-Json).servers.'fer-toolkit'.type | Should -Be 'stdio'
    }
}

Describe 'Servidor MCP con una auditoría real' -Tag Integration, MCP {
    It 'fer_comprobacion_rapida devuelve un resumen anonimizado' {
        $script:Server = Join-Path $script:RepoRoot 'mcp\FerToolkit.Mcp.ps1'
        $in = @('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"pester","version":"1"}}}',
            '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fer_comprobacion_rapida","arguments":{"equipo":"localhost"}}}') -join "`n"
        $shell = if (Get-Command pwsh -ErrorAction SilentlyContinue) { 'pwsh' } else { 'powershell' }
        # En Windows PowerShell 5.1, el registro del servidor por stderr se convertiría en error con 'Stop'.
        $ErrorActionPreference = 'Continue'
        $out = $in | & $shell -NoProfile -ExecutionPolicy Bypass -File $script:Server 2>$null
        $r = @($out | Where-Object { $_ } | ForEach-Object { $_ | ConvertFrom-Json })
        $r[1].result.isError | Should -BeFalse
        $o = $r[1].result.content[0].text | ConvertFrom-Json
        @($o.semaforo).Count | Should -BeGreaterThan 5
        $o.resumen | Should -Not -Match ([regex]::Escape($env:COMPUTERNAME))
        $o.informe | Should -Match '^R-[0-9a-f]{12}$'
    }
}

Describe 'Menos falsos positivos' -Tag Unit {
    It 'VirusTotal: 1-3 detecciones no son críticas y el veredicto depende de la firma' {
        InModuleScope FerToolkit {
            Get-FerVtVerdict -Malicious 1 -Suspicious 0 -Signed $true | Should -Be 'Falso positivo probable'
            Get-FerVtVerdict -Malicious 2 -Suspicious 0 -Signed $false | Should -Be 'Dudoso'
            Get-FerVtVerdict -Malicious 6 -Suspicious 0 -Signed $false | Should -Be 'Probable amenaza'
            Get-FerVtVerdict -Malicious 6 -Suspicious 0 -Signed $true | Should -Be 'Dudoso'
            Get-FerVtVerdict -Malicious 25 -Suspicious 0 -Signed $true | Should -Be 'Malicioso'
            Get-FerVtVerdict -Malicious 0 -Suspicious 0 -Signed $false | Should -Be 'Sin detecciones'
        }
    }
    It 'VirusTotal: gravedad según el veredicto' {
        InModuleScope FerToolkit {
            $rows = @(
                [pscustomobject]@{ Hash = 'A'; Origen = 'Descargas'; Ruta = 'cloudflared.msi'; Maliciosos = 1; Sospechosos = 0; Total = 61; Etiqueta = ''; FirmaLocal = 'Valid'; Firmante = 'Cloudflare, Inc.' }
                [pscustomobject]@{ Hash = 'B'; Origen = 'Descargas'; Ruta = 'nmap.exe'; Maliciosos = 2; Sospechosos = 0; Total = 58; Etiqueta = ''; FirmaLocal = 'NotSigned'; Firmante = '' }
                [pscustomobject]@{ Hash = 'C'; Origen = 'Proceso'; Ruta = 'x.exe'; Maliciosos = 6; Sospechosos = 0; Total = 70; Etiqueta = 'trojan.agent'; FirmaLocal = 'NotSigned'; Firmante = '' }
                [pscustomobject]@{ Hash = 'D'; Origen = 'Proceso'; Ruta = 'y.exe'; Maliciosos = 30; Sospechosos = 0; Total = 70; Etiqueta = 'ransom'; FirmaLocal = 'Valid'; Firmante = 'X' }
            )
            $g = @((New-FerVtCollector $rows).Flags | ForEach-Object { (Get-FerFinding $_ 'virustotal').Gravedad })
            $g | Should -Be @('Info', 'Baja', 'Alta', 'Crítica')
        }
    }
    It 'Firmas, tareas y cuentas: gravedad proporcionada' {
        InModuleScope FerToolkit {
            (Get-FerFinding 'Proceso sin firma válida (NotSigned): postgres.exe x7 en C:\dev\bin\postgres.exe' 'processes').Gravedad | Should -Be 'Baja'
            (Get-FerFinding 'Descarga ejecutable sin firma válida (UnknownError): C:\Users\u\Downloads\a.exe origen=' 'downloads').Gravedad | Should -Be 'Baja'
            (Get-FerFinding 'Descarga ejecutable sin firma válida (NotSigned): C:\Users\u\Downloads\a.exe origen=' 'downloads').Gravedad | Should -Be 'Media'
            (Get-FerFinding 'Tarea programada a revisar: \X -> C:\app\a.cmd run' 'persistence').Gravedad | Should -Be 'Baja'
            (Get-FerFinding 'Tarea programada a revisar: \X -> powershell -enc AAAA' 'persistence').Gravedad | Should -Be 'Media'
            (Get-FerFinding "La cuenta local 'u' tiene contraseña (cambiada el 2026-01-01) pero Windows le permitiría quedarse sin ella (indicador PASSWD_NOTREQD, habitual en la cuenta creada al instalar)." 'system').Gravedad | Should -Be 'Baja'
            (Get-FerFinding "La cuenta local 'u' está habilitada y no exige contraseña." 'system').Gravedad | Should -Be 'Alta'
        }
    }
}
