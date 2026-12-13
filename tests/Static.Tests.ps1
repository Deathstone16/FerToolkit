# Pruebas estáticas: no ejecutan nada contra ningún equipo. Detectan errores de sintaxis, codificación, incoherencias
# entre registros y reglas de seguridad (p. ej. que la auditoría no contenga comandos que modifiquen el equipo).
BeforeDiscovery {
    $repo = Split-Path -Parent $PSScriptRoot
    $script:SourceFiles = @(Get-ChildItem $repo -Recurse -File -Include *.ps1, *.psm1, *.psd1 | Where-Object { $_.FullName -notmatch '\\tests\\(\.deps|results)\\' } |
            ForEach-Object { @{ Name = $_.FullName.Substring($repo.Length + 1); Path = $_.FullName } })
    $script:CollectorFiles = @(Get-ChildItem (Join-Path $repo 'collectors') -Filter *.ps1 | Where-Object Name -ne 'common.ps1' | ForEach-Object { @{ Name = $_.Name; Path = $_.FullName } })
}

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    Import-Module $script:ModulePsd1 -Force
}

Describe 'Archivos fuente' -Tag Static {
    It '<Name> no tiene errores de sintaxis' -ForEach $script:SourceFiles {
        $err = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$err)
        @($err | ForEach-Object { "línea $($_.Extent.StartLineNumber): $($_.Message)" }) | Should -BeNullOrEmpty
    }
    It '<Name> está en UTF-8 con BOM (Windows PowerShell 5.1 leería mal los acentos)' -ForEach ($script:SourceFiles | Where-Object Name -notin 'install.ps1', 'rmm\FerToolkit-RMM.ps1') {
        $b = [IO.File]::ReadAllBytes($Path)
        ($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF) | Should -BeTrue
    }
    It 'install.ps1 es solo ASCII y sin BOM (irm | iex en Windows PowerShell 5.1 falla con la marca BOM)' {
        $b = [IO.File]::ReadAllBytes((Join-Path $script:RepoRoot 'install.ps1'))
        @($b | Where-Object { $_ -gt 127 }).Count | Should -Be 0
    }
    It 'install.ps1 se analiza sin errores tal como lo recibe irm (texto descargado, no archivo)' {
        # Reproduce el fallo real: el texto se pasa a iex con el primer carácter que llegue (antes, U+FEFF).
        $text = [Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes((Join-Path $script:RepoRoot 'install.ps1')))
        $err = $null
        [void][System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$err)
        @($err) | Should -BeNullOrEmpty
        $err = $null
        [void][System.Management.Automation.Language.Parser]::ParseInput(([char]0xFEFF + $text), [ref]$null, [ref]$err)
        # Documenta por qué: con la marca BOM delante, el mismo texto no se puede analizar.
        @($err).Count | Should -BeGreaterThan 0
    }
    It '<Name> no usa Invoke-Expression' -ForEach $script:SourceFiles {
        # Se analiza el árbol de sintaxis (no el texto) para que un ejemplo en un comentario no cuente.
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$null)
        $calls = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -in 'Invoke-Expression', 'iex' }, $true)
        @($calls | ForEach-Object { "línea $($_.Extent.StartLineNumber)" }) | Should -BeNullOrEmpty
    }
    It '<Name> no contiene claves ni contraseñas escritas en el código' -ForEach $script:SourceFiles {
        $t = Get-Content -LiteralPath $Path -Raw
        $t | Should -Not -Match '(?i)(api[_-]?key|x-apikey|password|contrase\S*)\s*[=:]\s*[''"][^''"$\s]{8,}[''"]'
        $t | Should -Not -Match '[''"][0-9a-f]{64}[''"]'
    }
}

Describe 'Manifiesto y comandos públicos' -Tag Static {
    It 'el manifiesto es válido' {
        { Test-ModuleManifest -Path $script:ModulePsd1 -ErrorAction Stop } | Should -Not -Throw
    }
    It 'exporta exactamente las funciones declaradas en el manifiesto' {
        $declared = (Import-PowerShellDataFile $script:ModulePsd1).FunctionsToExport | Sort-Object
        $exported = (Get-Command -Module FerToolkit -CommandType Function).Name | Sort-Object
        $exported | Should -Be $declared
    }
    It 'el alias fer abre el menú' {
        (Get-Alias fer).Definition | Should -Be 'Start-FerToolkit'
    }
    It '<_> tiene ayuda con descripción y al menos un ejemplo' -ForEach @((Import-PowerShellDataFile (Join-Path (Split-Path -Parent $PSScriptRoot) 'FerToolkit.psd1')).FunctionsToExport) {
        $h = Get-Help $_ -Full
        [string]$h.Synopsis | Should -Not -BeNullOrEmpty
        [string]$h.Synopsis | Should -Not -Match "^\s*$_\s"
        @($h.Examples.Example).Count | Should -BeGreaterThan 0
    }
}

Describe 'Coherencia interna (registros)' -Tag Static {
    It 'cada recolector registrado tiene su archivo y cada archivo está registrado' {
        $repo = Split-Path -Parent $PSScriptRoot
        $reg = & (Get-Module FerToolkit) { $script:Collectors }
        foreach ($k in $reg.Keys) { Test-Path (Join-Path $repo "collectors\$($reg[$k].File)") | Should -BeTrue -Because "falta collectors\$($reg[$k].File)" }
        $files = Get-ChildItem (Join-Path $repo 'collectors') -Filter *.ps1 | Where-Object Name -ne 'common.ps1' | ForEach-Object Name
        $registered = $reg.Values | ForEach-Object { $_.File }
        $files | Where-Object { $_ -notin $registered } | Should -BeNullOrEmpty
    }
    It 'el parámetro -Modules de Invoke-FerAudit admite exactamente los recolectores registrados' {
        $vs = (Get-Command Invoke-FerAudit).Parameters['Modules'].Attributes | Where-Object { $_ -is [System.Management.Automation.ValidateSetAttribute] }
        ($vs.ValidValues | Sort-Object) | Should -Be (& (Get-Module FerToolkit) { $script:CollectorOrder } | Sort-Object)
    }
    It 'cada archivo de lib se carga desde FerToolkit.psm1' {
        $repo = Split-Path -Parent $PSScriptRoot
        $psm = Get-Content (Join-Path $repo 'FerToolkit.psm1') -Raw
        foreach ($f in Get-ChildItem (Join-Path $repo 'lib') -Filter *.ps1) { $psm | Should -Match ("'" + [regex]::Escape($f.BaseName) + "'") -Because "$($f.Name) no se carga" }
    }
    It 'cada conjunto de parámetros de Invoke-FerExec tiene una acción registrada (Describe + Run)' {
        $actions = & (Get-Module FerToolkit) { $script:ExecActions }
        foreach ($ps in (Get-Command Invoke-FerExec).ParameterSets.Name) {
            $actions.ContainsKey($ps) | Should -BeTrue -Because "falta la acción '$ps'"
            $actions[$ps].Describe | Should -BeOfType [scriptblock]
            $actions[$ps].Run | Should -BeOfType [scriptblock]
        }
    }
    It 'las recetas de -Recipe coinciden con las recetas registradas' {
        $vs = (Get-Command Invoke-FerExec).Parameters['Recipe'].Attributes | Where-Object { $_ -is [System.Management.Automation.ValidateSetAttribute] }
        ($vs.ValidValues | Sort-Object) | Should -Be (& (Get-Module FerToolkit) { @($script:Recipes.Keys) } | Sort-Object)
    }
    It 'cada receta tiene título y bloque' {
        foreach ($r in Get-FerRecipe) { $r.Descripcion | Should -Not -BeNullOrEmpty }
        & (Get-Module FerToolkit) { foreach ($k in $script:Recipes.Keys) { $script:Recipes[$k].Block } } | ForEach-Object { $_ | Should -BeOfType [scriptblock] }
    }
    It 'tools\manifest.json es válido y completo' {
        $m = Get-Content (Join-Path (Split-Path -Parent $PSScriptRoot) 'tools\manifest.json') -Raw | ConvertFrom-Json
        @($m.tools).Count | Should -BeGreaterThan 0
        foreach ($t in $m.tools) {
            $t.id | Should -Not -BeNullOrEmpty
            $t.type | Should -BeIn 'zip-url', 'github-release'
            if ($t.type -eq 'zip-url') { $t.url | Should -Match '^https://'; $t.signer | Should -Not -BeNullOrEmpty }
            if ($t.type -eq 'github-release') { $t.repo | Should -Match '^[\w\-]+/[\w\-]+$'; { [regex]$t.asset } | Should -Not -Throw; $t.saveAs | Should -Not -BeNullOrEmpty }
        }
    }
}

Describe 'Catálogos de datos (catalog\*.json)' -Tag Static {
    BeforeAll { $script:CatDir = Join-Path (Split-Path -Parent $PSScriptRoot) 'catalog' }
    It 'catalog\<_>.json es JSON válido y pasa su validación' -ForEach 'tweaks', 'bundles', 'rules', 'forensic', 'stacking', 'netscan', 'lifecycle', 'baseline' {
        $n = $_
        { & (Get-Module FerToolkit) { param($x) Get-FerCatalog $x -NoCache } $n } | Should -Not -Throw
    }
    It 'cada catálogo del disco tiene su validador (no hay catálogos sin comprobar)' {
        $known = & (Get-Module FerToolkit) { @($script:CatalogValidators.Keys) }
        Get-ChildItem $script:CatDir -Filter *.json | ForEach-Object { $_.BaseName | Should -BeIn $known }
    }
    It 'los Id de las reglas no se repiten y cada «Tweak» de una regla existe en tweaks.json' {
        $rules = & (Get-Module FerToolkit) { (Get-FerCatalog rules -NoCache).rules }
        $ids = @($rules.Id)
        ($ids | Group-Object | Where-Object Count -gt 1).Name | Should -BeNullOrEmpty
        $tweaks = @((Get-FerTweak).Id)
        foreach ($r in $rules | Where-Object Tweak) { $r.Tweak | Should -BeIn $tweaks -Because "la regla $($r.Id) apunta a un ajuste inexistente" }
    }
    It 'cada peso de gravedad está definido y cada módulo registrado tiene gravedad por defecto' {
        $c = & (Get-Module FerToolkit) { Get-FerCatalog rules -NoCache }
        foreach ($s in 'Crítica', 'Alta', 'Media', 'Baja', 'Info') { $c.weights.$s | Should -Not -BeNullOrEmpty }
        foreach ($m in (& (Get-Module FerToolkit) { $script:CollectorOrder })) { $c.defaults.$m | Should -Not -BeNullOrEmpty -Because "falta defaults.$m" }
    }
    It 'los ajustes solo tocan HKLM y los Id son únicos' {
        $t = (Get-Content (Join-Path $script:CatDir 'tweaks.json') -Raw -Encoding UTF8 | ConvertFrom-Json).tweaks
        ($t.Id | Group-Object | Where-Object Count -gt 1) | Should -BeNullOrEmpty
        foreach ($r in $t.Registry) { $r.Path | Should -Match '^HKLM:\\' }
    }
    It 'los Id de los paquetes cumplen el patrón de -WingetBundle' {
        $vp = (Get-Command Invoke-FerExec).Parameters['WingetBundle'].Attributes | Where-Object { $_ -is [System.Management.Automation.ValidatePatternAttribute] }
        foreach ($b in Get-FerBundle) { $b.Id | Should -Match $vp.RegexPattern }
    }
    It 'el forense nunca recoge archivos con secretos (SAM, SECURITY, NTUSER.DAT, contraseñas del navegador, historial de PowerShell)' {
        $f = Get-Content (Join-Path $script:CatDir 'forensic.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($p in 'C:\Windows\System32\config\SAM', 'C:\Windows\System32\config\SECURITY', 'C:\Users\ana\NTUSER.DAT',
            'C:\Users\ana\AppData\Local\Google\Chrome\User Data\Default\Login Data', 'C:\Users\ana\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt',
            'C:\Users\ana\AppData\Roaming\Microsoft\Credentials\ABC', 'C:\Users\ana\AppData\Roaming\Microsoft\Protect\S-1\key') {
            $p | Should -Match $f.Exclude -Because "$p debe quedar excluido"
        }
        foreach ($t in $f.Files) { $t.Path | Should -Not -Match '(?i)\\config$|Chrome|Edge\\User Data|Firefox' }
    }
    It 'cada tabla del análisis de rarezas corresponde a un recolector conocido' {
        $known = @(& (Get-Module FerToolkit) { $script:CollectorOrder }) + 'autoruns'
        foreach ($s in (Get-Content (Join-Path $script:CatDir 'stacking.json') -Raw -Encoding UTF8 | ConvertFrom-Json).stacks) { $s.Collector | Should -BeIn $known }
    }
    It 'cada valor de un ajuste del catálogo se aplica y se deshace por el mismo motor (tipos admitidos)' {
        foreach ($r in (Get-Content (Join-Path $script:CatDir 'tweaks.json') -Raw -Encoding UTF8 | ConvertFrom-Json).tweaks.Registry) { $r.Type | Should -BeIn 'DWord', 'String', 'QWord' }
    }
}

Describe 'Entorno aislado' -Tag Static {
    It 'FerToolkit.wsb es XML válido, monta el repositorio en solo lectura y lanza un script que existe' {
        $repo = Split-Path -Parent $PSScriptRoot
        [xml]$x = Get-Content (Join-Path $repo 'tests\sandbox\FerToolkit.wsb') -Raw
        $ro = $x.Configuration.MappedFolders.MappedFolder | Where-Object { $_.SandboxFolder -eq 'C:\fer-ro' }
        $ro.ReadOnly | Should -Be 'true'
        $cmd = $x.Configuration.LogonCommand.Command
        $cmd | Should -Match '-File C:\\fer-ro\\(\S+\.ps1)'
        Test-Path (Join-Path $repo ($cmd -replace '.*-File C:\\fer-ro\\(\S+\.ps1).*', '$1')) | Should -BeTrue
    }
}

Describe 'Recolectores: variables compartidas' -Tag Static {
    # PowerShell no distingue mayúsculas en las variables: un "$q" en un recolector borraba el "$Q" común (defecto real).
    It 'el recolector <Name> no reutiliza las variables de common.ps1' -ForEach $script:CollectorFiles {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$null)
        $shared = 'FerState', 'RiskyPath', 'ExePattern'
        $assigned = $ast.FindAll({ param($n) ($n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left -is [System.Management.Automation.Language.VariableExpressionAst]) -or $n -is [System.Management.Automation.Language.ForEachStatementAst] }, $true) |
            ForEach-Object { if ($_ -is [System.Management.Automation.Language.ForEachStatementAst]) { $_.Variable.VariablePath.UserPath } else { $_.Left.VariablePath.UserPath } }
        @($assigned | Where-Object { $_ -in $shared }) | Should -BeNullOrEmpty
    }
}

Describe 'La auditoría es de solo lectura' -Tag Static {
    It 'el recolector <Name> no contiene comandos que modifiquen el equipo' -ForEach $script:CollectorFiles {
        # Permitido: borrar los temporales que el propio recolector crea en %TEMP% (informe de batería, export de secedit).
        $allowed = '(?i)Remove-Item\s+-LiteralPath\s+\$(x|cfg)\b'
        $forbidden = '(?i)\b(Set-ItemProperty|New-ItemProperty|Remove-ItemProperty|Remove-Item|Stop-Service|Start-Service|Set-Service|Restart-Service|Restart-Computer|Stop-Computer|Set-Mp\w*|Add-Mp\w*|Remove-Mp\w*|Disable-\w+|Enable-\w+|Uninstall-\w+|Install-\w+|Set-NetFirewall\w*|Set-Acl|Stop-Process|Invoke-CimMethod|Set-ExecutionPolicy|reg\s+(add|delete)|sc(\.exe)?\s+(config|delete|stop)|netsh\s+\S+\s+(set|add|delete|reset))\b'
        $bad = Get-Content -LiteralPath $Path | Where-Object { $_ -match $forbidden -and $_ -notmatch $allowed -and $_ -notmatch '^\s*#' }
        $bad | Should -BeNullOrEmpty
    }
}

Describe 'PSScriptAnalyzer' -Tag Static {
    BeforeAll {
        $deps = Join-Path $PSScriptRoot '.deps\PSScriptAnalyzer'
        if (Test-Path $deps) { Import-Module $deps -Force } else { Import-Module PSScriptAnalyzer -ErrorAction Stop }
        $repo = Split-Path -Parent $PSScriptRoot
        $files = Get-ChildItem $repo -Recurse -File -Include *.ps1, *.psm1 | Where-Object { $_.FullName -notmatch '\\tests\\' }
        $script:Findings = @($files | ForEach-Object { Invoke-ScriptAnalyzer -Path $_.FullName -Severity Error, Warning })
    }
    It 'no hay errores de PSScriptAnalyzer' {
        @($script:Findings | Where-Object Severity -eq 'Error' | ForEach-Object { "$($_.ScriptName):$($_.Line) $($_.RuleName) $($_.Message)" }) | Should -BeNullOrEmpty
    }
    It 'no hay avisos de las reglas de seguridad' {
        $rules = 'PSAvoidUsingInvokeExpression', 'PSAvoidUsingPlainTextForPassword', 'PSAvoidUsingUsernameAndPasswordParams', 'PSAvoidUsingComputerNameHardcoded', 'PSUsePSCredentialType', 'PSAvoidUsingWMICmdlet', 'PSAvoidGlobalVars'
        @($script:Findings | Where-Object { $_.RuleName -in $rules } | ForEach-Object { "$($_.ScriptName):$($_.Line) $($_.RuleName)" }) | Should -BeNullOrEmpty
    }
    It 'resumen de avisos de estilo (informativo)' {
        $g = $script:Findings | Where-Object Severity -eq 'Warning' | Group-Object RuleName | Sort-Object Count -Descending
        foreach ($x in $g) { Write-Host ("      {0,4}  {1}" -f $x.Count, $x.Name) -ForegroundColor DarkGray }
        $true | Should -BeTrue
    }
}
