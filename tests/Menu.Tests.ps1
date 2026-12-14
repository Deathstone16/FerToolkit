# Pruebas del menú interactivo: se lanza un PowerShell nuevo (5.1 y 7) y se le "teclean" las opciones por la entrada
# estándar, como haría un técnico. Comprueban recorridos completos y que una entrada inesperada no rompe el menú.
BeforeDiscovery {
    $script:Hosts = @(@{ Exe = 'powershell.exe' })
    if (Get-Command pwsh.exe -ErrorAction SilentlyContinue) { $script:Hosts += @{ Exe = 'pwsh.exe' } }
}

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Env = New-FerTestEnv 'fer-menu'
    $script:FakeVt = ('ab12' * 16)   # formato de clave válido (64 hex), no es una clave real
    $script:Launcher = Join-Path $script:Env 'lanzar.ps1'
    Set-Content -LiteralPath $script:Launcher -Encoding UTF8 -Value "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding `$false; Import-Module '$($script:ModulePsd1)' -Force; Start-FerToolkit"

    function Invoke-FerMenu {
        param([string]$Exe, [string[]]$Keys, [int]$TimeoutSec = 240, [string[]]$VtAnswer)
        $in = Join-Path $script:Env ("in-" + [guid]::NewGuid().ToString('N') + '.txt')
        $out = "$in.out"; $err = "$in.err"
        # Varias líneas vacías al final por si un paso pide "Enter para continuar"; al acabar la entrada, el menú sale solo.
        # La primera línea responde a la clave de VirusTotal del inicio (vacía = no usarlo), salvo -VtAnswer.
        [string[]]$first = if ($PSBoundParameters.ContainsKey('VtAnswer')) { @($VtAnswer) } else { , '' }
        Set-Content -LiteralPath $in -Value (@($first) + @($Keys) + @('', '', '0', '0', '0')) -Encoding ASCII
        # Start-Process (a diferencia de "&") pasa el PSModulePath de PowerShell 7 a Windows PowerShell, que entonces
        # no encuentra cmdlets como Get-FileHash. Se lanza con el PSModulePath por defecto, como desde el icono o FerToolkit.cmd.
        $savedPath = $env:PSModulePath; Remove-Item env:PSModulePath
        try { $p = Start-Process -FilePath $Exe -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $script:Launcher `
                -RedirectStandardInput $in -RedirectStandardOutput $out -RedirectStandardError $err -PassThru -WindowStyle Hidden }
        finally { $env:PSModulePath = $savedPath }
        if (-not $p.WaitForExit($TimeoutSec * 1000)) { $p.Kill(); throw "El menú no terminó en $TimeoutSec s (¿se quedó esperando una entrada?)." }
        [pscustomobject]@{ Code = $p.ExitCode; Out = (Get-Content $out -Raw -Encoding UTF8); Err = (Get-Content $err -Raw -Encoding UTF8) }
    }
}
AfterAll { Remove-FerTestEnv $script:Env }

Describe 'Menú interactivo en <Exe>' -Tag Menu -ForEach $script:Hosts {
    It 'arranca, muestra el menú principal y sale con 0' {
        $r = Invoke-FerMenu $Exe @('0')
        $r.Out | Should -Match 'MENÚ PRINCIPAL'
        $r.Out | Should -Match 'Elegir equipo'
        $r.Err | Should -BeNullOrEmpty
    }
    It 'rechaza opciones no válidas sin romperse' {
        $r = Invoke-FerMenu $Exe @('99', 'abc', '-1', '0')
        ([regex]::Matches($r.Out, 'Opción no válida')).Count | Should -Be 3
        $r.Err | Should -BeNullOrEmpty
    }
    It 'pide elegir equipo antes de auditar' {
        $r = Invoke-FerMenu $Exe @('2', '', '0')
        $r.Out | Should -Match 'Primero elige un equipo'
    }
    It 'recorrido: elegir este equipo con cliente -> auditoría personalizada -> historial' {
        $client = "Cliente Menu $($Exe -replace '\.exe$')"
        $keys = @(
            '1', '1', 'local', $client, '',          # elegir equipo
            '2', '13', '1', '0', '0',                # auditoría personalizada solo "Sistema"; volver
            '4', '2', '0', '0',                      # informes -> historial del equipo
            '0'
        )
        $r = Invoke-FerMenu $Exe $keys
        $r.Err | Should -BeNullOrEmpty
        $r.Out | Should -Match 'Destino: este equipo'
        $r.Out | Should -Match 'Hallazgos a revisar'
        $r.Out | Should -Match 'Primera auditoría de este equipo'
        $r.Out | Should -Match 'Riesgo: \d+/100'
        @(Get-ChildItem (Join-Path $env:FER_REPORTS "$client\$($env:COMPUTERNAME.ToUpper())") -Directory -Filter '*_auditoria').Count | Should -Be 1
    }
    It 'recorrido: ejecutar un comando; sin punto de restauración pregunta y solo sigue si se confirma' {
        $keys = @(
            '1', '1', 'local', '-', '',
            '3', '8', 'echo hola-desde-menu', 'S',   # ejecutar comando y confirmar
            'S', '',                                 # si no hay punto de restauración: ejecutar igualmente
            '0', '0'
        )
        $r = Invoke-FerMenu $Exe $keys
        $r.Err | Should -BeNullOrEmpty
        $r.Out | Should -Match 'hola-desde-menu'
        $r.Out | Should -Match 'Estado: OK'
        if (-not (Test-IsAdmin)) { $r.Out | Should -Match 'No se pudo crear el punto de restauración' }
    }
    It 'si se cancela la confirmación no ejecuta nada' {
        $r = Invoke-FerMenu $Exe @('1', '1', 'local', '-', '', '3', '8', 'echo no-debe-salir', 'N', '', '0', '0')
        $r.Out | Should -Match 'Cancelado'
        $r.Out | Should -Not -Match 'no-debe-salir\s*\r?\n\s*Estado'
        $r.Out | Should -Not -Match '--- Salida ---'
    }
    It 'ajustes del sistema: lista el catálogo y, si no se confirma, no aplica nada' {
        $r = Invoke-FerMenu $Exe @('1', '1', 'local', '-', '', '3', '10', '4', 'N', '', '0', '0')
        $r.Err | Should -BeNullOrEmpty
        $r.Out | Should -Match 'Ajustes del sistema \(con deshacer\)'
        $r.Out | Should -Match 'Desactivar LLMNR'
        $r.Out | Should -Match 'aplicar: Desactivar LLMNR'
        $r.Out | Should -Match 'Cancelado'
        $r.Out | Should -Not -Match '--- Salida ---'
    }
    It 'biblioteca: agrupa por categoría, muestra la descripción y exige los parámetros obligatorios' {
        New-Item -ItemType Directory $env:FER_SCRIPTS -Force | Out-Null
        Set-Content (Join-Path $env:FER_SCRIPTS 'Limpiar-Office.ps1') -Encoding UTF8 -Value "<#`n.SYNOPSIS`n    Quita restos de Office.`n.NOTES`n    Categoria: Office`n#>`nparam([Parameter(Mandatory)]`$Version)`n'x'"
        $r = Invoke-FerMenu $Exe @('1', '1', 'local', '-', '', '3', '1', '1', '', '', '0', '0')
        $r.Err | Should -BeNullOrEmpty
        $r.Out | Should -Match '\[Office\]'
        $r.Out | Should -Match 'Quita restos de Office'
        $r.Out | Should -Match 'obligatorio -Version'
    }
    It 'Windows Update: el historial es una consulta y no pide confirmación' {
        $r = Invoke-FerMenu $Exe @('1', '1', 'local', '-', '', '3', '5', '5', '', '0', '0')
        $r.Err | Should -BeNullOrEmpty
        $r.Out | Should -Match 'no cambia nada'
        $r.Out | Should -Match '\d+ entradas, \d+ con error'
    }
    It 'muestra dónde se guarda cada cosa y guarda los ajustes sin secretos' {
        Remove-Item $env:FER_CONFIG -ErrorAction SilentlyContinue
        # VirusTotal no se activó al inicio: al activarlo en ajustes pide la clave.
        $r = Invoke-FerMenu $Exe @('1', '1', 'local', '-', '', '2', '14', '1', '9', '3', $script:FakeVt, '0', '0', '5', '6', '', '0', '0')
        $r.Out | Should -Match ([regex]::Escape($env:FER_REPORTS))
        $r.Out | Should -Match 'VirusTotal activado para esta sesión'
        $cfg = Get-Content $env:FER_CONFIG -Raw | ConvertFrom-Json
        $cfg.Days | Should -Be 9
        $cfg.VirusTotal | Should -BeTrue
        (Get-Content $env:FER_CONFIG -Raw) | Should -Not -Match 'Credential|Password|VtKey'
        (Get-Content $env:FER_CONFIG -Raw) | Should -Not -Match $script:FakeVt
    }
    It 'al iniciar pide la clave de VirusTotal; con Enter no se usa' {
        $r = Invoke-FerMenu $Exe @('0')
        # (Con la entrada redirigida PowerShell no muestra el texto de Read-Host: se comprueba la explicación previa.)
        $r.Out | Should -Match 'nunca envía archivos'
        $r.Out | Should -Match 'VirusTotal desactivado para esta sesión'
        $r.Out | Should -Match 'VirusTotal: no se usa'
        $r.Err | Should -BeNullOrEmpty
    }
    It 'una clave mal pegada se vuelve a pedir; una válida activa VirusTotal y no se guarda en ningún archivo' {
        $r = Invoke-FerMenu $Exe @('0') -VtAnswer 'abc', $script:FakeVt
        $r.Out | Should -Match 'La clave no es válida'
        $r.Out | Should -Match 'VirusTotal activado para esta sesión'
        $r.Out | Should -Match 'VirusTotal: activado \(clave en memoria\)'
        # (La entrada redirigida se repite en la salida; en una consola real la clave se escribe oculta con asteriscos.)
        # Lo que importa: no queda en ningún archivo de Fer Toolkit (configuración, informes, registro).
        @(Get-ChildItem $script:Env -Recurse -File | Where-Object { $_.Name -notlike 'in-*' } | Select-String -Pattern $script:FakeVt -SimpleMatch).Count | Should -Be 0
    }
    It 'herramientas y ayuda: permite elegir el equipo destino y, sin equipo, la comprobación de puertos lo pide primero' {
        # 5 > 8: elegir equipo (local).  Luego 5 > 2 ya tiene equipo y comprueba.
        $r = Invoke-FerMenu $Exe @('5', '8', '1', 'local', '-', '', '2', '', '0', '0')
        $r.Out | Should -Match 'Elegir / cambiar equipo destino'
        $r.Out | Should -Match 'Destino: este equipo'
        $r.Out | Should -Match 'Equipo destino: localhost'
        $r.Out | Should -Match 'Comprobando localhost'
        # Sin equipo: 5 > 2 abre la elección de equipo
        $r = Invoke-FerMenu $Exe @('5', '2', '0', '0', '0')
        $r.Out | Should -Match 'Elegir equipo\(s\) destino'
        $r.Err | Should -BeNullOrEmpty
    }
    It 'equipo remoto con IP:puerto: resuelve la IP, propone ese puerto y lo muestra en la cabecera' {
        # 1 > 1 > 127.0.0.2:8585 > cliente '-' > WinRM HTTP > puerto (Enter = 8585) > sesión actual > no comprobar
        $r = Invoke-FerMenu $Exe @('1', '1', '127.0.0.2:8585', '-', '1', '', '2', 'N', '', '0')
        $r.Out | Should -Match 'IP 127\.0\.0\.2'
        $r.Out | Should -Match 'Conexión: WinRM HTTP, puerto 8585 \(personalizado\), sesión actual'
        $r.Out | Should -Match 'Equipo destino: 127\.0\.0\.2  \(WinRM HTTP, puerto 8585'
        (Get-Content $env:FER_CONFIG -Raw) | Should -Match '"Puerto":\s*8585'
    }
    It 'red y dispositivos: muestra el estado de Nmap y Wireshark; analizar un archivo inexistente no rompe el menú' {
        $r = Invoke-FerMenu $Exe @('6', '12', 'C:\no-existe\captura.pcapng', '', '0', '0')
        $r.Out | Should -Match 'Red y dispositivos'
        $r.Out | Should -Match 'Mapa y diagnóstico desde: este equipo'
        $r.Out | Should -Match 'Nmap: (sí|NO instalado)'
        $r.Out | Should -Match 'Analizar un dispositivo o una red con Nmap'
        $r.Out | Should -Match 'ERROR:'
        $r.Err | Should -BeNullOrEmpty
    }
    It 'red y dispositivos: ver la configuración y hacer ping desde este equipo' {
        $r = Invoke-FerMenu $Exe @('6', '1', '', '3', '127.0.0.1', '2', '', '0', '0')
        $r.Out | Should -Match 'Puerta de enlace|\[PRINCIPAL\]|IP '
        $r.Out | Should -Match '2/2 respuestas, pérdida 0'
        $r.Err | Should -BeNullOrEmpty
    }
    It 'la clave de la variable FER_VT_KEY se usa sin preguntar' {
        $env:FER_VT_KEY = $script:FakeVt
        try { $r = Invoke-FerMenu $Exe @('0') -VtAnswer @() } finally { Remove-Item env:FER_VT_KEY }
        $r.Out | Should -Match 'variable FER_VT_KEY'
        $r.Out | Should -Not -Match 'nunca envía archivos'
    }
}
