# tweaks.ps1 - ajustes del sistema con deshacer (al estilo WinUtil), definidos en catalog\tweaks.json.
# Al aplicar se guarda en la carpeta de la ejecución el valor original de cada entrada (ajustes-originales.json);
# deshacer busca la última ejecución de ese equipo que aplicó el ajuste y devuelve cada valor a su estado:
# si no existía, se borra; si existía, se restaura con su tipo. Además, cada ejecución crea su punto de restauración.

# Se ejecuta EN el equipo destino. Mode = Apply | Undo. Entries = lista de {Tweak, Path, Name, Type, Value} o, al deshacer,
# los originales guardados {Tweak, Path, Name, Existed, OldType, OldValue, KeyCreated}.
$script:TweakBlock = {
    param([string]$Mode, [object[]]$Entries)
    $ErrorActionPreference = 'Stop'
    $kinds = @{ 'DWord' = 'DWord'; 'String' = 'String'; 'QWord' = 'QWord'; 'ExpandString' = 'ExpandString'; 'MultiString' = 'MultiString'; 'Binary' = 'Binary' }
    $out = New-Object System.Collections.ArrayList
    foreach ($e in $Entries) {
        $row = [ordered]@{ Ajuste = $e.Tweak; Ruta = $e.Path; Valor = $e.Name; Antes = ''; Despues = ''; Resultado = 'OK'; Existed = $false; OldType = ''; OldValue = $null; KeyCreated = $false }
        try {
            if ($Mode -eq 'Apply') {
                $keyExists = Test-Path -LiteralPath $e.Path
                if (-not $keyExists) { New-Item -Path $e.Path -Force | Out-Null; $row.KeyCreated = $true }
                $item = Get-Item -LiteralPath $e.Path
                if ($item.GetValueNames() -contains $e.Name) {
                    $row.Existed = $true
                    $row.OldType = [string]$item.GetValueKind($e.Name)
                    $row.OldValue = $item.GetValue($e.Name, $null, 'DoNotExpandEnvironmentNames')
                    $row.Antes = [string]$row.OldValue
                }
                else { $row.Antes = '(no existía)' }
                New-ItemProperty -LiteralPath $e.Path -Name $e.Name -PropertyType $kinds[[string]$e.Type] -Value $e.Value -Force | Out-Null
                $row.Despues = [string]$e.Value
            }
            else {
                if (-not (Test-Path -LiteralPath $e.Path)) { $row.Resultado = 'La clave ya no existe'; [void]$out.Add([pscustomobject]$row); continue }
                $row.Antes = [string]((Get-Item -LiteralPath $e.Path).GetValue($e.Name, '(no existe)'))
                if ($e.Existed) {
                    New-ItemProperty -LiteralPath $e.Path -Name $e.Name -PropertyType $kinds[[string]$e.OldType] -Value $e.OldValue -Force | Out-Null
                    $row.Despues = [string]$e.OldValue
                }
                else {
                    Remove-ItemProperty -LiteralPath $e.Path -Name $e.Name -ErrorAction SilentlyContinue
                    $row.Despues = '(eliminado: no existía antes)'
                    # Solo se borra la clave si la creó Fer Toolkit y quedó vacía.
                    $k = Get-Item -LiteralPath $e.Path
                    if ($e.KeyCreated -and -not $k.GetValueNames().Count -and -not $k.SubKeyCount) { Remove-Item -LiteralPath $e.Path -Force }
                }
            }
        }
        catch { $row.Resultado = "ERROR: $($_.Exception.Message)" }
        [void]$out.Add([pscustomobject]$row)
    }
    @($out)
}

function Get-FerTweakEntries {
    # Entradas de registro de los ajustes pedidos (en el orden del catálogo).
    param([Parameter(Mandatory)][string[]]$Id)
    $cat = @((Get-FerCatalog tweaks).tweaks)
    $unknown = @($Id | Where-Object { $_ -notin $cat.Id })
    if ($unknown.Count) { throw "Ajustes desconocidos: $($unknown -join ', '). Disponibles: $(($cat.Id) -join ', ')." }
    foreach ($t in $cat | Where-Object { $_.Id -in $Id }) {
        foreach ($r in $t.Registry) { [pscustomobject]@{ Tweak = $t.Id; Path = (ConvertTo-FerTestRegistryPath $r.Path); Name = $r.Name; Type = $r.Type; Value = $r.Value } }
    }
}

function ConvertTo-FerTestRegistryPath {
    # Gancho de pruebas: redirige HKLM a una clave de HKCU para probar aplicar/deshacer sin administrador.
    param([string]$Path)
    if ($script:TestRegistryRoot) { return ($Path -replace '^HKLM:\\', ($script:TestRegistryRoot.TrimEnd('\') + '\')) }
    $Path
}

function Read-FerJsonArray {
    # Lee un JSON cuyo nivel superior es una lista. En Windows PowerShell 5.1, ConvertFrom-Json devuelve la lista como
    # UN solo objeto (no la desenrolla) y @(...) la envolvía entera: el ForEach-Object la desenrolla igual en 5.1 y en 7.
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json | ForEach-Object { $_ }
}

function Find-FerTweakOriginals {
    # Valores originales de cada ajuste aplicado y aún NO deshecho en este equipo.
    # Se recorren las ejecuciones de la más nueva a la más antigua; un "deshacer" posterior corta la búsqueda.
    # Si un ajuste se aplicó varias veces seguidas, valen los originales de la PRIMERA (los de verdad).
    param([Parameter(Mandatory)][string]$HostDir, [Parameter(Mandatory)][string[]]$Id, [switch]$Quiet)
    $runs = Get-ChildItem -LiteralPath $HostDir -Directory -Filter '*_ejecucion*' -ErrorAction SilentlyContinue | Sort-Object Name -Descending
    $found = @{}; $closed = @{}
    foreach ($r in $runs) {
        $undoFile = Join-Path $r.FullName 'ajustes-deshechos.json'
        $applyFile = Join-Path $r.FullName 'ajustes-originales.json'
        $undone = @(Read-FerJsonArray $undoFile)
        $rows = @(Read-FerJsonArray $applyFile)
        foreach ($t in $Id) {
            if ($closed.ContainsKey($t)) { continue }
            if ($t -in $undone) { $closed[$t] = $true; continue }        # deshecho después de cualquier aplicación más antigua
            $mine = @($rows | Where-Object { $_.Tweak -eq $t -and $_.Resultado -eq 'OK' })
            if ($mine.Count) { $found[$t] = @{ Rows = $mine; Run = $r.FullName } }   # sigue: puede haber una aplicación anterior
        }
    }
    $missing = @($Id | Where-Object { -not $found.ContainsKey($_) })
    if ($missing.Count -and -not $Quiet) { throw "No hay ningún cambio pendiente de deshacer para $($missing -join ', ') en este equipo (nunca se aplicó con Fer Toolkit o ya se deshizo). Para otros casos usa un punto de restauración." }
    $found
}
