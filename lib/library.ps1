# library.ps1 - biblioteca de scripts con metadatos (al estilo de la biblioteca de Tactical RMM).
# Los metadatos salen de la ayuda del propio script (no hay archivo aparte que se desincronice):
#   .SYNOPSIS  -> descripción
#   .NOTES     -> líneas "Clave: valor": Categoria, Timeout (s), Sistema (sí/no: ejecutar como SYSTEM), Reinicio (sí/no)
#   param()    -> parámetros que el menú pregunta (nombre, obligatorio, valor por defecto)
# Así un script de la biblioteca se ejecuta igual desde el menú, desde Invoke-FerExec o en lote.

function Get-FerScriptMetadata {
    param([Parameter(Mandatory)][string]$Path)
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)
    $help = $null; try { $help = $ast.GetHelpContent() } catch { }
    $notes = @{}
    if ($help -and $help.Notes) {
        foreach ($line in ($help.Notes -split "`r?`n")) { if ($line -match '^\s*([A-Za-zÁÉÍÓÚáéíóú]+)\s*:\s*(.+?)\s*$') { $notes[$Matches[1].ToLower()] = $Matches[2] } }
    }
    $yes = { param($v) [string]$v -match '^(s[ií]|yes|true|1)$' }
    $params = @()
    if ($ast.ParamBlock) {
        foreach ($p in $ast.ParamBlock.Parameters) {
            $mandatory = [bool]@($p.Attributes | Where-Object { $_.TypeName.Name -eq 'Parameter' -and $_.NamedArguments.ArgumentName -contains 'Mandatory' }).Count
            $params += [pscustomobject]@{ Nombre = $p.Name.VariablePath.UserPath; Obligatorio = $mandatory; Defecto = $(if ($p.DefaultValue) { $p.DefaultValue.Extent.Text.Trim("'", '"') } else { '' }) }
        }
    }
    $timeout = 0; [void][int]::TryParse([string]$notes['timeout'], [ref]$timeout)
    [pscustomobject]@{
        Nombre      = [IO.Path]::GetFileNameWithoutExtension($Path)
        Categoria   = $(if ($notes['categoria']) { $notes['categoria'] } elseif ($notes['categoría']) { $notes['categoría'] } else { 'Sin categoría' })
        Descripcion = $(if ($help -and $help.Synopsis) { $help.Synopsis.Trim() } else { '' })
        Sistema     = [bool](& $yes $(if ($notes['sistema']) { $notes['sistema'] } else { $notes['system'] }))
        Reinicio    = [bool](& $yes $notes['reinicio'])
        Timeout     = $(if ($timeout -gt 0) { $timeout } else { 3600 })
        Parametros  = $params
        Valido      = (-not @($errors).Count)
        Ruta        = $Path
    }
}

function Get-FerScriptLibrary {
    <#
    .SYNOPSIS
        Lista los scripts de la biblioteca (Documentos\FerToolkit-Scripts) con su categoría, descripción y parámetros.
    .DESCRIPTION
        Los metadatos se leen de la ayuda del script: .SYNOPSIS es la descripción y .NOTES admite
    "Categoria: Office", "Timeout: 900", "Sistema: sí" (ejecutar como SYSTEM) y "Reinicio: sí".
    .EXAMPLE
        Get-FerScriptLibrary | Format-Table Categoria, Nombre, Descripcion, Sistema
    #>
    [CmdletBinding()] param([string]$Path = (Get-FerScriptsDir))
    if (-not (Test-Path -LiteralPath $Path)) { return }
    Get-ChildItem -LiteralPath $Path -Filter *.ps1 -File -Recurse | ForEach-Object { Get-FerScriptMetadata -Path $_.FullName } |
        Sort-Object Categoria, Nombre
}

function ConvertTo-FerScriptArgs {
    # Valores del menú -> argumentos con nombre (hashtable) del script; comprueba los obligatorios.
    param($Meta, [hashtable]$Values)
    $out = @{}
    foreach ($p in @($Meta.Parametros)) {
        $v = $Values[$p.Nombre]
        if ($null -eq $v -or "$v" -eq '') { if ($p.Obligatorio) { throw "Falta el parámetro obligatorio -$($p.Nombre) del script $($Meta.Nombre)." }; continue }
        $out[$p.Nombre] = [string]$v
    }
    $out
}

function ConvertTo-FerFileArgs {
    # Argumentos para "powershell -File": una lista se pasa tal cual (posicional); una hashtable como -Nombre valor.
    param($ScriptArgs)
    # Devuelve los elementos sueltos: quien llama los recoge con @(...).
    if ($ScriptArgs -is [System.Collections.IDictionary]) {
        foreach ($k in ($ScriptArgs.Keys | Sort-Object)) { "-$k"; [string]$ScriptArgs[$k] }
        return
    }
    $ScriptArgs | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ }
}
