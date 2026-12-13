# rmm.ps1 - modo desatendido para un RMM (NinjaOne, Tactical RMM, Datto RMM, Intune, tarea programada...):
# audita ESTE equipo sin preguntar nada, escribe un JSON en la salida estándar y termina con un código que el RMM
# convierte en alerta o ticket. Ver rmm\README.md para las recetas de cada RMM.

$script:RmmPresets = @{
    rapida    = @('system', 'hardening', 'inventory')
    seguridad = @('system', 'hardening', 'inventory', 'compliance', 'persistence', 'security', 'processes')
    completa  = @('system', 'inventory', 'processes', 'persistence', 'network', 'downloads', 'drivers', 'vpn', 'security', 'health', 'hardening', 'compliance')
}
$script:RmmExitCodes = @{ 0 = 'Sin hallazgos de la gravedad indicada'; 1 = 'Hay hallazgos de la gravedad indicada o superior (alerta)'; 2 = 'La auditoría terminó con errores en algún módulo'; 3 = 'No se pudo auditar' }

function Get-FerRmmExitCode {
    # 0 = OK, 1 = hallazgos con gravedad >= FailOn, 2 = auditoría con errores, 3 = fallo total. Función pura.
    param([object[]]$Findings, [string]$Status, [ValidateSet('Crítica', 'Alta', 'Media', 'Baja', 'Nunca')][string]$FailOn = 'Alta')
    if ($Status -eq 'Fallo') { return 3 }
    if ($FailOn -ne 'Nunca') {
        $limit = $script:SeverityOrder[$FailOn]
        if (@($Findings | Where-Object { $script:SeverityOrder[[string]$_.Gravedad] -le $limit }).Count) { return 1 }
    }
    if ($Status -ne 'OK') { return 2 }
    0
}

function Get-FerRmmReportsRoot {
    # Como SYSTEM no hay carpeta Documentos útil: los informes van a ProgramData.
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if ($env:FER_REPORTS) { return $env:FER_REPORTS }
    if ($sid -eq 'S-1-5-18') { return (Join-Path $env:ProgramData 'FerToolkit\Informes') }
    Get-FerReportsRoot
}

function Invoke-FerRmmAudit {
    <#
    .SYNOPSIS
        Auditoría desatendida de ESTE equipo para un RMM: sin preguntas, salida JSON y código de salida según la gravedad.
    .DESCRIPTION
        Perfiles: rapida (sistema, configuraciones, inventario), seguridad (+ cumplimiento CIS, persistencia, eventos,
    procesos) y completa (todos los módulos salvo Active Directory). Códigos de salida: 0 = sin hallazgos de la gravedad
    indicada, 1 = hay hallazgos de esa gravedad o superior, 2 = algún módulo falló, 3 = no se pudo auditar.
    Como SYSTEM los informes van a C:\ProgramData\FerToolkit\Informes. -CopyTo copia la carpeta del informe a un recurso
    central (\\servidor\recurso). -NoExit devuelve el objeto en vez de terminar el proceso (para probarlo a mano).
    .EXAMPLE
        Invoke-FerRmmAudit -Preset seguridad -FailOn Alta -CopyTo \\nas\fer -Client 'Gestoría López'
    .EXAMPLE
        Invoke-FerRmmAudit -Preset rapida -NoExit | ConvertTo-Json
    #>
    [CmdletBinding()]
    param(
        [ValidateSet('rapida', 'seguridad', 'completa')][string]$Preset = 'seguridad',
        [ValidateSet('system', 'processes', 'persistence', 'network', 'connectivity', 'downloads', 'drivers', 'vpn', 'security', 'health', 'hardening', 'ad', 'inventory', 'compliance')][string[]]$Modules,
        [ValidateSet('Crítica', 'Alta', 'Media', 'Baja', 'Nunca')][string]$FailOn = 'Alta',
        [string]$CopyTo, [string]$Client, [string]$ReportsRoot, [ValidateRange(1, 365)][int]$Days = 7,
        [switch]$ForAI, [switch]$NoExit
    )
    $ProgressPreference = 'SilentlyContinue'
    if (-not $Modules) { $Modules = $script:RmmPresets[$Preset] }
    if (-not $ReportsRoot) { $ReportsRoot = Get-FerRmmReportsRoot }
    $out = [ordered]@{ herramienta = 'FerToolkit'; version = [string](Get-Module FerToolkit).Version; equipo = $env:COMPUTERNAME; fecha = (Get-Date).ToString('s'); perfil = $Preset; modulos = @($Modules) }
    $code = 3
    try {
        # 6>$null: los mensajes de progreso no se mezclan con el JSON que lee el RMM.
        $r = Invoke-FerAudit -ComputerName localhost -Modules $Modules -Days $Days -Client $Client -ReportsRoot $ReportsRoot -ForAI:$ForAI -NoDriverUpdateCheck -PassThru 6>$null
        $d = $r.Detalle
        $cis = @($d.Collectors) | Where-Object { $_.Id -eq 'compliance' -and $_.Ok } | Select-Object -First 1
        $q = @($d.QuickCheck)
        $out.estado = $r.Estado; $out.riesgo = $r.Riesgo; $out.nivel = $r.NivelRiesgo
        $out.criticos = $d.Riesgo.Criticos; $out.altos = $d.Riesgo.Altos; $out.hallazgos = $r.Hallazgos
        $out.cumplimientoCIS = $(if ($cis) { $cis.Data.Resumen.CumplimientoPct } else { $null })
        $out.semaforo = [ordered]@{ pasa = @($q | Where-Object Estado -eq 'PASA').Count; aviso = @($q | Where-Object Estado -eq 'AVISO').Count; falla = @($q | Where-Object Estado -eq 'FALLA').Count }
        $out.prioritarios = @($d.Hallazgos | Where-Object { $_.Gravedad -in 'Crítica', 'Alta' } | Select-Object -First 10 | ForEach-Object { [ordered]@{ gravedad = $_.Gravedad; categoria = $_.Categoria; hallazgo = $_.Hallazgo } })
        $out.nuevos = $r.Nuevos; $out.resueltos = $r.Resueltos
        $out.informe = $r.Informe; $out.carpeta = $r.Carpeta
        $code = Get-FerRmmExitCode -Findings $d.Hallazgos -Status $r.Estado -FailOn $FailOn
        if ($CopyTo) {
            try {
                $rel = $r.Carpeta.Substring($ReportsRoot.TrimEnd('\').Length).TrimStart('\')
                $dest = Join-Path $CopyTo $rel
                New-Item -ItemType Directory -Path (Split-Path $dest -Parent) -Force | Out-Null
                Copy-Item -LiteralPath $r.Carpeta -Destination $dest -Recurse -Force
                $out.copiadoA = $dest
            }
            catch { $out.errorCopia = $_.Exception.Message; if ($code -eq 0) { $code = 2 } }
        }
    }
    catch { $out.estado = 'Fallo'; $out.error = $_.Exception.Message; $code = 3 }
    $out.codigoSalida = $code
    $out.significado = $script:RmmExitCodes[$code]
    $obj = [pscustomobject]$out
    if ($NoExit) { return $obj }
    try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch { }
    [Console]::Out.WriteLine(($obj | ConvertTo-Json -Depth 5))
    exit $code
}
