# catalog.ps1 - catálogos de datos (carpeta catalog\): ajustes, paquetes, reglas, forense y análisis de rarezas.
# Patrón "configuración como datos" (WinUtil, Velociraptor, PingCastle): añadir un ajuste, un paquete o una regla
# es editar un JSON, sin tocar el código. Cada catálogo se valida al cargarlo para fallar pronto y con un mensaje claro.

$script:CatalogCache = @{}

$script:CatalogValidators = @{
    tweaks   = {
        param($c)
        $ids = @{}
        foreach ($t in @($c.tweaks)) {
            if (-not $t.Id -or $t.Id -notmatch '^[A-Za-z][A-Za-z0-9]+$') { throw "Ajuste con Id no válido: '$($t.Id)'." }
            if ($ids.ContainsKey($t.Id)) { throw "Ajuste repetido: $($t.Id)." }; $ids[$t.Id] = $true
            if (-not $t.Title) { throw "El ajuste $($t.Id) no tiene título." }
            if (-not @($t.Registry).Count) { throw "El ajuste $($t.Id) no tiene valores de registro." }
            foreach ($r in $t.Registry) {
                if ($r.Path -notmatch '^HKLM:\\') { throw "El ajuste $($t.Id) usa '$($r.Path)': solo se admite HKLM (en remoto HKCU sería el usuario de la conexión)." }
                if ($r.Type -notin 'DWord', 'String', 'QWord') { throw "El ajuste $($t.Id) usa el tipo '$($r.Type)' (admitidos: DWord, String, QWord)." }
                if (-not $r.Name) { throw "El ajuste $($t.Id) tiene un valor sin nombre." }
            }
        }
    }
    bundles  = {
        param($c)
        foreach ($b in @($c.bundles)) {
            if ($b.Id -notmatch '^[a-z0-9\-]+$') { throw "Paquete con Id no válido: '$($b.Id)' (minúsculas, números y guiones)." }
            foreach ($p in @($b.Packages)) { if ($p -notmatch '^[A-Za-z0-9][\w\.\-\+]{1,99}$') { throw "Id de winget no válido en '$($b.Id)': $p" } }
            if (-not @($b.Packages).Count) { throw "El paquete $($b.Id) está vacío." }
        }
    }
    rules    = {
        param($c)
        foreach ($r in @($c.rules)) {
            try { [void][regex]::new([string]$r.Pattern) } catch { throw "Regla $($r.Id): patrón no válido ($($_.Exception.Message))." }
            if ($r.Severity -notin 'Crítica', 'Alta', 'Media', 'Baja', 'Info') { throw "Regla $($r.Id): gravedad '$($r.Severity)' no válida." }
        }
        if (-not $c.defaults.'*') { throw 'Las reglas necesitan un valor por defecto "*".' }
    }
    forensic = {
        param($c)
        if (-not @($c.Logs).Count) { throw 'El catálogo forense no tiene registros de eventos.' }
        try { [void][regex]::new([string]$c.Exclude) } catch { throw "Exclude no es una expresión regular válida." }
        foreach ($f in @($c.Files)) { if (-not $f.Name -or -not $f.Path -or $f.Folder -notmatch '^[a-z0-9\-]+$') { throw "Objetivo forense incompleto: $($f.Name)" } }
    }
    stacking = {
        param($c)
        foreach ($s in @($c.stacks)) { if (-not $s.Collector -or -not $s.Table -or -not @($s.Columns).Count) { throw "Entrada de rarezas incompleta: $($s.Title)" } }
    }
    netscan  = {
        param($c)
        $ids = @{}
        foreach ($p in @($c.profiles)) {
            if ($p.Id -notmatch '^[a-z]+$') { throw "Perfil de Nmap con Id no válido: '$($p.Id)'." }
            if ($ids.ContainsKey($p.Id)) { throw "Perfil de Nmap repetido: $($p.Id)." }; $ids[$p.Id] = $true
            if (-not @($p.Args).Count) { throw "El perfil $($p.Id) no tiene argumentos." }
            # Lo que nunca debe hacer un perfil: escribir fuera de la carpeta del informe ni usar scripts que alteran el destino.
            foreach ($a in @($p.Args) + @($p.AdminArgs)) {
                if ([string]$a -match '^-o[NXGSA]|^--(resume|datadir|script-args-file|iL|excludefile)') { throw "El perfil $($p.Id) usa '$a', que no está permitido." }
            }
            $sc = @($p.Args) + @($p.AdminArgs); $i = [array]::IndexOf($sc, '--script')
            if ($i -ge 0 -and [string]$sc[$i + 1] -notmatch 'not \(intrusive') { throw "El perfil $($p.Id) debe excluir los scripts intrusivos de Nmap." }
        }
        foreach ($k in @($c.ports)) { if ([int]$k.Port -lt 1 -or [int]$k.Port -gt 65535 -or $k.Proto -notin 'tcp', 'udp' -or -not $k.Text) { throw "Puerto mal definido: $($k.Port)/$($k.Proto)." } }
        foreach ($t in @($c.traffic)) { if ($t.Protocol -notmatch '^[a-z0-9\-]+$' -or -not $t.Title) { throw "Protocolo de tráfico mal definido: $($t.Protocol)." } }
    }
    lifecycle = {
        param($c)
        foreach ($k in 'windows', 'ltsc', 'server') {
            foreach ($w in @($c.$k)) {
                if ([int]$w.Build -le 0 -or -not $w.Name) { throw "Ciclo de vida: entrada incompleta en $k ($($w.Name))." }
                foreach ($d in @($w.HomePro, $w.Enterprise, $w.End) | Where-Object { $_ }) { if ($d -notmatch '^\d{4}-\d{2}-\d{2}$') { throw "Ciclo de vida: fecha no válida '$d' en $($w.Name)." } }
            }
        }
        foreach ($o in @($c.office)) { try { [void][regex]::new([string]$o.Match) } catch { throw "Ciclo de vida: patrón no válido en $($o.Name)." } }
    }
    baseline  = {
        param($c)
        $ids = @{}
        foreach ($x in @($c.controls)) {
            if ($x.Id -notmatch '^CIS-[\w\.]+$') { throw "Control con Id no válido: '$($x.Id)'." }
            if ($ids.ContainsKey($x.Id)) { throw "Control repetido: $($x.Id)." }; $ids[$x.Id] = $true
            if ($x.Kind -notin 'Registry', 'SecPol', 'AuditPol', 'Firewall', 'MpPreference', 'EventLog', 'Service') { throw "Control $($x.Id): tipo '$($x.Kind)' no admitido." }
            if ($x.Op -notin 'eq', 'ne', 'ge', 'le', 'range', 'bits', 'countge') { throw "Control $($x.Id): operación '$($x.Op)' no admitida." }
            if ($x.Op -eq 'range' -and @($x.Value).Count -ne 2) { throw "Control $($x.Id): 'range' necesita [mínimo, máximo]." }
            if ($x.Priority -notin 'alta', 'media', 'baja') { throw "Control $($x.Id): prioridad '$($x.Priority)' no válida." }
            if ($x.Kind -eq 'Registry' -and $x.Path -notmatch '^HKLM:\\') { throw "Control $($x.Id): solo se leen claves de HKLM." }
            if (-not $x.Title -or -not $x.Area -or (-not $x.Name -and $x.Kind -ne 'AuditPol')) { throw "Control $($x.Id) incompleto." }
            if ($x.Kind -eq 'AuditPol' -and $x.Guid -notmatch '^\{[0-9A-Fa-f\-]{36}\}$') { throw "Control $($x.Id): GUID de auditoría no válido." }
        }
    }
}

function Get-FerCatalog {
    # Lee y valida un catálogo (con caché: se lee una vez por sesión).
    param([Parameter(Mandatory)][ValidateSet('tweaks', 'bundles', 'rules', 'forensic', 'stacking', 'netscan', 'lifecycle', 'baseline')][string]$Name, [switch]$NoCache)
    if (-not $NoCache -and $script:CatalogCache.ContainsKey($Name)) { return $script:CatalogCache[$Name] }
    $f = Join-Path $script:Root "catalog\$Name.json"
    Assert-FerRoot
    if (-not (Test-Path -LiteralPath $f)) { throw "Falta el catálogo $f." }
    try { $c = [IO.File]::ReadAllText($f, [Text.Encoding]::UTF8) | ConvertFrom-Json } catch { throw "El catálogo $Name.json no es JSON válido: $($_.Exception.Message)" }
    & $script:CatalogValidators[$Name] $c
    $script:CatalogCache[$Name] = $c
    $c
}

function Get-FerTweak {
    <#
    .SYNOPSIS
        Lista los ajustes del sistema (catalog\tweaks.json) que se pueden aplicar y deshacer con Invoke-FerExec.
    .EXAMPLE
        Get-FerTweak | Format-Table Id, Categoria, Titulo
    #>
    [CmdletBinding()] param([string[]]$Id)
    foreach ($t in @((Get-FerCatalog tweaks).tweaks)) {
        if ($Id -and $t.Id -notin $Id) { continue }
        [pscustomobject]@{ Id = $t.Id; Titulo = $t.Title; Categoria = $t.Category; Descripcion = $t.Description; Reinicio = [bool]$t.Reboot; Valores = @($t.Registry).Count }
    }
}

function Get-FerBundle {
    <#
    .SYNOPSIS
        Lista los paquetes de programas (catalog\bundles.json) que se instalan de una vez con winget.
    .EXAMPLE
        Get-FerBundle
    #>
    [CmdletBinding()] param()
    foreach ($b in @((Get-FerCatalog bundles).bundles)) {
        [pscustomobject]@{ Id = $b.Id; Titulo = $b.Title; Descripcion = $b.Description; Programas = (@($b.Packages) -join ', ') }
    }
}
