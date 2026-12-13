# virustotal.ps1 - consultas de hashes a VirusTotal desde el equipo del técnico

#region ---- VirusTotal (se consulta desde TU equipo; solo se envian hashes) ----
function Get-FerVtKey {
    param([securestring]$VtKey)
    # Orden: parámetro -VtKey, variable de entorno FER_VT_KEY (solo de la sesión), o se pide oculta. Nunca se guarda en disco.
    if (-not $VtKey -and $env:FER_VT_KEY) { return $env:FER_VT_KEY }
    $sec = $VtKey
    if (-not $sec) {
        if ([Console]::IsInputRedirected) { $sec = Read-Host -Prompt 'Clave API de VirusTotal' -AsSecureString }
        else { $sec = Read-FerMaskedLine 'Clave API de VirusTotal' }
    }
    (New-Object System.Management.Automation.PSCredential 'vt', $sec).GetNetworkCredential().Password
}

function Read-FerMaskedLine {
    <#
        Lee un secreto tecla a tecla mostrando asteriscos y devuelve un SecureString.
        Read-Host -AsSecureString no acepta Ctrl+V en la consola clásica de Windows; aquí Ctrl+V y Shift+Insert
        leen el portapapeles, y el clic derecho o el pegado de Windows Terminal llegan como teclas normales.
        Enter termina, Retroceso borra, Esc borra todo. KeySource y ClipboardSource existen para las pruebas.
    #>
    param(
        [string]$Prompt,
        [scriptblock]$KeySource = { [Console]::ReadKey($true) },
        [scriptblock]$ClipboardSource = { try { Get-Clipboard -Raw -ErrorAction Stop } catch { '' } }
    )
    Write-Host "  ${Prompt}: " -NoNewline
    $s = New-Object System.Security.SecureString
    while ($true) {
        $k = & $KeySource
        if ($k.Key -eq [ConsoleKey]::Enter) { break }
        $ctrl = ($k.Modifiers -band [ConsoleModifiers]::Control) -ne 0
        $shift = ($k.Modifiers -band [ConsoleModifiers]::Shift) -ne 0
        if (($ctrl -and $k.Key -eq [ConsoleKey]::V) -or [int]$k.KeyChar -eq 22 -or ($shift -and $k.Key -eq [ConsoleKey]::Insert)) {
            $clip = [string](& $ClipboardSource)
            foreach ($c in $clip.Trim().ToCharArray()) { if (-not [char]::IsControl($c)) { $s.AppendChar($c); Write-Host '*' -NoNewline } }
            continue
        }
        if ($k.Key -eq [ConsoleKey]::Backspace) {
            if ($s.Length -gt 0) { $s.RemoveAt($s.Length - 1); Write-Host "`b `b" -NoNewline }
            continue
        }
        if ($k.Key -eq [ConsoleKey]::Escape) {
            Write-Host ("`b `b" * $s.Length) -NoNewline
            $s.Clear()
            continue
        }
        # Saltos de línea o espacios del pegado no forman parte de la clave
        if (-not [char]::IsControl($k.KeyChar) -and -not [char]::IsWhiteSpace($k.KeyChar)) { $s.AppendChar($k.KeyChar); Write-Host '*' -NoNewline }
    }
    Write-Host ''
    $s.MakeReadOnly()
    $s
}

function Invoke-FerVtLookup {
    param([object[]]$Candidates, [string]$ApiKey, [int]$Max = 40)
    $out = New-Object System.Collections.ArrayList
    $list = @($Candidates | Select-Object -First $Max)
    $i = 0
    foreach ($c in $list) {
        $i++
        Write-Progress -Activity 'Consultando VirusTotal (solo hashes)' -Status "$i de $($list.Count)" -PercentComplete (100 * $i / [math]::Max($list.Count, 1))
        $row = [ordered]@{ Hash = $c.Hash; Origen = $c.Origen; Ruta = $c.Ruta; Estado = 'Error'; Veredicto = ''; Maliciosos = 0; Sospechosos = 0; Limpios = 0; SinDeteccion = 0; Total = 0
            Etiqueta = ''; FirmaLocal = $(if ($c.PSObject.Properties['Firma']) { [string]$c.Firma } else { '' }); FirmaVT = ''; Firmante = ''; Nombre = ''; Enlace = "https://www.virustotal.com/gui/file/$($c.Hash)" }
        $done = $false; $tries = 0
        while (-not $done -and $tries -lt 2) {
            $tries++
            try {
                $r = Invoke-RestMethod -Uri "https://www.virustotal.com/api/v3/files/$($c.Hash)" -Headers @{ 'x-apikey' = $ApiKey } -TimeoutSec 30 -ErrorAction Stop
                $s = $r.data.attributes.last_analysis_stats
                $row.Maliciosos = [int]$s.malicious; $row.Sospechosos = [int]$s.suspicious; $row.Limpios = [int]$s.harmless; $row.SinDeteccion = [int]$s.undetected
                $at = $r.data.attributes
                $row.Total = $row.Maliciosos + $row.Sospechosos + $row.Limpios + $row.SinDeteccion
                $row.Nombre = [string]$at.meaningful_name
                if ($at.popular_threat_classification) { $row.Etiqueta = [string]$at.popular_threat_classification.suggested_threat_label }
                if ($at.signature_info) {
                    $row.FirmaVT = [string]$at.signature_info.verified
                    $row.Firmante = [string](([string]$at.signature_info.signers -split ';')[0]).Trim()
                }
                $row.Veredicto = Get-FerVtVerdict -Malicious $row.Maliciosos -Suspicious $row.Sospechosos -Signed (($row.FirmaLocal -eq 'Valid') -or ($row.FirmaVT -eq 'Signed'))
                $row.Estado = $row.Veredicto
                $done = $true
            }
            catch {
                $code = 0
                if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
                if ($code -eq 404) { $row.Estado = 'Desconocido para VT'; $done = $true }
                elseif ($code -eq 429) { Write-FerLog 'VirusTotal: límite de consultas, esperando 60 s...' 'WARN'; Start-Sleep -Seconds 60 }
                elseif ($code -in 401, 403) { Write-FerLog 'VirusTotal: clave rechazada. Se detienen las consultas.' 'ERROR'; $row.Estado = 'Clave rechazada'; [void]$out.Add([pscustomobject]$row); Write-Progress -Activity 'Consultando VirusTotal' -Completed; return @($out) }
                else { $row.Estado = "Error: $($_.Exception.Message)"; $done = $true }
            }
        }
        [void]$out.Add([pscustomobject]$row)
        if ($i -lt $list.Count) { Start-Sleep -Seconds 16 }   # cuenta gratuita: 4 consultas/minuto
    }
    Write-Progress -Activity 'Consultando VirusTotal' -Completed
    @($out)
}

function Get-FerVtVerdict {
    # Veredicto según cuántos motores lo detectan (de unos 60-70) y si el archivo está firmado. 1-3 detecciones son
    # casi siempre falsos positivos de motores heurísticos (instaladores, herramientas de red, programas poco comunes).
    #   Malicioso     >= 10 motores (aunque esté firmado: hay malware con certificados robados)
    #   Probable      4-9 motores sin firma válida
    #   Dudoso        1-3 sin firma, o 4-9 firmado
    #   Falso positivo probable  1-3 con firma válida
    param([int]$Malicious, [int]$Suspicious, [bool]$Signed)
    if ($Malicious -ge 10) { return 'Malicioso' }
    if ($Malicious -ge 4) { if ($Signed) { return 'Dudoso' } else { return 'Probable amenaza' } }
    if ($Malicious -ge 1) { if ($Signed) { return 'Falso positivo probable' } else { return 'Dudoso' } }
    if ($Suspicious -ge 3 -and -not $Signed) { return 'Dudoso' }
    if ($Suspicious -gt 0) { return 'Falso positivo probable' }
    'Sin detecciones'
}

function Format-FerVtFlag {
    param($Row)
    $n = "$($Row.Maliciosos)$(if ($Row.Total) { " de $($Row.Total)" }) motores"
    if ($Row.Maliciosos -eq 0) { $n = "$($Row.Sospechosos)$(if ($Row.Total) { " de $($Row.Total)" }) motores (sospechoso)" }
    $label = if ($Row.Etiqueta) { ", etiqueta '$($Row.Etiqueta)'" } else { '' }
    $signer = if ($Row.Firmante) { " firmado por $($Row.Firmante)" } elseif ($Row.FirmaLocal -eq 'Valid') { ' con firma válida' } else { '' }
    $where = "$($Row.Ruta) [$($Row.Origen)] hash $($Row.Hash)"
    switch ($Row.Veredicto) {
        'Malicioso' { "VirusTotal: detectado como malicioso por $n$label. $where" }
        'Probable amenaza' { "VirusTotal: probable amenaza, $n lo detectan$label. Revisar y aislar si no es conocido. $where" }
        'Dudoso' { "VirusTotal: pocas detecciones ($n$label), suele ser un falso positivo; confirmar que se descargó del sitio oficial. $where" }
        'Falso positivo probable' { "VirusTotal: $n en un archivo$signer, falso positivo casi seguro. $where" }
        default { $null }
    }
}

function New-FerVtCollector {
    # Convierte los resultados de VirusTotal en un "recolector" más del informe (mismo formato que el resto).
    param([object[]]$Vt)
    $vt = @($Vt)
    foreach ($v in $vt) { if (-not $v.PSObject.Properties['Veredicto'] -or -not $v.Veredicto) { $v | Add-Member -NotePropertyName Veredicto -NotePropertyValue (Get-FerVtVerdict -Malicious $v.Maliciosos -Suspicious $v.Sospechosos -Signed ($v.PSObject.Properties['FirmaLocal'] -and $v.FirmaLocal -eq 'Valid')) -Force } }
    $flags = @($vt | ForEach-Object { Format-FerVtFlag $_ } | Where-Object { $_ })
    [pscustomobject]@{
        Id = 'virustotal'; Title = 'VirusTotal'; Ok = $true; Seconds = 0; Error = $null; Flags = $flags
        Data = [pscustomobject]@{ Resumen = [pscustomobject]@{ Consultados = $vt.Count; Maliciosos = @($vt | Where-Object { $_.Veredicto -in 'Malicioso', 'Probable amenaza' }).Count; ConDeteccionesDudosas = @($vt | Where-Object { $_.Veredicto -in 'Dudoso', 'Falso positivo probable' }).Count; Desconocidos = @($vt | Where-Object { $_.Estado -like 'Desconocido*' }).Count } }
    }
}

function Get-FerVtCandidates {
    param([object[]]$Results)
    $c = New-Object System.Collections.ArrayList
    $seen = @{}
    $add = { param($h, $origen, $ruta, $firma) if ($h -and -not $seen.ContainsKey($h)) { $seen[$h] = $true; [void]$c.Add([pscustomobject]@{ Hash = $h; Origen = $origen; Ruta = $ruta; Firma = [string]$firma }) } }
    $dl = $Results | Where-Object { $_.Id -eq 'downloads' -and $_.Ok }
    if ($dl) {
        foreach ($f in @($dl.Data.Files | Where-Object { $_.Riesgoso -and $_.SHA256 -and $_.Firma -ne 'Valid' })) { & $add $f.SHA256 'Descargas (sin firma válida)' $f.Ruta $f.Firma }
    }
    $ps = $Results | Where-Object { $_.Id -eq 'persistence' -and $_.Ok }
    if ($ps) {
        foreach ($x in @($ps.Data.RunKeys) + @($ps.Data.Startup) + @($ps.Data.Tasks)) { if ($x.Revisar -and $x.SHA256) { & $add $x.SHA256 'Persistencia' $x.Ruta $x.Firma } }
    }
    $pr = $Results | Where-Object { $_.Id -eq 'processes' -and $_.Ok }
    if ($pr) { foreach ($x in @($pr.Data.Processes | Where-Object { $_.Revisar -and $_.SHA256 })) { & $add $x.SHA256 'Proceso' $x.Ruta $x.Firma } }
    if ($dl) { foreach ($f in @($dl.Data.Files | Where-Object { $_.Riesgoso -and $_.SHA256 })) { & $add $f.SHA256 'Descargas' $f.Ruta $f.Firma } }
    @($c)
}
#endregion
