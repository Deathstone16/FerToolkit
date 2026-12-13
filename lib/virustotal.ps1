# virustotal.ps1 - consultas de hashes a VirusTotal desde el equipo del técnico

#region ---- VirusTotal (se consulta desde TU equipo; solo se envian hashes) ----
function Get-FerVtKey {
    param([securestring]$VtKey)
    # Orden: parámetro -VtKey, variable de entorno FER_VT_KEY (solo de la sesión), o se pide oculta. Nunca se guarda en disco.
    if (-not $VtKey -and $env:FER_VT_KEY) { return $env:FER_VT_KEY }
    $sec = $VtKey
    if (-not $sec) { $sec = Read-Host -Prompt 'Clave API de VirusTotal' -AsSecureString }
    (New-Object System.Management.Automation.PSCredential 'vt', $sec).GetNetworkCredential().Password
}

function Invoke-FerVtLookup {
    param([object[]]$Candidates, [string]$ApiKey, [int]$Max = 40)
    $out = New-Object System.Collections.ArrayList
    $list = @($Candidates | Select-Object -First $Max)
    $i = 0
    foreach ($c in $list) {
        $i++
        Write-Progress -Activity 'Consultando VirusTotal (solo hashes)' -Status "$i de $($list.Count)" -PercentComplete (100 * $i / [math]::Max($list.Count, 1))
        $row = [ordered]@{ Hash = $c.Hash; Origen = $c.Origen; Ruta = $c.Ruta; Estado = 'Error'; Maliciosos = 0; Sospechosos = 0; Limpios = 0; SinDeteccion = 0; Nombre = ''; Enlace = "https://www.virustotal.com/gui/file/$($c.Hash)" }
        $done = $false; $tries = 0
        while (-not $done -and $tries -lt 2) {
            $tries++
            try {
                $r = Invoke-RestMethod -Uri "https://www.virustotal.com/api/v3/files/$($c.Hash)" -Headers @{ 'x-apikey' = $ApiKey } -TimeoutSec 30 -ErrorAction Stop
                $s = $r.data.attributes.last_analysis_stats
                $row.Maliciosos = [int]$s.malicious; $row.Sospechosos = [int]$s.suspicious; $row.Limpios = [int]$s.harmless; $row.SinDeteccion = [int]$s.undetected
                $row.Nombre = [string]$r.data.attributes.meaningful_name
                $row.Estado = if ($row.Maliciosos -gt 0) { 'Malicioso' } elseif ($row.Sospechosos -gt 0) { 'Sospechoso' } else { 'Sin detecciones' }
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

function New-FerVtCollector {
    # Convierte los resultados de VirusTotal en un "recolector" más del informe (mismo formato que el resto).
    param([object[]]$Vt)
    $vt = @($Vt)
    $flags = @($vt | Where-Object { $_.Maliciosos -gt 0 } | ForEach-Object { "VirusTotal: $($_.Maliciosos) motores marcan como malicioso $($_.Ruta) [$($_.Origen)] hash $($_.Hash)" })
    $flags += @($vt | Where-Object { $_.Maliciosos -eq 0 -and $_.Sospechosos -gt 0 } | ForEach-Object { "VirusTotal: $($_.Sospechosos) motores lo marcan sospechoso: $($_.Ruta) [$($_.Origen)]" })
    [pscustomobject]@{
        Id = 'virustotal'; Title = 'VirusTotal'; Ok = $true; Seconds = 0; Error = $null; Flags = $flags
        Data = [pscustomobject]@{ Resumen = [pscustomobject]@{ Consultados = $vt.Count; Maliciosos = @($vt | Where-Object { $_.Maliciosos -gt 0 }).Count; Desconocidos = @($vt | Where-Object { $_.Estado -like 'Desconocido*' }).Count } }
    }
}

function Get-FerVtCandidates {
    param([object[]]$Results)
    $c = New-Object System.Collections.ArrayList
    $seen = @{}
    $add = { param($h, $origen, $ruta) if ($h -and -not $seen.ContainsKey($h)) { $seen[$h] = $true; [void]$c.Add([pscustomobject]@{ Hash = $h; Origen = $origen; Ruta = $ruta }) } }
    $dl = $Results | Where-Object { $_.Id -eq 'downloads' -and $_.Ok }
    if ($dl) {
        foreach ($f in @($dl.Data.Files | Where-Object { $_.Riesgoso -and $_.SHA256 -and $_.Firma -ne 'Valid' })) { & $add $f.SHA256 'Descargas (sin firma válida)' $f.Ruta }
    }
    $ps = $Results | Where-Object { $_.Id -eq 'persistence' -and $_.Ok }
    if ($ps) {
        foreach ($x in @($ps.Data.RunKeys) + @($ps.Data.Startup) + @($ps.Data.Tasks)) { if ($x.Revisar -and $x.SHA256) { & $add $x.SHA256 'Persistencia' $x.Ruta } }
    }
    $pr = $Results | Where-Object { $_.Id -eq 'processes' -and $_.Ok }
    if ($pr) { foreach ($x in @($pr.Data.Processes | Where-Object { $_.Revisar -and $_.SHA256 })) { & $add $x.SHA256 'Proceso' $x.Ruta } }
    if ($dl) { foreach ($f in @($dl.Data.Files | Where-Object { $_.Riesgoso -and $_.SHA256 })) { & $add $f.SHA256 'Descargas' $f.Ruta } }
    @($c)
}
#endregion
