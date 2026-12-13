# Análisis de descargas: origen (Zone.Identifier), firma, hash y escaneo de Defender (solo lee; el escaneo no modifica archivos si ya hay política de solo detección)
# NOTA: Start-MpScan puede aplicar la acción por defecto de Defender (cuarentena) sobre detecciones reales. Se puede omitir con -NoDefenderScan.
$riskyExt = 'exe', 'dll', 'msi', 'msix', 'scr', 'com', 'bat', 'cmd', 'ps1', 'vbs', 'vbe', 'js', 'jse', 'wsf', 'hta', 'lnk', 'iso', 'img', 'jar', 'reg', 'cpl', 'docm', 'xlsm', 'pptm', 'zip', 'rar', '7z'
$sigExt = 'exe', 'dll', 'msi', 'scr', 'ps1', 'sys', 'cpl'
$maxFiles = 3000; $maxHashMB = 200
$sinceDays = [int]$Opts.DownloadsDays
$cutoff = if ($sinceDays -gt 0) { (Get-Date).AddDays(-$sinceDays) } else { [datetime]::MinValue }

$dirs = @(); $files = New-Object System.Collections.ArrayList
foreach ($u in Get-UserProfiles) {
    $dl = Join-Path $u.FullName 'Downloads'
    if (-not (Test-Path -LiteralPath $dl)) { continue }
    $dirs += $dl
    foreach ($f in Get-ChildItem -LiteralPath $dl -File -Recurse -Force) {
        if ($files.Count -ge $maxFiles) { break }
        if ($f.LastWriteTime -lt $cutoff -and $f.CreationTime -lt $cutoff) { continue }
        $ext = $f.Extension.TrimStart('.').ToLower()
        $zone = Get-Content -LiteralPath $f.FullName -Stream Zone.Identifier -Raw
        $hostUrl = ''; $ref = ''
        if ($zone -match 'HostUrl=(.+)') { $hostUrl = $Matches[1].Trim() }
        if ($zone -match 'ReferrerUrl=(.+)') { $ref = $Matches[1].Trim() }
        $sig = ''; $hash = ''
        if ($f.Length -le ($maxHashMB * 1MB)) { $hash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash }
        if ($ext -in $sigExt) { $sig = [string](Get-AuthenticodeSignature -LiteralPath $f.FullName).Status }
        [void]$files.Add([pscustomobject]@{
            Usuario = $u.Name; Archivo = $f.Name; Ruta = $f.FullName; Ext = $ext; KB = [math]::Round($f.Length / 1KB)
            Creado = $f.CreationTime; Modificado = $f.LastWriteTime; Firma = $sig; SHA256 = $hash
            DescargadoDe = $hostUrl; Referente = $ref; ConMarcaWeb = [bool]$zone
            Riesgoso = ($ext -in $riskyExt); DobleExtension = [bool]($f.Name -match '\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|zip)\.(exe|scr|com|bat|cmd|js|vbs|lnk|hta)$')
        })
    }
}

# Escaneo con Defender de las carpetas de Descargas
$scanState = 'Omitido'
$scanStart = Get-Date
if ($Opts.DefenderScan -and (Get-Command Start-MpScan -ErrorAction SilentlyContinue) -and (Get-MpComputerStatus).AntivirusEnabled) {
    $scanState = 'Ejecutado'
    foreach ($d in $dirs) {
        try { Start-MpScan -ScanType CustomScan -ScanPath $d -ErrorAction Stop } catch { $scanState = "Parcial: $($_.Exception.Message)" }
    }
}
elseif ($Opts.DefenderScan) { $scanState = 'No disponible (Defender inactivo o hay otro antivirus)' }

$threats = @(Get-MpThreatDetection | Where-Object { $_.Resources -match '(?i)\\Downloads\\' -or $_.InitialDetectionTime -ge $scanStart.AddMinutes(-1) } |
    Select-Object InitialDetectionTime, ThreatID, ProcessName, Resources, ActionSuccess)

# --- hallazgos ---
foreach ($f in $files) {
    if ($f.DobleExtension) { Add-Flag "Descarga con doble extensión: $($f.Ruta)" }
    if ($f.Riesgoso -and $f.Ext -in $sigExt -and $f.Firma -and $f.Firma -ne 'Valid') { Add-Flag "Descarga ejecutable sin firma válida ($($f.Firma)): $($f.Ruta) origen=$($f.DescargadoDe)" }
}
if ($threats.Count) { Add-Flag "Defender detectó $($threats.Count) amenazas relacionadas con Descargas." }
if ($files.Count -ge $maxFiles) { Add-Flag "Descargas: se analizaron solo los primeros $maxFiles archivos." }

New-Result ([pscustomobject]@{
    Resumen = [pscustomobject]@{ Carpetas = $dirs.Count; Archivos = $files.Count; Riesgosos = @($files | Where-Object Riesgoso).Count; EscaneoDefender = $scanState; Detecciones = $threats.Count }
    Threats = $threats
    Files = @($files | Sort-Object Modificado -Descending)
})
