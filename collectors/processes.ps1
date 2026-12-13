# Procesos en ejecución con firma y hash (solo lectura)
$procs = @(Get-CimInstance Win32_Process | ForEach-Object {
    $t = Get-FileTrust $_.ExecutablePath
    $owner = ''
    [pscustomobject]@{
        PID = $_.ProcessId; PPID = $_.ParentProcessId; Nombre = $_.Name; Ruta = $_.ExecutablePath
        Firma = $t.Signature; Firmante = $t.Signer; SHA256 = $t.SHA256; RutaRiesgosa = $t.Risky; Revisar = $t.Review
        LineaComando = $_.CommandLine
    }
})

foreach ($g in ($procs | Where-Object { $_.Revisar -and $_.Ruta } | Group-Object Ruta)) {
    $first = $g.Group[0]
    Add-Flag "Proceso sin firma válida ($($first.Firma)): $($first.Nombre) x$($g.Count) en $($first.Ruta)"
}
foreach ($p in $procs) {
    if ($p.LineaComando -match '(?i)-enc(odedcommand)?\s|FromBase64String|IEX\s*\(|DownloadString|-w(indowstyle)?\s+hidden') {
        Add-Flag "Línea de comando sospechosa en $($p.Nombre) (PID $($p.PID)): $([string]$p.LineaComando.Substring(0, [math]::Min(160, $p.LineaComando.Length)))"
    }
}

# Procesos padre/hijo inusuales (Office/navegador lanzando intérpretes)
$byPid = @{}; foreach ($p in $procs) { $byPid[[int]$p.PID] = $p }
foreach ($p in $procs) {
    $par = $byPid[[int]$p.PPID]
    if ($par -and $par.Nombre -match '^(winword|excel|powerpnt|outlook|acrord32|chrome|msedge|firefox)\.exe$' -and $p.Nombre -match '^(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32)\.exe$') {
        Add-Flag "Cadena inusual: $($par.Nombre) lanzó $($p.Nombre) (PID $($p.PID))."
    }
}

New-Result ([pscustomobject]@{ Processes = $procs })
