# quickcheck.ps1 - comprobación rápida: semáforo PASA / AVISO / FALLA de los controles básicos que cualquier cliente
# entiende (antivirus, firewall, cifrado, parches, soporte, activación...). Se calcula EN TU EQUIPO a partir de los datos
# que ya trajeron los recolectores (system, hardening, inventory): no ejecuta nada nuevo en el destino.

function Get-FerQuickCheck {
    param([object[]]$Collectors)
    $get = { param($id) $c = @($Collectors) | Where-Object { $_.Id -eq $id -and $_.Ok } | Select-Object -First 1; if ($c) { $c.Data } else { $null } }
    $sys = & $get 'system'; $hard = & $get 'hardening'; $inv = & $get 'inventory'
    if (-not $sys -and -not $hard -and -not $inv) { return @() }
    $rows = New-Object System.Collections.ArrayList
    function Add-Q([string]$Control, [string]$State, [string]$Detail, [string]$Fix) { [void]$rows.Add([pscustomobject]@{ Control = $Control; Estado = $State; Detalle = $Detail; QueHacer = $Fix }) }
    $setting = { param($name) if ($hard) { @($hard.Ajustes) | Where-Object { $_.Ajuste -like "$name*" } | Select-Object -First 1 } }

    if ($sys) {
        $d = $sys.Defender; $other = @($sys.Antivirus | Where-Object { $_.displayName -and $_.displayName -notmatch 'Defender' })
        if ($d -and $d.TiempoReal) { Add-Q 'Antivirus en tiempo real' 'PASA' 'Microsoft Defender activo.' '' }
        elseif ($other.Count) { Add-Q 'Antivirus en tiempo real' 'AVISO' "Otro antivirus: $(@($other.displayName) -join ', ')." 'Comprobar en su consola que está activo y actualizado.' }
        else { Add-Q 'Antivirus en tiempo real' 'FALLA' 'No hay protección en tiempo real.' 'Activar Defender o el antivirus contratado.' }
        if ($d -and $null -ne $d.EdadFirmasDias) {
            $age = [int]$d.EdadFirmasDias
            Add-Q 'Firmas del antivirus al día' $(if ($age -le 3) { 'PASA' } elseif ($age -le 7) { 'AVISO' } else { 'FALLA' }) "$age días." $(if ($age -gt 3) { 'Actualizar las firmas (Windows Update o Update-MpSignature).' })
        }
        $offFw = @($sys.Firewall | Where-Object { -not $_.Enabled })
        Add-Q 'Firewall activo' $(if ($offFw.Count) { 'FALLA' } else { 'PASA' }) $(if ($offFw.Count) { "Desactivado en: $(@($offFw.Name) -join ', ')." } else { 'Activo en todos los perfiles.' }) $(if ($offFw.Count) { 'Activar el firewall en todos los perfiles.' })
        $bl = @($sys.BitLocker) | Where-Object { $_.MountPoint -eq 'C:' -or $_.MountPoint -eq "$env:SystemDrive" } | Select-Object -First 1
        if ($bl) { Add-Q 'Disco del sistema cifrado (BitLocker)' $(if ([string]$bl.ProtectionStatus -eq 'On') { 'PASA' } else { 'FALLA' }) "Protección: $($bl.ProtectionStatus)." $(if ([string]$bl.ProtectionStatus -ne 'On') { 'Activar BitLocker (imprescindible en portátiles).' }) }
        else { Add-Q 'Disco del sistema cifrado (BitLocker)' 'AVISO' 'No se pudo leer (requiere administrador o la edición Home no lo incluye).' 'Comprobar el cifrado del dispositivo en Configuración.' }
        $last = @($sys.Hotfixes) | Where-Object { $_.InstalledOn } | Sort-Object { [datetime]$_.InstalledOn } -Descending | Select-Object -First 1
        if ($last) {
            $days = [int]((Get-Date) - [datetime]$last.InstalledOn).TotalDays
            Add-Q 'Actualizaciones de Windows' $(if ($days -le 45) { 'PASA' } elseif ($days -le 90) { 'AVISO' } else { 'FALLA' }) "Último parche hace $days días ($($last.HotFixID))." $(if ($days -gt 45) { 'Instalar las actualizaciones pendientes (Ejecutar → Windows Update).' })
        }
        $sd = @($sys.Disks) | Where-Object { $_.Unidad -eq $env:SystemDrive -or $_.Unidad -eq 'C:' } | Select-Object -First 1
        if ($sd) { Add-Q 'Espacio libre en el disco del sistema' $(if ($sd.LibrePct -ge 15) { 'PASA' } elseif ($sd.LibrePct -ge 10) { 'AVISO' } else { 'FALLA' }) "$($sd.LibreGB) GB libres ($($sd.LibrePct) %)." $(if ($sd.LibrePct -lt 15) { 'Liberar espacio (receta de limpieza de temporales).' }) }
        $adm = @($sys.Admins).Count
        Add-Q 'Pocos administradores locales' $(if ($adm -le 2) { 'PASA' } elseif ($adm -le 3) { 'AVISO' } else { 'FALLA' }) "$adm miembros en Administradores." $(if ($adm -gt 2) { 'El usuario del día a día no debería ser administrador.' })
    }
    if ($hard) {
        $uac = & $setting 'UAC activado'
        if ($uac) { Add-Q 'Control de cuentas (UAC)' $(if ($uac.Riesgo) { 'FALLA' } else { 'PASA' }) "EnableLUA = $($uac.Valor)." $(if ($uac.Riesgo) { 'Activar UAC.' }) }
        $smb1 = & $setting 'SMBv1'
        if ($smb1) { Add-Q 'SMBv1 desactivado' $(if ($smb1.Riesgo) { 'FALLA' } else { 'PASA' }) "Valor: $($smb1.Valor)." $(if ($smb1.Riesgo) { 'Desactivar SMBv1 (WannaCry).' }) }
        $rdp = & $setting 'Escritorio remoto'
        if ($rdp) { Add-Q 'Escritorio remoto protegido (NLA)' $(if ($rdp.Riesgo) { 'FALLA' } else { 'PASA' }) "$($rdp.Valor)." $(if ($rdp.Riesgo) { 'Activar NLA o desactivar RDP si no se usa.' }) }
    }
    if ($inv) {
        $r = $inv.Resumen
        if ($r.Soporte) { Add-Q 'Sistema con soporte de Microsoft' $(switch ($r.Soporte) { 'Con soporte' { 'PASA' } 'Termina pronto' { 'AVISO' } 'Sin soporte' { 'FALLA' } default { 'AVISO' } }) "$($r.Sistema) $($r.VersionWindows)$(if ($r.FinSoporte) { " · fin: $($r.FinSoporte)" })." $(if ($r.Soporte -ne 'Con soporte') { 'Planificar la actualización a una versión con soporte.' }) }
        if ($null -ne $r.WindowsActivado) { Add-Q 'Windows activado' $(if ($r.WindowsActivado) { 'PASA' } else { 'FALLA' }) "Canal: $($r.CanalLicencia)." $(if (-not $r.WindowsActivado) { 'Activar Windows con una licencia válida.' }) }
        $oldOffice = @($inv.Office | Where-Object Soporte -eq 'Sin soporte')
        if (@($inv.Office).Count) { Add-Q 'Office con soporte' $(if ($oldOffice.Count) { 'FALLA' } else { 'PASA' }) $(if ($oldOffice.Count) { "Sin soporte: $(@($oldOffice.Nombre) -join ', ')." } else { "$(@($inv.Office.Nombre | Where-Object { $_ }) -join ', ')." }) $(if ($oldOffice.Count) { 'Migrar a Microsoft 365 Apps u Office 2024.' }) }
    }
    @($rows)
}

function ConvertTo-FerQuickCheckHtml {
    param([object[]]$Rows)
    if (-not @($Rows).Count) { return '' }
    $c = @{ 'PASA' = '#067647'; 'AVISO' = '#b54708'; 'FALLA' = '#b42318' }
    $ok = @($Rows | Where-Object Estado -eq 'PASA').Count
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append("<div class='card'><h2>Comprobación rápida</h2><p><b>$ok de $(@($Rows).Count)</b> controles básicos correctos.</p><table><tr><th></th><th>Control</th><th>Estado</th><th>Detalle</th><th>Qué hacer</th></tr>")
    foreach ($r in $Rows) {
        [void]$sb.Append("<tr><td><span style='display:inline-block;width:12px;height:12px;border-radius:50%;background:$($c[$r.Estado])'></span></td><td>$(Get-FerEnc $r.Control)</td><td style='color:$($c[$r.Estado]);font-weight:600;white-space:nowrap'>$(Get-FerEnc $r.Estado)</td><td>$(Get-FerEnc $r.Detalle)</td><td>$(Get-FerEnc $r.QueHacer)</td></tr>")
    }
    [void]$sb.AppendLine('</table></div>')
    $sb.ToString()
}

function Invoke-FerQuickCheck {
    <#
    .SYNOPSIS
        Comprobación rápida de un equipo (solo lectura): semáforo PASA / AVISO / FALLA de antivirus, firewall, BitLocker,
    parches, espacio, administradores, UAC, SMBv1, Escritorio remoto, soporte de Windows y Office y activación.
    .DESCRIPTION
        Es una auditoría con los módulos system, hardening e inventory (unos 20-60 segundos). Devuelve el resumen de la
    auditoría más la tabla del semáforo en la propiedad Semaforo. Admite los mismos parámetros de conexión que Invoke-FerAudit.
    .EXAMPLE
        Invoke-FerQuickCheck PC-CLIENTE -Client 'Gestoría López'
    .EXAMPLE
        (Invoke-FerQuickCheck localhost).Semaforo | Format-Table
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)][string]$ComputerName,
        [pscredential]$Credential, [ValidateSet('WinRM', 'SSH')][string]$Transport = 'WinRM', [switch]$UseSSL,
        [ValidateSet('Default', 'Basic', 'Negotiate', 'NegotiateWithImplicitCredential', 'Credssp', 'Digest', 'Kerberos')][string]$Authentication,
        [switch]$UseCurrentUser, [switch]$SkipCertCheck, [string]$UserName, [string]$KeyFilePath, [ValidateRange(1, 65535)][int]$Port,
        [string]$Client, [string]$ReportsRoot, [switch]$ForAI, [switch]$NoCompare
    )
    $p = @{}; foreach ($k in $PSBoundParameters.Keys) { $p[$k] = $PSBoundParameters[$k] }
    $p.Modules = 'system', 'hardening', 'inventory'
    $p.PassThru = $true
    $r = Invoke-FerAudit @p
    $rows = @(Get-FerQuickCheck -Collectors $r.Detalle.Collectors)
    $out = $r | Select-Object -Property * -ExcludeProperty Detalle
    $out | Add-Member -NotePropertyName Semaforo -NotePropertyValue $rows -PassThru
}
