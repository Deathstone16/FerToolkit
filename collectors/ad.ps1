# Salud y riesgos de Active Directory (solo lectura, por LDAP, sin RSAT). Inspirado en PingCastle / Testimo.
# Apunta este módulo al CONTROLADOR DE DOMINIO: desde otro equipo, la sesión remota no puede volver a autenticarse
# contra el DC (problema del "doble salto") y las consultas LDAP fallarían.
$cs = Get-CimInstance Win32_ComputerSystem
if (-not $cs.PartOfDomain) {
    New-Result ([pscustomobject]@{ Resumen = [pscustomobject]@{ Dominio = '(equipo no unido a un dominio)'; EsControlador = $false; Consultado = $false } })
    return
}
$isDC = (Get-CimInstance Win32_OperatingSystem).ProductType -eq 2
$now = Get-Date

try {
    $rootDse = [ADSI]'LDAP://RootDSE'
    $nc = [string]$rootDse.defaultNamingContext
    if (-not $nc) { throw 'RootDSE no respondió.' }
    $schemaNc = [string]$rootDse.schemaNamingContext
    $configNc = [string]$rootDse.configurationNamingContext
    $domObj = [ADSI]"LDAP://$nc"
    $null = $domObj.distinguishedName
}
catch {
    $msg = "No se pudo consultar Active Directory desde esta sesión: $($_.Exception.Message)"
    if (-not $isDC) { $msg += ' Apunta Fer Toolkit al controlador de dominio (las credenciales no viajan a un segundo equipo).' }
    Add-Flag "AD: $msg"
    New-Result ([pscustomobject]@{ Resumen = [pscustomobject]@{ Dominio = $cs.Domain; EsControlador = $isDC; Consultado = $false; Error = $msg } })
    return
}

function Find-Ldap {
    param([string]$Filter, [string[]]$Props = @('samaccountname'), [string]$Base = $nc, [int]$Max = 0)
    $s = New-Object DirectoryServices.DirectorySearcher([ADSI]"LDAP://$Base", $Filter)
    $s.PageSize = 500
    if ($Max) { $s.SizeLimit = $Max }
    foreach ($p in $Props) { [void]$s.PropertiesToLoad.Add($p) }
    $res = $s.FindAll()
    try { foreach ($r in $res) { $r.Properties } } finally { $res.Dispose() }
}
function P($r, [string]$n) { if ($r -and $r[$n] -and $r[$n].Count) { $r[$n][0] } else { $null } }
function FT($v) { if ($v -and [int64]$v -gt 0 -and [int64]$v -lt [int64]::MaxValue) { [DateTime]::FromFileTimeUtc([int64]$v).ToLocalTime() } else { $null } }
$enabled = '(!(userAccountControl:1.2.840.113556.1.4.803:=2))'
$userF = '(objectCategory=person)(objectClass=user)'
$stale = $now.AddDays(-90).ToFileTimeUtc()

$domSid = (New-Object Security.Principal.SecurityIdentifier($domObj.objectSid[0], 0)).Value
$dnsName = (($nc -split ',') | ForEach-Object { $_ -replace '^DC=', '' }) -join '.'

# Directiva de contraseñas del dominio
$minLen = [int]$domObj.minPwdLength[0]
$lockout = [int]$domObj.lockoutThreshold[0]
$maxAgeDays = $null
try { $ma = $domObj.ConvertLargeIntegerToInt64($domObj.maxPwdAge[0]); if ($ma -ne [int64]::MinValue -and $ma -ne 0) { $maxAgeDays = [math]::Round([math]::Abs($ma) / 864000000000) } } catch { }
$maq = $domObj.'ms-DS-MachineAccountQuota'
$maq = if ($maq) { [int]$maq[0] } else { $null }

# Cuentas
$staleUsers = @(Find-Ldap "(&$userF$enabled(lastLogonTimestamp<=$stale))")
$staleComputers = @(Find-Ldap "(&(objectCategory=computer)$enabled(lastLogonTimestamp<=$stale))")
$neverExpire = @(Find-Ldap "(&$userF$enabled(userAccountControl:1.2.840.113556.1.4.803:=65536))")
$noPwdReq = @(Find-Ldap "(&$userF$enabled(userAccountControl:1.2.840.113556.1.4.803:=32))")
$asrep = @(Find-Ldap "(&$userF$enabled(userAccountControl:1.2.840.113556.1.4.803:=4194304))")
$kerbAdmins = @(Find-Ldap "(&$userF$enabled(adminCount=1)(servicePrincipalName=*)(!(samAccountName=krbtgt)))" @('samaccountname', 'serviceprincipalname'))
$unconstrained = @(Find-Ldap "(&(userAccountControl:1.2.840.113556.1.4.803:=524288)(!(primaryGroupID=516))$enabled)" @('samaccountname', 'objectclass'))

$groupRows = foreach ($g in @(@{ N = 'Domain Admins'; S = "$domSid-512" }, @{ N = 'Enterprise Admins'; S = "$domSid-519" }, @{ N = 'Schema Admins'; S = "$domSid-518" }, @{ N = 'Administrators'; S = 'S-1-5-32-544' })) {
    $gr = Find-Ldap "(objectSid=$($g.S))" @('distinguishedname') | Select-Object -First 1
    $dn = P $gr 'distinguishedname'
    if (-not $dn) { continue }
    $members = @(Find-Ldap "(&$userF(memberOf:1.2.840.113556.1.4.1941:=$dn))" @('samaccountname', 'useraccountcontrol'))
    [pscustomobject]@{ Grupo = $g.N; Miembros = $members.Count; Habilitados = @($members | Where-Object { -not ([int](P $_ 'useraccountcontrol') -band 2) }).Count; Nombres = (@($members | ForEach-Object { P $_ 'samaccountname' } | Select-Object -First 15) -join ', ') }
}
$groupRows = @($groupRows)

$krb = Find-Ldap '(samAccountName=krbtgt)' @('pwdlastset') | Select-Object -First 1
$krbAge = $null; $kd = FT (P $krb 'pwdlastset'); if ($kd) { $krbAge = [int]($now - $kd).TotalDays }
$adm = Find-Ldap "(objectSid=$domSid-500)" @('samaccountname', 'pwdlastset', 'lastlogontimestamp', 'useraccountcontrol') | Select-Object -First 1
$admPwd = FT (P $adm 'pwdlastset')

# Controladores y roles
$dcRows = @(); $domainMode = ''; $forestMode = ''; $fsmo = $null
try {
    $d = [System.DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain()
    $domainMode = [string]$d.DomainMode; $forestMode = [string]$d.Forest.ForestMode
    $dcRows = @($d.DomainControllers | ForEach-Object { [pscustomobject]@{ Controlador = $_.Name; SO = $_.OSVersion; Sitio = $_.SiteName; IP = $_.IPAddress; Roles = (@($_.Roles) -join ', ') } })
    $fsmo = [pscustomobject]@{ PDC = $d.PdcRoleOwner.Name; RID = $d.RidRoleOwner.Name; Infraestructura = $d.InfrastructureRoleOwner.Name; Esquema = $d.Forest.SchemaRoleOwner.Name; Nombres = $d.Forest.NamingRoleOwner.Name }
}
catch { }

$lapsLegacy = @(Find-Ldap '(lDAPDisplayName=ms-Mcs-AdmPwd)' @('ldapdisplayname') $schemaNc).Count -gt 0
$lapsNew = @(Find-Ldap '(lDAPDisplayName=msLAPS-PasswordExpirationTime)' @('ldapdisplayname') $schemaNc).Count -gt 0
$recycle = $false
try { $rb = [ADSI]"LDAP://CN=Recycle Bin Feature,CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services,$configNc"; $recycle = @($rb.'msDS-EnabledFeatureBL').Count -gt 0 } catch { }

# Solo en el controlador de dominio: replicación, dcdiag, servicios, hora y SYSVOL
$dcChecks = $null; $replRows = @(); $dcdiagLines = @()
if ($isDC) {
    $svc = @('NTDS', 'DNS', 'Netlogon', 'Kdc', 'DFSR', 'W32Time', 'Spooler') | ForEach-Object { $s = Get-Service -Name $_ -ErrorAction SilentlyContinue; [pscustomobject]@{ Servicio = $_; Estado = $(if ($s) { [string]$s.Status } else { 'No existe' }) } }
    $timeSrc = (& w32tm.exe /query /source 2>&1 | Out-String).Trim()
    try { $replRows = @(& repadmin.exe /showrepl * /csv 2>$null | ConvertFrom-Csv | Where-Object { $_.'Number of Failures' } | Select-Object 'Source DSA', 'Destination DSA', 'Naming Context', 'Number of Failures', 'Last Failure Time', 'Last Success Time', 'Last Failure Status') } catch { }
    $dcdiagLines = @(& dcdiag.exe /q 2>&1 | ForEach-Object { [string]$_ } | Where-Object { $_.Trim() } | Select-Object -First 60)
    $dfsr = @(Get-CimInstance -Namespace root/microsoftdfs -ClassName DfsrReplicatedFolderInfo -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Carpeta = $_.ReplicatedFolderName; Estado = $_.State } })
    $dcChecks = [pscustomobject]@{ FuenteHora = $timeSrc; Servicios = (@($svc | ForEach-Object { "$($_.Servicio)=$($_.Estado)" }) -join '; '); SYSVOL = (@($dfsr | ForEach-Object { "$($_.Carpeta)=$($_.Estado)" }) -join '; ') }
    $spool = $svc | Where-Object { $_.Servicio -eq 'Spooler' }
    if ($spool.Estado -eq 'Running') { Add-Flag 'AD: la cola de impresión está activa en el controlador de dominio (PrintNightmare; desactivarla si no imprime).' }
    foreach ($s in $svc | Where-Object { $_.Servicio -in 'NTDS', 'DNS', 'Netlogon', 'Kdc' -and $_.Estado -ne 'Running' -and $_.Estado -ne 'No existe' }) { Add-Flag "AD: el servicio $($s.Servicio) del controlador está $($s.Estado)." }
    if ($fsmo -and $fsmo.PDC -like "$env:COMPUTERNAME*" -and $timeSrc -match 'Local CMOS|Free-running|VM IC') { Add-Flag "AD: el PDC toma la hora de '$timeSrc'; debería usar un servidor NTP externo." }
    $replFail = @($replRows | Where-Object { [int]$_.'Number of Failures' -gt 0 })
    if ($replFail.Count) { Add-Flag "AD: $($replFail.Count) vínculos de replicación con errores (ver tabla Replicacion)." }
    if ($dcdiagLines.Count) { Add-Flag "AD: dcdiag informa de problemas ($($dcdiagLines.Count) líneas, ver tabla Dcdiag)." }
    foreach ($f in $dfsr | Where-Object { [int]$_.Estado -ne 4 }) { Add-Flag "AD: SYSVOL/DFSR '$($f.Carpeta)' en estado $($f.Estado) (4 = normal)." }
}

# Hallazgos
if ($asrep.Count) { Add-Flag "AD: $($asrep.Count) cuentas sin preautenticación Kerberos (AS-REP roasting): $((@($asrep | ForEach-Object { P $_ 'samaccountname' }) | Select-Object -First 5) -join ', ')." }
if ($kerbAdmins.Count) { Add-Flag "AD: $($kerbAdmins.Count) cuentas privilegiadas con SPN (Kerberoasting): $((@($kerbAdmins | ForEach-Object { P $_ 'samaccountname' }) | Select-Object -First 5) -join ', ')." }
if ($unconstrained.Count) { Add-Flag "AD: $($unconstrained.Count) cuentas no-DC con delegación sin restricciones: $((@($unconstrained | ForEach-Object { P $_ 'samaccountname' }) | Select-Object -First 5) -join ', ')." }
if ($noPwdReq.Count) { Add-Flag "AD: $($noPwdReq.Count) usuarios habilitados con 'no requiere contraseña' (PASSWD_NOTREQD)." }
if ($null -ne $krbAge -and $krbAge -gt 180) { Add-Flag "AD: la contraseña de krbtgt tiene $krbAge días (rotarla dos veces reduce el riesgo de Golden Ticket)." }
$da = $groupRows | Where-Object { $_.Grupo -eq 'Domain Admins' }
if ($da -and $da.Habilitados -gt 5) { Add-Flag "AD: $($da.Habilitados) administradores del dominio habilitados (conviene el mínimo)." }
if ($minLen -lt 8) { Add-Flag "AD: longitud mínima de contraseña del dominio = $minLen." }
if ($lockout -eq 0) { Add-Flag 'AD: el dominio no bloquea cuentas tras intentos fallidos.' }
if ($maq -gt 0) { Add-Flag "AD: cualquier usuario puede unir hasta $maq equipos al dominio (ms-DS-MachineAccountQuota)." }
if (-not $lapsLegacy -and -not $lapsNew) { Add-Flag 'AD: LAPS no está en el esquema (contraseñas de admin local sin gestionar).' }
if (-not $recycle) { Add-Flag 'AD: la papelera de reciclaje de AD está desactivada (no se pueden recuperar objetos borrados fácilmente).' }
if ($staleComputers.Count -gt 20) { Add-Flag "AD: $($staleComputers.Count) equipos habilitados sin iniciar sesión en 90 días." }
if ($staleUsers.Count -gt 20) { Add-Flag "AD: $($staleUsers.Count) usuarios habilitados sin iniciar sesión en 90 días." }
foreach ($dc in $dcRows | Where-Object { $_.SO -match '2003|2008|2012' }) { Add-Flag "AD: el controlador $($dc.Controlador) tiene un sistema sin soporte ($($dc.SO))." }

New-Result ([pscustomobject]@{
        Resumen       = [pscustomobject]@{ Dominio = $dnsName; EsControlador = $isDC; Consultado = $true; NivelDominio = $domainMode; NivelBosque = $forestMode; Controladores = $dcRows.Count
            UsuariosInactivos90d = $staleUsers.Count; EquiposInactivos90d = $staleComputers.Count; ContrasenaNuncaExpira = $neverExpire.Count; LAPS = ($lapsLegacy -or $lapsNew); PapeleraAD = $recycle; KrbtgtDias = $krbAge }
        Directiva     = [pscustomobject]@{ LongitudMinima = $minLen; BloqueoTrasIntentos = $lockout; CaducidadDias = $maxAgeDays; CuotaEquiposPorUsuario = $maq; AdminIntegradoCambioClave = $admPwd }
        Grupos        = $groupRows
        Controladores = $dcRows
        RolesFSMO     = $fsmo
        Riesgos       = @(
            @($asrep | ForEach-Object { [pscustomobject]@{ Tipo = 'Sin preautenticación (AS-REP)'; Cuenta = P $_ 'samaccountname' } })
            @($kerbAdmins | ForEach-Object { [pscustomobject]@{ Tipo = 'Privilegiada con SPN (Kerberoast)'; Cuenta = P $_ 'samaccountname' } })
            @($unconstrained | ForEach-Object { [pscustomobject]@{ Tipo = 'Delegación sin restricciones'; Cuenta = P $_ 'samaccountname' } })
            @($noPwdReq | ForEach-Object { [pscustomobject]@{ Tipo = 'No requiere contraseña'; Cuenta = P $_ 'samaccountname' } })
        )
        Controlador   = $dcChecks
        Replicacion   = $replRows
        Dcdiag        = @($dcdiagLines | ForEach-Object { [pscustomobject]@{ Linea = $_ } })
    })
