# Salud y riesgos de Active Directory (solo lectura, por LDAP, sin RSAT). Inspirado en PingCastle / Testimo.
# Apunta este módulo al CONTROLADOR DE DOMINIO: desde otro equipo, la sesión remota no puede volver a autenticarse
# contra el DC (problema del "doble salto") y las consultas LDAP fallarían.
# --- Evaluadores puros (sin consultas: las pruebas los usan con datos simulados) ---
$AdLowPrivRids = '-513', '-515'   # Usuarios del dominio, Equipos del dominio
$AdLowPrivSids = 'S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-7'   # Todos, Usuarios autenticados, Usuarios, Anónimo
function Test-AdLowPrivSid { param([string]$Sid, [string]$DomainSid) ($Sid -in $AdLowPrivSids) -or ($DomainSid -and @($AdLowPrivRids | Where-Object { $Sid -eq "$DomainSid$_" }).Count -gt 0) }

function Test-AdEsc1 {
    # Plantilla de certificado ESC1 (Certipy/PingCastle): el solicitante elige el sujeto, sin aprobación ni firmas,
    # sirve para autenticarse y la puede pedir un usuario cualquiera -> cualquiera se hace pasar por un administrador.
    param([int64]$NameFlag, [int64]$EnrollFlag, [int]$RaSignatures, [string[]]$Eku, [bool]$LowPrivEnroll)
    $authEku = '1.3.6.1.5.5.7.3.2', '1.3.6.1.5.2.3.4', '1.3.6.1.4.1.311.20.2.2', '2.5.29.37.0'
    $suppliesSubject = ($NameFlag -band 1) -eq 1
    $noApproval = ($EnrollFlag -band 2) -eq 0
    $canAuth = (-not @($Eku | Where-Object { $_ }).Count) -or @($Eku | Where-Object { $_ -in $authEku }).Count -gt 0
    [bool]($suppliesSubject -and $noApproval -and $RaSignatures -le 0 -and $canAuth -and $LowPrivEnroll)
}

function Find-AdTemplateRisk {
    # Derechos peligrosos de usuarios sin privilegios sobre una plantilla: inscribirse (ESC1) o modificarla (ESC4).
    param([object[]]$Aces, [string]$DomainSid)
    $enroll = '0e10c968-78fb-11d2-90d4-00c04f79dc55', 'a05b8cc2-17bc-4802-a710-e7c15ab866a2'
    $res = [pscustomobject]@{ Enroll = $false; Modify = $false; Who = @() }
    foreach ($a in @($Aces | Where-Object { $_.Allow -and (Test-AdLowPrivSid -Sid $_.Sid -DomainSid $DomainSid) })) {
        $r = [string]$a.Rights
        if ($r -match 'GenericAll|WriteDacl|WriteOwner|GenericWrite|WriteProperty') { $res.Modify = $true; $res.Who += $a.Sid }
        if ($r -match 'GenericAll' -or ($r -match 'ExtendedRight' -and ([string]$a.ObjectType -in $enroll -or [string]$a.ObjectType -eq '00000000-0000-0000-0000-000000000000'))) { $res.Enroll = $true; $res.Who += $a.Sid }
    }
    $res.Who = @($res.Who | Select-Object -Unique)
    $res
}

function Find-AdDcSyncPrincipal {
    # Quién puede replicar contraseñas (DCSync) sin ser controlador de dominio ni administrador.
    param([object[]]$Aces, [string]$DomainSid)
    $getChanges = '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'; $getAll = '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
    $allowed = @('S-1-5-18', 'S-1-5-9', 'S-1-5-32-544', "$DomainSid-512", "$DomainSid-516", "$DomainSid-498", "$DomainSid-521")
    $by = @{}
    foreach ($a in @($Aces | Where-Object { $_.Allow })) {
        $s = [string]$a.Sid
        if ($s -in $allowed -or $s -match '-519$') { continue }   # Administradores de empresa (SID del dominio raíz)
        if (-not $by.ContainsKey($s)) { $by[$s] = @{ C = $false; A = $false } }
        if ([string]$a.Rights -match 'GenericAll') { $by[$s].C = $true; $by[$s].A = $true }
        if ([string]$a.Rights -match 'ExtendedRight') {
            if ([string]$a.ObjectType -eq $getChanges) { $by[$s].C = $true }
            if ([string]$a.ObjectType -eq $getAll) { $by[$s].A = $true }
            if ([string]$a.ObjectType -eq '00000000-0000-0000-0000-000000000000') { $by[$s].C = $true; $by[$s].A = $true }
        }
    }
    @($by.Keys | Where-Object { $by[$_].C -and $by[$_].A } | Sort-Object)
}

function Test-AdTrustRisk {
    # Confianza externa saliente sin filtrado de SID (QUARANTINED_DOMAIN): permite escalar con historial de SID.
    param([int]$Direction, [int]$Attributes)
    $outbound = ($Direction -band 2) -eq 2
    $forest = ($Attributes -band 0x8) -eq 0x8; $within = ($Attributes -band 0x20) -eq 0x20; $quarantined = ($Attributes -band 0x4) -eq 0x4
    [bool]($outbound -and -not $forest -and -not $within -and -not $quarantined)
}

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

# --- Revisión a fondo (al estilo PingCastle): ACL, certificados, delegaciones, confianzas, grupos de operadores ---
function Get-AdAces {
    param([string]$Dn)
    try {
        $de = [ADSI]"LDAP://$Dn"
        @($de.ObjectSecurity.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object {
                [pscustomobject]@{ Sid = $_.IdentityReference.Value; Rights = [string]$_.ActiveDirectoryRights; ObjectType = [string]$_.ObjectType; Allow = ([string]$_.AccessControlType -eq 'Allow') }
            })
    }
    catch { @() }
}
function Resolve-AdSid { param([string]$Sid) try { (New-Object Security.Principal.SecurityIdentifier($Sid)).Translate([Security.Principal.NTAccount]).Value } catch { $Sid } }

$deep = New-Object System.Collections.ArrayList
function Add-AdDeep([string]$Check, [string]$Object, [string]$Detail) { [void]$deep.Add([pscustomobject]@{ Comprobacion = $Check; Objeto = $Object; Detalle = $Detail }) }

# DCSync
$dcsync = @(Find-AdDcSyncPrincipal -Aces (Get-AdAces $nc) -DomainSid $domSid)
foreach ($s in $dcsync) { Add-AdDeep 'DCSync' (Resolve-AdSid $s) 'Puede replicar las contraseñas del dominio.' }

# Plantillas de certificados publicadas (ESC1 / ESC4)
$esc = @()
$pks = "CN=Public Key Services,CN=Services,$configNc"
$published = @{}
foreach ($ca in @(Find-Ldap '(objectClass=pKIEnrollmentService)' @('name', 'certificatetemplates') "CN=Enrollment Services,$pks")) { foreach ($t in @($ca['certificatetemplates'])) { $published[[string]$t] = [string](P $ca 'name') } }
foreach ($t in @(Find-Ldap '(objectClass=pKICertificateTemplate)' @('name', 'distinguishedname', 'mspki-certificate-name-flag', 'mspki-enrollment-flag', 'mspki-ra-signature', 'pkiextendedkeyusage') "CN=Certificate Templates,$pks")) {
    $name = [string](P $t 'name')
    if (-not $published.ContainsKey($name)) { continue }
    $risk = Find-AdTemplateRisk -Aces (Get-AdAces ([string](P $t 'distinguishedname'))) -DomainSid $domSid
    $isEsc1 = Test-AdEsc1 -NameFlag ([int64](P $t 'mspki-certificate-name-flag')) -EnrollFlag ([int64](P $t 'mspki-enrollment-flag')) -RaSignatures ([int](P $t 'mspki-ra-signature')) -Eku @($t['pkiextendedkeyusage'] | ForEach-Object { [string]$_ }) -LowPrivEnroll $risk.Enroll
    if ($isEsc1) { $esc += "ESC1 $name"; Add-AdDeep 'Certificados ESC1' $name "Publicada en $($published[$name]); cualquier usuario puede pedir un certificado a nombre de otro (incluido un administrador)." }
    if ($risk.Modify) { $esc += "ESC4 $name"; Add-AdDeep 'Certificados ESC4' $name "Usuarios sin privilegios pueden modificar la plantilla: $((@($risk.Who) | ForEach-Object { Resolve-AdSid $_ }) -join ', ')." }
}

# Contraseñas en preferencias de directiva de grupo (GPP, MS14-025): solo se informa del archivo, nunca del valor
$gpp = @()
$sysvol = "\\$dnsName\SYSVOL\$dnsName\Policies"
if (Test-Path -LiteralPath $sysvol) {
    $gpp = @(Get-ChildItem -LiteralPath $sysvol -Recurse -Include Groups.xml, Services.xml, ScheduledTasks.xml, DataSources.xml, Printers.xml, Drives.xml -File -ErrorAction SilentlyContinue |
            Where-Object { (Select-String -LiteralPath $_.FullName -Pattern 'cpassword="[^"]+' -Quiet) } | ForEach-Object { $_.FullName.Substring($sysvol.Length) })
    foreach ($g in $gpp) { Add-AdDeep 'Contraseña GPP' $g 'Contiene una contraseña cifrada con una clave pública conocida (cualquier usuario la descifra).' }
}

# Delegaciones restringidas y RBCD
$constrained = @(Find-Ldap "(&(msDS-AllowedToDelegateTo=*)$enabled)" @('samaccountname', 'msds-allowedtodelegateto', 'useraccountcontrol'))
foreach ($c in $constrained) {
    $pt = ([int64](P $c 'useraccountcontrol') -band 0x1000000) -ne 0
    Add-AdDeep 'Delegación restringida' (P $c 'samaccountname') "$(if ($pt) { 'CON transición de protocolo (se hace pasar por cualquier usuario sin su contraseña). ' })Hacia: $((@($c['msds-allowedtodelegateto']) | Select-Object -First 3) -join ', ')"
}
$rbcdDc = @(Find-Ldap '(&(primaryGroupID=516)(msDS-AllowedToActOnBehalfOfOtherIdentity=*))' @('samaccountname'))
foreach ($r in $rbcdDc) { Add-AdDeep 'RBCD en controlador' (P $r 'samaccountname') 'Otra cuenta puede suplantar a cualquier usuario ante este controlador de dominio.' }

# Grupos de operadores y DnsAdmins (deberían estar vacíos)
$opRows = @(foreach ($g in @(@{ N = 'Account Operators'; S = 'S-1-5-32-548' }, @{ N = 'Server Operators'; S = 'S-1-5-32-549' }, @{ N = 'Print Operators'; S = 'S-1-5-32-550' }, @{ N = 'Backup Operators'; S = 'S-1-5-32-551' }, @{ N = 'DnsAdmins'; Q = '(samAccountName=DnsAdmins)' })) {
        $f = if ($g.Q) { $g.Q } else { "(objectSid=$($g.S))" }
        $dn = P (Find-Ldap $f @('distinguishedname') | Select-Object -First 1) 'distinguishedname'
        if (-not $dn) { continue }
        $m = @(Find-Ldap "(&$userF(memberOf:1.2.840.113556.1.4.1941:=$dn))" @('samaccountname'))
        if ($m.Count) { [pscustomobject]@{ Grupo = $g.N; Miembros = $m.Count; Nombres = (@($m | ForEach-Object { P $_ 'samaccountname' } | Select-Object -First 10) -join ', ') } }
    })

# Cuentas privilegiadas: sin «sensible y no delegable», fuera de Protected Users, contraseña antigua o que no caduca, solo DES
$pu = P (Find-Ldap "(objectSid=$domSid-525)" @('distinguishedname') | Select-Object -First 1) 'distinguishedname'
$privUsers = @(Find-Ldap "(&$userF$enabled(adminCount=1)(!(samAccountName=krbtgt)))" @('samaccountname', 'useraccountcontrol', 'pwdlastset', 'memberof'))
$notSensitive = @($privUsers | Where-Object { ([int64](P $_ 'useraccountcontrol') -band 0x100000) -eq 0 })
$notProtected = @($privUsers | Where-Object { -not $pu -or @($_['memberof']) -notcontains $pu })
$oldPwdAdmins = @($privUsers | Where-Object { $d = FT (P $_ 'pwdlastset'); $d -and ($now - $d).TotalDays -gt 365 })
$neverExpAdmins = @($privUsers | Where-Object { ([int64](P $_ 'useraccountcontrol') -band 0x10000) -ne 0 })
$desOnly = @(Find-Ldap "(&$enabled(userAccountControl:1.2.840.113556.1.4.803:=2097152))" @('samaccountname'))

# Pre-Windows 2000 Compatible Access con Anónimo o Todos
$pre2k = Find-Ldap '(objectSid=S-1-5-32-554)' @('member') | Select-Object -First 1
$pre2kOpen = @(); if ($pre2k) { $pre2kOpen = @(@($pre2k['member']) | Where-Object { [string]$_ -match 'S-1-5-7|S-1-1-0' }) }

# Confianzas
$trusts = @(Find-Ldap '(objectClass=trustedDomain)' @('name', 'trustdirection', 'trustattributes', 'trusttype') "CN=System,$nc" | ForEach-Object {
        $dir = [int](P $_ 'trustdirection'); $att = [int](P $_ 'trustattributes')
        [pscustomobject]@{ Dominio = P $_ 'name'; Direccion = @{ 1 = 'Entrante'; 2 = 'Saliente'; 3 = 'Bidireccional' }[$dir]; Atributos = $att; SinFiltradoSID = (Test-AdTrustRisk -Direction $dir -Attributes $att) }
    })

# Firma y channel binding de LDAP (en el controlador)
$ldapSign = $null; $ldapCb = $null
if ($isDC) {
    $ntds = 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
    $ldapSign = try { (Get-ItemProperty -LiteralPath $ntds -Name LDAPServerIntegrity -ErrorAction Stop).LDAPServerIntegrity } catch { $null }
    $ldapCb = try { (Get-ItemProperty -LiteralPath $ntds -Name LdapEnforceChannelBinding -ErrorAction Stop).LdapEnforceChannelBinding } catch { $null }
}

if ($dcsync.Count) { Add-Flag "AD: $($dcsync.Count) cuentas no previstas pueden hacer DCSync (copiar todas las contraseñas): $((@($dcsync | ForEach-Object { Resolve-AdSid $_ }) | Select-Object -First 5) -join ', ')." }
foreach ($e in $esc) { Add-Flag "AD: plantilla de certificado vulnerable ($e): permite hacerse pasar por un administrador." }
if ($gpp.Count) { Add-Flag "AD: $($gpp.Count) preferencias de directiva con contraseña recuperable (GPP cpassword, MS14-025) en SYSVOL." }
foreach ($r in $rbcdDc) { Add-Flag "AD: delegación RBCD configurada en el controlador $(P $r 'samaccountname')." }
$ptCount = @($constrained | Where-Object { ([int64](P $_ 'useraccountcontrol') -band 0x1000000) -ne 0 }).Count
if ($ptCount) { Add-Flag "AD: $ptCount cuentas con delegación restringida y transición de protocolo (pueden suplantar a cualquier usuario)." }
foreach ($o in $opRows) { Add-Flag "AD: el grupo $($o.Grupo) tiene $($o.Miembros) miembros (debería estar vacío): $($o.Nombres)." }
if ($notSensitive.Count) { Add-Flag "AD: $($notSensitive.Count) cuentas privilegiadas sin «la cuenta es confidencial y no se puede delegar»." }
if ($pu -and $notProtected.Count) { Add-Flag "AD: $($notProtected.Count) cuentas privilegiadas fuera del grupo Protected Users." }
if ($oldPwdAdmins.Count) { Add-Flag "AD: $($oldPwdAdmins.Count) cuentas privilegiadas con la contraseña sin cambiar en más de un año: $((@($oldPwdAdmins | ForEach-Object { P $_ 'samaccountname' }) | Select-Object -First 5) -join ', ')." }
if ($neverExpAdmins.Count) { Add-Flag "AD: $($neverExpAdmins.Count) cuentas privilegiadas con contraseña que nunca caduca." }
if ($desOnly.Count) { Add-Flag "AD: $($desOnly.Count) cuentas solo con cifrado DES en Kerberos (roto)." }
if ($pre2kOpen.Count) { Add-Flag 'AD: «Acceso compatible con versiones anteriores a Windows 2000» incluye a Anónimo o Todos (enumeración anónima del dominio).' }
foreach ($t in $trusts | Where-Object SinFiltradoSID) { Add-Flag "AD: la confianza con $($t.Dominio) no filtra el historial de SID (SID filtering desactivado)." }
if ($isDC -and [int]$ldapSign -ne 2) { Add-Flag "AD: el controlador no exige firma LDAP (LDAPServerIntegrity = $(if ($null -eq $ldapSign) { 'sin configurar' } else { $ldapSign })): permite ataques de retransmisión NTLM." }
if ($isDC -and [int]$ldapCb -lt 1) { Add-Flag 'AD: el controlador no exige channel binding en LDAPS (LdapEnforceChannelBinding).' }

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
        RevisionProfunda = @($deep)
        GruposOperadores = $opRows
        Confianzas    = $trusts
        Privilegiadas = [pscustomobject]@{ Total = $privUsers.Count; SinMarcaConfidencial = $notSensitive.Count; FueraDeProtectedUsers = $notProtected.Count; ContrasenaMasDeUnAnio = $oldPwdAdmins.Count; ContrasenaNoCaduca = $neverExpAdmins.Count; SoloDES = $desOnly.Count; FirmaLDAP = $ldapSign; ChannelBinding = $ldapCb }
    })
