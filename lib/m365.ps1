# m365.ps1 - auditoría de SOLO LECTURA de Microsoft 365 / Entra ID con Microsoft Graph.
# El inicio de sesión lo hace la ventana de Microsoft (o el código de dispositivo): Fer Toolkit nunca ve la contraseña
# ni guarda el token (la sesión de Graph es solo de este proceso). Se piden únicamente permisos de lectura (*.Read.All).
# Lo que el inquilino no tiene licenciado (Entra ID P1/P2) se indica como «no disponible», sin fallar.

$script:GraphScopes = 'Organization.Read.All', 'Directory.Read.All', 'Policy.Read.All', 'RoleManagement.Read.Directory', 'AuditLog.Read.All',
'Reports.Read.All', 'UserAuthenticationMethod.Read.All', 'Application.Read.All', 'SecurityEvents.Read.All', 'IdentityRiskyUser.Read.All'
$script:GraphRunner = { param([string]$Uri) Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType PSObject -ErrorAction Stop }
$script:GraphPrivilegedRoles = @{
    '62e90394-69f5-4237-9190-012177145e10' = 'Administrador global'; 'e8611ab8-c189-46e8-94e1-60213ab1f814' = 'Administrador de roles con privilegios'
    '194ae4cb-b126-40b2-bd5b-6091b380977d' = 'Administrador de seguridad'; '29232cdf-9323-42fd-ade2-1d097af3e4de' = 'Administrador de Exchange'
    'f28a1f50-f6e7-4571-818b-6a12f2af6b6c' = 'Administrador de SharePoint'; 'fe930be7-5e62-47db-91af-98c3a49a38b1' = 'Administrador de usuarios'
    'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9' = 'Administrador de acceso condicional'; '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3' = 'Administrador de aplicaciones'
    '158c047a-c907-4556-b7ef-446551a6b5f7' = 'Administrador de aplicaciones en la nube'; 'c4e39bd9-1100-46d3-8c65-fb160da0071f' = 'Administrador de autenticación'
}

function Install-FerM365Tools {
    <#
    .SYNOPSIS
        Instala para tu usuario el módulo Microsoft.Graph.Authentication (lo único que necesita la auditoría de Microsoft 365).
    .EXAMPLE
        Install-FerM365Tools
    #>
    [CmdletBinding(SupportsShouldProcess)] param()
    if (Get-Module Microsoft.Graph.Authentication -ListAvailable) { Write-FerLog 'Microsoft.Graph.Authentication ya está instalado.' 'OK'; return }
    if ($PSCmdlet.ShouldProcess('Microsoft.Graph.Authentication (PowerShell Gallery, para tu usuario)', 'Instalar')) {
        Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -Repository PSGallery -Force -AllowClobber
        Write-FerLog 'Microsoft.Graph.Authentication instalado.' 'OK'
    }
}

function Connect-FerM365 {
    <#
    .SYNOPSIS
        Inicia sesión en Microsoft 365 / Entra ID con permisos de SOLO LECTURA para auditar el inquilino.
    .DESCRIPTION
        Abre la ventana de inicio de sesión de Microsoft (o muestra un código con -UseDeviceCode). La sesión dura lo que
    este PowerShell: no se guarda ningún token. La primera vez, un administrador global debe aceptar los permisos de lectura.
    .EXAMPLE
        Connect-FerM365
    .EXAMPLE
        Connect-FerM365 -TenantId cliente.onmicrosoft.com -UseDeviceCode
    #>
    [CmdletBinding()] param([string]$TenantId, [switch]$UseDeviceCode)
    if (-not (Get-Module Microsoft.Graph.Authentication -ListAvailable)) { throw 'Falta el módulo Microsoft.Graph.Authentication. Instálalo con Install-FerM365Tools (o menú 7 > 3).' }
    Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
    $p = @{ Scopes = $script:GraphScopes; NoWelcome = $true; ContextScope = 'Process' }
    if ($TenantId) { $p.TenantId = $TenantId }
    if ($UseDeviceCode) { $p.UseDeviceCode = $true }
    Connect-MgGraph @p | Out-Null
    $ctx = Get-MgContext
    Write-FerLog "Conectado a Microsoft 365 como $($ctx.Account) (inquilino $($ctx.TenantId)), solo lectura." 'OK'
}

function Invoke-FerGraphGet {
    # GET con paginación; devuelve Ok, Items, Status (403 = falta licencia o permiso) y Error, sin lanzar excepciones.
    param([string]$Uri, [int]$Max = 5000, [switch]$Single)
    $items = New-Object System.Collections.ArrayList
    $next = if ($Uri -match '^https://') { $Uri } else { "https://graph.microsoft.com/v1.0$Uri" }
    try {
        while ($next -and $items.Count -lt $Max) {
            $r = & $script:GraphRunner $next
            if ($Single) { return [pscustomobject]@{ Ok = $true; Items = @($r); Status = 200; Error = $null } }
            foreach ($v in @($r.value)) { [void]$items.Add($v) }
            $next = if ($r.PSObject.Properties['@odata.nextLink']) { [string]$r.'@odata.nextLink' } else { $null }
        }
        [pscustomobject]@{ Ok = $true; Items = @($items); Status = 200; Error = $null }
    }
    catch {
        $m = $_.Exception.Message
        $code = if ($m -match '403|Forbidden|Authorization_RequestDenied|RequestFromNonPremiumTenant|premium') { 403 } elseif ($m -match '404|NotFound') { 404 } else { 0 }
        [pscustomobject]@{ Ok = $false; Items = @(); Status = $code; Error = $m }
    }
}

function Get-FerM365Collector {
    # Todas las comprobaciones del inquilino en un recolector con la forma habitual (Id, Title, Ok, Data, Flags...).
    param([int]$StaleDays = 90)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $flags = New-Object System.Collections.ArrayList
    $limits = New-Object System.Collections.ArrayList
    $note = { param($what, $res) [void]$limits.Add([pscustomobject]@{ Comprobacion = $what; Motivo = $(if ($res.Status -eq 403) { 'Sin licencia Entra ID P1/P2 o sin permiso' } else { $res.Error }) }) }
    $now = Get-Date

    $org = Invoke-FerGraphGet '/organization?$select=id,displayName,verifiedDomains,onPremisesSyncEnabled,createdDateTime'
    if (-not $org.Ok) { throw "No se pudo leer el inquilino: $($org.Error). ¿Hiciste Connect-FerM365?" }
    $o = $org.Items[0]
    $domain = [string](@($o.verifiedDomains | Where-Object { $_.isDefault }) | Select-Object -First 1).name

    # Security Defaults y acceso condicional
    $sd = Invoke-FerGraphGet '/policies/identitySecurityDefaultsEnforcementPolicy' -Single
    $sdOn = $sd.Ok -and [bool]$sd.Items[0].isEnabled
    $ca = Invoke-FerGraphGet '/identity/conditionalAccess/policies'
    $caRows = @(); $mfaAll = $false; $legacyBlocked = $false
    if ($ca.Ok) {
        $caRows = @($ca.Items | ForEach-Object {
                $g = @($_.grantControls.builtInControls); $users = @($_.conditions.users.includeUsers); $apps = @($_.conditions.clientAppTypes)
                [pscustomobject]@{ Directiva = $_.displayName; Estado = $_.state; Usuarios = ($users -join ', '); Aplicaciones = (@($_.conditions.applications.includeApplications) -join ', '); TiposCliente = ($apps -join ', '); Controles = ($g -join ', ') }
            })
        foreach ($p in @($ca.Items | Where-Object { $_.state -eq 'enabled' })) {
            $g = @($p.grantControls.builtInControls); $users = @($p.conditions.users.includeUsers)
            if (($g -contains 'mfa' -or $p.grantControls.authenticationStrength) -and $users -contains 'All') { $mfaAll = $true }
            if ($g -contains 'block' -and (@($p.conditions.clientAppTypes) | Where-Object { $_ -in 'exchangeActiveSync', 'other' })) { $legacyBlocked = $true }
        }
    }
    else { & $note 'Acceso condicional' $ca }
    if (-not $sdOn -and -not $mfaAll) { [void]$flags.Add('M365: ni Security Defaults ni ninguna directiva de acceso condicional exigen MFA a todos los usuarios.') }
    if (-not $sdOn -and -not $legacyBlocked) { [void]$flags.Add('M365: no se bloquea la autenticación heredada (IMAP, POP, SMTP AUTH, ActiveSync básico): se salta el MFA.') }

    # Roles privilegiados
    $roles = Invoke-FerGraphGet '/directoryRoles?$expand=members'
    $adminRows = @(); $globalAdmins = @()
    if ($roles.Ok) {
        foreach ($r in $roles.Items | Where-Object { $script:GraphPrivilegedRoles.ContainsKey([string]$_.roleTemplateId) }) {
            foreach ($m in @($r.members)) {
                $adminRows += [pscustomobject]@{ Rol = $script:GraphPrivilegedRoles[[string]$r.roleTemplateId]; Nombre = $m.displayName; Cuenta = $m.userPrincipalName; Tipo = ([string]$m.'@odata.type' -replace '#microsoft.graph.', '') }
            }
            if ($r.roleTemplateId -eq '62e90394-69f5-4237-9190-012177145e10') { $globalAdmins = @($r.members) }
        }
        if ($globalAdmins.Count -gt 4) { [void]$flags.Add("M365: $($globalAdmins.Count) administradores globales (Microsoft recomienda menos de 5).") }
        elseif ($globalAdmins.Count -eq 1) { [void]$flags.Add('M365: solo hay 1 administrador global (sin cuenta de emergencia si se bloquea).') }
    }
    else { & $note 'Roles de administrador' $roles }

    # Registro de MFA
    $reg = Invoke-FerGraphGet '/reports/authenticationMethods/userRegistrationDetails'
    $mfaRows = @()
    if ($reg.Ok) {
        $members = @($reg.Items | Where-Object { $_.userType -ne 'guest' })
        $noMfa = @($members | Where-Object { -not $_.isMfaRegistered })
        $adminNoMfa = @($noMfa | Where-Object { $_.isAdmin })
        $mfaRows = @($noMfa | Select-Object -First 500 | ForEach-Object { [pscustomobject]@{ Usuario = $_.userPrincipalName; Administrador = $_.isAdmin; Metodos = (@($_.methodsRegistered) -join ', ') } })
        if ($adminNoMfa.Count) { [void]$flags.Add("M365: $($adminNoMfa.Count) administradores sin MFA registrado: $((@($adminNoMfa.userPrincipalName) | Select-Object -First 5) -join ', ').") }
        if ($members.Count -and $noMfa.Count) {
            $pct = [math]::Round(100 * $noMfa.Count / $members.Count)
            [void]$flags.Add("M365: $($noMfa.Count) usuarios sin MFA registrado ($pct % de $($members.Count)).")
        }
    }
    else { & $note 'Registro de MFA' $reg }

    # Usuarios: inactivos (necesita P1 para signInActivity) e invitados
    $users = Invoke-FerGraphGet '/users?$select=id,displayName,userPrincipalName,accountEnabled,userType,createdDateTime,signInActivity,assignedLicenses&$top=999'
    if (-not $users.Ok -and $users.Status -eq 403) { & $note 'Último inicio de sesión de los usuarios' $users; $users = Invoke-FerGraphGet '/users?$select=id,displayName,userPrincipalName,accountEnabled,userType,createdDateTime,assignedLicenses&$top=999' }
    $staleRows = @(); $guests = @(); $userCount = 0
    if ($users.Ok) {
        $enabled = @($users.Items | Where-Object { $_.accountEnabled })
        $userCount = @($enabled | Where-Object { $_.userType -ne 'Guest' }).Count
        $guests = @($enabled | Where-Object { $_.userType -eq 'Guest' })
        foreach ($u in $enabled) {
            $last = if ($u.signInActivity -and $u.signInActivity.lastSignInDateTime) { [datetime]$u.signInActivity.lastSignInDateTime } else { $null }
            $created = if ($u.createdDateTime) { [datetime]$u.createdDateTime } else { $now }
            if ($u.PSObject.Properties['signInActivity'] -and (($last -and ($now - $last).TotalDays -gt $StaleDays) -or (-not $last -and ($now - $created).TotalDays -gt $StaleDays))) {
                $staleRows += [pscustomobject]@{ Usuario = $u.userPrincipalName; Tipo = $u.userType; UltimoInicio = $(if ($last) { $last.ToString('yyyy-MM-dd') } else { 'nunca' }); Licencias = @($u.assignedLicenses).Count }
            }
        }
        $staleMembers = @($staleRows | Where-Object Tipo -ne 'Guest')
        if ($staleMembers.Count) { [void]$flags.Add("M365: $($staleMembers.Count) usuarios habilitados sin iniciar sesión en $StaleDays días ($(@($staleMembers | Where-Object { $_.Licencias -gt 0 }).Count) con licencia).") }
        $staleGuests = @($staleRows | Where-Object Tipo -eq 'Guest')
        if ($staleGuests.Count) { [void]$flags.Add("M365: $($staleGuests.Count) invitados sin iniciar sesión en $StaleDays días (revisar si siguen necesitando acceso).") }
    }
    else { & $note 'Usuarios' $users }

    # Permisos por defecto de los usuarios
    $auth = Invoke-FerGraphGet '/policies/authorizationPolicy' -Single
    $perm = $null
    if ($auth.Ok) {
        $a = @($auth.Items)[0]; if ($a.value) { $a = @($a.value)[0] }
        $consent = @($a.permissionGrantPolicyIdsAssignedToDefaultUserRole) -join ', '
        $perm = [pscustomobject]@{ QuienInvita = $a.allowInvitesFrom; UsuariosCreanApps = $a.defaultUserRolePermissions.allowedToCreateApps; UsuariosCreanGrupos = $a.defaultUserRolePermissions.allowedToCreateSecurityGroups; ConsentimientoUsuarios = $consent; RolInvitados = $a.guestUserRoleId }
        if ($consent -match 'microsoft-user-default-legacy') { [void]$flags.Add('M365: los usuarios pueden consentir permisos a cualquier aplicación (riesgo de phishing por consentimiento).') }
        if ($a.allowInvitesFrom -eq 'everyone') { [void]$flags.Add('M365: cualquiera, incluidos los invitados, puede invitar a usuarios externos.') }
        if ($a.defaultUserRolePermissions.allowedToCreateApps) { [void]$flags.Add('M365: los usuarios pueden registrar aplicaciones en el inquilino.') }
    }
    else { & $note 'Permisos por defecto de los usuarios' $auth }

    # Secretos y certificados de aplicaciones
    $apps = Invoke-FerGraphGet '/applications?$select=displayName,appId,passwordCredentials,keyCredentials&$top=999'
    $credRows = @()
    if ($apps.Ok) {
        foreach ($ap in $apps.Items) {
            foreach ($c in @($ap.passwordCredentials | ForEach-Object { $_ | Add-Member -NotePropertyName Clase -NotePropertyValue 'Secreto' -PassThru -Force }) + @($ap.keyCredentials | ForEach-Object { $_ | Add-Member -NotePropertyName Clase -NotePropertyValue 'Certificado' -PassThru -Force })) {
                if (-not $c -or -not $c.endDateTime) { continue }
                $end = [datetime]$c.endDateTime; $start = if ($c.startDateTime) { [datetime]$c.startDateTime } else { $end }
                $state = if ($end -lt $now) { 'Caducado' } elseif (($end - $now).TotalDays -le 30) { 'Caduca en 30 días' } elseif (($end - $start).TotalDays -gt 730) { 'Vigencia de más de 2 años' } else { '' }
                if ($state) { $credRows += [pscustomobject]@{ Aplicacion = $ap.displayName; Tipo = $c.Clase; Caduca = $end.ToString('yyyy-MM-dd'); Estado = $state } }
            }
        }
        $soon = @($credRows | Where-Object Estado -eq 'Caduca en 30 días').Count; $long = @($credRows | Where-Object Estado -eq 'Vigencia de más de 2 años').Count
        if ($soon) { [void]$flags.Add("M365: $soon secretos o certificados de aplicaciones caducan en 30 días (la integración dejará de funcionar).") }
        if ($long) { [void]$flags.Add("M365: $long secretos o certificados de aplicaciones con vigencia de más de 2 años.") }
    }
    else { & $note 'Aplicaciones registradas' $apps }

    # Licencias sin asignar
    $skus = Invoke-FerGraphGet '/subscribedSkus'
    $licRows = @()
    if ($skus.Ok) {
        $licRows = @($skus.Items | Where-Object { $_.capabilityStatus -eq 'Enabled' } | ForEach-Object {
                [pscustomobject]@{ Licencia = $_.skuPartNumber; Compradas = [int]$_.prepaidUnits.enabled; Asignadas = [int]$_.consumedUnits; SinAsignar = [int]$_.prepaidUnits.enabled - [int]$_.consumedUnits }
            })
        $free = @($licRows | Where-Object { $_.SinAsignar -gt 0 -and $_.Compradas -lt 10000 })
        if ($free.Count) { [void]$flags.Add("M365: licencias sin asignar (se pagan sin usarse): $((@($free | ForEach-Object { "$($_.Licencia) x$($_.SinAsignar)" })) -join ', ').") }
    }
    else { & $note 'Licencias' $skus }

    # Secure Score y usuarios con riesgo
    $score = Invoke-FerGraphGet '/security/secureScores?$top=1' -Max 1
    $scorePct = $null
    if ($score.Ok -and $score.Items.Count) {
        $s = $score.Items[0]
        if ($s.maxScore) { $scorePct = [math]::Round(100 * [double]$s.currentScore / [double]$s.maxScore) }
        if ($null -ne $scorePct -and $scorePct -lt 40) { [void]$flags.Add("M365: Secure Score de Microsoft bajo ($scorePct %).") }
    }
    elseif (-not $score.Ok) { & $note 'Secure Score' $score }
    $risky = Invoke-FerGraphGet "/identityProtection/riskyUsers?`$filter=riskState eq 'atRisk'"
    if ($risky.Ok -and $risky.Items.Count) { [void]$flags.Add("M365: $($risky.Items.Count) usuarios con riesgo activo en Identity Protection (posible cuenta comprometida).") }
    elseif (-not $risky.Ok) { & $note 'Usuarios con riesgo (Entra ID P2)' $risky }
    if ($limits.Count) { [void]$flags.Add("M365: no se pudieron revisar $($limits.Count) apartados por licencia o permisos (ver tabla Limitaciones).") }

    [pscustomobject]@{
        Id = 'm365'; Title = 'Microsoft 365 / Entra ID'; Ok = $true; Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1); Error = $null; Flags = @($flags)
        Dominio = $domain
        Data = [pscustomobject]@{
            Resumen            = [pscustomobject]@{ Inquilino = $o.displayName; Dominio = $domain; Usuarios = $userCount; Invitados = $guests.Count; AdministradoresGlobales = $globalAdmins.Count; SecurityDefaults = $sdOn; MFAParaTodos = ($sdOn -or $mfaAll); AutenticacionHeredadaBloqueada = ($sdOn -or $legacyBlocked); SecureScorePct = $scorePct; SincronizadoConAD = [bool]$o.onPremisesSyncEnabled }
            Administradores    = $adminRows
            SinMFA             = $mfaRows
            AccesoCondicional  = $caRows
            Inactivos          = $staleRows
            PermisosUsuarios   = $perm
            CredencialesApps   = $credRows
            Licencias          = $licRows
            Limitaciones       = @($limits)
        }
    }
}

function Invoke-FerM365Audit {
    <#
    .SYNOPSIS
        Auditoría de SOLO LECTURA de Microsoft 365 / Entra ID: MFA, acceso condicional, autenticación heredada,
    administradores, invitados, consentimiento de aplicaciones, secretos de apps, licencias sin asignar y Secure Score.
    .DESCRIPTION
        Si no hay sesión de Microsoft Graph, abre el inicio de sesión de Microsoft (Connect-FerM365). Fer Toolkit no ve la
    contraseña ni guarda el token. El informe queda en <Informes>\[<Cliente>\]M365_<dominio>\<fecha>_m365\ y se compara
    con la auditoría anterior del mismo inquilino. Lo que necesita Entra ID P1/P2 se indica en la tabla Limitaciones.
    .EXAMPLE
        Invoke-FerM365Audit -Client 'Gestoría López'
    .EXAMPLE
        Invoke-FerM365Audit -TenantId gestorialopez.onmicrosoft.com -UseDeviceCode -ForAI
    #>
    [CmdletBinding()]
    param([string]$TenantId, [switch]$UseDeviceCode, [ValidateRange(30, 365)][int]$StaleDays = 90,
        [string]$Client, [string]$ReportsRoot, [switch]$ForAI, [switch]$NoCompare, [switch]$NoConnect)
    $started = Get-Date
    if (-not $NoConnect) {
        $ctx = $null; if (Get-Command Get-MgContext -ErrorAction SilentlyContinue) { $ctx = Get-MgContext }
        if (-not $ctx) { Connect-FerM365 -TenantId $TenantId -UseDeviceCode:$UseDeviceCode }
    }
    if (-not $ReportsRoot) { $ReportsRoot = Get-FerReportsRoot }
    $script:LogFile = Join-Path $ReportsRoot 'fertoolkit.log'
    Write-FerLog 'INICIO auditoría de Microsoft 365 / Entra ID (solo lectura).'
    $col = Get-FerM365Collector -StaleDays $StaleDays
    $label = 'M365_' + $col.Dominio
    $hostDir = Get-FerHostDir -HostName $label -Client $Client -ReportsRoot $ReportsRoot
    $outDir = New-FerRunDir -HostDir $hostDir -Kind m365 -When $started
    $col.PSObject.Properties.Remove('Dominio')
    Write-FerNetReport -Kind m365 -HostDir $hostDir -OutDir $outDir -Label $label -Title 'Informe de Microsoft 365 / Entra ID (solo lectura)' -Collectors @($col) `
        -Client $Client -Detail 'm365' -Started $started -ForAI:$ForAI -NoCompare:$NoCompare
}
