# Fer Toolkit

Herramienta de línea de comandos para **soporte técnico de Windows**: audita equipos de clientes (solo lectura) y ejecuta reparaciones, instalaciones y actualizaciones de forma remota, con **punto de restauración antes de cada cambio** e **historial por equipo** que compara cada auditoría con la anterior.

- Menú numerado, se maneja solo con números.
- Funciona en **Windows PowerShell 5.1** (viene con Windows) y en **PowerShell 7**.
- Sin agente. Se conecta por **WinRM** o **SSH**, copia lo mínimo, lo borra al terminar y deja los resultados en tu equipo.

---

## Instalación (un comando)

Abre **PowerShell** (no hace falta ser administrador) y pega:

```powershell
irm https://raw.githubusercontent.com/Deathstone16/FerToolkit/main/install.ps1 | iex
```

> Para instalar desde una copia propia (fork), antes del comando pon `$env:FER_REPO = 'usuario/repositorio'`.

El instalador:

1. Descarga el repositorio de GitHub en ZIP a una carpeta temporal.
2. Copia el módulo a tus módulos de usuario. Así queda disponible en Windows PowerShell 5.1 y en PowerShell 7.
3. Desbloquea los archivos descargados y, si Windows tiene los scripts bloqueados, permite los scripts locales **solo para tu usuario** (`RemoteSigned`).
4. Crea el acceso directo **Fer Toolkit** en el escritorio.
5. Comprueba que el módulo carga en un PowerShell nuevo y lo indica.

Después, para abrirlo usa el icono **Fer Toolkit** del escritorio, o escribe `fer` en cualquier PowerShell.

**Actualizar:** vuelve a ejecutar el mismo comando. Sustituye la versión anterior y no toca tus informes, scripts ni configuración.

**Otras formas de instalar:**

```powershell
# Desde una copia clonada o descargada del repositorio
.\install.ps1

# Desde un ZIP descargado (sin Internet en el equipo)
.\install.ps1 -Source C:\Descargas\FerToolkit-main.zip

# Instalar y además descargar las herramientas opcionales (Autoruns y Hayabusa)
.\install.ps1 -WithTools
```

**Desinstalar** (conserva informes y scripts):

```powershell
& "$HOME\Documents\WindowsPowerShell\Modules\FerToolkit\*\uninstall.ps1"
```

O desde una copia del repositorio: `.\uninstall.ps1`. Para borrar también la configuración y las herramientas descargadas, añade `-RemoveSettings`.

### ¿Cómo funciona «un comando que instala»?

Es el mismo mecanismo que usan [Chris Titus WinUtil](https://github.com/ChrisTitusTech/winutil), MAS o Scoop:

| Parte | Qué hace |
|---|---|
| `irm <url>` | `Invoke-RestMethod` descarga el **texto** de `install.ps1` desde GitHub (la URL *raw* del archivo). |
| `\| iex` | `Invoke-Expression` ejecuta ese texto en tu PowerShell, como si lo hubieras pegado. |
| `install.ps1` | Es un script normal: descarga el ZIP del repositorio (`https://github.com/<repo>/archive/refs/heads/main.zip`), lo copia a una carpeta de módulos de PowerShell y crea el acceso directo. |
| Carpeta de módulos | PowerShell busca módulos en `Documentos\WindowsPowerShell\Modules` (5.1) y `Documentos\PowerShell\Modules` (7). Un módulo ahí se carga solo al escribir uno de sus comandos, por eso `fer` funciona en cualquier ventana. |
| Actualizar | Volver a ejecutar el comando descarga la última versión de la rama `main` y reemplaza la anterior. |

**Seguridad:** `irm | iex` ejecuta lo que haya en esa URL en ese momento. Publica solo desde un repositorio que controles, con la rama `main` protegida. Quien prefiera revisarlo antes puede descargar `install.ps1`, leerlo y ejecutarlo con `.\install.ps1`.

---

## Uso

```powershell
fer
```

```
  ==============================================================
        FER TOOLKIT  ·  Herramienta de soporte técnico
        MENÚ PRINCIPAL
  ==============================================================
   Equipo destino: PC-CONTABILIDAD  (WinRM, usuario CLIENTE\admin)  · cliente: Gestoría López

   [ 1] Elegir equipo(s) destino  - uno, varios, lista o dominio
   [ 2] Auditoría  - solo lectura
   [ 3] Ejecutar  - scripts, instalar, actualizar, reparar, deshacer
   [ 4] Informes e historial  - comparar con auditorías anteriores
   [ 5] Herramientas y ayuda
   [ 0] Salir
```

| Menú | Opciones |
|---|---|
| **1 Equipo** | Un equipo (nombre, IP o `local`), varios separados por coma, lista `.txt`/`.csv`, o equipos activos del dominio. Conexión WinRM, WinRM HTTPS o SSH; usuario y contraseña, o tu sesión de dominio. **Cliente** opcional para agrupar los informes. |
| **2 Auditoría** | Completa, rápida, conectividad en el tiempo, descargas y virus (VirusTotal), drivers, VPN, persistencia y eventos, **salud del hardware**, **configuraciones peligrosas**, **Active Directory**, **reglas Sigma (Hayabusa)**, **recolección forense**, personalizada. Con varios equipos se auditan en paralelo. |
| **3 Ejecutar** | Tus scripts, script por ruta, instalador `.msi/.exe`, **winget** (buscar / instalar / actualizar todo), **Windows Update** (buscar / instalar / drivers), **paquetes PSADT**, **recetas de reparación**, comando suelto y **Deshacer** (volver a un punto de restauración). |
| **4 Informes** | Últimos informes, historial del equipo, comparar las dos últimas auditorías o dos a elegir. |
| **6 Red y dispositivos** | Nmap sobre cualquier dispositivo con IP o una red entera, y captura y análisis de tráfico con Wireshark. Ver [Red y dispositivos](#red-y-dispositivos-nmap-y-wireshark). |
| **5 Herramientas** | Descargar Autoruns/Hayabusa, comprobar puertos (si no hay equipo, lo pide), carpeta de scripts, cambiar la carpeta de informes, cómo preparar WinRM, dónde se guarda cada cosa, clave de VirusTotal y **elegir / cambiar equipo destino**. |

**IP y puerto:** al elegir un equipo, Fer Toolkit muestra su IP y pregunta el puerto; con Enter se usa el estándar (5985 WinRM, 5986 HTTPS, 22 SSH). También se puede escribir directamente `192.168.1.10:8585`. La cabecera de cada pantalla muestra siempre a qué IP, por qué tipo de conexión y por qué puerto se conecta. El puerto se recuerda en los equipos recientes. En la línea de comandos: `-Port`, por ejemplo `Invoke-FerAudit 192.168.1.10 -Port 8585` o `Test-FerTarget 192.168.1.10 -Port 8585`.

### Preparar el equipo del cliente (una vez)

En el equipo destino, abre PowerShell **como administrador** y ejecuta:

```powershell
Enable-PSRemoting -Force          # si la red es "Pública": añade -SkipNetworkProfileCheck
```

Si el equipo **no** está en un dominio, en **tu** equipo (como administrador):

```powershell
Set-Item WSMan:\localhost\Client\TrustedHosts -Value 'IP_o_nombre' -Concatenate -Force
```

Para que WinRM escuche en **otro puerto** en el destino (como administrador): `Set-Item WSMan:\localhost\Listener\<nombre_del_listener>\Port 8585` (lista los listeners con `dir WSMan:\localhost\Listener`) y abre ese puerto en el firewall. Si el puerto se redirige en el router del cliente, basta con indicar el puerto externo en Fer Toolkit.

En un dominio, usa el nombre completo (FQDN) y la opción «Usar mi sesión actual». Para SSH hace falta PowerShell 7 y OpenSSH Server en el destino.

---

## Modo auditoría (solo lectura)

| Módulo | Qué revisa |
|---|---|
| `system` | Sistema operativo, arranque, discos, programas, actualizaciones, DISM/SFC en modo consulta |
| `processes` | Procesos, firma y ruta de cada ejecutable, procesos en carpetas de riesgo |
| `persistence` | Run/RunOnce, Inicio, tareas programadas, servicios, WMI, IFEO |
| `network` / `connectivity` | Red actual; caídas de red, DNS y Wi-Fi a lo largo de los días; muestreo opcional en vivo |
| `downloads` | Descargas recientes, origen (Zone.Identifier), firma, hash |
| `drivers` | Drivers sin firma, con errores o antiguos; drivers pendientes en Windows Update |
| `vpn` | Perfiles VPN, adaptadores, rutas, clientes instalados |
| `security` | Defender, firewall, inicios de sesión fallidos, cambios de cuentas, servicios nuevos |
| `health` | **Salud del hardware**: desgaste y temperatura del disco, batería, pantallazos azules, apagados bruscos, WHEA, índice de estabilidad |
| `hardening` | **Configuraciones peligrosas** (estilo PrivescCheck): servicios y rutas modificables, rutas sin comillas, UAC, SMBv1, LLMNR, WDigest, LAPS, política de contraseñas |
| `ad` | **Active Directory** (estilo PingCastle/Testimo): cuentas obsoletas, contraseñas que no caducan, Kerberoasting, delegación, krbtgt, réplica, `dcdiag` |

Opciones extra: **Autoruns** (Sysinternals), **Hayabusa** (miles de reglas Sigma sobre los registros de eventos), **recolección forense** (evtx, prefetch, tareas, Jump Lists, Amcache y SRUM, en un ZIP con sumas SHA-256; qué se recoge se define en `catalog\forensic.json`) y **VirusTotal** (solo se envían hashes, nunca archivos).

### Gravedad y puntuación de riesgo

Cada hallazgo recibe una **gravedad** (Crítica, Alta, Media, Baja, Info), una **categoría** (Amenazas, Configuración, Cuentas, Red, Hardware, Mantenimiento) y, si existe, el **ajuste que lo corrige**. Las reglas están en `catalog\rules.json`: gana la primera expresión regular que coincide y, si ninguna coincide, se usa la gravedad por defecto del módulo.

La puntuación va de **0 (sin riesgo) a 100**. Cada categoría suma los pesos de sus hallazgos (Crítica 30, Alta 15, Media 5, Baja 1) hasta un máximo de 100. El **riesgo global es la peor categoría**, como en PingCastle: un área muy mal no se compensa con otras bien. La puntuación aparece en el informe, en el resumen, en el historial, en el índice del lote y en la comparación («riesgo 40 → 10»).

### Rarezas entre equipos (lotes)

Al auditar varios equipos a la vez, Fer Toolkit genera `apilado.html` en la carpeta del lote. Es la técnica *stacking* de Kansa: lista los servicios, tareas, programas de inicio, procesos, programas instalados y administradores que aparecen en **muy pocos equipos** (por defecto, el 20 % o menos). En una red sana casi todo se repite; lo que tiene un solo equipo es lo primero que hay que mirar. Las rutas de perfil se normalizan (`C:\Users\*\...`), y qué se compara se define en `catalog\stacking.json`.

Cada informe incluye:

| Archivo | Contenido |
|---|---|
| `informe.html` | Riesgo, hallazgos por gravedad con su remedio, y tablas ordenables y con buscador. |
| `cambios.html` | Diferencias con la auditoría anterior de ese equipo. |
| `audit.json` | Todos los datos. |
| `csv\` | Un CSV por tabla. |
| `resumen.txt` | Resumen en texto. |
| `resumen-ia.txt` | Resumen anonimizado, opcional, para pegarlo en una IA. |
| `SHA256SUMS.txt` | Sumas de control para demostrar que el informe no se modificó. |

## Modo ejecutar

**Antes de cualquier cambio se crea un punto de restauración.** Si no se puede crear, no se ejecuta nada y el menú te pregunta si quieres seguir sin él. Las acciones de solo lectura, como buscar en winget o en Windows Update o listar puntos, no crean punto.

Windows Update, winget y PSADT se ejecutan como **SYSTEM** mediante una tarea programada temporal, el mismo método que PSWindowsUpdate y las herramientas RMM. La tarea se borra al terminar.

**Recetas de reparación:**

| Receta | Qué hace |
|---|---|
| `FlushDns` | Vacía la caché DNS. |
| `ResetNetwork` | Reinicia Winsock y TCP/IP. No toca equipos con IP fija. |
| `ResetWindowsUpdate` | Repara Windows Update. |
| `ResetSpooler` | Reinicia la cola de impresión. |
| `CleanTemp` | Borra archivos temporales. |
| `ComponentCleanup` | Limpia el almacén de componentes. |
| `RepairWmi` | Repara WMI. |
| `TimeSync` | Sincroniza la hora. |
| `GpUpdate` | Aplica las directivas de grupo. |
| DISM + SFC | Repara los archivos de Windows. |

**Ajustes del sistema con deshacer** (estilo WinUtil, en `catalog\tweaks.json`): desactivar WDigest, LLMNR, AlwaysInstallElevated, la ejecución automática de USB o el inicio rápido; exigir NLA en RDP; activar UAC o las rutas largas; reducir la telemetría y las apps sugeridas. Al aplicar un ajuste se guarda el valor original de cada entrada del registro en la carpeta de la ejecución (`ajustes-originales.json`). **Deshacer** devuelve cada valor a como estaba: con su tipo si existía, y borrándolo si no existía. Si se aplicó dos veces, vuelve al valor de antes de la primera. Solo se admiten claves de HKLM, porque en remoto HKCU sería el perfil del técnico, no el del usuario.

**Paquetes de programas** (`catalog\bundles.json`): instalan varios programas de winget de una vez, cada uno en su propia tarea como SYSTEM. «Ya instalado» no cuenta como error.

**Biblioteca de scripts con metadatos** (estilo Tactical RMM): los datos se leen de la ayuda del propio script, sin archivos aparte. El menú los agrupa por categoría y pregunta los parámetros:

```powershell
<#
.SYNOPSIS
    Quita restos de Office.
.NOTES
    Categoria: Office
    Sistema: sí        # ejecutar como SYSTEM (tarea temporal)
    Timeout: 900
#>
param([Parameter(Mandatory)][string]$Version, [string]$Modo = 'rapido')
```

**Windows Update** (como PSWindowsUpdate): historial de instalaciones con sus errores (solo lectura) y `-ExcludeKB` para no instalar una actualización que da problemas.

---

## Red y dispositivos (Nmap y Wireshark)

Menú principal → **6**. No se limita a PCs: analiza **cualquier dispositivo con IP** (servidores, impresoras, routers, switches, cámaras y grabadores, NAS, centralitas, IoT, equipos industriales) o una red entera, y el tráfico que circula.

| Opción | Qué hace |
|---|---|
| **1 Analizar con Nmap** | Dispositivos, puertos y servicios con su versión, sistema operativo, **tipo de dispositivo**, certificados, cifrados TLS, SMB, SNMP, UPnP, RDP y más. Perfiles: *rápido* (1000 puertos), *completo* (los 65535 TCP más UDP de gestión e IoT) y *vulnerabilidades* (CVE conocidas). |
| **2 Descubrir dispositivos** | Quién hay conectado en la red, con MAC y fabricante. Propone la red de tu equipo. |
| **3 Capturar el tráfico de este equipo** | Con Wireshark (dumpcap) o, sin Wireshark, con pktmon de Windows. Puedes filtrar una IP (por ejemplo, una impresora o una cámara). |
| **4 Capturar el tráfico del equipo destino** | pktmon en el equipo remoto por WinRM. Trae la captura y la borra del destino. |
| **5 Analizar un archivo de captura** | `.pcap` / `.pcapng` de Wireshark, pktmon, tcpdump, un router o un firewall. |
| **6 Instalar Nmap y Wireshark** | Con winget. |

El análisis de tráfico (con tshark de Wireshark) muestra:

- protocolos, conversaciones y equipos (red privada o pública);
- puertos de destino, consultas DNS, servidores TLS visitados y HTTP sin cifrar;
- **protocolos inseguros**: Telnet, FTP, POP3, IMAP, HTTP, SNMP, TFTP, SMBv1, LLMNR, NetBIOS y UPnP;
- **credenciales en texto plano**: solo se registra que existen y entre qué equipos, **nunca su contenido**;
- **% de retransmisiones TCP**, que ayuda a diagnosticar redes lentas, Wi-Fi o cables.

Todo usa el mismo informe que las auditorías: gravedad por reglas (`RED-*` y `TRAF-*` en `catalog\rules.json`), puntuación de riesgo, CSV, resumen para IA anonimizado, historial y **comparación con el análisis anterior** del mismo destino (dispositivos o puertos nuevos). Los análisis se guardan en `[Cliente\]RED_<destino>\<fecha>_red`, y las capturas en `EQUIPO\<fecha>_trafico`, junto con `captura.pcapng` para abrirla en Wireshark.

Puntos a tener en cuenta:

- **Solo observa.** Los perfiles de Nmap excluyen los scripts intrusivos, de fuerza bruta, de denegación de servicio, de explotación y los que consultan servicios externos. El catálogo se valida para que nadie añada uno por error.
- **Administrador.** Sin él, Nmap no detecta sistema operativo, MAC ni UDP, y pktmon no captura. Para todo: PowerShell como administrador.
- **Las capturas contienen datos del cliente**: trátalas como confidenciales. `.gitignore` excluye `*.pcap`, `*.pcapng` y `*.etl`.

```powershell
Invoke-FerNetScan 192.168.1.0/24 -ScanProfile descubrir -Client 'Gestoría López'
Invoke-FerNetScan 192.168.1.50 -ScanProfile completo
Invoke-FerNetScan 192.168.1.1, 192.168.1.20-30 -ScanProfile vulnerabilidades -Ports 80,443,8080
Invoke-FerTrafficCapture -Seconds 120 -HostFilter 192.168.1.40
Invoke-FerTrafficCapture PC-CLIENTE -Seconds 300 -UseCurrentUser
Invoke-FerTrafficAnalysis C:\Capturas\oficina.pcapng
Get-FerNetTools; Install-FerNetTools
```

---

## Uso sin menú (scripts y automatización)

```powershell
Invoke-FerAudit PC1 -Client 'Gestoría López' -VirusTotal -ForAI
Invoke-FerAuditBatch -ListPath .\equipos.txt -ThrottleLimit 6 -Modules system,health,hardening
Invoke-FerAuditBatch -FromAD -ADActiveDays 30 -UseCurrentUser
Compare-FerAudit -ComputerName PC1                   # las dos últimas auditorías de PC1
Get-FerHistory PC1

Invoke-FerExec PC1 -WingetInstall 7zip.7zip
Invoke-FerExec PC1 -WindowsUpdateInstall -IncludeDrivers -RebootIfNeeded
Invoke-FerExec PC1 -Recipe ResetWindowsUpdate
Invoke-FerExec PC1 -PsadtPath D:\Paquetes\Adobe -PsadtDeploymentType Install
Invoke-FerExec PC1 -ScriptPath .\LimpiarOffice.ps1 -WhatIf     # muestra qué haría, sin hacerlo
Invoke-FerExec PC1 -ListRestorePoints
Invoke-FerExec PC1 -RestoreToPoint 42 -RebootIfNeeded           # deshacer
Invoke-FerExec PC1 -Tweak DisableWDigest, DisableLLMNR          # ajustes (guarda los originales)
Invoke-FerExec PC1 -UndoTweak DisableLLMNR                      # deshace solo ese ajuste
Invoke-FerExec PC1 -WingetBundle oficina
Invoke-FerExec PC1 -WindowsUpdateInstall -ExcludeKB KB5034441
Invoke-FerExec PC1 -WindowsUpdateHistory
Invoke-FerExec PC1 -ScriptPath .\Reparar.ps1 -ScriptArgs @{ Usuario = 'ana' } -RunAsSystem

Get-FerTweak; Get-FerBundle; Get-FerScriptLibrary      # catálogos y biblioteca
Invoke-FerStackAnalysis -BatchDir '...\_lotes\20261201-101500'  # rarezas entre equipos
Update-FerTools                                       # descarga Autoruns y Hayabusa verificados
```

La ayuda de cada comando está en `Get-Help Invoke-FerExec -Examples`.

---

## Dónde se guarda cada cosa

| Qué | Dónde | Variable para cambiarlo |
|---|---|---|
| Informes | `Documentos\FerToolkit-Informes\[Cliente\]EQUIPO\<fecha>_auditoria` y `..._ejecucion` | `FER_REPORTS` (o menú 5 → 4) |
| Historial por equipo | `...\EQUIPO\historial.csv` (fecha, tipo, estado, hallazgos, carpeta, técnico) | |
| Lotes | `Documentos\FerToolkit-Informes\_lotes\<fecha>\indice.html` | |
| Registro | `Documentos\FerToolkit-Informes\fertoolkit.log` | |
| Configuración | `%APPDATA%\FerToolkit\config.json`: **solo** opciones y equipos recientes | `FER_CONFIG` |
| Herramientas | `%LOCALAPPDATA%\FerToolkit\tools` (con sus hashes verificados) | `FER_TOOLS` |
| Tus scripts | `Documentos\FerToolkit-Scripts` (aparecen en Ejecutar → 1) | `FER_SCRIPTS` |
| Programa | `Documentos\WindowsPowerShell\Modules\FerToolkit\<versión>` | |

Cada equipo se identifica por su **nombre real**, que se lee del propio equipo. Así el historial es el mismo aunque un día escribas la IP y otro el nombre. Cada auditoría se compara automáticamente con la anterior de ese equipo: el informe muestra cuántos hallazgos son nuevos y cuántos se resolvieron, y enlaza a `cambios.html`.

**Nunca se guardan** contraseñas, credenciales ni la clave de VirusTotal.

**Clave de VirusTotal:** al abrir el menú, Fer Toolkit la pide una vez (se escribe oculta). Queda en memoria mientras el menú esté abierto y se usa en todas las auditorías de esa sesión. Con **Enter** no se usa VirusTotal; se puede añadir, cambiar o quitar después en *Herramientas y ayuda → 7*. Se comprueba el formato (64 caracteres hexadecimales) sin enviarla a ningún sitio. Si existe la variable de sesión `FER_VT_KEY`, se usa sin preguntar. Fuera del menú, pásala con `-VtKey` o con `FER_VT_KEY`.

---

## Arquitectura

```
FerToolkit.psd1 / .psm1   manifiesto y cargador (registro de recolectores)
lib\core.ps1             conexión, sesión, carpeta temporal remota (ACL cerrada), contexto abrir/cerrar
lib\storage.ps1          todas las rutas, historial, configuración (lista blanca de claves), bloqueo entre procesos
lib\reports.ps1          HTML / CSV / JSON / resumen IA / SHA256SUMS
lib\audit.ps1            Invoke-FerAudit (pasos: recolectores + herramientas)
lib\exec.ps1             Invoke-FerExec (patrón Estrategia: una entrada por acción)
lib\actions.ps1          recetas, winget, Windows Update, PSADT, puntos de restauración
lib\systemtask.ps1       ejecutar como SYSTEM con tarea temporal
lib\catalog.ps1          carga y valida los catálogos JSON
lib\scoring.ps1          gravedad de hallazgos y puntuación de riesgo
lib\tweaks.ps1           motor de ajustes con deshacer
lib\library.ps1          biblioteca de scripts con metadatos
lib\stacking.ps1         rarezas entre equipos
lib\compare.ps1          comparar auditorías
lib\batch.ps1            lotes en paralelo, equipos del dominio
lib\netscan.ps1          Nmap (cualquier dispositivo con IP) y tráfico (tshark / pktmon)
lib\tools.ps1            descarga verificada de Autoruns/Hayabusa
lib\forensic.ps1         recolección forense
lib\menu.ps1             menú (solo presenta: llama a los comandos públicos)
collectors\*.ps1         scripts que se ejecutan EN el equipo auditado (solo lectura)
catalog\*.json           QUÉ se hace (ajustes, paquetes, reglas, forense, rarezas); el código es el CÓMO
```

Estos son los patrones de diseño que usa:

- **Registro de recolectores.** Añadir un módulo de auditoría = un archivo en `collectors\` y una línea en `FerToolkit.psm1`.
- **Estrategia** en `$script:ExecActions`. Cada acción declara `Describe`, `Validate`, `ReadOnly` y `Run`. La conexión, el punto de restauración, el reinicio, el log y el historial se aplican igual a todas.
- **Contexto con limpieza garantizada.** `Open-FerContext` y `Close-FerContext` en `try/finally`. La carpeta temporal remota se crea solo si hace falta y siempre se borra.
- **Resultado uniforme.** Recolectores y herramientas devuelven la misma forma (`Id, Title, Ok, Data, Flags, Error`), así que informes y comparación los tratan igual.
- **Configuración como datos** (WinUtil, Velociraptor, PingCastle). Añadir un ajuste, un paquete, una regla de gravedad o un objetivo forense es editar un JSON de `catalog\`. Cada catálogo se valida al cargarse, y las pruebas comprueban que sea coherente con el código: que los ajustes a los que apuntan las reglas existan, que todo esté en HKLM y que el forense excluya los secretos.
- **Los hallazgos siguen siendo texto.** La gravedad se calcula aparte con las reglas, así que la comparación con auditorías antiguas sigue funcionando y un cambio de regla no obliga a repetir auditorías.

### Qué se tomó de cada herramienta

| Herramienta | Qué se adoptó | Dónde |
|---|---|---|
| WinUtil | Ajustes en JSON, cada uno reversible, y paquetes de programas | `catalog\tweaks.json`, `bundles.json`, `lib\tweaks.ps1` |
| Tactical RMM | Biblioteca de scripts con categoría y tiempo límite, ejecución como SYSTEM | `lib\library.ps1` |
| Kansa | Misma recolección en N equipos y análisis de rarezas (*stacking*) | `lib\batch.ps1`, `lib\stacking.ps1` |
| Velociraptor / KAPE | Objetivos de recolección declarativos y exclusión de secretos | `catalog\forensic.json` |
| PingCastle / PrivescCheck / Testimo | Gravedad por regla, puntuación por categoría y global = peor categoría | `catalog\rules.json`, `lib\scoring.ps1` |
| PSWindowsUpdate | Tarea como SYSTEM, historial y exclusión de KB | `lib\actions.ps1` |
| PSADT, Hayabusa, Autoruns | Se integran tal cual (descarga verificada por hash) | `lib\tools.ps1`, `lib\actions.ps1` |
| Nmap, Wireshark (tshark/dumpcap), pktmon | Se usan tal cual; perfiles y puertos de riesgo en JSON, gravedad por reglas | `catalog\netscan.json`, `lib\netscan.ps1` |

## Pruebas

```powershell
.\tests\Run-Tests.ps1 -InstallDeps     # la primera vez: descarga Pester y PSScriptAnalyzer a tests\.deps
.\tests\Run-Tests.ps1                   # todas menos las de administrador
.\tests\Run-Tests.ps1 -Tag Static,Unit  # solo las rápidas
.\tests\Run-Tests.ps1 -Tag Admin        # en una VM, PowerShell como administrador
```

| Etiqueta | Qué prueba |
|---|---|
| `Static` | Sintaxis, UTF-8 con BOM, manifiesto, ayuda, PSScriptAnalyzer, sin secretos, auditoría sin comandos que modifiquen, coherencia de los catálogos JSON |
| `Unit` | Funciones con datos simulados: anonimización, HTML sin inyección, VirusTotal, punto de restauración, validación de winget, rutas e historial, comparación, gravedad y riesgo, ajustes aplicar/deshacer (registro redirigido a HKCU), paquetes, biblioteca, forense declarativo, rarezas |
| `Integration` | Auditorías y ejecuciones reales contra el propio equipo, comparación automática, riesgo, forense, historial real de Windows Update, lote en paralelo, Hayabusa real |
| `Remote` | Sesión remota real en bucle local (PowerShell 7 → 5.1): copia de archivos, permisos de la carpeta temporal, limpieza, Autoruns remoto, ajustes y argumentos con nombre a través de la sesión |
| `Network` (Unit/Integration) | Nmap con una red de ejemplo (router, impresora, cámara vulnerable, servidor) y tshark simulado; Nmap y Wireshark reales contra este equipo si están instalados |
| `Menu` | El menú con entradas simuladas, en 5.1 y 7 (también ajustes, biblioteca e historial de Windows Update) |
| `Install` | Instalador (carpeta y ZIP), actualización y desinstalación en carpetas temporales |
| `Admin` | Punto de restauración real, tareas como SYSTEM, Windows Update, Hayabusa en vivo |

### Prueba en un entorno aislado

```powershell
.\tests\Invoke-IsolatedRun.ps1
```

Copia el repositorio a una carpeta temporal y redirige `APPDATA`, `LOCALAPPDATA`, `TEMP`, Documentos y todas las variables `FER_*` a esa carpeta. Lo instala con `install.ps1` en una carpeta de módulos propia y recorre el uso real en un PowerShell nuevo: auditoría, segunda auditoría con comparación y riesgo, ajustes aplicar/deshacer, rarezas entre equipos, biblioteca y menú. Antes y después hace una foto de las carpetas del usuario, la clave del registro de prueba, las tareas programadas y `C:\ProgramData`, y falla si algo cambió fuera del entorno aislado. Al terminar lo borra todo.

En Windows 10/11 **Pro o Enterprise** también puedes usar `tests\sandbox\FerToolkit.wsb` (Windows Sandbox). Abre una máquina desechable con el repositorio en solo lectura y ejecuta allí todas las pruebas, incluidas las de administrador. Antes de abrirlo, crea la carpeta `tests\results` y revisa las rutas `HostFolder` del `.wsb`: Windows Sandbox no arranca si alguna no existe. Windows Home no incluye Windows Sandbox.

## Límites conocidos

- WinRM y SSH reales, las tareas como SYSTEM, winget, Windows Update y PSADT solo se han probado en este equipo o en sesión simulada. Prueba con `-Tag Admin` en una VM antes de usarlo en clientes.
- Windows Server no tiene Restaurar sistema: haz snapshot o copia antes de ejecutar.
- Con una sesión sin administrador, algunos datos quedan vacíos (registro de Seguridad, Prefetch, temperaturas, Amcache/SRUM). El informe lo indica.
- El módulo `ad` necesita una cuenta con lectura del dominio. Desde un equipo que no es DC puede necesitar CredSSP o Kerberos (doble salto).
- **PingCastle** no se integra: su licencia exige pago para auditar a clientes. El módulo `ad` es propio.
- **Velociraptor** no se integra: requiere administrador incluso para mostrar su versión. Se adoptó su idea de objetivos declarativos.
- **Tactical RMM** no se integra: necesita un servidor y un agente instalado en cada equipo. Se adoptaron su biblioteca de scripts y la ejecución como SYSTEM.
- Nmap y la captura se probaron contra este equipo. Antes de usarlos en clientes, prueba los perfiles *completo* y *vulnerabilidades* y la captura remota con pktmon (Windows 10 2004+ o Server 2022, como administrador) en una red de prueba. En redes grandes, el perfil *completo* puede tardar horas.
- La puntuación de riesgo orienta la prioridad; no es una certificación. Los pesos se ajustan en `catalog\rules.json`.

## Créditos

Integra o se inspira en [Sysinternals Autoruns](https://learn.microsoft.com/sysinternals/downloads/autoruns), [Hayabusa](https://github.com/Yamato-Security/hayabusa), [PSAppDeployToolkit](https://github.com/PSAppDeployToolkit/PSAppDeployToolkit), [winget](https://github.com/microsoft/winget-cli), [Nmap](https://nmap.org), [Wireshark](https://www.wireshark.org), [WinUtil](https://github.com/ChrisTitusTech/winutil), [PrivescCheck](https://github.com/itm4n/PrivescCheck), [Kansa](https://github.com/davehull/Kansa) y [Pester](https://github.com/pester/Pester). Cada herramienta externa mantiene su propia licencia.
