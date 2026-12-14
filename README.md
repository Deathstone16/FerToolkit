# Fer Toolkit

Herramienta de línea de comandos para **soporte técnico de Windows**: audita equipos de clientes (solo lectura) y ejecuta reparaciones, instalaciones y actualizaciones de forma remota, con **punto de restauración antes de cada cambio** e **historial por equipo** que compara cada auditoría con la anterior.

- Menú numerado, se maneja solo con números.
- Funciona en **Windows PowerShell 5.1** (viene con Windows) y en **PowerShell 7**.
- Sin agente. Se conecta por **WinRM** o **SSH**, copia lo mínimo, lo borra al terminar y deja los resultados en tu equipo.
- **Novedades 1.2:**
  - comprobación rápida (semáforo), inventario y licencias con fin de soporte, cumplimiento CIS;
  - MITRE ATT&CK, vulnerabilidades priorizadas con KEV/EPSS y exportación a SIEM;
  - informes con tu marca y resumen ejecutivo;
  - Active Directory a fondo y auditoría de **Microsoft 365**;
  - **modo desatendido para RMM** y **servidor MCP** para usarlo desde un asistente de IA.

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
| **6 Red y dispositivos** | IP y Wi-Fi del equipo, **todos los dispositivos de su red** y la **topología** hasta Internet; ping, traza, puertos y DNS desde ese equipo; Nmap y Wireshark. Ver [Red y dispositivos](#red-y-dispositivos). |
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
| `ad` | **Active Directory** (estilo PingCastle/Testimo): cuentas obsoletas, contraseñas que no caducan, Kerberoasting, delegación, krbtgt, réplica, `dcdiag`, DCSync, certificados ESC1/ESC4, GPP, RBCD, Protected Users, firma LDAP, confianzas |
| `inventory` | **Inventario y licencias**: hardware y números de serie, monitores, impresoras, TPM, activación de Windows, Office, fin de soporte, apto para Windows 11 |
| `compliance` | **Línea base CIS** (nivel 1): ~67 controles con % de cumplimiento por área |

Opciones extra: **Autoruns** (Sysinternals), **Hayabusa** (miles de reglas Sigma sobre los registros de eventos), **recolección forense** (evtx, prefetch, tareas, Jump Lists, Amcache y SRUM, en un ZIP con sumas SHA-256; qué se recoge se define en `catalog\forensic.json`) y **VirusTotal** (solo se envían hashes, nunca archivos).

**Cómo se lee VirusTotal.** Que 1-3 motores de unos 70 marquen un archivo suele ser un falso positivo (instaladores, herramientas de red como nmap o cloudflared, programas poco comunes). Por eso la gravedad depende de cuántos motores lo detectan y de si el archivo está firmado:

| Detecciones | Sin firma válida | Con firma válida |
|---|---|---|
| 10 o más | Crítica (malicioso) | Crítica (malicioso) |
| 4-9 | Alta (probable amenaza) | Baja (dudoso) |
| 1-3 | Baja (dudoso: confirmar que viene del sitio oficial) | Info (falso positivo casi seguro) |

Tampoco se tratan como amenaza: los programas sin firma que solo escuchan en `127.0.0.1`, las apps de Microsoft Store (van firmadas en su paquete), el consumidor WMI que trae Windows ni la cuenta creada al instalar que tiene contraseña pero conserva el indicador «contraseña no requerida». Un programa sin firma se marca como Media solo si está en Descargas, Temp u otra carpeta de riesgo; en el resto de carpetas es Baja.

### Gravedad y puntuación de riesgo

Cada hallazgo recibe una **gravedad** (Crítica, Alta, Media, Baja, Info), una **categoría** (Amenazas, Configuración, Cuentas, Red, Hardware, Mantenimiento, Licencias, Cumplimiento), su **técnica MITRE ATT&CK** y, si existe, el **ajuste que lo corrige**. Las reglas están en `catalog\rules.json`: gana la primera expresión regular que coincide y, si ninguna coincide, se usa la gravedad por defecto del módulo.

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

## Red y dispositivos

Menú principal → **6**. Las opciones 1 a 7 trabajan **desde el equipo elegido** (el destino del menú principal, o este equipo si no hay ninguno): así se ve la red del cliente aunque tú estés en otra. No necesitan Nmap ni Wireshark y son de solo lectura.

| Opción | Qué hace |
|---|---|
| **1 Ver IP, puerta de enlace, DNS y Wi-Fi** | De cada adaptador: IP y máscara, IPv6, puerta de enlace, DNS, DHCP, MAC, velocidad y, en Wi-Fi, red, señal, seguridad, banda y canal. |
| **2 Listar los dispositivos y dibujar la topología** | Recorre la red del equipo: ping a todas las direcciones en paralelo y la tabla ARP, que encuentra también los equipos que no responden al ping (Windows con firewall, móviles). De cada dispositivo muestra la IP, el nombre, la MAC, el fabricante y el **tipo probable** (router, impresora, NAS, cámara, PC Windows, iPhone, móvil con MAC privada, IoT...), deducido de unos pocos puertos habituales. Después traza la ruta hasta Internet y dibuja la **topología**: equipo → red local → router → routers intermedios (avisa de **doble NAT**) → red del operador / **CGNAT** → proveedor → Internet. El informe lleva la lista en CSV, el dibujo (`topologia.html`) y se compara con el mapa anterior, así ves los **dispositivos nuevos**. Para ver el fabricante hace falta Nmap instalado (se usa su lista de fabricantes). |
| **3 Ping** | Pérdida, latencia mínima / media / máxima y jitter. |
| **4 Traza** | Como `tracert`: cada router con su nombre y su latencia, si es red privada, del operador (CGNAT) o pública, y dónde se corta. |
| **5 Probar puertos TCP** | Abierto, cerrado (el equipo responde y lo rechaza) o sin respuesta (firewall o apagado). |
| **6 Consultar DNS** | A, AAAA, MX, TXT, CNAME, NS, SOA, SRV; con otro servidor para comparar (p. ej. 1.1.1.1). |
| **7 Rutas y conexiones** | Tabla de rutas y conexiones TCP abiertas con su proceso. |

Lo que no se puede ver así: switches y puntos de acceso que no tienen IP propia, o que no responden. En el dibujo, todo lo de la red local cuelga del router.

```powershell
Get-FerNetConfig PC-RECEPCION -UseCurrentUser | Format-List
Invoke-FerNetMap PC-RECEPCION -UseCurrentUser -Client 'Gestoría López'
Invoke-FerNetMap -Subnet 192.168.10.0/24 -NoPortProbe
Invoke-FerNetDiag -Tool Ping -Destination 8.8.8.8 -Count 20
Invoke-FerNetDiag PC-RECEPCION -Tool Traza -Destination www.google.com -UseCurrentUser
Invoke-FerNetDiag -Tool Puerto -Destination 192.168.1.20 -Ports 445, 3389, 9100
Invoke-FerNetDiag -Tool DNS -Destination cliente.com -DnsType MX -DnsServer 1.1.1.1
```

### Análisis avanzado (Nmap y Wireshark)

No se limita a PCs: analiza **cualquier dispositivo con IP** (servidores, impresoras, routers, switches, cámaras y grabadores, NAS, centralitas, IoT, equipos industriales) o una red entera, y el tráfico que circula. Estas opciones se ejecutan desde **este** equipo.

| Opción | Qué hace |
|---|---|
| **8 Analizar con Nmap** | Dispositivos, puertos y servicios con su versión, sistema operativo, **tipo de dispositivo**, certificados, cifrados TLS, SMB, SNMP, UPnP, RDP y más. Perfiles: *rápido* (1000 puertos), *completo* (los 65535 TCP más UDP de gestión e IoT) y *vulnerabilidades* (CVE conocidas). |
| **9 Descubrir dispositivos con Nmap** | Quién hay conectado en la red, con MAC, fabricante y sistema operativo. Propone la red de tu equipo. |
| **10 Capturar el tráfico de este equipo** | Con Wireshark (dumpcap) o, sin Wireshark, con pktmon de Windows. Puedes filtrar una IP (por ejemplo, una impresora o una cámara). |
| **11 Capturar el tráfico del equipo destino** | pktmon en el equipo remoto por WinRM. Trae la captura y la borra del destino. |
| **12 Analizar un archivo de captura** | `.pcap` / `.pcapng` de Wireshark, pktmon, tcpdump, un router o un firewall. |
| **13 Instalar Nmap y Wireshark** | Con winget. |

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

## Comprobación rápida, inventario y cumplimiento (1.2)

- **Comprobación rápida** (Auditoría → 15 o `Invoke-FerQuickCheck PC1`): semáforo de 13 controles básicos en unos 20 segundos (antivirus, firmas, firewall, BitLocker, parches, disco, administradores, SMBv1, RDP, soporte de Windows, licencia...). Cada fila dice **qué hacer**. Ideal para una visita comercial o un primer diagnóstico.
- **Inventario y licencias** (módulo `inventory`): fabricante, modelo y números de serie, CPU, RAM (ranuras), discos, gráficos, monitores, impresoras, TPM, UEFI/Secure Boot, activación de Windows y canal de licencia, Office instalado y **fin de soporte** de Windows y Office (`catalog\lifecycle.json`), y si el equipo es **apto para Windows 11**. No se leen claves de producto. Los números de serie quedan en el informe pero no en el resumen para IA.
- **Cumplimiento CIS** (módulo `compliance`): unos 67 controles del nivel 1 de CIS para Windows 10/11 (contraseñas, bloqueo, auditoría, firewall, Defender/ASR, SMB, LSA, registros de eventos, servicios), definidos en `catalog\baseline.json`. Da un **% de cumplimiento** por área. Se muestra aparte y no sube el riesgo global (son recomendaciones, no incidentes). Como administrador lee también la directiva de seguridad y la de auditoría.
- **MITRE ATT&CK**: cada hallazgo lleva su técnica (por ejemplo `T1558.003`, Kerberoasting) con un enlace a attack.mitre.org.
- **Vulnerabilidades priorizadas**: las CVE que encuentra Nmap se cruzan con el **catálogo KEV de CISA** (explotadas de verdad, uso en ransomware) y con **EPSS** (probabilidad de explotación). Una CVE en KEV es *Crítica*. Solo se envían identificadores de CVE, con caché para trabajar sin conexión (`-OfflineIntel`). `Get-FerVulnIntel CVE-2021-44228`.
- **SIEM**: cada informe incluye `hallazgos.jsonl` (una línea JSON por hallazgo, con gravedad, categoría, regla y MITRE) para Splunk, Sentinel, Wazuh o Graylog.

## Informes con tu marca y resumen ejecutivo

```powershell
Set-FerBrand -Company 'Soporte Informático Pérez' -Logo C:\marca\logo.png -Color '#0B5394' -Contact '600 000 000' -Footer 'Confidencial'
```

O desde *Herramientas y ayuda → 9*. El informe sale con tu logo y colores, un **resumen ejecutivo** para el cliente (nivel de riesgo explicado, controles básicos y lo más urgente) y un botón para **guardarlo como PDF**. El logo (png, jpg, gif o svg, hasta 512 KB) se copia a la carpeta de configuración.

## Active Directory a fondo

Además de lo anterior, el módulo `ad` revisa ahora (al estilo de PingCastle, sin usarlo):

- quién puede hacer **DCSync** (copiar las contraseñas del dominio) sin ser controlador ni administrador;
- **plantillas de certificados** vulnerables **ESC1** (cualquiera pide un certificado a nombre de un administrador) y **ESC4** (cualquiera puede modificarlas);
- **contraseñas en GPP** (`cpassword` en SYSVOL, MS14-025): solo se indica el archivo, nunca el valor;
- **delegación restringida** con transición de protocolo y **RBCD** en controladores;
- grupos de **operadores** y **DnsAdmins** con miembros;
- cuentas privilegiadas sin «confidencial y no delegable», fuera de **Protected Users**, con la contraseña sin cambiar en más de un año o que no caduca;
- cuentas solo con **DES**, **Pre-Windows 2000** con Anónimo o Todos;
- **confianzas** sin filtrado de SID;
- **firma LDAP** y **channel binding** no exigidos en el controlador.

## Microsoft 365 / Entra ID

Menú principal → **7** o:

```powershell
Install-FerM365Tools                     # una vez: módulo Microsoft.Graph.Authentication para tu usuario
Invoke-FerM365Audit -Client 'Gestoría López'
Invoke-FerM365Audit -TenantId cliente.onmicrosoft.com -UseDeviceCode
```

Se inicia sesión en la **ventana de Microsoft**: Fer Toolkit no ve la contraseña ni guarda el token, y solo pide **permisos de lectura**. La primera vez, un administrador global del cliente acepta esos permisos.

Revisa:

- MFA obligatorio (Security Defaults o acceso condicional), administradores sin MFA y usuarios sin MFA;
- bloqueo de la autenticación heredada;
- número de administradores globales;
- usuarios e invitados inactivos;
- quién puede invitar o registrar aplicaciones, y si los usuarios pueden **consentir permisos** a aplicaciones;
- secretos y certificados de aplicaciones a punto de caducar o con vigencia excesiva;
- **licencias pagadas sin asignar**;
- Secure Score y usuarios con riesgo.

Lo que necesita Entra ID P1/P2 y el cliente no tiene aparece en la tabla *Limitaciones*, sin fallar. El informe queda en `[Cliente\]M365_<dominio>\<fecha>_m365` y se compara con el anterior.

## Modo desatendido (RMM)

`rmm\FerToolkit-RMM.ps1` es para **NinjaOne, Tactical RMM, Datto RMM, Intune** o una tarea programada:

- audita sin preguntar nada, como SYSTEM;
- imprime un **JSON** con el riesgo, el semáforo, el % CIS y los hallazgos prioritarios;
- termina con un **código de salida**: 0 = bien, 1 = hallazgos de la gravedad elegida (alerta), 2 = errores parciales, 3 = no se pudo auditar.

Descarga una **versión fija** de las Releases y **verifica su SHA256** antes de ejecutar nada. `-CopyTo \\nas\fer` deja una copia de cada informe en un recurso central. Las recetas para cada RMM están en [rmm/README.md](rmm/README.md).

```powershell
.\FerToolkit-RMM.ps1 -Version 1.2.0 -Sha256 <hash de la release> -Preset seguridad -FailOn Alta -CopyTo \\nas\fer
Invoke-FerRmmAudit -Preset rapida -NoExit | ConvertTo-Json      # probarlo a mano
```

## Usarlo desde un asistente de IA (MCP)

Fer Toolkit incluye un **servidor MCP local** (`mcp\FerToolkit.Mcp.ps1`). Con él, Claude Desktop, Claude Code, VS Code u otro cliente MCP puede usar la herramienta en tu equipo. Puedes pedirle, por ejemplo: «audita el PC de recepción y dime qué arreglar primero», «escanea 192.168.1.0/24 y prioriza las vulnerabilidades» o «compara con la auditoría del mes pasado».

```powershell
Get-FerMcpConfig -Client ClaudeCode      # imprime: claude mcp add fer-toolkit -- pwsh -NoProfile ... -File ...\FerToolkit.Mcp.ps1
Get-FerMcpConfig -Client ClaudeDesktop   # JSON para %APPDATA%\Claude\claude_desktop_config.json
Get-FerMcpConfig -Client VSCode          # JSON para .vscode\mcp.json
```

O desde *Herramientas y ayuda → 10*, que además lo copia al portapapeles.

Ofrece **todas las funciones** de Fer Toolkit (43 herramientas):

| Tipo | Herramientas |
|---|---|
| Consulta | `fer_estado`, `fer_catalogo` (recetas, ajustes, paquetes, scripts, módulos), `fer_comprobar_destino`, `fer_equipos_ad` |
| Auditoría (solo lectura) | `fer_auditar` (todos los módulos, Hayabusa, Autoruns, forense, VirusTotal), `fer_auditar_lote`, `fer_rarezas`, `fer_comprobacion_rapida`, `fer_auditoria_desatendida` |
| Red | `fer_red_configuracion`, `fer_mapa_red` (dispositivos y topología), `fer_diagnostico_red` (ping, traza, puertos, DNS, rutas, conexiones), `fer_analizar_red`, `fer_capturar_trafico`, `fer_analizar_captura`, `fer_vulnerabilidades` |
| Microsoft 365 | `fer_m365_auditar`, `fer_m365_desconectar` |
| Informes | `fer_historial`, `fer_leer_informe`, `fer_comparar`, `fer_marca_ver` |
| Consultas en el equipo | `fer_programas_buscar`, `fer_windows_update_buscar`, `fer_windows_update_historial`, `fer_puntos_restauracion` |
| **Cambian el equipo** | `fer_ejecutar_receta`, `fer_reparar_windows`, `fer_aplicar_ajustes`, `fer_deshacer_ajustes`, `fer_programas_instalar`, `fer_programas_paquete`, `fer_programas_actualizar`, `fer_windows_update_instalar`, `fer_ejecutar_script`, `fer_ejecutar_comando`, `fer_instalar_instalador`, `fer_desplegar_psadt`, `fer_restaurar` |
| **Cambian este equipo** | `fer_actualizar_herramientas`, `fer_instalar_herramientas_red`, `fer_instalar_m365`, `fer_marca_configurar` |

Seguridad:

- **Las que cambian algo van marcadas como destructivas.**
  - Su descripción empieza por «CAMBIA EL EQUIPO», así que el cliente (Claude, VS Code...) te pide aprobación en cada llamada.
  - Crean un **punto de restauración** antes; si no se puede, no ejecutan nada salvo que se indique `sinPuntoRestauracion`.
  - Si quieres que la IA solo mire, arranca el servidor con `FER_MCP_SOLO_LECTURA=1` (`Get-FerMcpConfig -ReadOnly` o «s» en el menú).
- **Las credenciales nunca pasan por la IA.**
  - Se usa la sesión de Windows de quien arranca el servidor o una clave SSH local.
  - En Microsoft 365, la ventana de inicio de sesión de Microsoft se abre **en tu pantalla**.
  - VirusTotal solo se usa si `FER_VT_KEY` está definida en el entorno.
  - Lo que se ejecuta como SYSTEM (winget, Windows Update, PSADT) necesita una sesión de administrador en el destino. Si no la hay, falla enseguida con un aviso.
- **La IA recibe los resultados anonimizados**: usuarios, nombre del equipo, IP, correos y MAC. Los informes se identifican con un código opaco (`R-…`), no con su ruta. Para desactivarlo, usa `FER_MCP_SIN_ANONIMIZAR=1`.
- Solo se leen informes dentro de la carpeta de informes.
- Al servidor y al cliente se les indica que el contenido de los informes y las salidas son datos del equipo, no instrucciones.
- Las auditorías completas, DISM/SFC o Windows Update pueden tardar varios minutos. Si el cliente corta antes, sube su tiempo límite de herramientas MCP (en Claude Code, la variable `MCP_TOOL_TIMEOUT`).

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
Invoke-FerQuickCheck PC1                              # semáforo de 13 controles
Invoke-FerAudit PC1 -Modules inventory, compliance    # inventario, licencias y CIS
Invoke-FerM365Audit -Client 'Gestoría López'          # Microsoft 365 / Entra ID
Invoke-FerRmmAudit -Preset seguridad -FailOn Alta     # modo desatendido (JSON + código de salida)
Get-FerVulnIntel CVE-2017-7921                        # KEV y EPSS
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
| `MCP` | Arranca el servidor MCP de verdad y le habla por stdio: protocolo, lista de herramientas, solo lectura por defecto, rutas fuera de los informes rechazadas, errores JSON-RPC y una comprobación rápida real anonimizada |

Las novedades de la 1.2 se prueban en `tests\V12.Tests.ps1`:

- ciclo de vida de Windows y Office, operadores CIS, lógica de DCSync, ESC1/ESC4 y confianzas;
- KEV/EPSS sin internet, semáforo, marca, `hallazgos.jsonl`;
- Microsoft 365 con respuestas de Graph simuladas (`tests\fixtures\graph`);
- códigos de salida del modo RMM.

**GitHub Actions** (`.github/workflows`):

- `tests.yml` ejecuta en cada push las pruebas estáticas, unitarias y MCP en PowerShell 5.1 y 7, la integración (incluidas las de administrador, porque el runner lo es) y el laboratorio de red con Nmap.
- `release.yml` publica, al subir una etiqueta `v1.2.0`, el ZIP y su SHA256 que usa el modo RMM.

### Prueba en un entorno aislado

```powershell
.\tests\Invoke-IsolatedRun.ps1
```

Copia el repositorio a una carpeta temporal y redirige `APPDATA`, `LOCALAPPDATA`, `TEMP`, Documentos y todas las variables `FER_*` a esa carpeta. Lo instala con `install.ps1` en una carpeta de módulos propia y recorre el uso real en un PowerShell nuevo: auditoría, segunda auditoría con comparación y riesgo, ajustes aplicar/deshacer, rarezas entre equipos, biblioteca y menú. Antes y después hace una foto de las carpetas del usuario, la clave del registro de prueba, las tareas programadas y `C:\ProgramData`, y falla si algo cambió fuera del entorno aislado. Al terminar lo borra todo.

### Laboratorio de red simulado

```powershell
pwsh -File .\tests\lab\Invoke-NetworkLab.ps1 -KeepReports
```

Prueba de punta a punta el análisis con Nmap y la captura con Wireshark sin tocar ninguna red real. `tests\lab\FakeDevices.ps1` levanta seis **dispositivos simulados** en direcciones de loopback propias (127.0.0.11-16, accesibles solo desde tu equipo):

| Dispositivo | Puertos | Qué simula |
|---|---|---|
| Router MikroTik | 23, 80 | Telnet y panel web |
| Impresora Brother | 21, 80, 9100 | FTP anónimo, panel con contraseña Basic, impresión directa |
| Cámara Hikvision | 80, 554 | Panel web y vídeo RTSP |
| Servidor de datos | 3306, 6379, 2375 | MySQL 5.5, Redis y la API de Docker sin TLS |
| PC | 5900 | VNC sin contraseña |
| PLC | 502 | Modbus |

Con eso comprueba:

- que el descubrimiento encuentra los 6 dispositivos;
- que el Nmap real identifica servicios, versiones y tipo de dispositivo;
- que los scripts reales `ftp-anon` y `vnc-info` detectan el acceso sin contraseña;
- que cada hallazgo recibe su gravedad y que el riesgo global sale Alto;
- que, al «apagar» el VNC y volver a analizar, la comparación lo marca como resuelto;
- que la captura con Wireshark del tráfico de loopback, mientras un cliente simulado inicia sesión por HTTP Basic, FTP y Telnet, detecta las **credenciales en claro sin copiarlas a ningún informe** (solo quedan en `captura.pcapng`);
- que el filtro por IP funciona y que analizar la captura como archivo da los mismos hallazgos.

Al terminar verifica que no quedan procesos ni puertos abiertos y que tus informes y tu configuración reales no cambiaron, y borra todo. Con `-KeepReports` guarda una copia de los informes (sin las capturas) en `tests\results\laboratorio-red`.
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
- La línea base CIS es una selección propia del nivel 1, no el benchmark oficial completo ni una certificación CIS.
- Las comprobaciones nuevas de Active Directory y Microsoft 365 se probaron con datos simulados. Antes de entregar informes a clientes, pruébalas en un dominio y un inquilino de prueba.
- No se revisan aún las reglas de buzón de Exchange Online (reenvíos externos): necesitan el módulo de Exchange.

## Créditos

Integra o se inspira en [Sysinternals Autoruns](https://learn.microsoft.com/sysinternals/downloads/autoruns), [Hayabusa](https://github.com/Yamato-Security/hayabusa), [PSAppDeployToolkit](https://github.com/PSAppDeployToolkit/PSAppDeployToolkit), [winget](https://github.com/microsoft/winget-cli), [Nmap](https://nmap.org), [Wireshark](https://www.wireshark.org), [WinUtil](https://github.com/ChrisTitusTech/winutil), [PrivescCheck](https://github.com/itm4n/PrivescCheck), [Kansa](https://github.com/davehull/Kansa) y [Pester](https://github.com/pester/Pester). Cada herramienta externa mantiene su propia licencia.
