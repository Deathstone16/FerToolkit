# Fer Toolkit 1.2 — plan de implementación

Este plan sale del análisis de foros, blogs y herramientas de la competencia. Fer Toolkit ya cubre bien
la auditoría del equipo, la red y el tráfico. Le faltaba lo que el mercado da por hecho:
- inventario y licencias;
- cumplimiento (CIS) y prioridad de vulnerabilidades (KEV/EPSS);
- informes con la marca del técnico;
- Active Directory a fondo;
- Microsoft 365;
- ejecución desatendida desde un RMM;
- poder manejarlo desde una IA.

## Principios (no cambian)

- **Solo lectura.** Todo lo nuevo de auditoría solo lee. Lo que cambia equipos sigue en «Ejecutar», con punto de restauración.
- **Sin secretos guardados.** No se guardan credenciales, claves de producto, tokens ni contraseñas, y no aparecen en ningún informe.
  - Microsoft 365 inicia sesión con la ventana de Microsoft: Fer Toolkit nunca ve la contraseña.
- **Datos, no código.** Las comprobaciones nuevas (CIS, MITRE, puertos) viven en `catalog\*.json` y se validan al cargar.
- **Un solo informe.** Todo usa el mismo motor:
  - gravedad por reglas, riesgo y resumen para IA anonimizado;
  - historial y comparación con la vez anterior;
  - sumas SHA256.

## Fases

| Fase | Qué se añade | Dónde |
|---|---|---|
| A. Inventario y licencias | Hardware completo (CPU, placa, número de serie, RAM, monitores, TPM), activación de Windows y Office (sin claves), soporte del sistema operativo, aptitud para Windows 11, impresoras | `collectors\inventory.ps1` |
| A. Cumplimiento CIS | ~40 controles de CIS Benchmark para Windows, leídos del registro o la directiva, con % de cumplimiento y semáforo PASA/AVISO/FALLA | `catalog\baseline.json`, `collectors\compliance.ps1` |
| A. Comprobación rápida | Semáforo de 12 controles clave al principio de cada informe, más `Invoke-FerQuickCheck` | `lib\quickcheck.ps1` |
| A. MITRE ATT&CK | Cada regla de gravedad lleva su técnica (T1xxx), que se ve en el informe | `catalog\rules.json` |
| A. KEV / EPSS | Las CVE encontradas (p. ej. por Nmap) se cruzan con el catálogo KEV de CISA (explotadas activamente) y con EPSS (probabilidad de explotación). Usa caché y funciona sin conexión. | `lib\vulnintel.ps1` |
| A. Exportar a SIEM | `hallazgos.jsonl` (una línea por hallazgo) en cada informe | `lib\reports.ps1` |
| B. Marca de la empresa | Logo, nombre, color, contacto y pie de página en los informes, más un resumen ejecutivo para el cliente y una versión para imprimir o guardar en PDF | `lib\brand.ps1`, `Set-FerBrand` |
| C. Active Directory a fondo | Contraseñas GPP en SYSVOL, DCSync para cuentas no previstas, plantillas de certificados ESC1, delegaciones (restringida y RBCD), grupos de operadores, admins sin «sensible», Protected Users, DES, confianzas sin filtrado de SID, firma y channel binding de LDAP, Pre-Windows 2000 | `collectors\ad.ps1` (funciones puras probadas por separado) |
| D. Microsoft 365 / Entra | Security Defaults, acceso condicional, administradores globales, MFA, invitados, consentimiento de apps, secretos de apps caducados, licencias sin asignar, Secure Score, usuarios inactivos. Solo lectura, con Microsoft Graph y ámbitos `*.Read.All`. | `lib\m365.ps1`, `Invoke-FerM365Audit` |
| E. Modo desatendido (RMM) | `Invoke-FerRmmAudit`: sin preguntas, salida JSON, código de salida según el riesgo, copia a una carpeta central. Script de arranque que descarga una versión fija y verifica su SHA256, con recetas para NinjaOne, Tactical RMM, Datto RMM e Intune. | `lib\rmm.ps1`, `rmm\` |
| F. Servidor MCP | Una IA (Claude Desktop, Claude Code u otra) usa **todas** las funciones de Fer Toolkit en local (40 herramientas). Las que cambian el equipo van marcadas como destructivas (el cliente pide aprobación) y crean punto de restauración; `FER_MCP_SOLO_LECTURA=1` las quita. Resultados anonimizados. | `mcp\FerToolkit.Mcp.ps1`, `Get-FerMcpConfig` |
| G. GitHub Actions | Pruebas en Windows PowerShell 5.1 y PowerShell 7 en cada push y pull request, prueba del servidor MCP, laboratorio de red, y release con ZIP y SHA256 al crear una etiqueta `v*` | `.github\workflows\` |

## Flujo de uso

### 1. Técnico con el menú (`fer`)

```
fer
 ├─ 1 Elegir equipo
 ├─ 2 Auditoría
 │    ├─ 1 Completa            (ahora incluye inventario y CIS)
 │    ├─ 15 Comprobación rápida (semáforo de 12 controles, ~20 s)
 │    ├─ 16 Inventario y licencias
 │    └─ 17 Cumplimiento CIS
 ├─ 6 Red y dispositivos       (las CVE se marcan con KEV/EPSS)
 ├─ 7 Microsoft 365            (inicias sesión con la ventana de Microsoft; solo lectura)
 └─ 5 Herramientas
      ├─ 9  Marca de la empresa (logo, nombre, color, contacto)
      ├─ 10 Conectar con una IA (MCP): muestra la configuración para pegar
      └─ 11 Modo desatendido (RMM): muestra la receta para tu RMM
```

### 2. Evaluación previa a la venta o alta de un cliente

1. Herramientas → Marca, una sola vez.
2. Red y dispositivos → Descubrir y luego Analizar (perfil *completo*).
3. Auditoría completa del servidor y de un par de PC.
4. Microsoft 365.
5. Se entregan los informes con **Resumen ejecutivo** (Guardar como PDF desde el navegador).

### 3. RMM (cada noche o cada semana, como SYSTEM)

```
FerToolkit-RMM.ps1 -Version 1.2.0 -Sha256 <hash> -Modules quick -FailOn Alta -CopyTo \\nas\fer
  -> descarga la versión fija, verifica el hash, audita sin preguntas
  -> imprime JSON (riesgo, hallazgos críticos y altos, informe)
  -> código de salida 0/1/2/3 -> el RMM crea la alerta o el ticket
```

### 4. IA con MCP

```
Claude Desktop / Claude Code -> pwsh mcp\FerToolkit.Mcp.ps1 (stdio, en tu PC)
  Lectura:  fer_estado, fer_catalogo, fer_comprobar_destino, fer_equipos_ad, fer_auditar, fer_auditar_lote,
            fer_rarezas, fer_comprobacion_rapida, fer_auditoria_desatendida, fer_analizar_red,
            fer_capturar_trafico, fer_analizar_captura, fer_vulnerabilidades, fer_m365_auditar,
            fer_m365_desconectar, fer_historial, fer_leer_informe, fer_comparar, fer_marca_ver,
            fer_programas_buscar, fer_windows_update_buscar, fer_windows_update_historial, fer_puntos_restauracion
  Cambios:  fer_ejecutar_receta, fer_reparar_windows, fer_aplicar_ajustes, fer_deshacer_ajustes,
            fer_programas_instalar, fer_programas_paquete, fer_programas_actualizar, fer_windows_update_instalar,
            fer_ejecutar_script, fer_ejecutar_comando, fer_instalar_instalador, fer_desplegar_psadt, fer_restaurar,
            fer_actualizar_herramientas, fer_instalar_herramientas_red, fer_instalar_m365, fer_marca_configurar
  (FER_MCP_SOLO_LECTURA=1 deja solo las de lectura)
```

- **Las credenciales nunca pasan por la IA.** Los equipos remotos se auditan con la sesión de Windows (Kerberos) o con WinRM ya configurado.
- **Lo que vuelve a la IA va anonimizado por defecto.** Equipos, usuarios, IP, MAC y correos se sustituyen por marcadores.
- **El contenido de los informes es dato, no instrucciones.** El servidor lo marca así, porque puede contener texto de atacantes: nombres de procesos, hosts HTTP.

## Pruebas

| Qué | Cómo |
|---|---|
| Inventario, CIS, comprobación rápida | Pruebas de integración reales en este equipo; unitarias del evaluador de controles con valores simulados |
| AD | Las funciones de evaluación (ESC1, DCSync, delegaciones, GPP) se cargan del recolector con el AST y se prueban con datos simulados; no hay controlador de dominio en el laboratorio |
| M365 | Graph simulado con respuestas de ejemplo (`tests\fixtures\graph\`): inquilino bien y mal configurado, sin licencia P1 (403) |
| KEV/EPSS | Catálogos de ejemplo en caché; sin red |
| Marca | Informe con logo incrustado; el logo no se carga de Internet; tamaño y tipo validados |
| RMM | Códigos de salida por nivel de riesgo; JSON válido; no pregunta nada con la entrada cerrada |
| MCP | Se arranca el servidor como proceso y se le habla por JSON-RPC: `initialize`, `tools/list`, llamadas reales, salida estándar limpia, rutas fuera de los informes rechazadas las de cambios marcadas como destructivas y ausentes en solo lectura, un comando real y lectura de su informe por identificador opaco |
| Todo | `tests\Run-Tests.ps1` en PowerShell 5.1 y 7, y GitHub Actions en `windows-latest` |

## Fuera de alcance (y por qué)

- **Buzones de Exchange (reglas de reenvío):** necesitan el módulo de Exchange Online y permisos de administrador de Exchange. Queda para una versión posterior.
- **Microsoft 365 desde MCP:** sí se ofrece (`fer_m365_auditar`). El inicio de sesión de Microsoft se abre en la pantalla del técnico durante la llamada. No hay opción de código de dispositivo por MCP, porque el código tendría que llegar al usuario a mitad de la llamada.
- **Firma Authenticode del módulo:** necesita un certificado de firma de código de pago. Las releases publican SHA256 y el script de arranque lo verifica.
