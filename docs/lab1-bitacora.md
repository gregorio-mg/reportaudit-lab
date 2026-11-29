# Laboratorio 1 — Bitácora de auditoría de la cadena de suministro

- **Autor/a:** Gregorio Matías García (gregorio-mg)
- **Repositorio:** https://github.com/gregorio-mg/reportaudit-lab
- **Sistema operativo y versión de Python usados:** Ubuntu 24.04 (WSL2) / Python 3.12

> Completa cada sección en el momento en que la guía te lo pide, no al final.
> Una bitácora escrita "de memoria" al terminar no sirve como evidencia.

---

## Parte B — Auditoría manual (antes de usar ninguna herramienta)

| # | Función | Línea | Qué sospechas | Dato de entrada (*source*) | Destino peligroso (*sink*) |
|---|---|---|---|---|---|
| 1 | buscar_reportes_cliente (reporte_auditoria.py) | 42 | Inyección SQL por concatenación directa de cadenas en la consulta | Parámetro cliente recibido vía HTTP (request.args en servicio.py) | cursor.execute(query) |
| 2 | convertir_a_pdf (reporte_auditoria.py) | 48 | Inyección de comandos del sistema operativo (Command Injection) | Parámetro ruta_archivo / entrada de usuario desde servicio.py | Ejecución de shell (os.system / subprocess con shell=True) |
| 3 | cargar_configuracion (reporte_auditoria.py) | 27 | Deserialización insegura de YAML (ejecución remota de código) | Contenido del archivo config.yaml leído desde disco | yaml.load(..., Loader=yaml.Loader) (o yaml.unsafe_load) |
| 4 | hash_password_legacy (reporte_auditoria.py) | 55 | Uso de algoritmo criptográfico débil/roto (MD5) para contraseñas | Contraseña en texto plano (password) | hashlib.md5(...) |
| 5 | Nivel de módulo / notificar_cliente | 21–22 / 60 | Credenciales y secretos hardcodeados en el código fuente (NOTIFICATION_API_KEY y SMTP_PASSWORD) | Constantes literales escritas en reporte_auditoria.py | Repositorio Git / salida estándar (print) y autenticación externa |

**Impacto en el negocio:** para cada sospecha, explica en una frase qué
consecuencia tendría para ReportAudit y sus clientes si fuera real (qué datos,
qué sistema o qué credencial quedarían expuestos).

Inyección SQL (buscar_reportes_cliente): Quien realiza la petición puede manipular la consulta para leer, modificar o eliminar registros de reportes.db, exponiendo los datos económicos de todos los clientes de ReportAudit.

Inyección de comandos (convertir_a_pdf): Al concatenar el nombre del archivo en una orden de shell, un usuario puede ejecutar comandos del sistema en el servidor y acceder a otros archivos o credenciales almacenados en la máquina.

Deserialización YAML insegura (cargar_configuracion): Si alguien logra modificar el archivo config.yaml, puede introducir objetos maliciosos que ejecuten código en el servidor al iniciar el servicio.

Uso de MD5 para contraseñas (hash_password_legacy): Si se filtra la base de datos, las contraseñas de los clientes pueden recuperarse con rapidez mediante ataques de fuerza bruta o diccionarios precalculados, ya que MD5 no ofrece una protección adecuada para su almacenamiento.

Credenciales en el código (NOTIFICATION_API_KEY y SMTP_PASSWORD): Cualquier persona con acceso al repositorio o a su historial puede obtener la clave de notificaciones y la contraseña del correo. Esto permite enviar mensajes suplantando a ReportAudit o consumir la cuota de la API externa.

---

## Matriz de detección (se completa a lo largo del laboratorio)

Marca ✓ (lo detectó, anota la regla) o ✗ (no lo detectó) en cada columna cuando
llegues a la parte correspondiente.

| Hallazgo | Manual (B) | SonarQube for IDE sin conexión (D) | SonarQube for IDE en Connected Mode (E) | SonarQube Cloud (F) | CodeQL (F) | Semgrep (G) | Trivy (K) |
|---|---|---|---|---|---|---|---|
| H1 Inyección SQL en `buscar_reportes_cliente` | ✓ (Sospecha 1) | ✓ (`python:S3649`) | ✓ (`python:S3649`) | ✓ (`python:S3649`) | ✓ (`py/sql-injection`) | ✓ (`python.lang.security.audit.formatted-sql-query`) | n/a |
| H2 Inyección de comandos en `convertir_a_pdf` | ✓ (Sospecha 2) | ✓ (`python:S2076`) | ✓ (`python:S2076`) | ✓ (`python:S2076`) | ✓ (`py/command-line-injection`) | ✓ (`python.lang.security.audit.subprocess-shell-true`) | n/a |
| H3 Deserialización YAML insegura en `cargar_configuracion` | ✓ (Sospecha 3) | ✓ (`python:S5135`) | ✓ (`python:S5135`) | ✓ (`python:S5135`) | ✓ (`py/unsafe-deserialization`) | ✓ (`python.lang.security.deserialization.avoid-pyyaml-load`) | n/a |
| H4 Hash MD5 en `hash_password_legacy` | ✓ (Sospecha 4) | ✓ (`python:S4790`) | ✓ (`python:S4790`) | ✓ (`python:S4790`) | ✓ (`py/weak-cryptographic-algorithm`) | ✓ (`python.lang.security.insecure-hash-algorithms-md5`) | n/a |
| H5 Clave de API escrita en el código | ✓ (Sospecha 5) | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ |
| H6 Contraseña SMTP escrita en el código | ✓ (Sospecha 5) | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ |

**Conclusión de la matriz** (Parte K): ¿alguna herramienta lo detectó todo? ¿Qué
te dice eso sobre depender de una sola herramienta?

Ninguna herramienta automática detectó todo por sí sola: los analizadores de código encontraron los fallos de programación (H1–H4), pero no vieron las contraseñas escritas en el código (H5 y H6), que solo salieron en la revisión manual. Esto demuestra que depender de una única herramienta deja puntos ciegos y que es necesario combinar varias técnicas (revisión manual, análisis de código y análisis de dependencias) para cubrir todos los riesgos.

---

## Parte J — SBOM: el iceberg medido

| Dato | Valor |
|---|---|
| Dependencias directas (`requirements.in`) | `2` (`flask`, `pyyaml`) |
| Componentes Python en el SBOM | `9` (`blinker`, `click`, `colorama`, `flask`, `itsdangerous`, `jinja2`, `markupsafe`, `pyyaml`, `werkzeug`) |
| Otros componentes que aparezcan en el SBOM (si los hay) y de dónde salen | `4` componentes de tipo `github-action` (`SonarSource/sonarqube-scan-action`, `actions/checkout`, `github/codeql-action/analyze`, `github/codeql-action/init`) extraídos de `.github/workflows/cadena-suministro.yml`, además de `2` entradas de tipo `file` con los hashes de los manifiestos analizados (`cadena-suministro.yml` y `requirements.txt`) |
| Formato y versión de especificación del SBOM (`bomFormat`, `specVersion`) | `CycloneDX` `1.7` |

---

## Parte J — Triage de vulnerabilidades de dependencias (Grype)

| Paquete | Versión | ¿Directa o transitiva? (usa `# via`) | CVE / GHSA | Severidad | Corregida en | ¿Explotable en ReportAudit? ¿Por qué? | Decisión |
|---|---|---|---|---|---|---|---|
| werkzeug | 3.0.1 | Transitiva (# via flask) | GHSA-2g68-c3qc-8985 (CVE-2024-34069) | High | 3.0.3 | No: ReportAudit no ejecuta el debugger activo (app/servicio.py). | Actualizar con el PR de Dependabot (coste bajo) |
| werkzeug | 3.0.1 | Transitiva (# via flask) | GHSA-q34m-jh98-gwm2 (CVE-2024-49767) | Medium | 3.0.6 | No: los endpoints de ReportAudit solo reciben parámetros GET/JSON y no suben archivos (app/servicio.py). | Actualizar con el PR de Dependabot (coste bajo) |
| werkzeug | 3.0.1 | Transitiva (# via flask) | GHSA-f9vj-2wh5-fj8j (CVE-2024-49766) | Medium | 3.0.6 | No: ReportAudit no usa safe_join ni sirve ficheros estáticos desde rutas de usuario. | Actualizar con el PR de Dependabot (coste bajo) |
| jinja2 | 3.1.2 | Transitiva (# via flask) | GHSA-h5c8-rqwp-cp95 (CVE-2024-22195) | Medium | 3.1.3 | No: ReportAudit no renderiza plantillas HTML, responde con jsonify (app/servicio.py). | Actualizar con el PR de Dependabot (coste bajo) |
| jinja2 | 3.1.2 | Transitiva (# via flask) | GHSA-h75v-3vvj-5mfj (CVE-2024-34064) | Medium | 3.1.4 | No: ReportAudit no usa plantillas Jinja2 ni render_template. | Actualizar con el PR de Dependabot (coste bajo) |
| werkzeug | 3.0.1 | Transitiva (# via flask) | GHSA-hgf8-39gv-g3f2 (CVE-2025-27516) | Medium | 3.1.4 | No: ReportAudit no llama a safe_join() en app/. | Actualizar con el PR de Dependabot (coste bajo) |
| werkzeug | 3.0.1 | Transitiva (# via flask) | GHSA-29vq-49wr-vm6x (CVE-2026-21860) | Medium | 3.1.6 | No: ReportAudit no utiliza safe_join() ni sirve archivos. | Actualizar con el PR de Dependabot (coste bajo) |
| jinja2 | 3.1.2 | Transitiva (# via flask) | GHSA-q2x7-8rv6-6q7h (CVE-2024-56326) | Medium | 3.1.5 | No: ReportAudit no renderiza plantillas ni usa SandboxedEnvironment (app/servicio.py). | Actualizar con el PR de Dependabot (coste bajo) |
| werkzeug | 3.0.1 | Transitiva (# via flask) | GHSA-87hc-h4r5-73f7 (CVE-2026-27199) | Medium | 3.1.5 | No: ReportAudit no usa safe_join() en app/. | Actualizar con el PR de Dependabot (coste bajo) |
| jinja2 | 3.1.2 | Transitiva (# via flask) | GHSA-cpwx-vrp4-4pq7 (CVE-2025-27516) | Medium | 3.1.6 | No: ReportAudit no renderiza plantillas Jinja2 (app/servicio.py). | Actualizar con el PR de Dependabot (coste bajo) |
| jinja2 | 3.1.2 | Transitiva (# via flask) | GHSA-gmj6-6f8f-6699 (CVE-2024-56201) | Medium | 3.1.5 | No: ReportAudit no carga ni renderiza plantillas Jinja2 (app/servicio.py). | Actualizar con el PR de Dependabot (coste bajo) |
| flask | 3.0.0 | Directa (# via -r requirements.in) | GHSA-68rp-wp8r-4726 (CVE-2026-27205) | Low | 3.1.3 | No: ReportAudit es una API sin estado que no utiliza flask.session (app/servicio.py). | Actualizar con el PR de Dependabot y documentar en VEX |

**Comparación con Dependabot** (Parte H): ¿las alertas coinciden con Grype? Explica
cualquier diferencia.

Comparación con Dependabot: Ambas herramientas detectan exactamente las mismas 13 vulnerabilidades (7 en werkzeug 3.0.1, 5 en jinja2 3.1.2 y 1 en flask 3.0.0), ya que ambas leen requirements.txt y consultan los avisos de GitHub (GHSA/CVE). Las diferencias son operativas: Dependabot indica directamente en la interfaz si cada dependencia es Direct o Transitive y abre un Pull Request agrupado para parcharlas, mientras que Grype trabaja de forma local y reproducible sobre el inventario SBOM (sbom.cyclonedx.json), muestra la primera versión parcheada (FIXED IN) en una sola tabla y añade métricas de priorización del riesgo real (EPSS y RISK).

**Documento VEX:** copia `plantillas/reportaudit.openvex.json` a
`docs/evidencias/`, rellénalo, enlázalo aquí y resume en una frase la
justificación.

reportaudit.openvex.json

GHSA-2g68-c3qc-8985 (CVE-2024-34069) en pkg:pypi/werkzeug@3.0.1 tiene estado not_affected (vulnerable_code_not_in_execute_path) porque app/servicio.py mantiene el debugger interactivo desactivado (debug=False).
---

## Parte L y M — Antes y después

| Medida | Antes | Después |
|---|---|---|
| Hallazgos de Semgrep en `app/` | 4 | 0 |
| Alertas abiertas de CodeQL (Security → Code scanning) | 4 | 0 |
| Vulnerabilidades en SonarQube Cloud (rama main) | 6 | 0 |
| Security Hotspots por revisar en SonarQube Cloud | 0 | 0 |
| Vulnerabilidades de Grype sobre el SBOM | 13 | 0 |
| Alertas abiertas de Dependabot | 13 | 0 |

---

## Preguntas de comprobación (Sección 7 de la guía)

1. **Windows, Ubuntu (WSL2) y GitHub:** En Windows viven el navegador, el gestor de credenciales y la interfaz gráfica de VS Code; en Ubuntu (WSL2) vive el entorno real de desarrollo Linux (código fuente, `venv`, Git, herramientas CLI como Syft, Grype, Trivy, Semgrep y `pre-commit`); en GitHub vive el repositorio remoto, los *pipelines* CI/CD (CodeQL, SonarQube Cloud), Dependabot y la gestión de Issues/PRs. Se trabaja en Ubuntu para evitar conflictos de permisos, rutas y binarios POSIX nativos respecto a producción y CI.
2. **Dependencia directa vs. transitiva:** Una dependencia directa es la que el proyecto importa y declara explícitamente (`flask==3.0.0` en `requirements.txt`); una transitiva es la que instalan automáticamente las directas para funcionar (`werkzeug==3.0.1` o `jinja2==3.1.2`, marcadas con `# via flask` en `requirements.txt` y listadas como nodos hijos en `sbom.cyclonedx.json`).
3. **Source y sink:** Un *source* es el punto donde entran datos no confiables controlados por el usuario; un *sink* es una función sensible que ejecuta o interpreta esos datos. Ejemplo real: en `app/servicio.py`, `request.args.get("cliente")` actúa como *source* y pasa el parámetro a `buscar_reportes_cliente(cliente)` en `app/reporte_auditoria.py`, donde `cursor.execute(query)` actúa como *sink* de inyección SQL.
4. **Fallo con `o'brien_ltd` e inyección SQL:** La comilla simple de `o'brien_ltd` cierra prematuramente el literal SQL `'...'` construido por concatenación (`WHERE cliente = 'o'brien_ltd'`), provocando un error de sintaxis SQLite. Esto demuestra que los datos del usuario alteran la estructura de la consulta en lugar de tratarse como un valor literal.
5. **Hook de Semgrep vs. SonarQube Cloud y CodeQL:** El hook local de `pre-commit` con Semgrep bloquea el fallo en segundos en la máquina del desarrollador antes de hacer `commit`. Sin embargo, no basta por sí solo porque un desarrollador puede saltárselo con `--no-verify` o no tenerlo instalado, por lo que los *checks* remotos obligatorios en el servidor (CodeQL, SonarQube Cloud) actúan como barrera ineludible antes del *merge*.
6. **Diferencias entre herramientas:** No es un error, sino complementariedad por enfoque: Semgrep aplica patrones sintácticos rápidos (no detectó secretos genéricos ni dependencias); CodeQL y SonarQube Cloud hacen análisis de flujo de datos (*taint analysis* entre archivos, detectando inyecciones y deserialización insegura, además de secretos en el caso de SonarQube); Trivy escanea dependencias (`requirements.txt`) y patrones de secretos, pero no hace análisis semántico profundo de flujo de código Python.
7. **Independencia de alertas entre PRs:** Cada escáner cierra sus alertas solo cuando reanaliza `main` y deja de encontrar la condición que las originó. El PR de código modificó `app/reporte_auditoria.py` (cerrando las alertas SAST de CodeQL), mientras que `requirements.txt` siguió intacto hasta que se fusionó el PR de Dependabot, momento en el que desaparecieron las vulnerabilidades SCA de dependencias.
8. **Borrar un secreto vs. corregirlo de verdad:** Borrarlo del código actual solo evita que se siga leyendo en la última versión, pero el valor sigue expuesto en el historial de commits de Git y en posibles copias. Corregirlo de verdad exige **revocar y rotar** inmediatamente las credenciales comprometidas (`NOTIFICATION_API_KEY` y `SMTP_PASSWORD`) en sus proveedores y cargarlas desde variables de entorno o un gestor de secretos.
9. **Valor de un documento VEX:** Ignorar una alerta en la interfaz oculta el aviso sin dejar rastro técnico auditable; un documento VEX (OpenVEX) comunica formalmente y en formato legible por máquinas si una vulnerabilidad presente en el SBOM afecta realmente al producto. En `docs/evidencias/reportaudit.openvex.json` documenté que `CVE-2024-34069` (`werkzeug@3.0.1`) tiene estado `not_affected` con justificación `vulnerable_code_not_in_execute_path` porque la aplicación se ejecuta con `debug=False`.
10. **Instalador de herramientas y el caso Trivy 2026:** El instalador descarga el binario oficial y verifica su huella criptográfica (`SHA256SUMS`) antes de ejecutarlo para detectar corrupción o sustitución en tránsito. Sin embargo, como mostró el incidente de compromiso de cadena de suministro en 2026, verificar el hash de un lanzamiento solo garantiza integridad respecto a lo publicado, pero no protege si la cuenta o el *pipeline* de publicación del proveedor original fue comprometido y firmó/publicó un binario malicioso.
11. **Código limpio vs. historial en Gitleaks:** Gitleaks escanea todo el árbol de commits del repositorio: aunque `HEAD` ya no tenga claves, los commits iniciales aún contienen los literales de `NOTIFICATION_API_KEY` y `SMTP_PASSWORD`. Reescribir el historial con `git-filter-repo` limpia el repositorio, pero la única medida que cierra realmente el riesgo es la rotación/revocación de ambas credenciales.
12. **Ratchet y `pip-audit`:** Exigir `pip-audit` como bloqueo desde el principio habría paralizado el flujo de trabajo antes de tener configurado Dependabot y el proceso de actualización. La estrategia *ratchet* (trinquete) consiste en medir primero, corregir la deuda existente y activar después el *check* obligatorio para garantizar que el nivel de seguridad nunca retroceda respecto al nuevo estándar limpio.

13. **Alerta de Dependabot vs. `SCA - pip-audit`:** Dependabot es un bot asíncrono que vigila `requirements.txt` y abre Pull Requests de actualización cuando aparecen nuevos avisos; `SCA - pip-audit` es un *check* síncrono y obligatorio en el *pipeline* de cada Pull Request que audita el árbol real de dependencias instaladas y bloquea el *merge* si introduce o mantiene un paquete vulnerable.
14. **Qué demuestra `gh attestation verify` y por qué no basta `SHA256SUMS`:** `gh attestation verify` demuestra criptográficamente (mediante firma Sigstore vinculada a OIDC) que `reportaudit-1.0.0.tar.gz` fue construido exactamente por el flujo `.github/workflows/publicar-version.yml` desde el commit y repositorio oficiales (`gregorio-mg/reportaudit-lab`), sin manipulaciones posteriores. No demuestra que el código fuente esté libre de errores lógicos o puertas traseras introducidas antes del etiquetado. `SHA256SUMS` por sí solo no basta porque si un atacante compromete el servidor o la Release, puede sustituir el paquete y recalcular también el archivo de sumas SHA-256.
15. **Canal privado y papel de `SECURITY.md`:** Un investigador debe usar el canal privado para evitar la divulgación de día cero (exponer el fallo públicamente antes de que haya parche disponible). `SECURITY.md` actúa como punto de contacto oficial y contrato de divulgación coordinada: indica qué versiones tienen soporte, qué canal privado usar y qué plazos de respuesta y publicación se compromete a cumplir el equipo.
16. **El `0` en `Maintained` de Scorecard:** No es un fallo de seguridad del código, sino una métrica heurística que penaliza repositorios con menos de 90 días de antigüedad al no poder medir actividad histórica sostenida. Enseña que las métricas automatizadas deben interpretarse con contexto técnico (revisando los controles críticos como `Dangerous-Workflow` o `Token-Permissions` en 10/10) y no tomarse como un veredicto absoluto sin análisis.
17. **Comparación entre el expediente CRA (Parte T) y la Práctica 2 (B5):** Las evidencias que antes eran teóricas y ahora existen de verdad con enlaces verificables son el SBOM firmado en CycloneDX (`reportaudit-sbom.cdx.json`), la procedencia criptográfica SLSA/Sigstore en la Release `v1.0.0`, el documento VEX (`reportaudit.openvex.json`), la política `SECURITY.md` con el canal privado GHSA y las trazas de SAST/SCA/secretos en CI. Siguen sin existir evidencias de entorno productivo continuo (como monitorización en producción, gestión real de incidentes activos ante ENISA o auditorías externas de terceros independientes).

---

## Bloque final – Publicar y demostrar (Partes O–T)

### O. Secretos en el historial (Gitleaks)

| Escaneo | Comando | N.º de hallazgos | Commit(s) donde aparecen |
|---|---|---|---|
| Código actual, reglas por defecto | `gitleaks dir app` | 0 | Ninguno |
| Historial, reglas por defecto | `gitleaks git .` | 1 | `76e57fe` (commit inicial) |
| Historial, con regla propia | `gitleaks git . -c .gitleaks.toml` | 2 | `76e57fe` (commit inicial) |
| Historial, tras .gitleaksignore | `gitleaks git . -c .gitleaks.toml` | 0 | Ninguno (baseline aplicada) |

¿Por qué el código actual está limpio y el historial no? ¿Qué medida de la Parte M cierra el riesgo y cuál no lo cierra?

El código actual está limpio porque en la Parte M se sustituyeron las credenciales en un commit nuevo, pero Git conserva intactos los commits anteriores en su historial (`git log -p`). La medida que cierra realmente el riesgo es **rotar/revocar las credenciales** para invalidarlas; borrarlas del código en un commit posterior no las elimina del historial ni de clones previos (y registrarlas en `.gitleaksignore` solo excluye esos dos hallazgos concretos sin desactivar la regla).

### P. Puertas obligatorias en main

| Check | ¿Exigido en main? | Resultado en el PR de prueba (test/puerta-sca) |
|---|---|---|
| SAST - SonarQube Cloud | Sí | Pasa (verde) |
| SAST - CodeQL | Sí | Pasa (verde) |
| SCA - pip-audit | Sí | Falla (rojo): detecta `werkzeug 3.0.1` vulnerable y bloquea el merge |
| Secretos - Gitleaks | Sí | Pasa (verde) |

### Q. Política de seguridad y canal privado

- **Política (`SECURITY.md`):** Publicada en `main` con soporte para la rama `1.x` hasta `2031-10-31` (5 años) y plazos de divulgación coordinada (3 días hábiles de acuse, 10 de evaluación inicial y 90 días para publicar parche/aviso).
- **Canal privado y simulacro:** *Private vulnerability reporting* activado en Settings. Reporte privado recibido de `gmg331` sobre la inyección SQL ya corregida en `/reportes` (`cliente`), aceptado como borrador `GHSA-9gx6-j4v6-fw76` sin publicar (`CWE-89`, CVSS `6.5 Medium`, `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`).
- **Punto de control:** Un investigador no debe abrir un Issue público porque expone la vulnerabilidad a atacantes antes de que exista un parche. Con un borrador privado (GHSA), el responsable coordina la solución, asigna severidad/CWE y prepara la corrección en una bifurcación privada antes de hacer público el aviso. La obligación legal de notificación (CRA / P2) se activaría solo ante una vulnerabilidad explotada activamente o un incidente grave en producción; este simulacro no la activa porque trata un fallo ya corregido sin explotación activa.

### R. Versión 1.0.0 verificable

| Comprobación | Comando | Resultado |
|---|---|---|
| Huellas SHA-256 | `sha256sum -c SHA256SUMS` | `reportaudit-1.0.0.tar.gz: OK` y `reportaudit-sbom.cdx.json: OK` |
| Procedencia (SLSA) | `gh attestation verify reportaudit-1.0.0.tar.gz --repo gregorio-mg/reportaudit-lab` | `Verification succeeded!` (atestación SLSA verificada para `refs/tags/v1.0.0` desde `.github/workflows/publicar-version.yml`) |
| SBOM atestado | `gh attestation verify reportaudit-1.0.0.tar.gz --repo gregorio-mg/reportaudit-lab --predicate-type https://cyclonedx.org/bom` | `Verification succeeded!` (SBOM CycloneDX verificado criptográficamente sobre el digest `sha256:02c5637a...`) |
| Archivo alterado | `gh attestation verify alterado.tar.gz --repo gregorio-mg/reportaudit-lab` | Fallo de verificación (`HTTP 404: Not Found` para el digest `sha256:02f4f327...`; sin atestación válida) |

**Punto de control (qué detecta cada comprobación y qué no):**
- **Huellas SHA-256 (`SHA256SUMS`):** Detectan descargas corruptas o alteraciones accidentales, pero no protegen si un atacante modifica el paquete y también sustituye el fichero `SHA256SUMS` en un servidor o espejo comprometido.
- **Procedencia firmada (Sigstore / SLSA):** Detecta cualquier sustitución o manipulación del artefacto publicada incluso si el atacante recalcula las huellas, ya que no puede falsificar la firma OIDC vinculada al repositorio, commit y workflow `.github/workflows/publicar-version.yml`.
- **SBOM atestado:** Garantiza que el inventario de componentes (`reportaudit-sbom.cdx.json`) corresponde exactamente a ese paquete concreto y no ha sido intercambiado por otro para ocultar una dependencia vulnerable.
- **Ataque que ninguna detectaría:** Ninguna detectaría código malicioso introducido en el repositorio **antes** de etiquetar la versión (por ejemplo, si se compromete el propio workflow de publicación o se fusiona una puerta trasera en `main` antes del `tag`), porque las atestaciones certifican fielmente qué workflow y commit generaron el paquete, no la ausencia de fallos o puertas traseras en el código fuente.

### S. Madurez (OpenSSF Scorecard)

| Check | Puntuación (0–10) | Qué la explica |
|---|---|---|
| Puntuación global | `7.0` | Muy alta en prácticas críticas (`Dangerous-Workflow`, `Token-Permissions`, `Vulnerabilities`, `Security-Policy` y `SAST` en `10/10`, y `8/10` en `Signed-Releases` y `Code-Review`), penalizada por checks de antigüedad o metadatos externos. |
| `Maintained` | `0` | El repositorio tiene menos de 90 días de antigüedad, por lo que Scorecard aún no registra actividad sostenida en ese periodo. |
| `Pinned-Dependencies` | `0` | Las acciones de GitHub están fijadas por etiqueta semántica (`@v6`, `@v4`) en lugar de por su hash SHA-1 completo de commit. |
| `Fuzzing` | `0` | No hay integrado ningún motor de fuzzing continuo (como ClusterFuzzLite) en los workflows. |
| `License` | `0` | No existe un archivo `LICENSE` estándar en la raíz del repositorio. |
| `CII-Best-Practices` | `0` | El proyecto no tiene registrada una insignia activa en OpenSSF Best Practices (y `Contributors` también marca `0` al no haber colaboradores de distintas organizaciones). |

### T. Expediente de evidencias

Ver `docs/cra/expediente-evidencias.md`.

Compara el expediente con tu respuesta B5 de la Práctica 2: ¿qué evidencia imaginaste que ahora existe de verdad, y cuál sigue sin existir?
