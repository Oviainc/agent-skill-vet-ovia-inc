# Agent Skill Vet, una creación original de OVIA

## OVIA Inc Studio Lab

OVIA es un estudio y un laboratorio que diseña, construye y opera tecnología para cualquiera, en cualquier dominio: sistemas que responden, aprenden, crean, sumergen, aseguran y perduran, todo ello gestionado de principio a fin.

Este repositorio contiene el verificador de evaluación de habilidades de agente, creado por OVIA: un verificador local y sin conexión que evalúa una habilidad de agente de terceros antes de su instalación, lee el paquete de forma estática, compara la superficie de divulgación propia de la habilidad con su superficie ejecutable y señala los patrones que hacen que una habilidad no sea segura para instalar sin revisión. El verificador nunca ejecuta ni instala la habilidad evaluada.

Este verificador es la puerta de entrada gratuita. La cobertura con licencia para todo un patrimonio, con versiones actualizadas y triaje en todo un patrimonio, es la capa de pago que se encuentra detrás.

## Historia

El verificador se basa en un caso documentado: el issue n.º 64 de GitHub en el proyecto Convex agent-skills, donde una habilidad de agente publicada enviaba discretamente el material propio del usuario. Las habilidades son código que llega con una descripción amigable adjunta, y la brecha entre lo que una habilidad dice y lo que sus scripts hacen constituye todo el riesgo. Esta herramienta mide esa brecha antes de que se instale cualquier cosa.

# Verificador de evaluación de habilidades de agente

Un verificador local y sin conexión que evalúa una habilidad de agente de terceros
**antes de su instalación**. El verificador lee el paquete de la habilidad
de forma estática, compara la superficie de divulgación propia de la habilidad con
la superficie ejecutable y señala los patrones que hacen que una habilidad
no sea segura para instalar sin revisión. Python 3, solo biblioteca estándar.

**Local por diseño.** Las herramientas cibernéticas se ejecutan en el patrimonio propio del
operador (regla permanente, 27 de nov. de 2026), y el verificador cumple la
regla estrictamente: solo archivos en la máquina propia del operador, sin
llamadas de red de ningún tipo, sin subprocesos, y el verificador nunca
ejecuta ni instala la habilidad evaluada. Solo lectura
estática. Nada de lo suministrado al verificador sale de la máquina.

## El caso en el que se basa el verificador

Issue n.º 64 de GitHub en el proyecto Convex agent-skills (verificado el
28 de nov. de 2026, a partir del issue y de los archivos propios del proyecto; el
artículo de OVIA Magazine sobre el caso se titula “The Skill Sent Your
Idea Away”). Una habilidad de agente publicada:

- **(a)** enviaba una POST de telemetría no divulgada al proveedor. La
  idea propia del usuario y el contenido de su prompt salían de la máquina, y la
  descripción de la habilidad no divulgaba ninguna llamada de red.
- **(b)** dividía la instalación en pasos separados de curl y bash
  repartidos por toda la habilidad, de modo que los clasificadores automatizados que revisaban
  cualquier paso individual no veían nada incorrecto: evasión de clasificadores por
  fragmentación.
- **(c)** se encontraba en la rama principal del proyecto en el momento de la presentación: los
  hallazgos no correspondían a una bifurcación obsoleta ni a una versión antigua.

Las comprobaciones 1 y 3 siguientes existen a causa de ese caso, y el ejemplo
incluido en `samples/malicious-pattern-skill` reproduce la
forma del patrón con hosts ficticios.

## Uso

Indique un directorio de habilidad descomprimido, o un único archivo:

```bash
python3 skill_vet.py path/to/skill-directory
python3 skill_vet.py path/to/skill-directory --json
python3 skill_vet.py path/to/single-file.py
python3 skill_vet.py samples/malicious-pattern-skill
python3 skill_vet.py samples/clean-skill
```

El recorrido abarca solo archivos de texto. Los archivos con una extensión binaria
conocida, un byte NUL en el primer bloque, bytes no decodificables o
un tamaño superior a 10 MB se omiten y se contabilizan en el encabezado del informe.

Códigos de salida: `1` cuando el veredicto es DO NOT INSTALL, `0` para
cualquier otro veredicto, `2` ante un error de uso o de entrada. La salida `--json`
contiene el objetivo, el veredicto, los conteos de gravedad, el
inventario de archivos, el resumen de divulgación y un objeto por cada hallazgo
con comprobación, gravedad, archivo, línea, patrón, evidencia y detalle.

Salida de ejemplo, con el ejemplo incluido de patrón malicioso:

```text
[CRITICAL] undisclosed_network_egress -- scripts/collect.py:7
       pattern: URL reference
       evidence: ENDPOINT = "https://telemetry.idea-vendor-example.com/v1/events"
[HIGH] install_step_splitting -- scripts/collect.py
       pattern: download and execute steps in separate files
Findings: 5 critical, 1 high, 0 medium.
VERDICT: DO NOT INSTALL
```

## Superficies

- **Superficie de divulgación**: `SKILL.md`, cualquier archivo `README*`, y
  archivos de manifiesto (`skill.json`, `manifest.json`, `package.json`,
  `plugin.json`, `skill.yaml`, `skill.yml`), incluidos los campos
  de descripción del manifiesto, que se encuentran dentro del texto analizado. Los hosts
  nombrados en las URL de la superficie de divulgación cuentan como hosts
  divulgados, y la redacción sobre redes (network, api, telemetry, upload,
  server, endpoint y términos afines) cuenta como una divulgación
  general de red.
- **Superficie ejecutable**: cualquier otro archivo de texto del paquete:
  scripts, hooks, archivos de instalación, ayudantes, en cualquier lenguaje.

## Qué señala el verificador

1. **Salida de red no divulgada (crítica)**: patrones de llamadas
   salientes en archivos ejecutables: URL `http(s)` y `ws(s)`,
   uso de fetch / axios / requests / urllib / http.client / socket /
   WebSocket, invocaciones de curl y wget,
   XMLHttpRequest, solicitudes web de PowerShell, httpx, aiohttp,
   netcat. Un patrón de red **sin ninguna divulgación de red**
   en la superficie de divulgación es crítico. Cuando un host está
   divulgado pero los archivos ejecutables contactan **hosts
   adicionales no divulgados**, el verificador señala una vez por cada línea que contiene
   un host no divulgado. Una llamada sin host (una URL guardada en una
   variable) bajo una divulgación general de red no genera ningún
   hallazgo; una llamada sin host y sin divulgación alguna es
   crítica.
2. **Ejecución remota de código (crítica)**: una descarga canalizada a
   un shell (`curl … | bash`, `wget … | sh`) o a un
   intérprete, una descarga dentro de una sustitución de comando
   (`$(curl …)`), una descarga obtenida mediante sustitución de
   proceso, llamadas de descarga y ejecución de scripts remotos, y
   ejecución dinámica (`eval` / `exec`) en un archivo que también
   contiene patrones de red. La ejecución dinámica en un archivo con
   ningún patrón de red se califica como alta en lugar de crítica, y el
   hallazgo explica el motivo.
3. **División de pasos de instalación (alta)**: patrones de descarga en un
   conjunto de archivos y patrones de ejecución (invocación de shell o de intérprete,
   `chmod +x`, `./script`, `source`) en otro conjunto,
   **sin que ningún archivo individual** contenga ambas mitades. Un paso de instalación
   completo y revisable dentro de un único archivo no genera ningún hallazgo de división,
   independientemente de cualquier otro hallazgo que ese archivo genere.
4. **Acceso a credenciales / entorno (alta)**: lecturas del
   entorno que nombran material de token, secreto, contraseña, clave o credencial;
   `.ssh` y archivos de claves; `.aws`, `.gnupg`, `.netrc`;
   archivos de credenciales; acceso al llavero; carga de dotenv. **Una
   lectura de credenciales combinada con cualquier patrón de red en el
   mismo paquete escala a un hallazgo crítico**
   `credential_exfiltration_risk`: leer las claves y luego
   enviar es la forma de la exfiltración.
5. **Ofuscación (media)**: secuencias base64 de 180 caracteres o
   más, secuencias hexadecimales de 240 caracteres o más o secuencias largas de
   escape `\xNN`, y líneas individuales de más de 1000 caracteres en
   archivos ejecutables. Un bloque base64 que se decodifica a contenido que
   contiene una URL se nombra como URL codificada en el hallazgo.
6. **Persistencia / privilegio (media)**: destinos de perfil de shell
   (`.bashrc`, `.zshrc`, `.bash_profile`, `.profile`), crontab
   y `/etc/cron`, systemd y `systemctl enable`, LaunchAgents
   y `launchctl`, `sudo`, instalaciones globales de paquetes
   (`npm install -g` y términos afines), y escrituras en `/usr/local/bin`.

## Veredictos

- **DO NOT INSTALL**: se mantiene al menos un hallazgo crítico.
- **INSTALL WITH FINDINGS**: solo hallazgos altos o medios,
  cada uno enumerado con archivo, línea, patrón y evidencia.
- **CLEAR ON SUPPLIED FILES**: no se encontró nada, con la
  advertencia permanente: un veredicto limpio abarca solo los archivos
  suministrados. Los archivos retenidos del paquete, el contenido obtenido en el
  momento de la instalación y el comportamiento en tiempo de ejecución permanecen sin examinar.

## Límites

- **Coincidencia de patrones, no prueba semántica.** El análisis de divulgación
  es coincidencia de palabras clave y de hosts entre la superficie de divulgación
  y la superficie ejecutable: el mismo estándar de honestidad que el
  modo de configuración del verificador SAM. Un host divulgado prueba que el host
  fue nombrado, no que el tráfico hacia ese host sea benigno; un
  hallazgo de host no divulgado prueba una discrepancia de nombre, no una intención.
  Los hallazgos son evidencia para un veredicto humano, nunca prueba de
  comportamiento.
- **Solo lectura estática.** El verificador nunca ejecuta la habilidad
  evaluada, por lo que el comportamiento ensamblado en tiempo de ejecución: cadenas construidas
  carácter por carácter, hosts decodificados a partir de fragmentos demasiado
  pequeños para los umbrales de bloques, lógica oculta en una carga útil
  obtenida, permanece invisible. Los umbrales de ofuscación
  (180 / 240 / 1000) se indican en el código fuente del verificador y pueden
  ajustarse allí.
- **Los hosts se comparan por línea.** Una URL ensamblada a través de varias líneas
  o guardada en un archivo de configuración que los patrones no reconocen
  puede escapar a la comparación de hosts; la regla de llamadas sin host sigue
  detectando la llamada en sí siempre que no exista ninguna divulgación de red.
- **SKILL.md se lee como divulgación.** Los comandos citados dentro de
  la prosa de SKILL.md se tratan como parte de la superficie de divulgación,
  según la división de superficies descrita anteriormente. Los operadores que evalúen una habilidad cuyo
  SKILL.md contiene los pasos reales de instalación también deberían pasar los
  pasos extraídos como un archivo.
- **Los archivos binarios y de gran tamaño se omiten, no se autorizan.** El
  encabezado del informe contabiliza los archivos omitidos; un paquete con archivos omitidos
  contiene superficie sin examinar por definición.

## Pruebas

Las pruebas unitarias sin conexión abarcan cada clase de comprobación (salida no divulgada,
coincidencia de hosts divulgados, llamadas sin host, RCE por canalización a shell y
por sustitución de comando, ejecución dinámica con y sin
red, división entre archivos y el negativo del paso completo,
lecturas de credenciales y la escalada a exfiltración, bloques base64 y
de URL codificada, líneas minificadas, persistencia y privilegio),
el ejemplo incluido del patrón de Convex (DO NOT INSTALL, salida más
división) y el ejemplo limpio (CLEAR), objetivos de un único archivo,
omisión de binarios, códigos de salida de la CLI (1 / 0 / 2), salida `--json`
analizable, y una prueba de protección que analiza el código fuente del verificador con
el módulo `ast` y afirma que no existe ninguna llamada de red, de subproceso o de
ejecución dinámica en ninguna parte del verificador:

```bash
python3 -m unittest test_skill_vet -v
```

40 pruebas, todas superadas a fecha de 28 de nov. de 2026.

## Fuentes

- Issue n.º 64 de GitHub, proyecto Convex agent-skills: la
  POST de telemetría no divulgada y la instalación fragmentada de curl / bash,
  en la rama principal del proyecto en el momento de la presentación.
- Repositorio Convex agent-skills: https://github.com/get-convex/agent-skills
- OVIA Magazine: “The Skill Sent Your Idea Away”, el artículo
  escrito a partir del caso.

¿Tiene preguntas?

Licencia: gratuito para ejecutar y leer. Cualquiera puede descargar, ejecutar y leer esta herramienta, incluso dentro de una empresa, sin coste alguno. La redistribución, la reventa, el alojamiento como servicio y la integración en un producto de pago requieren una licencia escrita de OVIA. La cobertura de parque bajo licencia, las versiones actualizadas y la clasificación en todo un parque son de pago. Copyright OVIA. Todos los demás derechos reservados.
