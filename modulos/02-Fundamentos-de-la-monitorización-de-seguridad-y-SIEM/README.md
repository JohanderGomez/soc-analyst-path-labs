README - Módulo 02: Fundamentos de la Monitorización de Seguridad y SIEM.

1. Nombre del Módulo

Fundamentos de la Monitorización de Seguridad y SIEM (Security Monitoring & SIEM Fundamentals) — Hack The Box Academy (SOC Analyst Path).

---

2. Descripción General

Este módulo ofrece una visión general concisa pero completa de la Gestión de Información y Eventos de Seguridad (SIEM) y Elastic Stack. Explica el funcionamiento esencial de un Centro de Operaciones de Seguridad (SOC), explora la aplicación del marco MITRE ATT&CK en los SOC e introduce el desarrollo de consultas SIEM mediante KQL (Kibana Query Language). Con un enfoque en habilidades prácticas, el módulo guía el desarrollo de casos de uso y visualizaciones SIEM utilizando Elastic Stack.

---

3. Objetivos de Aprendizaje

• Comprender el funcionamiento esencial, los roles y los procesos de un Centro de Operaciones de Seguridad (SOC).

• Entender la arquitectura de un SIEM y el flujo de ingestión, indexación y análisis de registros en Elastic Stack.

• Aplicar el marco MITRE ATT&CK en la detección, clasificación y análisis de amenazas dentro de un SOC.

• Desarrollar consultas efectivas de búsqueda y filtrado mediante KQL (Kibana Query Language).

• Diseñar y construir casos de uso de detección y visualizaciones SIEM en Kibana.

• Reproducir ejemplos de detección en un entorno de laboratorio y completar la evaluación práctica de habilidades (Skills Assessment).

---

4. Conceptos y Fundamentos Técnicos

• Operaciones de un SOC: Funciones principales, niveles de escalamiento, monitorización continua y gestión de alertas dentro de un Centro de Operaciones de Seguridad.

• Arquitectura SIEM y Elastic Stack: Ingestión de telemetría, normalización, almacenamiento, búsqueda y correlación centralizada de eventos de seguridad.

• MITRE ATT&CK en el SOC: Uso de tácticas, técnicas y procedimientos (TTPs) para mapear alertas, identificar brechas de visibilidad y estructurar casos de uso de detección.

• KQL (Kibana Query Language): Sintaxis, operadores lógicos y filtros estructurados para explorar índices y aislar comportamientos anómalos en grandes volúmenes de logs.

• Casos de uso y visualizaciones SIEM: Traducción de escenarios de ataque en reglas de detección y paneles (dashboards) accionables para la toma de decisiones del analista.

---

5. Herramientas Utilizadas

• Elastic Stack (ELK): Plataforma SIEM utilizada para la ingestión, indexación, almacenamiento y análisis de registros de seguridad.

• Kibana: Interfaz web empleada para la exploración de eventos, ejecución de consultas KQL y creación de visualizaciones y dashboards.

• KQL (Kibana Query Language): Lenguaje de consulta para el filtrado preciso y la búsqueda de telemetría dentro de Elastic Stack.

• MITRE ATT&CK: Marco de referencia para mapear las técnicas y tácticas abordadas en los casos de uso y ejemplos de detección.

---

6. Entorno de Laboratorio

• Plataforma de acceso: Equipo host interactivo proporcionado por Hack The Box Academy en las secciones prácticas o máquina virtual local.

• Componentes investigados: Instancia de Elastic Stack / Kibana y conjuntos de registros de seguridad utilizados en los ejercicios guiados y en la evaluación práctica de habilidades (Skills Assessment).

---

7. Procedimientos Realizados Paso a Paso

(Sección pendiente de detallar con los pasos ejecutados en las secciones interactivas y la evaluación de habilidades conforme avances en el módulo).

1. Exploración del entorno Elastic Stack / Kibana: (Pendiente de completar).

2. Desarrollo y ejecución de consultas KQL: (Pendiente de completar).

3. Creación de casos de uso y visualizaciones SIEM: (Pendiente de completar).

4. Resolución de la evaluación práctica de habilidades (Skills Assessment): (Pendiente de completar).

---

8. Comandos y Consultas KQL Utilizadas

(Sección pendiente de detallar con las consultas KQL, filtros y comandos específicos utilizados durante los ejercicios del módulo).

---

9. Análisis de Eventos, Alertas y Evidencias Encontradas

---

10. Problemas Encontrados y Soluciones Aplicadas

(Sección pendiente de completar con los obstáculos técnicos encontrados durante los ejercicios de Elastic Stack y KQL, junto con su resolución).

---

11. Desarrollo de Casos Prácticos y Evidencias Técnicas

## Caso 1: Identificación de cuenta de usuario deshabilitada mediante operadores de comparación en KQL (`anni`)

* **Fuente analizada:** **Elastic Stack / Kibana** (módulo **Discover**, patrón de índice `windows*`, rango temporal *Last 15 years*).
* **Análisis técnico:** Se accedió a la interfaz web de Kibana (`http://[Target_IP]:5601`) y se seleccionó el patrón de índice **`windows*`** con un rango de tiempo de los últimos 15 años para abarcar la totalidad de los registros disponibles. Posteriormente, se ejecutó la consulta en **KQL (*Kibana Query Language*)** utilizando **operadores de comparación** para filtrar los eventos asociados a la deshabilitación de cuentas de usuario en Windows. Al inspeccionar los resultados devueltos por Elastic, se identificó que la cuenta deshabilitada corresponde al usuario **`anni`**. En un entorno SOC, monitorear y consultar eventos de modificación o deshabilitación de cuentas permite detectar acciones administrativas inesperadas, posibles bloqueos provocados por atacantes para denegar acceso legítimo (*Account Access Removal* — **MITRE ATT&CK `T1531`**) o la contención de identidades comprometidas.

![Identificación de la cuenta deshabilitada anni en Kibana mediante consulta KQL](./Evidencias/01-kibana-kql-cuenta-deshabilitada-anni.png.png)


## Caso 2: Filtrado de eventos mediante comodines y expresiones regulares en KQL (8 aciertos)

* **Fuente analizada:** **Elastic Stack / Kibana** (módulo **Discover**, patrón de índice `windows*`, rango temporal *Last 15 years*).
* **Análisis técnico:** Sobre el mismo conjunto de registros en **`windows*`** dentro de Kibana, se ejecutó la consulta en **KQL (*Kibana Query Language*)** utilizando **comodines (*wildcards*) y expresiones regulares** para localizar coincidencias parciales y patrones específicos dentro de los campos indexados. La búsqueda devolvió exactamente **8 resultados (*hits*)**. En un entorno SOC, dominar comodines y expresiones regulares en KQL permite ampliar la visibilidad durante el triaje y la caza de amenazas (*Threat Hunting*) cuando los nombres de procesos, rutas de archivo, dominios o comandos varían ligeramente o presentan signos de ofuscación.

![Consulta KQL con comodines y expresiones regulares en Kibana devolviendo 8 aciertos](./Evidencias/02-kibana-kql-comodines-regex-8-aciertos.png)

## Caso 3: Creación y refinamiento de un panel de control y visualización SIEM en Kibana (Intentos de inicio de sesión fallidos — Event ID 4625)

* **Fuente analizada:** **Elastic Stack / Kibana** (módulo **Dashboard / Lens**, patrón de índice `windows*`, rango temporal *Last 15 years*, canal `Security`).
* **Análisis técnico:** Se eliminó el panel predeterminado `SOC-Alerts` y se construyó un nuevo panel de control desde cero con una visualización de tipo **Tabla** enfocada en monitorear intentos de inicio de sesión fallidos en Windows (**Event ID `4625`**). Durante la configuración inicial se utilizaron los campos `user.name.keyword`, `host.hostname.keyword` y la métrica de recuento (*Count*), empleando los subcampos **`.keyword`** por ser los adecuados para agregaciones exactas en Elasticsearch. Posteriormente, se refinó la visualización para cumplir con los requerimientos del gerente del SOC:
  * **Renombrado de columnas y ordenación:** Se ajustaron las etiquetas de las columnas para mayor claridad y se ordenaron los resultados por cantidad de eventos (*Count of records*).
  * **Enriquecimiento del contexto:** Se incorporó el campo **`winlog.logon.type.keyword`** para identificar el tipo de inicio de sesión utilizado en cada intento fallido.
  * **Exclusión de ruido y hosts específicos:** Se aplicaron filtros para excluir los equipos **`DESKTOP-DPOESND`**, **`WIN-OK9BH1BCKSD`** y **`WIN-RMMGJA7T9TC`**.
  * **Filtrado de cuentas de equipo mediante KQL:** Se aplicó la siguiente consulta para descartar las cuentas de computadora (terminadas en `$`) y acotar la búsqueda exclusivamente al canal de seguridad de Windows:
    ```kql
    NOT user.name: *$ AND winlog.channel.keyword: Security
    ```
  Finalmente, se asignó un título descriptivo a la visualización y se guardó el panel de control. Este caso de uso permite a un SOC detectar de forma temprana intentos de fuerza bruta o *password spraying* sobre cuentas reales, reduciendo falsos positivos generados por tráfico de cuentas de máquina.

![Panel de control y visualización de intentos de inicio de sesión fallidos (Event ID 4625) refinada en Kibana](./Evidencias/03-kibana-dashboard-event-4625-refinado.png)

## Caso 4: Recuento de intentos de inicio de sesión fallidos de la cuenta de servicio `sql-svc1` (2 eventos)

* **Fuente analizada:** **Elastic Stack / Kibana** (módulo **Dashboard**, visualización refinada *"Intentos de inicio de sesión fallidos [Todos los usuarios]"*, patrón de índice `windows*`, canal `Security`, **Event ID `4625`**).
* **Análisis técnico:** A partir del panel de control y la visualización refinada en Kibana, se inspeccionó la tabla ordenada de intentos de inicio de sesión fallidos (**Event ID `4625`**) filtrada para excluir cuentas de máquina (`NOT user.name: *$ AND winlog.channel.keyword: Security`). Al localizar la cuenta de servicio **`sql-svc1`**, se confirmó que registra exactamente **2 intentos de inicio de sesión fallidos** (*Count of records = 2*). En un entorno SOC, monitorear fallos de autenticación en cuentas de servicio (como `sql-svc1`) es crítico, ya que suelen tener privilegios elevados y son objetivos frecuentes de ataques de fuerza bruta, *password spraying* o intentos de uso indebido con credenciales desactualizadas o comprometidas.

![Recuento de 2 intentos de inicio de sesión fallidos para la cuenta sql-svc1 en Kibana](./Evidencias/04-kibana-dashboard-sql-svc1-2-fallidos.png)
---

12. Conocimientos Adquiridos

(Sección pendiente de completar al finalizar el módulo).

---

13. Aplicación en un Entorno SOC Real

En un Centro de Operaciones de Seguridad (SOC Tier 1 / Junior), las habilidades de este módulo se aplican directamente en las operaciones diarias:

• Monitorización continua en SIEM: Explorar e investigar alertas centralizadas en plataformas basadas en Elastic Stack.

• Búsqueda y filtrado con KQL: Redactar consultas precisas para reducir ruido operativo, rastrear eventos relacionados y acelerar el triaje.

• Mapeo MITRE ATT&CK y visualización: Estructurar casos de uso y paneles de control que faciliten la detección temprana de amenazas y el seguimiento de métricas del SOC.

---

14. Conclusión Personal

(Sección pendiente de completar al finalizar el módulo).
