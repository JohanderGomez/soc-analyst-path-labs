# 🛡️ soc-analyst-path-labs

Repositorio de documentación práctica (*hands-on*) y resolución de laboratorios defensivos realizados durante mi formación en el **SOC Analyst Path** de **Hack The Box Academy**.

El objetivo de este portafolio es demostrar capacidad operativa en el análisis de evidencias, triaje de alertas, uso de herramientas defensivas y resolución de escenarios prácticos propios de un **Centro de Operaciones de Seguridad (SOC Tier 1 / Junior)**.

---

## 🎯 Enfoque Práctico (Hands-On)

La documentación de cada módulo está centrada en la **ejecución práctica y el razonamiento investigativo** dentro de los entornos de laboratorio y *Skills Assessments* de **Hack The Box Academy**:

* **Metodología paso a paso:** Registro detallado de las acciones realizadas, comandos ejecutados, consultas de búsqueda y criterios utilizados para aislar actividad sospechosa.
* **Análisis de evidencias:** Interpretación directa de *logs*, procesos, artefactos del sistema, tráfico de red y alertas generadas en el laboratorio.
* **Resolución de problemas:** Documentación de obstáculos técnicos encontrados durante la práctica y cómo fueron diagnosticados y resueltos.
* **Aplicación operativa en SOC:** Conexión directa entre cada ejercicio práctico y las tareas reales de monitoreo, triaje y escalamiento en un SOC.
* **Seguridad Operativa (OPSEC):** Cumplimiento estricto de las políticas de publicación de Hack The Box Academy. No se incluyen *flags*, respuestas directas de los ejercicios, contraseñas ni datos sensibles.

---

## 🛠️ Áreas Prácticas y Herramientas del Path

Durante los laboratorios prácticos del **SOC Analyst Path** de Hack The Box Academy se trabajan escenarios reales en las siguientes áreas (especificadas en cada módulo según las herramientas efectivamente utilizadas):

* **Monitoreo y SIEM:** Consultas, filtrado y correlación de eventos para detectar anomalías e indicadores de compromiso.
* **Análisis de Tráfico de Red:** Inspección de capturas de paquetes (`.pcap`), reconstrucción de sesiones y detección de tráfico malicioso.
* **Análisis de Endpoints (Windows y Linux):** Investigación de registros de eventos, procesos activos, servicios, persistencia y artefactos forenses básicos.
* **Triaje y Respuesta a Incidentes:** Clasificación de alertas, reconstrucción de líneas de tiempo y documentación técnica de hallazgos.

---

## 📂 Estructura del Repositorio

```text
soc-analyst-path-labs/
├── README.md                  # Introducción, enfoque práctico y progreso de laboratorios
└── modulos/                   # Documentación independiente por módulo de HTB Academy
    └── XX-nombre-del-modulo/
        ├── README.md          # Reporte práctico del laboratorio (14 secciones)
        └── evidencias/        # Capturas de pantalla sanitizadas de la investigación
