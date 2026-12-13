# Evidencias - Módulo 01: Proceso de Gestión de Incidentes

### Caso 1: Triaje y clasificación MITRE ATT&CK de acceso a LSASS (Alerta `67c202`)
* **Fuente analizada:** Consola de gestión de casos **TheHive** (Alerta ref. `67c202`).
* **Análisis técnico:** Se filtró en TheHive la alerta con referencia `67c202`, generada por un intento de acceso anómalo al proceso `lsass.exe`. Al inspeccionar los metadatos y etiquetas de detección, se confirma su mapeo con la sub-técnica **`T1003.001`** (*OS Credential Dumping: LSASS Memory*) de **MITRE ATT&CK**.

![Alerta 67c202 - Acceso a LSASS en TheHive](./01-thehive-alerta-lsass.png)
