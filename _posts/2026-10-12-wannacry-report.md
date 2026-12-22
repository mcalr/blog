---
title: "Wannacry"
date: 2026-12-20 18:00:00 +0100
categories: [Reversing, Malware]
tags: [SAST, DAST]
---

# WannaCry Ransomware

- **Tipo de ejercicio:** Análisis estático y dinámico de malware (entorno de laboratorio controlado)
- **Muestra analizada:** `lhdfrgui.exe` (identificada como variante de WannaCry)
- **Fecha:** 26 de enero de 2026

> **Nota ética y de entorno:** Este análisis se realizó exclusivamente sobre una máquina virtual aislada, sin conexión a redes de producción. La muestra es una réplica de laboratorio de WannaCry con timestamps de compilación y entorno modificados para el ejercicio (el WannaCry original data de mayo de 2017); las fechas que aparecen en las capturas (2025-2026) corresponden al entorno de la práctica, no al malware real.

## 1. Resumen ejecutivo

La muestra analizada corresponde a WannaCry, un ransomware que cifra archivos del sistema y exige un rescate en Bitcoin a cambio de la clave de descifrado. El análisis confirma:

- Detección como malware por 64/70 motores en VirusTotal, etiquetado como `trojan.wannacry/wannacryptor`.
- Presencia de un kill switch: el binario intenta resolver un dominio hardcodeado antes de ejecutar la carga maliciosa; si la conexión tiene éxito, el proceso finaliza sin cifrar nada.
- Dos binarios embebidos como recursos: un dropper (`tasksche.exe`) y un archivo ZIP protegido con contraseña que contiene los componentes de cifrado, notas de rescate multilenguaje y ejecutables auxiliares (`taskdl.exe`, `taskse.exe`).
- Uso de la API criptográfica nativa de Windows (CryptoAPI) para generación de claves y cifrado/descifrado de archivos.
- Tres direcciones Bitcoin hardcodeadas para el pago del rescate.
- Necesidad de privilegios de administrador para completar la escritura del payload en `C:\Windows`.

El comportamiento observado es consistente con el WannaCry real de 2017, replicando su mecanismo de kill switch, su estructura de recursos embebidos y su flujo de cifrado.

## 2. Metodología y herramientas utilizadas

| Herramienta                   | Propósito                                                                               |
| ----------------------------- | --------------------------------------------------------------------------------------- |
| **VirusTotal**                | Detección multi-motor, IOCs (hashes, dominios, comportamiento)                          |
| **Detect It Easy (DiE)**      | Identificación de compilador, librerías importadas, packer, hashes                      |
| **Process Monitor (Procmon)** | Monitorización de operaciones de archivo/registro en tiempo real                        |
| **FakeNet-NG**                | Simulación de red para observar tráfico C2 y resolución de dominios sin exposición real |
| **Ghidra**                    | Desensamblado y análisis estático avanzado (funciones, flujo de control)                |
| **Resource Hacker**           | Extracción de binarios y recursos embebidos en el ejecutable                            |
| **WinDbg**                    | Depuración dinámica, breakpoints, manipulación de registros y flujo de ejecución        |

El análisis se estructuró en cuatro fases: estático básico, estático avanzado, dinámico básico y dinámico avanzado, siguiendo el flujo estándar de un análisis de malware (triage → comportamiento → profundización en código → validación dinámica).

## 3. Análisis estático básico

### 3.1 Identificación y detección

VirusTotal marca el archivo como malicioso en 64 de 70 motores, bajo la etiqueta `wannacry` / `wannacryptor`. El archivo se distribuye bajo el nombre `lhdfrgui.exe`, aunque se hace pasar por un componente legítimo de Windows (metadata: "Microsoft Disk Defragmenter").

**Hashes de la muestra principal:**

| Hash    | Valor                                                              |
| ------- | ------------------------------------------------------------------ |
| MD5     | `7f4dd8ece2900ff1cf05fbfea80e5e68`                                 |
| SHA-1   | `11d8517f3ac18a6ae25929f59130a6c0769d2a34`                         |
| SHA-256 | `408622557e2e91ce542649ec99f6baffcafa20aff7fb8f01d5da11f1f1676e1a` |

### 3.2 Metadatos del binario

- **Compilador:** Microsoft Visual C++ (6.0 / 12.00), sin firma digital.
- **Arquitectura objetivo:** Intel 80386 o compatible (Win32 GUI PE).
- **Entry point:** offset 39446.
- **Secciones:** 4.

### 3.3 Librerías importadas

| Librería       | Función                                           |
| -------------- | ------------------------------------------------- |
| `Kernel32.dll` | Funciones base de ejecución de Windows            |
| `Advapi32.dll` | Registro y seguridad                              |
| `WS2_32.dll`   | Sockets TCP/UDP                                   |
| `MSVCP60.dll`  | Runtime de C++                                    |
| `iphlpapi.dll` | Configuración de red                              |
| `WinInet.dll`  | Comunicación de alto nivel con servidores remotos |
| `MSVCRT.dll`   | Runtime estándar de C                             |

### 3.4 Indicadores de criptografía

El binario importa funciones de la CryptoAPI nativa de Windows: `CryptAcquireContextA`, `CryptGenRandom`, `CryptGenKey`, `CryptImportKey`, `CryptDestroyKey`, `CryptEncrypt`, `CryptDecrypt`, junto con los proveedores _Microsoft Base Cryptographic Provider v1.0_ y Microsoft Enhanced RSA and AES Cryptographic Provider, evidencia clara de capacidad de cifrado y descifrado de archivos con AES y RSA.

También se localizan cadenas de texto específicas: `WanaCrypt0r`, `WANACRY!`, y una clave pública embebida en Base64.

### 3.5 Direcciones de rescate (Bitcoin)

```
13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94
12t9YDPgwueZ9NyMgw519p7AA8isjr6SMw
115p7UMMngoj1pMvkpHijcRdfJNXj6LrLn
```

### 3.6 Análisis dinámico básico (comportamiento de red)

Con FakeNet-NG activo, el binario realiza una conexión TCP exitosa (connect → send → receive → disconnect) contra un dominio hardcodeado y finaliza sin más actividad. VirusTotal confirma que ese dominio (`iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com`) está alojado en Cloudflare desde el 12 de mayo de 2017.

**Interpretación del mecanismo de kill switch:**
El dominio parece haber sido generado con caracteres aleatorios por el propio autor del malware, con la intención de que nunca se resolviera en un entorno real (respuesta esperada: `400 Bad Request`). Si la resolución falla, el malware entiende que está en un entorno real y procede a cifrar. Sin embargo, el grupo de seguridad Kryptos Logic registró ese dominio en 2017 para forzar una respuesta `200 OK` en cualquier ejecución, actuando como un interruptor de emergencia global que detiene la propagación. Este fue, de hecho, el mecanismo que frenó el brote real de WannaCry.

## 4. Análisis estático avanzado (Ghidra)

### 4.1 Entry point y función main

- **Entry point:** `0x00409a16`
- **Main:** `0x00408140` (última función invocada antes de `exit()`)

Desde `main` se invocan tres funciones clave de `WinINet`:

| Función               | Rol                                                                                                         |
| --------------------- | ----------------------------------------------------------------------------------------------------------- |
| `InternetOpenA`       | Inicia sesión de Internet en modo `INTERNET_OPEN_TYPE_DIRECT`, evitando la configuración de red del sistema |
| `InternetOpenUrlA`    | Intenta acceder al dominio kill-switch hardcodeado; su resultado decide el flujo de ejecución               |
| `InternetCloseHandle` | Libera los recursos de red, independientemente del resultado                                                |

**Lógica condicional:** si `InternetOpenUrlA` devuelve `0` (fallo de conexión), se ejecuta la función en `0x00408090`, que arranca la fase maliciosa. Si la conexión tiene éxito, el programa cierra el handle y termina. Este es el kill switch a nivel de código.

### 4.2 Funciones relevantes

| Dirección    | Función                                                                                                                                                               |
| ------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `0x00407540` | Intenta comunicación SMB por el puerto 445, con hasta 5 reintentos y pausas de 3s, lo que es consistente con el módulo de propagación de WannaCry (EternalBlue)       |
| `0x00407620` | Inicializa contexto criptográfico (`CryptAcquireContextA`) con fallback a proveedor alternativo; inicializa sección crítica para acceso concurrente entre hilos       |
| `0x00407BD0` | Orquesta la creación de hasta 128 hilos vía `_beginthreadex`, ejecutando funciones pasadas como punteros (llamadas indirectas, no visibles como `CALL` explícito)     |
| `0x00407CE0` | Extrae y ejecuta un recurso embebido (ID `1831`) mediante `FindResourceA` / `LoadResource` / `WriteFile`, lanzándolo con `CREATE_NO_WINDOW` para ejecución silenciosa |

### 4.3 Recurso embebido: dropper interno

Con Resource Hacker se extrae el recurso `1831`, un segundo PE (`R1831.exe`). Su análisis revela:

- Genera un ID único de víctima a partir del nombre de equipo (semilla determinista vía `srand`).
- Si se invoca con el argumento `-m` (comprobado vía `argv[1]`), se autocopia como `tasksche.exe` y relanza el proceso (patrón de persistencia/relanzamiento).
- Modifica el Registro de Windows, extrae un segundo recurso embebido (`c.wnry`), y selecciona una de las tres wallets de Bitcoin.
- Ejecuta comandos de sistema (`attrib +h`, `icacls /grant Everyone:F /T /C`) para ocultar archivos y forzar permisos sobre directorios, lo cual es clave para que el cifrado posterior tenga acceso total.
- Transfiere el control a la función `TaskStart`, que inicia la fase de cifrado real.

Segundo recurso embebido: identificado como archivo ZIP (cabecera `50 4B 03 04`), protegido con contraseña, que contiene:

- Carpeta `msg/` con notas de rescate en 27 idiomas.
- `taskdl.exe`, `taskse.exe` (utilidades auxiliares).
- 6 archivos `.wnry` (componentes de cifrado y claves).

## 5. Análisis dinámico avanzado (WinDbg)

### 5.1 Comprobación del kill switch con y sin conectividad

Se establecieron breakpoints en `InternetOpenA` e `InternetOpenUrlA`, ejecutando la muestra en dos escenarios (con FakeNet activo / sin interfaz de red):

- `InternetOpenA` devuelve un valor de handle equivalente en ambos casos.
- `InternetOpenUrlA` sí difiere: con conectividad, se cargan librerías adicionales de red (`WININET`, `IPHLPAPI`, etc.) y el registro `EAX` cambia tras la llamada; sin conectividad, `EAX` permanece en `0`.

Esto confirma que la comprobación del kill switch depende exclusivamente del resultado de `InternetOpenUrlA`.

### 5.2 Manipulación del flujo de ejecución

Modificando manualmente el registro `EAX` a `0` justo antes de la comparación en `0x004081A5` (`test edi,edi` / `jne`), se fuerza al programa a continuar en `0x004081A7`, es decir, se puede forzar la activación del payload malicioso incluso cuando el kill switch debería detenerlo simplemente alterando el estado del registro en tiempo de ejecución. Esta técnica demuestra cómo es posible sortear la lógica anti-sandbox del malware para observar su comportamiento completo.

### 5.3 Condición de bifurcación en `0x00407E4E`

En esta dirección se compara `ESI` contra `0xFFFFFFFF`:

- Si `ESI == -1` → el malware finaliza sin cifrar (fallo al crear el ejecutable en `C:\Windows`, típicamente por falta de permisos).
- Si `ESI != -1` (forzado manualmente a `1`) → el malware continúa con normalidad.

Se comprobó que el fallo real ocurre en `0x00407E43`, al intentar `CreateFileA`/`WriteFile` sobre `C:\Windows\tasksche.exe`: sin privilegios de administrador, la llamada devuelve `-1`. La solución es ejecutar el depurador con permisos elevados.

### 5.4 Extracción del payload final

En las instrucciones `0x00407E61`–`0x00407E68` se crea y escribe el archivo `tasksche.exe` en disco. Extrayéndolo y calculándolo con DiE + VirusTotal:

| Hash    | Valor                                                              |
| ------- | ------------------------------------------------------------------ |
| MD5     | `84c82835a5d21bbcf75a61706d8ab549`                                 |
| SHA-1   | `5ff465afaabcbf0150d1a3ab2c2e74f3a4426467`                         |
| SHA-256 | `ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa` |

VirusTotal marca este segundo binario como malicioso en 25/72 motores.

## 6. Indicadores de compromiso (IOCs)

| Tipo                                          | Valor                                                                                                            |
| --------------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| Hash SHA-256 (muestra principal)              | `408622557e2e91ce542649ec99f6baffcafa20aff7fb8f01d5da11f1f1676e1a`                                               |
| Hash SHA-256 (dropper interno `tasksche.exe`) | `ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa`                                               |
| Nombre de archivo original                    | `lhdfrgui.exe`                                                                                                   |
| Archivo droppeado                             | `C:\Windows\tasksche.exe`                                                                                        |
| Dominio kill-switch                           | `iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com`                                                                  |
| Puerto objetivo (propagación)                 | 445 (SMB)                                                                                                        |
| Extensión de archivos cifrados                | `.WNCRY` / `.WNCRYT`                                                                                             |
| Wallets Bitcoin                               | `13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94`, `12t9YDPgwueZ9NyMgw519p7AA8isjr6SMw`, `115p7UMMngoj1pMvkpHijcRdfJNXj6LrLn` |
| Carpeta de trabajo                            | `C:\ProgramData\<nombre_aleatorio>\`                                                                             |

---

## 7. Mapeo MITRE ATT&CK

| Técnica                               | ID    | Evidencia en el análisis                                                              |
| ------------------------------------- | ----- | ------------------------------------------------------------------------------------- |
| Data Encrypted for Impact             | T1486 | Cifrado de archivos de usuario vía CryptoAPI (AES/RSA)                                |
| Exploitation of Remote Services (SMB) | T1210 | Intentos de comunicación por puerto 445 en `0x00407540`                               |
| Deobfuscate/Decode Files              | T1140 | Extracción de `tasksche.exe` y componentes `.wnry` vía `FindResourceA`/`LoadResource` |
| Native API                            | T1106 | Uso directo de `CreateProcessA`, `WriteFile`, `CreateFileA`                           |
| File Permissions Modification         | T1222 | `icacls /grant Everyone:F /T /C`                                                      |
| Hide Artifacts                        | T1564 | `attrib +h` sobre archivos generados                                                  |
| Financial Theft                       | T1657 | Notas de rescate multilenguaje + wallets Bitcoin hardcodeadas                         |

## 8. Conclusiones

El análisis confirma sin ambigüedad que la muestra es WannaCry, replicando su comportamiento documentado: comprobación de kill switch antes de ejecutar la carga maliciosa, extracción de un dropper y un paquete ZIP protegido con los componentes de cifrado, uso de la CryptoAPI nativa de Windows para el cifrado de archivos, e intento de propagación lateral por SMB (puerto 445).

Lo más destacable desde el punto de vista defensivo es el propio kill switch: un mecanismo pensado originalmente como técnica anti-sandbox terminó siendo el punto débil que permitió frenar la propagación global del ransomware en 2017, una vez que un investigador registró el dominio. Esto ilustra un principio importante en el análisis de malware: los mecanismos de evasión de un atacante pueden convertirse en la superficie de mitigación más efectiva para un defensor.

**Limitaciones del ejercicio:** el análisis no profundizó en el módulo de explotación SMB (EternalBlue/DoublePulsar) más allá de identificar el intento de conexión al puerto 445, ni se completó el descifrado de los archivos `.wnry` protegidos por contraseña dentro del ZIP embebido. Ambas líneas quedan abiertas como posible ampliación del análisis.

## Referencias

- WannaCry: Wikipedia: https://es.wikipedia.org/wiki/Ataques_ransomware_WannaCry
- EternalBlue: https://es.wikipedia.org/wiki/EternalBlue
- Kryptos Logic / BlueCat Networks — _"DNS helped stop WannaCry ransomware attack"_: https://bluecatnetworks.com/blog/dns-helped-stop-wannacry-ransomware-attack/
- Mitre Att&ck: https://attack.mitre.org/
