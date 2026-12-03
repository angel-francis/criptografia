# 🔐 Proyecto de Encriptación (AES-256-GCM y RSA-2048-OAEP)

Aplicación de consola desarrollada en **Java 25** (`com.SA.encriptacion`) que implementa y demuestra el funcionamiento práctico de algoritmos de cifrado **simétrico** y **asimétrico**, incorporando mecanismos de validación de integridad y autenticidad sobre mensajes ingresados por el usuario.

---

## 📋 Descripción del Proyecto

El proyecto simula un flujo seguro de protección de información mediante una arquitectura modular con separación de responsabilidades. A partir de una entrada de texto por consola, el sistema ejecuta dos esquemas criptográficos distintos:

1. **Cifrado Simétrico (`AES-256-GCM`):** Genera una llave secreta única y un vector de inicialización (`IV`) aleatorio para cifrar y descifrar el mensaje, verificando su integridad mediante la etiqueta de autenticación GCM y un resumen criptográfico `SHA-256`.
2. **Cifrado Asimétrico (`RSA-2048-OAEP`):** Genera un par de llaves (pública y privada) para cifrar con la llave pública, descifrar con la llave privada y validar la autenticidad e integridad mediante firma digital (`SHA256withRSA`).

---

## 🛠️ Tecnologías y APIs Utilizadas

* **Lenguaje:** Java 25 (`--release 25`), haciendo uso de `record` inmutables y bloques `try-with-resources`.
* **Estructura del Proyecto:** Estándar Maven (`src/main/java/com/SA/encriptacion/`), sin dependencias externas de terceros.
* **Criptografía Simétrica (`javax.crypto`):**
  * Algoritmo `AES` con tamaño de clave de **256 bits** (`KeyGenerator`).
  * Modo de operación `AES/GCM/NoPadding` con `IV` de 12 bytes (`SecureRandom`) y tag de autenticación de 128 bits (`GCMParameterSpec`).
* **Criptografía Asimétrica (`java.security` & `javax.crypto`):**
  * Algoritmo `RSA` con par de llaves de **2048 bits** (`KeyPairGenerator`).
  * Esquema de relleno `RSA/ECB/OAEPWithSHA-256AndMGF1Padding`.
* **Integridad y Firma Digital:**
  * Hash criptográfico `SHA-256` (`MessageDigest`) con comparación segura mediante `MessageDigest.isEqual`.
  * Firma digital `SHA256withRSA` (`Signature`).
* **Codificación y Entrada/Salida:** `java.util.Base64`, `StandardCharsets.UTF_8` y `java.util.Scanner`.

---

## 📂 Estructura del Código

```text
src/main/java/com/SA/encriptacion/
├── EncriptacionApplication.java   # Punto de entrada (main), lectura de datos y reporte en consola
├── AesGcmCipherService.java       # Lógica de generación de clave, cifrado y descifrado AES-256-GCM
├── RsaOaepCipherService.java      # Lógica de generación de llaves, cifrado, firma y descifrado RSA-2048
├── IntegrityService.java          # Cálculo/verificación de hashes SHA-256 y firmas SHA256withRSA
├── CryptoPayload.java             # Record inmutable con el resultado cifrado, IV y digest/firma
└── CryptoException.java           # Excepción personalizada para fallos criptográficos o de integridad
```

---

## 🚀 Cómo Ejecutarlo

### Requisitos previos
* Tener instalado **JDK 25** y configurado en las variables de entorno (`JAVA_HOME` y `PATH`).

### Opción 1: Desde la carpeta del paquete (`com\SA\encriptacion`)

1. Abre la terminal en `src\main\java\com\SA\encriptacion` y compila los archivos fuente:
   ```bash
   javac --release 25 -d out *.java
   ```

2. Ejecuta la aplicación:
   ```bash
   java -cp out com.SA.encriptacion.EncriptacionApplication
   ```

### Opción 2: Desde la raíz del proyecto

1. Compila apuntando al paquete fuente:
   ```bash
   javac --release 25 -d out src/main/java/com/SA/encriptacion/*.java
   ```
   *(En Windows CMD usa barras invertidas: `javac --release 25 -d out src\main\java\com\SA\encriptacion\*.java`)*

2. Ejecuta la clase principal:
   ```bash
   java -cp out com.SA.encriptacion.EncriptacionApplication
   ```

### Uso
Al iniciar, ingresa el texto que deseas proteger cuando se muestre el prompt `Ingrese el mensaje a proteger:` y presiona **Enter** para visualizar el mensaje original, los bloques cifrados en Base64, los textos descifrados y la confirmación de integridad.