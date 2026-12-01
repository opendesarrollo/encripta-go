# Paquete `aes`

El paquete `aes` forma parte de **Encripta-Go** y permite cifrar y descifrar secuencias de bytes mediante **AES-256-GCM** (*Advanced Encryption Standard* en modo *Galois/Counter Mode*).

Utiliza una clave simétrica de 32 bytes (256 bits) y un nonce aleatorio de 12 bytes (96 bits). El modo GCM incorpora una etiqueta de autenticación de 16 bytes que permite detectar modificaciones en los datos cifrados y en los datos autenticados adicionales (AAD).

La implementación utiliza `crypto/aes`, `crypto/cipher` y el paquete [`aleatorio`](../aleatorio) de Encripta-Go.

> **Alcance:** el paquete cifra y descifra bytes utilizando una clave proporcionada por la aplicación. Genera el nonce, pero no genera ni almacena la clave de cifrado.

## 1. Funcionalidades disponibles

| Función | Propósito |
|---|---|
| `CifrarAes256gcm` | Cifra los datos y devuelve el nonce y los datos cifrados. |
| `DescifrarAes256gcm` | Autentica los datos cifrados y recupera los datos originales. |

## 2. Referencia técnica

### 2.1. `CifrarAes256gcm`

**Firma:** `func CifrarAes256gcm(clave []byte, datos []byte, datosAutenticacion []byte) ([]byte, []byte, error)`

Recibe una clave AES-256, los datos que se desean cifrar y, opcionalmente, los datos autenticados adicionales. Genera un nonce aleatorio y devuelve los datos cifrados con su etiqueta de autenticación.

**Parámetros**

| Nombre | Tipo | Descripción | Restricción |
|---|---|---|---|
| `clave` | `[]byte` | Clave simétrica de cifrado. | Exactamente 32 bytes. |
| `datos` | `[]byte` | Datos originales que se desean cifrar. | Pueden estar vacíos. |
| `datosAutenticacion` | `[]byte` | Datos adicionales que se autentican, pero no se cifran (AAD). | Puede ser `nil`. |

**Valores de retorno**

| Retorno | Tipo | Descripción |
|---|---|---|
| `nonce` | `[]byte` | Secuencia aleatoria de 12 bytes generada durante el cifrado. |
| `datosCifrados` | `[]byte` | Texto cifrado seguido de la etiqueta de autenticación de 16 bytes. |
| `error` | `error` | `nil` si la operación se completa correctamente; un error si falla alguna validación u operación que devuelve un error. |

### 2.2. `DescifrarAes256gcm`

**Firma:** `func DescifrarAes256gcm(clave []byte, nonce []byte, datosCifrados []byte, datosAutenticacion []byte) ([]byte, error)`

Recupera los datos originales utilizando la misma clave, el nonce, los datos cifrados y los datos autenticados adicionales empleados durante el cifrado.

**Parámetros**

| Nombre | Tipo | Descripción | Restricción |
|---|---|---|---|
| `clave` | `[]byte` | Clave simétrica utilizada para cifrar. | Exactamente 32 bytes. |
| `nonce` | `[]byte` | Nonce devuelto durante el cifrado. | Exactamente 12 bytes. |
| `datosCifrados` | `[]byte` | Texto cifrado con su etiqueta de autenticación. | Debe conservarse completo; mínimo 16 bytes. |
| `datosAutenticacion` | `[]byte` | Datos autenticados adicionales. | Deben coincidir con los utilizados al cifrar. |

**Valores de retorno**

| Retorno | Tipo | Descripción |
|---|---|---|
| `mensajeDescifrado` | `[]byte` | Secuencia de bytes originales recuperados. |
| `error` | `error` | `nil` si la operación se completa correctamente; un error si falla la validación, inicialización o autenticación. |

## 3. Funcionamiento paso a paso

### 3.1. Ejemplo: cifrar un mensaje de 4 bytes

Supongamos que una aplicación desea cifrar el mensaje `HOLA`.

**Mensaje original:**

```text
[72 79 76 65]
```

**Paso 1. Validación de la clave.** La función recibe una clave y comprueba que tenga exactamente 32 bytes. La aplicación puede generar esta clave mediante `aleatorio.BytesAleatorios(32)`.

**Paso 2. Inicialización de AES-256-GCM.** La función utiliza `aes.NewCipher` para inicializar AES y `cipher.NewGCM` para configurar el modo de operación GCM.

**Paso 3. Generación del nonce.** La función utiliza `aleatorio.BytesAleatorios` para generar los 12 bytes del nonce.

**Ejemplo de nonce generado:**

```text
[163 241 12 123 72 185 14 203 56 91 247 128]
```

**Paso 4. Cifrado.** La función ejecuta `Seal` con el nonce, el mensaje original y los datos autenticados adicionales. Para este ejemplo se utiliza `contexto` como AAD.

El mensaje original tiene 4 bytes y GCM incorpora una etiqueta de autenticación de 16 bytes, por lo que el resultado contiene 20 bytes.

**Ejemplo de datos cifrados:**

```text
[192 61 128 6 37 114 161 88 141 43 188 14 228 29 39 48 248 161 241 50]
```

**Paso 5. Retorno.** La función devuelve el nonce, los datos cifrados y `nil` como error.

| Dato | Resultado |
|---|---|
| Mensaje original | `[72 79 76 65]` |
| Longitud de la clave | 32 bytes (256 bits) |
| Datos autenticados | `contexto` |
| Longitud del nonce | 12 bytes (96 bits) |
| Longitud de los datos cifrados | 20 bytes (4 + 16) |
| Error | `nil` |

> Los valores mostrados corresponden a un ejemplo calculado con una clave de demostración formada por los bytes 0 a 31 y el nonce indicado. No son una salida fija de `CifrarAes256gcm`, que genera su propio nonce aleatorio. La clave de demostración no debe utilizarse para proteger información real.

### 3.2. Ejemplo: descifrar el mensaje

**Paso 1. Validación de la clave.** La función comprueba que la clave recibida tenga 32 bytes.

**Paso 2. Inicialización de AES-256-GCM.** La función inicializa AES y GCM utilizando la clave proporcionada.

**Paso 3. Validación del nonce.** Comprueba que el nonce recibido tenga 12 bytes.

**Paso 4. Autenticación y descifrado.** La función ejecuta `Open` utilizando la misma clave, el nonce, los datos cifrados y el AAD original. Si la autenticación falla, devuelve `nil` y un error.

**Paso 5. Retorno.** Si la autenticación es correcta, devuelve los bytes originales.

**Resultado:**

```text
[72 79 76 65]
```

| Dato | Resultado |
|---|---|
| Longitud de la clave | 32 bytes |
| Longitud del nonce | 12 bytes |
| Longitud de los datos cifrados | 20 bytes |
| Datos autenticados | `contexto` |
| Mensaje recuperado | `[72 79 76 65]` (`HOLA`) |
| Error | `nil` |

## 4. Otros ejemplos de resultado

| Mensaje original | Longitud del mensaje | Longitud de la clave | Longitud del nonce | Longitud de los datos cifrados |
|---|---:|---:|---:|---:|
| `HI` | 2 bytes | 32 bytes | 12 bytes | 18 bytes |
| `HOLA` | 4 bytes | 32 bytes | 12 bytes | 20 bytes |
| `Hola mundo` | 10 bytes | 32 bytes | 12 bytes | 26 bytes |
| Secuencia de 16 bytes | 16 bytes | 32 bytes | 12 bytes | 32 bytes |
| Secuencia vacía | 0 bytes | 32 bytes | 12 bytes | 16 bytes |

La longitud de la clave y del nonce permanece fija. Los datos cifrados contienen la misma cantidad de bytes que el mensaje original más los 16 bytes de la etiqueta de autenticación. El nonce se devuelve por separado.

## 5. Validaciones y manejo de errores

### 5.1. `CifrarAes256gcm`

| Situación | Nonce | Datos cifrados | Error |
|---|---|---|---|
| Clave válida y mensaje de 4 bytes | 12 bytes | 20 bytes | `nil` |
| Clave de longitud distinta de 32 bytes | `nil` | `nil` | `cifrar aes256gcm: clave AES-256: longitud inválida (esperada: 32 bytes)` |
| Error de inicialización de AES o GCM | `nil` | `nil` | Error de inicialización correspondiente. |
| La generación del nonce devuelve un error | `nil` | `nil` | Error devuelto por `aleatorio.BytesAleatorios`. |

### 5.2. `DescifrarAes256gcm`

| Situación | Datos devueltos | Error |
|---|---|---|
| Clave, nonce, cifrado y AAD correctos | Datos originales | `nil` |
| Clave de longitud distinta de 32 bytes | `nil` | `descifrar aes256gcm: clave AES-256: longitud inválida (esperada: 32 bytes)` |
| Nonce de longitud distinta de 12 bytes | `nil` | `descifrar aes256gcm: nonce: longitud inválida (esperada: 12 bytes)` |
| Error de inicialización de AES o GCM | `nil` | Error de inicialización correspondiente. |
| Clave incorrecta, cifrado alterado, nonce o AAD incorrectos | `nil` | Error de autenticación con el prefijo `descifrar aes256gcm: no se pudo autenticar o descifrar el mensaje:`. |

La aplicación que consuma estas funciones debe comprobar el valor de `error` antes de utilizar los resultados.

## 6. Seguridad y consideraciones técnicas

- **Clave:** debe contener 32 bytes con suficiente entropía y mantenerse secreta. El paquete recibe la clave; no la genera.
- **Nonce:** se genera mediante `aleatorio.BytesAleatorios`. No necesita mantenerse secreto, pero nunca debe reutilizarse con la misma clave. La generación aleatoria no garantiza unicidad absoluta; no deben superarse 2^32 operaciones de cifrado por clave con nonces aleatorios de 96 bits.
- **Datos autenticados adicionales (AAD):** no se cifran. Deben ser los mismos durante el cifrado y el descifrado. Pueden omitirse utilizando `nil`.
- **Etiqueta de autenticación:** se incorpora al final de los datos cifrados. No debe eliminarse ni modificarse.
- **Autenticación:** el método de descifrado no devuelve datos originales si falla la autenticación. Esto no identifica a un remitente específico.
- **Responsabilidad del consumidor:** conservar el nonce, los datos cifrados y el AAD, proteger la clave, limitar el uso de cada clave y administrar el tamaño de los datos procesados en memoria.

## 7. Dependencias

El paquete utiliza componentes de la biblioteca estándar de Go y una dependencia interna de Encripta-Go. No requiere instalar dependencias externas adicionales.

| Biblioteca | Uso |
|---|---|
| `crypto/aes` | Inicialización del cifrador AES-256. |
| `crypto/cipher` | Inicialización de GCM, cifrado y descifrado. |
| `github.com/opendesarrollo/encripta-go/aleatorio` | Generación de nonces aleatorios criptográficamente seguros. |
| `errors` | Creación de errores de validación. |
| `fmt` | Construcción de errores con información de contexto. |

## 8. Pruebas unitarias y comandos de ejecución

Las pruebas del paquete están definidas en `aes/aes256gcm_test.go` y utilizan `testing`, de la biblioteca estándar de Go. Comprueban el funcionamiento, las validaciones y el manejo de errores de los métodos del paquete.

| Prueba | Propósito |
|---|---|
| `TestCifrarYDescifrar` | Comprueba que ambos métodos recuperen el mensaje original y devuelvan las longitudes esperadas. |
| `TestClaveInvalida` | Comprueba que ambos métodos rechacen una clave de longitud incorrecta. |
| `TestNonceInvalido` | Comprueba que el descifrado rechace un nonce de longitud incorrecta. |
| `TestAutenticacionFallida` | Comprueba que el descifrado devuelva un error y ningún mensaje si se proporciona un AAD diferente. |

**Ejecuta los siguientes comandos desde la raíz del repositorio.**

### 8.1. Ejecutar todas las pruebas de `aes`

```bash
go test ./aes -v
```

### 8.2. Ejecutar únicamente `TestCifrarYDescifrar`

```bash
go test ./aes -run '^TestCifrarYDescifrar$' -v
```

### 8.3. Repetir la prueba sin utilizar resultados en caché

```bash
go test ./aes -run '^TestCifrarYDescifrar$' -v -count=1
```

### 8.4. Consultar la cobertura de pruebas del paquete

```bash
go test ./aes -cover
```

### 8.5. Ejecutar todas las pruebas del módulo

```bash
go test ./... -v
```

**Significado de las opciones:** `-v` muestra información detallada, `-run` selecciona una prueba por su nombre, `-count=1` evita reutilizar resultados de pruebas almacenados en caché y `-cover` informa de la cobertura de sentencias.

---

**Proyecto:** [Encripta-Go](https://github.com/opendesarrollo/encripta-go) · **Paquete:** `aes`