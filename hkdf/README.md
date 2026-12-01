# Paquete `hkdf`

El paquete `hkdf` forma parte de **Encripta-Go** y permite derivar claves criptográficas de una longitud determinada a partir de un secreto compartido mediante **HKDF-SHA256**.

HKDF (*HMAC-based Key Derivation Function*) es una función de derivación de claves (KDF) que utiliza HMAC con SHA-256 para obtener material criptográfico a partir de un secreto existente.

La implementación utiliza `crypto/hkdf` y `crypto/sha256`, de la biblioteca estándar de Go.

> **Alcance:** el paquete deriva claves. No cifra ni descifra información y no genera el secreto compartido. La derivación no utiliza un salt adicional.

## 1. Funcionalidad disponible

| Función | Propósito |
|---|---|
| `DerivarClaveHkdfSha256` | Deriva una clave criptográfica de la longitud solicitada utilizando un secreto compartido y un contexto. |

## 2. Referencia técnica

### `DerivarClaveHkdfSha256`

**Firma:** `func DerivarClaveHkdfSha256(secretoCompartido []byte, contexto string, longitud int) ([]byte, error)`

Recibe un secreto compartido, un contexto y la longitud de la clave que se desea obtener. Si la operación se completa correctamente, devuelve exactamente la cantidad de bytes solicitada.

**Parámetros**

| Nombre | Tipo | Descripción | Restricción |
|---|---|---|---|
| `secretoCompartido` | `[]byte` | Material secreto utilizado para derivar la clave. | Debe contener material criptográfico adecuado. |
| `contexto` | `string` | Identifica el propósito de la clave derivada. | Puede ser una cadena vacía (`""`). |
| `longitud` | `int` | Cantidad de bytes que se desea obtener. | Para claves no vacías, entre 1 y 8160 bytes. |

**Valores de retorno**

| Tipo | Resultado |
|---|---|
| `[]byte` | Clave derivada de la longitud solicitada. |
| `error` | `nil` si se completa correctamente; un error si la derivación falla. |

**Parámetros de derivación**

| Parámetro | Valor |
|---|---|
| Función hash | SHA-256 (`sha256.New`). |
| Salt | `nil` (sin salt adicional). |
| Contexto | Valor proporcionado a la función. |
| Longitud | Valor proporcionado a la función, en bytes. |

El límite de HKDF-SHA256 es de 255 × 32 = **8160 bytes**. La longitud se especifica en *bytes*, no en bits: **1 byte = 8 bits**.

## 3. Funcionamiento paso a paso

### Ejemplo: derivar una clave de 32 bytes

**Paso 1. Preparación del secreto compartido.** La función recibe una secuencia de bytes que contiene el material secreto del que se derivará la clave.

**Ejemplo de secreto de 32 bytes:**

```text
[1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32]
```

**Paso 2. Preparación del contexto y la longitud.** Para este ejemplo se utiliza el contexto `encripta-go` y se solicita una clave de 32 bytes.

| Dato | Valor |
|---|---|
| Longitud del secreto | 32 bytes |
| Contexto | `encripta-go` |
| Longitud solicitada | 32 bytes (256 bits) |

**Operación:**

```go
DerivarClaveHkdfSha256(secretoCompartido, "encripta-go", 32)
```

**Paso 3. Derivación.** La función utiliza `hkdf.Key` para derivar la clave mediante SHA-256, sin salt adicional.

```go
hkdf.Key(sha256.New, secretoCompartido, nil, contexto, longitud)
```

**Paso 4. Retorno.** Si la derivación se completa correctamente, devuelve la clave y `nil` como error.

**Ejemplo de contenido del `[]byte` devuelto:**

```text
[186 98 233 188 202 36 208 94 82 14 180 87 223 197 229 217 170 4 163 17 209 197 200 13 251 54 124 162 240 172 104 81]
```

| Dato | Resultado |
|---|---|
| Longitud del secreto | 32 bytes |
| Contexto | `encripta-go` |
| Longitud solicitada | 32 bytes |
| Longitud devuelta | 32 bytes (256 bits) |
| Error | `nil` |

**Paso 5. Derivar nuevamente la clave.** Si se utiliza el mismo secreto, el mismo contexto y la misma longitud, se obtiene exactamente la misma clave.

> Los valores anteriores corresponden a un ejemplo con entradas fijas. No deben utilizarse como secretos o claves reales. La función devuelve bytes; la notación decimal únicamente representa su contenido de forma legible.

## 4. Otros ejemplos de resultado

| Operación | Longitud devuelta |
|---|---|
| `DerivarClaveHkdfSha256(secretoCompartido, "", 16)` | 16 bytes (128 bits) |
| `DerivarClaveHkdfSha256(secretoCompartido, "", 32)` | 32 bytes (256 bits) |
| `DerivarClaveHkdfSha256(secretoCompartido, "", 64)` | 64 bytes (512 bits) |
| `DerivarClaveHkdfSha256(secretoCompartido, "encripta-go", 32)` | 32 bytes (256 bits) |

Los ejemplos suponen que se proporciona un secreto válido. La longitud de la clave depende de la cantidad solicitada, no de la longitud del secreto compartido.

### Relación entre las entradas y el resultado

| Secreto compartido | Contexto | Longitud | Resultado |
|---|---|---|---|
| El mismo | El mismo | La misma | La misma clave. |
| El mismo | Diferente | La misma | Se espera una clave diferente. |
| Diferente | El mismo | La misma | Se espera una clave diferente. |

## 5. Validaciones y manejo de errores

| Situación | Entrada | Clave devuelta | Error |
|---|---|---|---|
| Longitud válida | Secreto válido y longitud de 32 bytes | `[]byte` de 32 elementos | `nil` |
| Contexto vacío | Secreto válido, contexto `""` y longitud de 32 bytes | `[]byte` de 32 elementos | `nil` |
| Longitud superior al límite de HKDF-SHA256 | Secreto válido y longitud de 8161 bytes | `nil` | Error de longitud inválida. |
| Fallo durante la derivación | Parámetros rechazados por la derivación | `nil` | Error de derivación. |

La aplicación que consuma esta función debe comprobar el valor de `error` antes de utilizar la clave obtenida.

## 6. Seguridad y consideraciones técnicas

- **Secreto compartido:** debe proceder de una fuente criptográfica segura. HKDF no convierte un secreto débil en uno impredecible.
- **Contexto:** permite diferenciar el propósito de las claves. Para derivar nuevamente la misma clave, debe utilizarse exactamente el mismo contexto.
- **Salt:** esta implementación utiliza `nil` como salt; no genera ni recibe un salt adicional.
- **Longitud:** una clave de 32 bytes tiene 256 bits de longitud, pero su seguridad también depende del secreto utilizado.
- **Protección de la clave:** tanto el secreto compartido como la clave derivada deben mantenerse confidenciales.
- **Contraseñas:** HKDF no está diseñado para dificultar intentos de adivinar contraseñas humanas.
- **Responsabilidad del consumidor:** la obtención y protección del secreto, la elección del contexto y el uso de la clave corresponden a la aplicación que utiliza la función.

## 7. Dependencias

La derivación utiliza componentes de la biblioteca estándar de Go; no requiere una biblioteca criptográfica externa adicional.

| Biblioteca | Uso |
|---|---|
| `crypto/hkdf` | Derivación de claves mediante `hkdf.Key`. |
| `crypto/sha256` | Función hash SHA-256 utilizada durante la derivación. |

## 8. Pruebas unitarias y comandos de ejecución

Las pruebas del paquete están definidas en `hkdf/hkdfsha256_test.go` y utilizan `testing`, la biblioteca estándar de pruebas de Go.

| Prueba | Propósito |
|---|---|
| `TestDerivarClaveHkdfSha256` | Comprueba que se obtengan 32 bytes y que la misma clave pueda derivarse nuevamente con los mismos parámetros. |
| `TestLongitudesValidas` | Comprueba que se obtengan claves de 16, 32 y 64 bytes utilizando un contexto vacío. |
| `TestLongitudInvalida` | Comprueba que la función devuelva un error y ninguna clave al solicitar 8161 bytes. |

**Ejecuta los siguientes comandos desde la raíz del repositorio.**

### 8.1. Ejecutar todas las pruebas de `hkdf`

```bash
go test ./hkdf -v
```

### 8.2. Ejecutar únicamente `TestDerivarClaveHkdfSha256`

```bash
go test ./hkdf -run '^TestDerivarClaveHkdfSha256$' -v
```

### 8.3. Repetir la prueba sin utilizar resultados en caché

```bash
go test ./hkdf -run '^TestDerivarClaveHkdfSha256$' -v -count=1
```

### 8.4. Consultar la cobertura de pruebas del paquete

```bash
go test ./hkdf -cover
```

### 8.5. Ejecutar todas las pruebas del módulo

```bash
go test ./... -v
```

**Significado de las opciones:** `-v` muestra información detallada, `-run` selecciona una prueba por su nombre, `-count=1` evita reutilizar resultados de pruebas almacenados en caché y `-cover` informa de la cobertura de sentencias.

---

**Proyecto:** [Encripta-Go](https://github.com/opendesarrollo/encripta-go) · **Paquete:** `hkdf`