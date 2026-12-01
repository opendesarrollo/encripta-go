# Paquete `argon2`

El paquete `argon2` forma parte de **Encripta-Go** y permite derivar claves criptográficas de 32 bytes a partir de una contraseña y un salt mediante **Argon2id**.

Argon2id es una función de derivación de claves (KDF, *Key Derivation Function*) que utiliza tiempo de procesamiento y memoria para dificultar los intentos de adivinar contraseñas.

La implementación utiliza `golang.org/x/crypto/argon2` para realizar la derivación de la clave.

> **Alcance:** el paquete deriva claves. No cifra ni descifra información y no genera automáticamente el salt.

## 1. Funcionalidad disponible

| Función | Propósito |
|---|---|
| `DerivarClaveArgon2id` | Deriva una clave criptográfica de 32 bytes utilizando una contraseña y un salt. |

## 2. Referencia técnica

### `DerivarClaveArgon2id`

**Firma:** `func DerivarClaveArgon2id(contrasena []byte, salt []byte) ([]byte, error)`

Recibe una contraseña y un salt representados como secuencias de bytes. Si ambos cumplen las validaciones, ejecuta Argon2id y devuelve una clave de 32 bytes.

**Parámetros**

| Nombre | Tipo | Descripción | Restricción |
|---|---|---|---|
| `contrasena` | `[]byte` | Contraseña utilizada para derivar la clave. | No puede estar vacía. |
| `salt` | `[]byte` | Secuencia de bytes que acompaña a la contraseña durante la derivación. | Al menos 16 bytes. |

**Valores de retorno**

| Tipo | Resultado |
|---|---|
| `[]byte` | Clave derivada de exactamente 32 bytes (256 bits). |
| `error` | `nil` si la operación se completa correctamente; un error si los parámetros no cumplen las validaciones. |

**Parámetros de derivación**

| Parámetro | Valor | Descripción |
|---|---:|---|
| Tiempo | 3 | Número de pasadas de Argon2id. |
| Memoria | 64 × 1024 KiB | Memoria solicitada para la derivación: 64 MiB. |
| Paralelismo | 4 | Número de carriles de procesamiento. |
| Longitud de clave | 32 bytes | Tamaño de la clave resultante. |

Estos valores están definidos dentro de la función. No es necesario proporcionarlos al invocarla.

## 3. Funcionamiento paso a paso

### Ejemplo: derivar una clave a partir de `Hola mundo`

**Paso 1. Preparación de la contraseña.** La función recibe la contraseña como un `[]byte`.

```go
contrasena := []byte("Hola mundo")
```

**Contenido de la contraseña:**

```text
[72 111 108 97 32 109 117 110 100 111]
```

**Paso 2. Preparación del salt.** La aplicación proporciona un salt de al menos 16 bytes. Para generarlo puede utilizar `aleatorio.BytesAleatorios(16)`.

**Ejemplo de salt de 16 bytes:**

```text
[34 178 91 207 56 12 243 87 166 42 198 73 15 221 104 159]
```

**Paso 3. Validación.** La función comprueba que la contraseña no esté vacía y que el salt tenga al menos 16 bytes.

| Validación | Resultado |
|---|---|
| Longitud de la contraseña | 10 bytes |
| Longitud del salt | 16 bytes |
| Resultado | Válido |

**Paso 4. Derivación.** La función utiliza `argon2.IDKey` con la contraseña, el salt y los parámetros de derivación establecidos.

```go
argon2.IDKey(contrasena, salt, 3, 64*1024, 4, 32)
```

**Paso 5. Retorno.** La función devuelve la clave derivada y `nil` como error.

**Ejemplo de contenido del `[]byte` devuelto:**

```text
[217 195 218 202 91 185 36 157 232 74 54 178 135 93 93 238 52 20 167 200 97 1 96 134 75 117 223 57 169 230 224 64]
```

| Dato | Resultado |
|---|---|
| Contraseña | `Hola mundo` |
| Longitud de la contraseña | 10 bytes |
| Longitud del salt | 16 bytes |
| Longitud de la clave derivada | 32 bytes (256 bits) |
| Error | `nil` |

**Paso 6. Derivar nuevamente la clave.** Si la aplicación vuelve a ejecutar `DerivarClaveArgon2id` con la misma contraseña, el mismo salt y los mismos parámetros, obtendrá exactamente los mismos 32 bytes.

> Los valores anteriores corresponden a un ejemplo con entradas fijas. No deben utilizarse como contraseña, salt o clave en una aplicación real. La función devuelve bytes, no texto ni hexadecimal.

## 4. Otros ejemplos de resultado

| Contraseña | Longitud del salt | Longitud de la clave derivada |
|---|---:|---:|
| `HOLA` | 16 bytes | 32 bytes (256 bits) |
| `Hola mundo` | 16 bytes | 32 bytes (256 bits) |
| `Mi contraseña` | 24 bytes | 32 bytes (256 bits) |
| `Otra contraseña` | 32 bytes | 32 bytes (256 bits) |

La longitud de la contraseña y del salt puede variar, pero la clave devuelta siempre contiene 32 bytes cuando la operación es correcta.

### Relación entre las entradas y el resultado

| Contraseña | Salt | Resultado |
|---|---|---|
| La misma | El mismo | La misma clave. |
| La misma | Diferente | Se espera una clave diferente. |
| Diferente | El mismo | Se espera una clave diferente. |

La comparación supone que los parámetros de Argon2id se mantienen iguales.

## 5. Validaciones y manejo de errores

| Situación | Entrada | Clave devuelta | Error |
|---|---|---|---|
| Parámetros válidos | Contraseña no vacía y salt de 16 bytes o más | `[]byte` de 32 elementos | `nil` |
| Contraseña vacía | Contraseña de 0 bytes y salt válido | `nil` | Error de validación de contraseña. |
| Salt vacío | Contraseña válida y salt de 0 bytes | `nil` | Error de validación del salt. |
| Salt de longitud insuficiente | Contraseña válida y salt de 8 bytes | `nil` | Error de validación del salt. |

La aplicación que consuma esta función debe comprobar el valor de `error` antes de utilizar la clave obtenida.

## 6. Seguridad y consideraciones técnicas

- **Derivación de claves:** Argon2id utiliza memoria y tiempo de procesamiento para dificultar los intentos de adivinar contraseñas.
- **Salt:** debe generarse de forma aleatoria y segura para cada nueva derivación independiente. Puede almacenarse sin mantenerlo secreto, ya que será necesario para derivar nuevamente la misma clave.
- **Contraseña:** la seguridad de la clave también depende de la calidad de la contraseña utilizada. Una salida de 256 bits no convierte automáticamente una contraseña débil en un secreto con 256 bits de entropía.
- **Reproducibilidad:** para recuperar la misma clave deben conservarse el salt y los parámetros de derivación, además de proporcionar la contraseña original.
- **Protección de la clave:** la clave derivada debe mantenerse secreta. No debe exponerse en registros ni almacenarse sin protección.
- **Responsabilidad del consumidor:** la función únicamente deriva una clave. La generación del salt, su almacenamiento y el uso de la clave corresponden a la aplicación que la consuma.

## 7. Dependencias

El paquete utiliza una biblioteca externa de Go para realizar la derivación y la biblioteca estándar para las validaciones.

| Biblioteca | Uso |
|---|---|
| `golang.org/x/crypto/argon2` | Derivación de claves mediante `argon2.IDKey`. |
| `errors` | Creación de errores de validación. |

## 8. Pruebas unitarias y comandos de ejecución

Las pruebas del paquete están definidas en `argon2/argon2id_test.go` y utilizan `testing`, la biblioteca estándar de pruebas de Go.

| Prueba | Propósito |
|---|---|
| `TestDerivarClaveArgon2id` | Comprueba que la función devuelve 32 bytes y que puede derivar nuevamente la misma clave con la misma contraseña y el mismo salt. |
| `TestContrasenaVacia` | Comprueba que la función rechaza una contraseña vacía. |
| `TestSaltInvalido` | Comprueba que la función rechaza un salt de 8 bytes. |

**Ejecuta los siguientes comandos desde la raíz del repositorio.**

### 8.1. Ejecutar todas las pruebas de `argon2`

```bash
go test ./argon2 -v
```

### 8.2. Ejecutar únicamente `TestDerivarClaveArgon2id`

```bash
go test ./argon2 -run '^TestDerivarClaveArgon2id$' -v
```

### 8.3. Repetir la prueba sin utilizar resultados en caché

```bash
go test ./argon2 -run '^TestDerivarClaveArgon2id$' -v -count=1
```

### 8.4. Consultar la cobertura de pruebas del paquete

```bash
go test ./argon2 -cover
```

### 8.5. Ejecutar todas las pruebas del módulo

```bash
go test ./... -v
```

**Significado de las opciones:** `-v` muestra información detallada, `-run` selecciona una prueba por su nombre, `-count=1` evita reutilizar resultados de pruebas almacenados en caché y `-cover` informa de la cobertura de sentencias.

---

**Proyecto:** [Encripta-Go](https://github.com/opendesarrollo/encripta-go) · **Paquete:** `argon2`