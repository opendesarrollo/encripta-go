# Paquete `sha2`

El paquete `sha2` forma parte de **Encripta-Go** y permite calcular y verificar hashes mediante **SHA-256** (*Secure Hash Algorithm* de 256 bits).

SHA-256 es una función hash criptográfica que recibe una secuencia de bytes de cualquier longitud y produce un resultado de longitud fija: **32 bytes (256 bits)**. Los mismos datos siempre producen el mismo hash.

La implementación utiliza `crypto/sha256` y `crypto/subtle`, de la biblioteca estándar de Go.

> **Alcance:** el paquete calcula hashes y verifica si unos datos corresponden a un hash esperado. No cifra ni descifra información y no permite recuperar los datos originales a partir del hash.

## 1. Funcionalidades disponibles

| Función | Propósito |
|---|---|
| `CalcularHashSHA256` | Calcula el hash SHA-256 de una secuencia de bytes. |
| `VerificarHashSHA256` | Comprueba si el hash de los datos recibidos coincide con el hash esperado. |

## 2. Referencia técnica

### 2.1. `CalcularHashSHA256`

**Firma:** `func CalcularHashSHA256(datos []byte) []byte`

Recibe una secuencia de bytes y calcula su hash mediante SHA-256. El resultado se convierte de `[32]byte` a `[]byte` para facilitar su utilización fuera de la función.

**Parámetro**

| Nombre | Tipo | Descripción | Restricción |
|---|---|---|---|
| `datos` | `[]byte` | Secuencia de bytes cuyo hash se desea calcular. | Puede estar vacía o ser `nil`. |

**Valor de retorno**

| Tipo | Resultado |
|---|---|
| `[]byte` | Hash SHA-256 de exactamente 32 bytes. |

La función no devuelve un `error`. Una secuencia vacía también tiene un hash SHA-256 válido.

### 2.2. `VerificarHashSHA256`

**Firma:** `func VerificarHashSHA256(datos []byte, hashEsperado []byte) bool`

Calcula nuevamente el hash SHA-256 de los datos recibidos y lo compara con el hash esperado mediante `subtle.ConstantTimeCompare`.

**Parámetros**

| Nombre | Tipo | Descripción | Restricción |
|---|---|---|---|
| `datos` | `[]byte` | Secuencia de bytes que se desea verificar. | Puede estar vacía o ser `nil`. |
| `hashEsperado` | `[]byte` | Hash SHA-256 con el que se comparará el resultado. | Exactamente 32 bytes. |

**Valor de retorno**

| Tipo | Resultado |
|---|---|
| `bool` | `true` si los hashes coinciden; `false` si son diferentes o si la longitud del hash esperado no es válida. |

Cada hash contiene 256 bits. Como **1 byte = 8 bits**, el resultado ocupa 256 / 8 = **32 bytes**, independientemente de la longitud de los datos originales.

## 3. Funcionamiento paso a paso

### 3.1. Ejemplo: calcular el hash de 4 bytes

Supongamos que una aplicación necesita calcular el hash del mensaje `HOLA`.

**Datos originales:**

```text
[72 79 76 65]
```

**Operación:** `CalcularHashSHA256([]byte("HOLA"))`

**Paso 1. Recepción de los datos.** La función recibe un `[]byte` con cuatro posiciones.

| Posición | Carácter | Valor decimal |
|---|---|---:|
| Byte 1 | H | 72 |
| Byte 2 | O | 79 |
| Byte 3 | L | 76 |
| Byte 4 | A | 65 |

**Paso 2. Cálculo del hash.** La función utiliza `sha256.Sum256(datos)` para calcular SHA-256 sobre toda la secuencia recibida. El resultado es un arreglo de tipo `[32]byte`.

**Paso 3. Conversión.** Mediante `hashCalculado[:]`, la función obtiene un segmento de tipo `[]byte` con los 32 bytes del hash.

**Paso 4. Retorno.** La función devuelve el hash calculado.

**Contenido del `[]byte` devuelto:**

```text
[115 195 222 65 117 68 153 135 239 96 71 246 224 190 169 28 16 54 168 89 155 67 17 59 63 153 1 4 171 41 74 71]
```

| Dato | Resultado |
|---|---|
| Datos originales | `[72 79 76 65]` |
| Longitud de los datos | 4 bytes |
| Longitud del hash | 32 bytes (256 bits) |
| Tipo de retorno | `[]byte` |

> A diferencia de los bytes generados por el paquete `aleatorio`, este resultado no cambia entre ejecuciones si los datos de entrada son exactamente los mismos.

### 3.2. Ejemplo: verificar el hash de los datos

Para verificar el mensaje `HOLA`, se utiliza el hash obtenido en el ejemplo anterior.

**Operación:** `VerificarHashSHA256([]byte("HOLA"), hashEsperado)`

**Paso 1. Validación.** La función comprueba que `hashEsperado` contenga exactamente 32 bytes mediante `sha256.Size`.

**Paso 2. Cálculo.** Calcula nuevamente el hash de los datos recibidos utilizando `sha256.Sum256(datos)`.

**Paso 3. Conversión.** Convierte el arreglo `[32]byte` calculado a `[]byte` mediante `hashCalculado[:]`.

**Paso 4. Comparación.** Utiliza `subtle.ConstantTimeCompare(hashCalculadoBytes, hashEsperado)` para comparar los dos hashes. Esta función devuelve `1` cuando son iguales y `0` cuando son diferentes.

**Paso 5. Retorno.** La función convierte el resultado de la comparación a un valor booleano mediante `resultadoComparacion == 1`.

| Dato | Resultado |
|---|---|
| Datos recibidos | `[72 79 76 65]` |
| Longitud del hash esperado | 32 bytes |
| Comparación | Los hashes coinciden |
| Valor devuelto | `true` |

Si se proporcionan los datos `HOLA!` con el mismo hash esperado, la función devuelve `false` porque los hashes no coinciden.

## 4. Otros ejemplos de resultado

| Operación | Longitud de entrada | Longitud del hash |
|---|---:|---:|
| `CalcularHashSHA256([]byte(""))` | 0 bytes | 32 bytes |
| `CalcularHashSHA256([]byte("HO"))` | 2 bytes | 32 bytes |
| `CalcularHashSHA256([]byte("HOLA"))` | 4 bytes | 32 bytes |
| `CalcularHashSHA256([]byte("Hola mundo"))` | 10 bytes | 32 bytes |

**Ejemplo de resultado para `Hola mundo`:**

```text
[202 143 96 178 204 127 5 131 125 152 178 8 181 127 182 72 21 83 252 95 18 25 213 150 24 253 2 80 2 166 111 92]
```

**Representación hexadecimal del mismo resultado:**

```text
CA8F60B2CC7F05837D98B208B57FB6481553FC5F1219D59618FD025002A66F5C
```

La función devuelve los 32 bytes del hash, no una cadena hexadecimal. La representación hexadecimal contiene 64 caracteres porque cada byte se representa mediante dos caracteres.

**Ejemplos de verificación**

Si `hashEsperado` contiene el hash de `Hola mundo`:

| Operación | Resultado |
|---|---|
| `VerificarHashSHA256([]byte("Hola mundo"), hashEsperado)` | `true` |
| `VerificarHashSHA256([]byte("Hola Mundo"), hashEsperado)` | `false` |
| `VerificarHashSHA256([]byte(""), hashEsperado)` | `false` |

## 5. Validaciones y manejo de errores

### 5.1. Función `CalcularHashSHA256`

| Situación | Entrada | Resultado |
|---|---|---|
| Datos con contenido | `[]byte("Hola mundo")` | Hash de 32 bytes. |
| Datos vacíos | `[]byte{}` | Hash de 32 bytes correspondiente a la secuencia vacía. |
| Datos nulos | `nil` | El mismo hash de una secuencia vacía. |

### 5.2. Función `VerificarHashSHA256`

| Situación | Resultado |
|---|---|
| Hash esperado de 32 bytes y coincidente | `true` |
| Hash esperado de 32 bytes y diferente | `false` |
| Hash esperado vacío o `nil` | `false` |
| Hash esperado de 31 bytes | `false` |
| Hash esperado de 33 bytes | `false` |

Ninguna de las dos funciones devuelve un valor de tipo `error`. La función de verificación utiliza `false` tanto para indicar una longitud inválida como una comparación no coincidente.

## 6. Seguridad y consideraciones técnicas

- **Longitud fija:** SHA-256 siempre produce 32 bytes, independientemente de la longitud de los datos recibidos.
- **Determinismo:** los mismos bytes de entrada producen siempre el mismo hash. No se utilizan claves, nonces ni valores aleatorios.
- **Resistencia a preimagen y colisiones:** no se conoce un método práctico para recuperar una preimagen arbitraria de un hash SHA-256 o encontrar dos entradas distintas con el mismo hash. Las colisiones son matemáticamente posibles.
- **Comparación:** la verificación utiliza `subtle.ConstantTimeCompare`, que compara hashes de igual longitud en un tiempo independiente de su contenido. Los hashes con longitud incorrecta se rechazan previamente.
- **Integridad:** la comparación permite detectar cambios respecto a un hash esperado confiable. Si alguien puede modificar tanto los datos como el hash esperado, puede recalcularlo; SHA-256 sin clave no autentica al remitente.
- **Protección de contraseñas:** SHA-256 por sí solo no es apropiado para almacenar contraseñas. El paquete únicamente calcula y verifica hashes; no implementa una función de derivación de contraseñas.

## 7. Dependencias

El paquete utiliza únicamente componentes de la biblioteca estándar de Go; no requiere dependencias externas.

| Biblioteca | Uso |
|---|---|
| `crypto/sha256` | Cálculo del hash mediante `Sum256` y validación de su tamaño mediante `Size`. |
| `crypto/subtle` | Comparación de los hashes mediante `ConstantTimeCompare`. |

## 8. Pruebas unitarias y comandos de ejecución

Las pruebas del paquete están definidas en `sha2/sha256_test.go` y utilizan `testing` y `bytes`, de la biblioteca estándar de Go.

| Prueba | Propósito |
|---|---|
| `TestCalcularHashSHA256` | Comprueba que se devuelvan 32 bytes y que los mismos datos produzcan el mismo resultado. |
| `TestVerificarHashSHA256` | Comprueba la aceptación de los datos originales y el rechazo de los datos modificados. |
| `TestHashInvalido` | Comprueba que se rechacen hashes de 0, 31 y 33 bytes. |

**Ejecuta los siguientes comandos desde la raíz del repositorio.**

### 8.1. Ejecutar todas las pruebas de `sha2`

```bash
go test ./sha2 -v
```

### 8.2. Ejecutar únicamente `TestCalcularHashSHA256`

```bash
go test ./sha2 -run '^TestCalcularHashSHA256$' -v
```

### 8.3. Repetir la prueba sin utilizar resultados en caché

```bash
go test ./sha2 -run '^TestCalcularHashSHA256$' -v -count=1
```

### 8.4. Consultar la cobertura de pruebas del paquete

```bash
go test ./sha2 -cover
```

### 8.5. Ejecutar todas las pruebas del módulo

```bash
go test ./... -v
```

**Significado de las opciones:** `-v` muestra información detallada, `-run` selecciona una prueba por su nombre, `-count=1` evita reutilizar resultados de pruebas almacenados en caché y `-cover` informa de la cobertura de sentencias.

---

**Proyecto:** [Encripta-Go](https://github.com/opendesarrollo/encripta-go) · **Paquete:** `sha2`