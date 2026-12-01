# Paquete `x25519`

El paquete `x25519` forma parte de **Encripta-Go** y permite generar pares de claves X25519, preparar paquetes cifrados y recuperar los mensajes originales mediante **X25519, HKDF-SHA256 y AES-256-GCM**.

X25519 es un mecanismo de acuerdo de claves que permite obtener un secreto compartido a partir de una clave privada y una clave pública. La implementación utiliza `crypto/ecdh`, de la biblioteca estándar de Go, y los paquetes `aleatorio`, `hkdf` y `aes` de Encripta-Go.

> **Alcance:** X25519 permite obtener el secreto compartido, HKDF-SHA256 deriva la clave simétrica y AES-256-GCM cifra y descifra el mensaje. El paquete no verifica por sí mismo la identidad del remitente ni del receptor.

## 1. Funcionalidades disponibles

| Función | Propósito |
|---|---|
| `GenerarLlavesX25519` | Genera un par de claves X25519: privada y pública. |
| `PrepararPaqueteX25519` | Cifra un mensaje utilizando la clave pública del receptor y devuelve un paquete cifrado. |
| `RecuperarPaqueteX25519` | Recupera el mensaje original utilizando la clave privada del receptor y el paquete cifrado. |

## 2. Referencia técnica

### 2.1. `GenerarLlavesX25519`

**Firma:** `func GenerarLlavesX25519() (*ecdh.PrivateKey, *ecdh.PublicKey, error)`

Genera 32 bytes aleatorios mediante `aleatorio.BytesAleatorios`, crea una clave privada X25519 y obtiene su clave pública correspondiente.

**Parámetros**

La función no recibe parámetros.

**Valores de retorno**

| Retorno | Tipo | Descripción |
|---|---|---|
| `llavePrivada` | `*ecdh.PrivateKey` | Clave privada X25519, cuya representación en bytes ocupa 32 bytes. |
| `llavePublica` | `*ecdh.PublicKey` | Clave pública correspondiente, cuya representación en bytes ocupa 32 bytes. |
| `error` | `error` | `nil` si la operación finaliza correctamente; un error si falla la generación de bytes o la creación de la clave privada. |

### 2.2. `PrepararPaqueteX25519`

**Firma:** `func PrepararPaqueteX25519(llavePublica *ecdh.PublicKey, mensaje []byte) (*PaqueteX25519, error)`

Genera un nuevo par de claves efímeras, obtiene un secreto compartido mediante X25519, deriva una clave AES de 32 bytes con HKDF-SHA256 y cifra el mensaje con AES-256-GCM.

**Parámetros**

| Nombre | Tipo | Descripción | Restricción |
|---|---|---|---|
| `llavePublica` | `*ecdh.PublicKey` | Clave pública del receptor. | No puede ser `nil` y debe corresponder a X25519. |
| `mensaje` | `[]byte` | Secuencia de bytes que se desea cifrar. | Puede estar vacía. |

**Valores de retorno**

| Tipo | Resultado |
|---|---|
| `*PaqueteX25519` | Paquete con la clave pública efímera, el nonce y los datos cifrados. |
| `error` | `nil` si se completa correctamente; un error si falla alguna validación u operación. |

**Estructura del paquete devuelto**

```go
type PaqueteX25519 struct {
    ValorDatosAutenticados []byte
    ValorNonce             []byte
    ValorDatosCifrados     []byte
}
```

| Campo | Contenido | Longitud |
|---|---|---|
| `ValorDatosAutenticados` | Clave pública efímera X25519 utilizada como AAD (datos autenticados adicionales). | 32 bytes. |
| `ValorNonce` | Nonce generado por AES-256-GCM. | 12 bytes. |
| `ValorDatosCifrados` | Mensaje cifrado con su etiqueta de autenticación. | Longitud del mensaje + 16 bytes. |

### 2.3. `RecuperarPaqueteX25519`

**Firma:** `func RecuperarPaqueteX25519(llavePrivada *ecdh.PrivateKey, paqueteCifrado *PaqueteX25519) ([]byte, error)`

Reconstruye la clave pública efímera almacenada en el paquete, obtiene el secreto compartido utilizando la clave privada del receptor, deriva nuevamente la clave AES y recupera el mensaje original.

**Parámetros**

| Nombre | Tipo | Descripción | Restricción |
|---|---|---|---|
| `llavePrivada` | `*ecdh.PrivateKey` | Clave privada del receptor. | No puede ser `nil` y debe corresponder a X25519. |
| `paqueteCifrado` | `*PaqueteX25519` | Paquete generado durante el cifrado. | No puede ser `nil`; sus campos deben corresponder a la operación original. |

**Valores de retorno**

| Tipo | Resultado |
|---|---|
| `[]byte` | Mensaje original recuperado correctamente. |
| `error` | `nil` si se completa correctamente; un error si falla alguna validación, el acuerdo de claves, la derivación o el descifrado. |

## 3. Funcionamiento paso a paso

### 3.1. Ejemplo: generar las claves del receptor

**Operación:** `GenerarLlavesX25519()`

**Paso 1. Selección de X25519.** La función selecciona la curva mediante `ecdh.X25519()`.

**Paso 2. Generación de bytes aleatorios.** Solicita 32 bytes al paquete `aleatorio` mediante `aleatorio.BytesAleatorios(32)`.

**Paso 3. Creación de la clave privada.** Utiliza `curve.NewPrivateKey(datosAleatorios)` para crear la clave privada X25519.

**Paso 4. Obtención de la clave pública.** Calcula la clave pública correspondiente mediante `llavePrivada.PublicKey()`.

**Paso 5. Retorno.** Devuelve ambas claves y `nil` como error si la operación finaliza correctamente.

| Dato | Resultado |
|---|---|
| Clave privada | 32 bytes (256 bits). |
| Clave pública | 32 bytes (256 bits). |
| Error | `nil` |

La clave pública puede compartirse con quien necesite cifrar un mensaje para el receptor. La clave privada debe mantenerse secreta.

### 3.2. Ejemplo: preparar un paquete cifrado

Supongamos que se desea cifrar el mensaje `HOLA`, compuesto por 4 bytes.

**Mensaje original:**

```text
[72 79 76 65]
```

**Operación:** `PrepararPaqueteX25519(llavePublica, []byte("HOLA"))`

**Paso 1. Validación.** La función comprueba que la clave pública del receptor no sea `nil` y que pertenezca a X25519.

**Paso 2. Generación de claves efímeras.** Llama a `GenerarLlavesX25519()` para generar un nuevo par de claves utilizado durante esta operación de cifrado.

**Paso 3. Obtención del secreto compartido.** Utiliza la clave privada efímera y la clave pública del receptor.

```go
secretoCompartido, err := llavePrivadaEfimera.ECDH(llavePublica)
```

El resultado es un secreto compartido de 32 bytes. No se incorpora al paquete cifrado.

**Paso 4. Derivación de la clave AES.** Utiliza el paquete `hkdf` para derivar una clave de 32 bytes, con contexto vacío, tal como está definido en la implementación.

```go
claveAES, err := hkdf.DerivarClaveHkdfSha256(secretoCompartido, "", 32)
```

**Paso 5. Cifrado del mensaje.** Utiliza AES-256-GCM y entrega los bytes de la clave pública efímera como datos autenticados adicionales (AAD).

```go
nonce, datosCifrados, err := aes.CifrarAes256gcm(claveAES, mensaje, llavePublicaEfimera.Bytes())
```

El paquete `aes` genera el nonce y devuelve los datos cifrados con su etiqueta de autenticación.

**Paso 6. Construcción del paquete.** La función almacena los tres valores necesarios para recuperar el mensaje.

```go
resultado := &PaqueteX25519{
    ValorDatosAutenticados: llavePublicaEfimera.Bytes(),
    ValorNonce:             nonce,
    ValorDatosCifrados:     datosCifrados,
}
```

**Resumen del resultado**

| Elemento | Resultado |
|---|---|
| Mensaje original | `[72 79 76 65]` |
| Longitud del mensaje | 4 bytes |
| `ValorDatosAutenticados` | 32 bytes |
| `ValorNonce` | 12 bytes |
| `ValorDatosCifrados` | 20 bytes (4 bytes cifrados + 16 bytes de etiqueta) |
| Error | `nil` |

> Los contenidos del paquete pueden cambiar entre ejecuciones porque se generan nuevas claves efímeras y un nonce aleatorio. La clave privada efímera, el secreto compartido y la clave AES no forman parte del paquete.

### 3.3. Ejemplo: recuperar el mensaje original

**Operación:** `RecuperarPaqueteX25519(llavePrivada, paqueteCifrado)`

**Paso 1. Validación.** Comprueba que la clave privada del receptor no sea `nil`, que corresponda a X25519 y que el paquete no sea `nil`.

**Paso 2. Reconstrucción de la clave pública efímera.** Utiliza los bytes almacenados en `ValorDatosAutenticados`.

```go
llavePublicaEfimera, err := curve.NewPublicKey(paqueteCifrado.ValorDatosAutenticados)
```

**Paso 3. Obtención del secreto compartido.** Utiliza la clave privada del receptor y la clave pública efímera reconstruida.

```go
secretoCompartido, err := llavePrivada.ECDH(llavePublicaEfimera)
```

Si las claves corresponden a la operación original, se obtiene el mismo secreto compartido que durante el cifrado.

**Paso 4. Derivación de la clave AES.** Utiliza nuevamente `hkdf.DerivarClaveHkdfSha256(secretoCompartido, "", 32)` para obtener la misma clave AES.

**Paso 5. Descifrado.** Entrega al paquete `aes` la clave derivada, el nonce, los datos cifrados y los datos autenticados originales.

```go
mensajeDescifrado, err := aes.DescifrarAes256gcm(claveAES, paqueteCifrado.ValorNonce, paqueteCifrado.ValorDatosCifrados, paqueteCifrado.ValorDatosAutenticados)
```

**Paso 6. Retorno.** Si la autenticación es correcta, devuelve el mensaje original.

```text
[72 79 76 65]
```

| Dato | Resultado |
|---|---|
| Mensaje recuperado | `[72 79 76 65]` (`HOLA`) |
| Longitud | 4 bytes |
| Error | `nil` |

## 4. Otros ejemplos de resultado

| Mensaje original | Longitud del mensaje | `ValorDatosAutenticados` | `ValorNonce` | `ValorDatosCifrados` |
|---|---:|---:|---:|---:|
| `[]byte{10, 20}` | 2 bytes | 32 bytes | 12 bytes | 18 bytes |
| `[]byte("HOLA")` | 4 bytes | 32 bytes | 12 bytes | 20 bytes |
| `[]byte("Hola mundo")` | 10 bytes | 32 bytes | 12 bytes | 26 bytes |
| `[]byte{}` | 0 bytes | 32 bytes | 12 bytes | 16 bytes |

La clave pública efímera y el nonce mantienen su longitud. Los datos cifrados ocupan 16 bytes adicionales respecto al mensaje original debido a la etiqueta de autenticación de AES-GCM.

## 5. Validaciones y manejo de errores

### 5.1. `GenerarLlavesX25519`

| Situación | Resultado |
|---|---|
| Generación correcta | Clave privada, clave pública y `nil`. |
| Fallo al generar los bytes aleatorios | Ambas claves `nil` y el error devuelto por `aleatorio.BytesAleatorios`. |
| Fallo al crear la clave privada | Ambas claves `nil` y un error de creación de la clave privada. |

### 5.2. `PrepararPaqueteX25519`

| Situación | Paquete devuelto | Error |
|---|---|---|
| Clave pública válida y cifrado correcto | `*PaqueteX25519` | `nil` |
| Clave pública nula | `nil` | `preparar paquete x25519: clave pública del receptor nula` |
| Clave pública de otra curva | `nil` | `preparar paquete x25519: clave pública no corresponde a X25519` |
| Fallo al generar claves efímeras | `nil` | Error devuelto por `GenerarLlavesX25519`. |
| Fallo al obtener el secreto compartido | `nil` | Error del acuerdo X25519 con contexto. |
| Fallo en HKDF o AES-GCM | `nil` | Error devuelto por el método correspondiente. |

### 5.3. `RecuperarPaqueteX25519`

| Situación | Datos devueltos | Error |
|---|---|---|
| Clave y paquete correctos | Mensaje original | `nil` |
| Clave privada nula | `nil` | `recuperar paquete x25519: clave privada del receptor nula` |
| Clave privada de otra curva | `nil` | `recuperar paquete x25519: clave privada no corresponde a X25519` |
| Paquete nulo | `nil` | `recuperar paquete x25519: paquete cifrado nulo` |
| Clave pública efímera de longitud incorrecta | `nil` | Error al reconstruir la clave pública efímera. |
| Fallo al obtener el secreto compartido | `nil` | Error del acuerdo X25519 con contexto. |
| Fallo en HKDF | `nil` | Error devuelto por `hkdf`. |
| Nonce inválido, clave incorrecta o paquete alterado que no supera la autenticación | `nil` | Error devuelto por `aes.DescifrarAes256gcm`. |

La aplicación que consuma estas funciones debe comprobar el valor de `error` antes de utilizar los resultados obtenidos.

## 6. Seguridad y consideraciones técnicas

- **Protección de la clave privada:** la clave privada del receptor debe mantenerse secreta. La clave pública puede compartirse, pero debe obtenerse de una fuente confiable para evitar su sustitución.
- **Claves efímeras:** se genera un nuevo par de claves X25519 para cada operación de cifrado. La clave privada efímera no se incluye en el paquete.
- **Secreto compartido:** se obtiene mediante X25519 y se utiliza como entrada de HKDF-SHA256. No se utiliza directamente como clave AES ni se incluye en el paquete.
- **Derivación de claves:** HKDF-SHA256 genera una clave AES de 32 bytes. Para recuperar el mensaje se deben utilizar los mismos parámetros de derivación.
- **Cifrado autenticado:** AES-256-GCM protege la confidencialidad del mensaje y permite detectar alteraciones en los datos cifrados y en el AAD. La clave pública efímera se autentica como AAD, pero no se cifra.
- **Nonce y etiqueta:** el nonce se devuelve por separado y la etiqueta de autenticación forma parte de `ValorDatosCifrados`. Ambos deben conservarse para recuperar el mensaje.
- **Identidad del remitente:** cualquier persona que disponga de la clave pública del receptor puede generar un paquete cifrado válido. El paquete no implementa firmas digitales ni autenticación de identidad.
- **Responsabilidad del consumidor:** la aplicación es responsable de proteger las claves privadas y verificar las claves públicas. Si se compromete la clave privada del receptor, los paquetes anteriores cifrados para esa clave pueden quedar expuestos.

## 7. Dependencias

El paquete utiliza componentes de la biblioteca estándar de Go y tres paquetes internos de Encripta-Go.

| Biblioteca | Uso |
|---|---|
| `crypto/ecdh` | Creación de claves X25519 y obtención del secreto compartido mediante ECDH. |
| `errors` | Creación de errores de validación. |
| `fmt` | Construcción de errores con información adicional. |
| [`aleatorio`](../aleatorio) | Generación de los 32 bytes utilizados para crear una clave privada. |
| [`hkdf`](../hkdf) | Derivación de la clave AES de 32 bytes mediante HKDF-SHA256. |
| [`aes`](../aes) | Cifrado y descifrado autenticado mediante AES-256-GCM. |

## 8. Pruebas unitarias y comandos de ejecución

Las pruebas del paquete están definidas en `x25519/x25519_test.go` y utilizan `testing`, la biblioteca estándar de pruebas de Go.

| Prueba | Propósito |
|---|---|
| `TestGenerarLlavesX25519` | Comprueba que se devuelva un par de claves X25519 correspondiente, de 32 bytes cada una. |
| `TestPrepararYRecuperarPaqueteX25519` | Comprueba los campos del paquete cifrado y la recuperación del mensaje original. |
| `TestEntradasInvalidasX25519` | Comprueba el rechazo de claves nulas, claves de otra curva, paquetes nulos y una clave pública efímera de longitud incorrecta. |
| `TestAutenticacionFallidaX25519` | Comprueba que la modificación de los datos cifrados produzca un error y no se devuelva el mensaje descifrado. |

**Ejecuta los siguientes comandos desde la raíz del repositorio.**

### 8.1. Ejecutar todas las pruebas de `x25519`

```bash
go test ./x25519 -v
```

### 8.2. Ejecutar únicamente `TestPrepararYRecuperarPaqueteX25519`

```bash
go test ./x25519 -run '^TestPrepararYRecuperarPaqueteX25519$' -v
```

### 8.3. Repetir la prueba sin utilizar resultados en caché

```bash
go test ./x25519 -run '^TestPrepararYRecuperarPaqueteX25519$' -v -count=1
```

### 8.4. Consultar la cobertura de pruebas del paquete

```bash
go test ./x25519 -cover
```

### 8.5. Ejecutar todas las pruebas del módulo

```bash
go test ./... -v
```

**Significado de las opciones:** `-v` muestra información detallada, `-run` selecciona una prueba por su nombre, `-count=1` evita reutilizar resultados de pruebas almacenados en caché y `-cover` informa de la cobertura de sentencias.

---

**Proyecto:** [Encripta-Go](https://github.com/opendesarrollo/encripta-go) · **Paquete:** `x25519`