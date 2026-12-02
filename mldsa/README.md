# Paquete `mldsa`

El paquete `mldsa` forma parte de **Encripta-Go** y permite generar pares de claves, firmar mensajes y verificar firmas digitales mediante **ML-DSA-65** y **ML-DSA-87**.

ML-DSA (*Module-Lattice-Based Digital Signature Algorithm*) es un mecanismo de firma digital poscuántico definido en FIPS 204. Permite generar una firma utilizando la clave privada del firmante y verificarla utilizando su clave pública correspondiente.

La implementación utiliza `crypto/mldsa`, de la biblioteca estándar de Go 1.27.

> **Alcance:** ML-DSA no cifra ni descifra el mensaje. Permite comprobar que los bytes firmados no hayan sido modificados y que la firma corresponda a una clave pública confiable. No requiere ML-KEM, X25519, AES ni un hash SHA-256 calculado previamente.

## 1. Funcionalidades disponibles

| Función | Propósito |
|---|---|
| `GenerarLlavesMLDSA65` | Genera un par de claves ML-DSA-65. |
| `FirmarMLDSA65` | Genera una firma digital utilizando una clave privada ML-DSA-65. |
| `VerificarFirmaMLDSA65` | Verifica una firma digital utilizando una clave pública ML-DSA-65. |
| `GenerarLlavesMLDSA87` | Genera un par de claves ML-DSA-87. |
| `FirmarMLDSA87` | Genera una firma digital utilizando una clave privada ML-DSA-87. |
| `VerificarFirmaMLDSA87` | Verifica una firma digital utilizando una clave pública ML-DSA-87. |

## 2. Referencia técnica

Las dos variantes ofrecen las mismas operaciones. Go representa sus claves mediante los mismos tipos, por lo que las funciones validan que la variante de la clave corresponda a la operación solicitada. Los números 65 y 87 identifican conjuntos de parámetros, no tamaños de claves expresados en bits.

### 2.1. `GenerarLlavesMLDSA65` y `GenerarLlavesMLDSA87`

**Firmas:**

```go
func GenerarLlavesMLDSA65() (*mldsa.PrivateKey, *mldsa.PublicKey, error)
func GenerarLlavesMLDSA87() (*mldsa.PrivateKey, *mldsa.PublicKey, error)
```

Generan una clave privada mediante `crypto/mldsa` utilizando los parámetros de la variante solicitada y obtienen su clave pública mediante `PublicKey()`.

**Parámetros**

Estas funciones no reciben parámetros.

**Valores de retorno**

| Retorno | Tipo ML-DSA-65 | Tipo ML-DSA-87 | Descripción |
|---|---|---|---|
| `llavePrivada` | `*mldsa.PrivateKey` | `*mldsa.PrivateKey` | Clave privada utilizada para firmar mensajes. |
| `llavePublica` | `*mldsa.PublicKey` | `*mldsa.PublicKey` | Clave pública correspondiente, utilizada para verificar firmas. |
| `error` | `error` | `error` | `nil` si la generación es correcta; un error si falla. |

### 2.2. `FirmarMLDSA65` y `FirmarMLDSA87`

**Firmas:**

```go
func FirmarMLDSA65(llavePrivada *mldsa.PrivateKey, mensaje []byte) ([]byte, error)
func FirmarMLDSA87(llavePrivada *mldsa.PrivateKey, mensaje []byte) ([]byte, error)
```

Reciben la clave privada del firmante y los bytes que se desea firmar. Utilizan `Sign` de la biblioteca estándar con un contexto vacío y sin calcular previamente SHA-256 sobre el mensaje.

**Parámetros**

| Nombre | Tipo | Descripción | Restricción |
|---|---|---|---|
| `llavePrivada` | `*mldsa.PrivateKey` | Clave privada del firmante. | Debe estar inicializada y pertenecer a la variante utilizada. No puede ser `nil`. |
| `mensaje` | `[]byte` | Secuencia de bytes que se desea firmar. | Puede estar vacía. |

**Valores de retorno**

| Tipo | Resultado |
|---|---|
| `[]byte` | Firma digital de 3309 o 4627 bytes, según la variante. |
| `error` | `nil` si la firma se genera correctamente; un error si falla la validación o la operación de firma. |

### 2.3. `VerificarFirmaMLDSA65` y `VerificarFirmaMLDSA87`

**Firmas:**

```go
func VerificarFirmaMLDSA65(llavePublica *mldsa.PublicKey, mensaje []byte, firma []byte) error
func VerificarFirmaMLDSA87(llavePublica *mldsa.PublicKey, mensaje []byte, firma []byte) error
```

Reciben la clave pública del firmante, el mensaje recibido y la firma digital. Validan la clave y la longitud de la firma antes de ejecutar la verificación mediante `mldsa.Verify`.

**Parámetros**

| Nombre | Tipo | Descripción | Restricción |
|---|---|---|---|
| `llavePublica` | `*mldsa.PublicKey` | Clave pública del firmante esperado. | No puede ser `nil` ni estar sin inicializar; debe corresponder a la variante. |
| `mensaje` | `[]byte` | Bytes del mensaje recibido. | Deben coincidir con los bytes originales para que la firma sea válida. |
| `firma` | `[]byte` | Firma digital recibida. | 3309 bytes para ML-DSA-65 o 4627 bytes para ML-DSA-87. |

**Valores de retorno**

| Tipo | Resultado |
|---|---|
| `error` | `nil` si la firma es válida; un error si alguna entrada es incorrecta o la firma no supera la verificación. |

### 2.4. Representación de las claves y firmas

| Dato | Descripción | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|
| `llavePrivada.Bytes()` | Semilla privada exportada por Go. | 32 bytes | 32 bytes |
| `llavePublica.Bytes()` | Representación binaria de la clave pública. | 1952 bytes | 2592 bytes |
| `firma` | Representación binaria de la firma. | 3309 bytes | 4627 bytes |
| Categoría de seguridad NIST | Categoría del conjunto de parámetros. | 3 | 5 |

La semilla privada de 32 bytes no es la clave privada expandida de FIPS 204. Go reconstruye la clave privada a partir de esa semilla y de la variante correspondiente. La firma se devuelve como bytes independientes del mensaje y no contiene la clave privada.

Para transportar una firma es necesario conservar el mensaje original y la firma. La clave pública debe obtenerse por un mecanismo que permita confirmar la identidad del firmante.

## 3. Funcionamiento paso a paso

### 3.1. Ejemplo: firmar un mensaje con ML-DSA-65

Supongamos que una aplicación necesita firmar el mensaje `HOLA`, representado mediante los siguientes 4 bytes:

```text
[72 79 76 65]
```

**Paso 1. Generación de claves.** Se obtiene el par de claves del firmante.

```go
llavePrivada, llavePublica, err := GenerarLlavesMLDSA65()
```

| Dato | Longitud de su representación |
|---|---|
| Semilla privada | 32 bytes |
| Clave pública | 1952 bytes |

**Paso 2. Validación de la clave privada.** Se entrega la clave privada junto con los bytes originales del mensaje.

```go
firma, err := FirmarMLDSA65(llavePrivada, []byte("HOLA"))
```

Se comprueba que la clave privada no sea `nil`, esté inicializada y corresponda a ML-DSA-65.

**Paso 3. Generación de la firma.** La función utiliza la operación de firma de Go.

```go
firma, err := llavePrivada.Sign(nil, mensaje, nil)
```

| Parámetro | Valor |
|---|---|
| Mensaje | `[72 79 76 65]` |
| Contexto | Vacío (`nil` en las opciones) |
| Aleatoriedad | Administrada por la biblioteca estándar. |

Se firma el mensaje directamente (Pure ML-DSA). Las funciones hash que requiere el mecanismo son administradas por la implementación criptográfica.

**Paso 4. Retorno de la firma.** Si la operación se completa correctamente, se obtiene el siguiente resultado:

| Dato | Resultado |
|---|---|
| Mensaje original | `[72 79 76 65]` |
| Longitud del mensaje | 4 bytes |
| Longitud de la firma | 3309 bytes |
| Error | `nil` |

Los bytes de la firma dependen de la clave, el mensaje y la aleatoriedad. No se muestra una secuencia de firma fija porque la operación de firma utilizada no es determinista.

### 3.2. Ejemplo: verificar la firma

**Operación:**

```go
err := VerificarFirmaMLDSA65(llavePublica, []byte("HOLA"), firma)
```

**Paso 1. Validación.** Se verifica que la clave pública esté inicializada, pertenezca a ML-DSA-65 y que la firma tenga 3309 bytes.

**Paso 2. Verificación criptográfica.** Se entrega la clave pública, el mensaje y la firma a la función de Go.

```go
err := mldsa.Verify(llavePublica, mensaje, firma, nil)
```

**Paso 3. Retorno.** Una verificación correcta devuelve `nil`. No recupera ni descifra información.

| Dato | Resultado |
|---|---|
| Mensaje verificado | `HOLA` |
| Longitud del mensaje | 4 bytes |
| Firma válida | Sí, si coincide con el mensaje y la clave pública. |
| Error | `nil` |

Si se modifica `HOLA` por `HOLO`, conservando la misma firma, la verificación devuelve un error aunque el tamaño del mensaje no cambie.

### 3.3. Funcionamiento con ML-DSA-87

La variante ML-DSA-87 realiza las mismas operaciones con su propio conjunto de parámetros.

| Operación | ML-DSA-65 | ML-DSA-87 |
|---|---|---|
| Generar claves | `GenerarLlavesMLDSA65` | `GenerarLlavesMLDSA87` |
| Firmar | `FirmarMLDSA65` | `FirmarMLDSA87` |
| Verificar firma | `VerificarFirmaMLDSA65` | `VerificarFirmaMLDSA87` |
| Semilla privada | 32 bytes | 32 bytes |
| Clave pública | 1952 bytes | 2592 bytes |
| Firma | 3309 bytes | 4627 bytes |

La longitud de la firma es fija para cada variante y no depende de la longitud del mensaje. Las claves y firmas de variantes diferentes no son intercambiables.

## 4. Otros ejemplos de resultado

Las siguientes longitudes son las definidas para cada variante; no representan resultados de una ejecución específica.

| Variante | Mensaje original | Longitud del mensaje | Longitud de la firma | Clave pública |
|---|---|---:|---:|---:|
| ML-DSA-65 | Mensaje vacío | 0 bytes | 3309 bytes | 1952 bytes |
| ML-DSA-65 | `HI` | 2 bytes | 3309 bytes | 1952 bytes |
| ML-DSA-65 | `HOLA` | 4 bytes | 3309 bytes | 1952 bytes |
| ML-DSA-65 | `Hola mundo` | 10 bytes | 3309 bytes | 1952 bytes |
| ML-DSA-87 | Mensaje vacío | 0 bytes | 4627 bytes | 2592 bytes |
| ML-DSA-87 | `HI` | 2 bytes | 4627 bytes | 2592 bytes |
| ML-DSA-87 | `HOLA` | 4 bytes | 4627 bytes | 2592 bytes |
| ML-DSA-87 | `Hola mundo` | 10 bytes | 4627 bytes | 2592 bytes |

El mensaje `Hola mundo`, utilizado en las pruebas, contiene 10 bytes. La firma no sustituye al mensaje original y debe conservarse por separado.

## 5. Validaciones y manejo de errores

Las dos variantes realizan las mismas validaciones, utilizando sus correspondientes parámetros y tamaños de firma.

### 5.1. Generación de claves

| Situación | Clave privada | Clave pública | Error |
|---|---|---|---|
| Generación correcta | Clave generada | Clave correspondiente | `nil` |
| Fallo de generación | `nil` | `nil` | Error de generación de claves. |

### 5.2. Generación de firma

| Situación | Firma devuelta | Error |
|---|---|---|
| Clave válida y firma correcta | Firma digital | `nil` |
| Clave privada nula | `nil` | Error de clave privada nula. |
| Clave privada sin inicializar | `nil` | Error de clave privada no inicializada. |
| Clave privada de otra variante | `nil` | Error de variante incorrecta. |
| Fallo de firma | `nil` | Error correspondiente a la operación. |

### 5.3. Verificación de firma

| Situación | Error |
|---|---|
| Clave pública, mensaje y firma correctos | `nil` |
| Clave pública nula | Error de clave pública nula. |
| Clave pública sin inicializar | Error de clave pública no inicializada. |
| Clave pública de otra variante | Error de variante incorrecta. |
| Firma de longitud incorrecta o nula | Error de longitud inválida. |
| Mensaje modificado | Error de firma inválida. |
| Firma modificada | Error de firma inválida. |
| Clave pública de otro firmante | Error de firma inválida. |

Una firma de longitud correcta no es necesariamente válida. El resultado de `mldsa.Verify` es el que determina si corresponde a los datos y a la clave pública.

La aplicación que utiliza el paquete debe comprobar siempre el valor de `error` antes de aceptar un mensaje como auténtico.

## 6. Seguridad y consideraciones técnicas

- **Clave privada:** debe permanecer protegida; su semilla permite reconstruirla y debe tratarse con el mismo nivel de confidencialidad.
- **Clave pública:** puede compartirse, pero debe asociarse de forma confiable con el firmante esperado.
- **Firma:** permite verificar los bytes exactos entregados a la operación. No protege datos que no se incluyeron en el mensaje firmado.
- **Mensaje:** no se cifra. Para proteger su confidencialidad se requiere un mecanismo de cifrado independiente.
- **Contexto:** se utiliza un contexto vacío en la firma y en la verificación. La aplicación debe definir una separación inequívoca de propósitos cuando una clave se use para operaciones diferentes.
- **Aleatoriedad:** la biblioteca estándar administra la aleatoriedad de la firma; dos firmas del mismo mensaje pueden ser diferentes y válidas.
- **Protección poscuántica:** ML-DSA está diseñado para resistir ataques cuánticos conocidos. La seguridad también depende de la custodia de claves y la integración en la aplicación.
- **Repetición:** una firma válida puede presentarse nuevamente. Para detectar repeticiones se requieren controles adicionales y metadatos autenticados.
- **Interoperabilidad:** deben coincidir la variante, la representación de la clave pública, el mensaje exacto y el contexto. Base64 puede utilizarse para transportar bytes mediante JSON. La semilla privada exportada por Go no es equivalente a una clave privada expandida.
- **Recuperación de claves:** la biblioteca estándar proporciona `NewPrivateKey` y `NewPublicKey`. Se debe especificar la variante original y comprobar los errores de reconstrucción.
- **Responsabilidad del consumidor:** la gestión del ciclo de vida de las claves, los certificados y la vinculación de identidades corresponden a la aplicación. Una firma criptográfica no constituye por sí misma una firma electrónica con reconocimiento legal.
- **Auditoría:** el paquete no cuenta con una auditoría de seguridad independiente.

## 7. Dependencias

El paquete utiliza exclusivamente componentes de la biblioteca estándar de Go 1.27.

| Biblioteca | Uso |
|---|---|
| `crypto/mldsa` | Generación de claves, firma y verificación mediante ML-DSA-65 y ML-DSA-87. |
| `errors` | Generación de errores de validación. |
| `fmt` | Errores descriptivos y propagación de errores de la biblioteca estándar. |

No es necesario instalar paquetes externos. Las pruebas utilizan `bytes`, `crypto/mldsa` y `testing`.

**Referencias técnicas:** [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) · [`crypto/mldsa` en Go 1.27](https://pkg.go.dev/crypto/mldsa@go1.27.0).

La documentación de Go indica que `crypto/mldsa` no está disponible al utilizar el módulo criptográfico FIPS 140-3 de Go v1.0.0; se requiere v1.26.0 o posterior si se utiliza un módulo FIPS versionado.

## 8. Pruebas unitarias y comandos de ejecución

Las pruebas se encuentran en `mldsa/mldsa65_test.go` y `mldsa/mldsa87_test.go`. Cada archivo comprueba de manera independiente las operaciones de su variante.

| Prueba ML-DSA-65 | Prueba ML-DSA-87 | Propósito |
|---|---|---|
| `TestGenerarLlavesMLDSA65` | `TestGenerarLlavesMLDSA87` | Comprueba correspondencia, variante y longitudes de las claves. |
| `TestFirmarYVerificarMLDSA65` | `TestFirmarYVerificarMLDSA87` | Comprueba la longitud de la firma y su verificación mediante el paquete y la biblioteca estándar. |
| `TestEntradasInvalidasMLDSA65` | `TestEntradasInvalidasMLDSA87` | Comprueba claves nulas, sin inicializar o de otra variante, y firmas de longitud inválida. |
| `TestAutenticacionFallidaMLDSA65` | `TestAutenticacionFallidaMLDSA87` | Comprueba el rechazo de mensajes y firmas modificados o de claves públicas de otro firmante. |
| `TestImportarYExportarLlavesMLDSA65` | `TestImportarYExportarLlavesMLDSA87` | Comprueba que las claves puedan reconstruirse y utilizarse. |
| `TestMensajeVacioMLDSA65` | `TestMensajeVacioMLDSA87` | Comprueba la firma y verificación de un mensaje de cero bytes. |

**Ejecuta los siguientes comandos desde la raíz del repositorio.**

### 8.1. Ejecutar todas las pruebas de `mldsa`

```bash
go test ./mldsa -v
```

### 8.2. Ejecutar únicamente las pruebas de una variante

**ML-DSA-65:**

```bash
go test ./mldsa -run 'MLDSA65$' -v
```

**ML-DSA-87:**

```bash
go test ./mldsa -run 'MLDSA87$' -v
```

### 8.3. Repetir las pruebas sin utilizar resultados en caché

```bash
go test ./mldsa -v -count=1
```

### 8.4. Consultar la cobertura de pruebas del paquete

```bash
go test ./mldsa -cover
```

### 8.5. Ejecutar todas las pruebas del módulo

```bash
go test ./... -v
```

**Significado de las opciones:** `-v` activa la salida detallada, `-run` filtra las pruebas por nombre, `-count=1` fuerza una ejecución sin caché y `-cover` muestra la cobertura de las sentencias.

---

**Proyecto:** [Encripta-Go](https://github.com/opendesarrollo/encripta-go) · **Paquete:** `mldsa`