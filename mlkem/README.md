# Paquete `mlkem`

El paquete `mlkem` forma parte de **Encripta-Go** y permite generar pares de claves, preparar paquetes cifrados y recuperar mensajes mediante **ML-KEM-768** y **ML-KEM-1024**, en combinación con HKDF-SHA256 y AES-256-GCM.

ML-KEM (*Module-Lattice-Based Key-Encapsulation Mechanism*) es un mecanismo de encapsulación de claves poscuántico. Permite obtener un secreto compartido utilizando la clave pública del receptor y recuperar ese mismo secreto utilizando su clave privada.

La implementación utiliza `crypto/mlkem`, de la biblioteca estándar de Go, y los paquetes `hkdf` y `aes` de Encripta-Go.

> **Alcance:** ML-KEM no cifra directamente el mensaje. El secreto compartido se utiliza para derivar una clave AES-256 y el mensaje se cifra mediante AES-256-GCM. El paquete devuelve los datos necesarios para recuperar el mensaje con la clave privada correspondiente.

## 1. Funcionalidades disponibles

| Función | Propósito |
|---|---|
| `GenerarLlavesMLKEM768` | Genera un par de claves ML-KEM-768. |
| `PrepararPaqueteMLKEM768` | Prepara un paquete cifrado utilizando una clave pública ML-KEM-768. |
| `RecuperarPaqueteMLKEM768` | Recupera el mensaje utilizando la clave privada ML-KEM-768 y el paquete cifrado. |
| `GenerarLlavesMLKEM1024` | Genera un par de claves ML-KEM-1024. |
| `PrepararPaqueteMLKEM1024` | Prepara un paquete cifrado utilizando una clave pública ML-KEM-1024. |
| `RecuperarPaqueteMLKEM1024` | Recupera el mensaje utilizando la clave privada ML-KEM-1024 y el paquete cifrado. |

## 2. Referencia técnica

Las dos variantes realizan las mismas operaciones, pero utilizan tipos de claves y paquetes diferentes. Los números 768 y 1024 identifican las variantes de ML-KEM; no representan la longitud del secreto compartido ni la longitud de la clave AES.

### 2.1. `GenerarLlavesMLKEM768` y `GenerarLlavesMLKEM1024`

**Firmas:**

```go
func GenerarLlavesMLKEM768() (*mlkem.DecapsulationKey768, *mlkem.EncapsulationKey768, error)
func GenerarLlavesMLKEM1024() (*mlkem.DecapsulationKey1024, *mlkem.EncapsulationKey1024, error)
```

Generan una clave privada mediante `crypto/mlkem` y obtienen su clave pública correspondiente mediante `EncapsulationKey()`.

**Parámetros**

Estas funciones no reciben parámetros.

**Valores de retorno**

| Retorno | Tipo ML-KEM-768 | Tipo ML-KEM-1024 | Descripción |
|---|---|---|---|
| `llavePrivada` | `*mlkem.DecapsulationKey768` | `*mlkem.DecapsulationKey1024` | Clave privada utilizada para recuperar el secreto compartido. |
| `llavePublica` | `*mlkem.EncapsulationKey768` | `*mlkem.EncapsulationKey1024` | Clave pública utilizada para generar una encapsulación. |
| `error` | `error` | `error` | `nil` si se generan correctamente las claves; un error si falla la operación. |

### 2.2. `PrepararPaqueteMLKEM768` y `PrepararPaqueteMLKEM1024`

**Firmas:**

```go
func PrepararPaqueteMLKEM768(llavePublica *mlkem.EncapsulationKey768, mensaje []byte) (*PaqueteMlkem768, error)
func PrepararPaqueteMLKEM1024(llavePublica *mlkem.EncapsulationKey1024, mensaje []byte) (*PaqueteMlkem1024, error)
```

Reciben la clave pública del receptor y el mensaje que se desea cifrar. Generan una encapsulación y un secreto compartido, derivan una clave AES de 32 bytes y cifran el mensaje utilizando la encapsulación como datos autenticados adicionales (AAD).

**Parámetros**

| Nombre | Tipo | Descripción | Restricción |
|---|---|---|---|
| `llavePublica` | `*mlkem.EncapsulationKey768` o `*mlkem.EncapsulationKey1024` | Clave pública del receptor. | No puede ser `nil`; debe corresponder a la variante utilizada. |
| `mensaje` | `[]byte` | Secuencia de bytes que se desea cifrar. | Puede estar vacía. |

**Valores de retorno**

| Tipo | Resultado |
|---|---|
| `*PaqueteMlkem768` o `*PaqueteMlkem1024` | Paquete que contiene la encapsulación, el nonce y los datos cifrados. |
| `error` | `nil` si se completa correctamente; un error si falla la validación, derivación o cifrado. |

### 2.3. `RecuperarPaqueteMLKEM768` y `RecuperarPaqueteMLKEM1024`

**Firmas:**

```go
func RecuperarPaqueteMLKEM768(llavePrivada *mlkem.DecapsulationKey768, paqueteCifrado *PaqueteMlkem768) ([]byte, error)
func RecuperarPaqueteMLKEM1024(llavePrivada *mlkem.DecapsulationKey1024, paqueteCifrado *PaqueteMlkem1024) ([]byte, error)
```

Reciben la clave privada del receptor y el paquete cifrado. Recuperan el secreto compartido mediante la encapsulación almacenada en el paquete, derivan nuevamente la clave AES y recuperan el mensaje original.

**Parámetros**

| Nombre | Tipo | Descripción | Restricción |
|---|---|---|---|
| `llavePrivada` | `*mlkem.DecapsulationKey768` o `*mlkem.DecapsulationKey1024` | Clave privada del receptor. | No puede ser `nil`; debe corresponder a la variante y a la clave pública utilizadas. |
| `paqueteCifrado` | `*PaqueteMlkem768` o `*PaqueteMlkem1024` | Paquete que contiene los datos necesarios para recuperar el mensaje. | No puede ser `nil`; debe conservar los campos originales. |

**Valores de retorno**

| Tipo | Resultado |
|---|---|
| `[]byte` | Mensaje original recuperado correctamente. |
| `error` | `nil` si se completa correctamente; un error si falla la validación, desencapsulación, derivación o descifrado. |

### 2.4. Estructuras de los paquetes cifrados

```go
type PaqueteMlkem768 struct {
    ValorDatosAutenticados []byte
    ValorNonce             []byte
    ValorDatosCifrados     []byte
}

type PaqueteMlkem1024 struct {
    ValorDatosAutenticados []byte
    ValorNonce             []byte
    ValorDatosCifrados     []byte
}
```

| Campo | Descripción | ML-KEM-768 | ML-KEM-1024 |
|---|---|---|---|
| `ValorDatosAutenticados` | Encapsulación ML-KEM utilizada también como AAD de AES-GCM. | 1088 bytes | 1568 bytes |
| `ValorNonce` | Nonce generado durante el cifrado AES-GCM. | 12 bytes | 12 bytes |
| `ValorDatosCifrados` | Mensaje cifrado mediante AES-GCM, incluida la etiqueta de autenticación. | Longitud del mensaje + 16 bytes | Longitud del mensaje + 16 bytes |

Los paquetes no contienen la clave privada, el secreto compartido ni la clave AES derivada. Cada variante tiene su propio tipo de paquete, aunque los nombres y tipos de sus campos sean iguales.

## 3. Funcionamiento paso a paso

### 3.1. Ejemplo: preparar un paquete cifrado con ML-KEM-768

Supongamos que una aplicación necesita cifrar el mensaje `HOLA`, representado mediante los siguientes 4 bytes:

```text
[72 79 76 65]
```

**Paso 1. Generación de claves.** Se genera el par de claves del receptor mediante `GenerarLlavesMLKEM768()`.

```go
llavePrivada, llavePublica, err := GenerarLlavesMLKEM768()
```

La clave pública se utiliza para preparar paquetes cifrados. La clave privada debe conservarse para recuperarlos.

**Paso 2. Validación de la clave pública.** Se entrega la clave pública y el mensaje a la función de preparación.

```go
paqueteCifrado, err := PrepararPaqueteMLKEM768(llavePublica, []byte("HOLA"))
```

La función verifica que `llavePublica` no sea `nil`.

**Paso 3. Generación de la encapsulación.** La función ejecuta `llavePublica.Encapsulate()` y obtiene dos secuencias de bytes.

| Dato | Longitud |
|---|---|
| Secreto compartido | 32 bytes |
| Encapsulación (`textoCifrado`) | 1088 bytes |

La encapsulación no es el mensaje cifrado: es el dato que permite recuperar el secreto compartido mediante la clave privada.

**Paso 4. Derivación de la clave AES.** Se entrega el secreto compartido al paquete `hkdf`.

```go
claveAES, err := hkdf.DerivarClaveHkdfSha256(secretoCompartido, "", 32)
```

| Parámetro | Valor |
|---|---|
| Secreto compartido | 32 bytes |
| Contexto | `""` |
| Longitud solicitada | 32 bytes (256 bits) |

**Paso 5. Cifrado del mensaje.** Se entrega la clave derivada, el mensaje y la encapsulación al paquete `aes`.

```go
nonce, datosCifrados, err := aes.CifrarAes256gcm(claveAES, mensaje, textoCifrado)
```

AES-256-GCM genera un nonce de 12 bytes y devuelve el mensaje cifrado con una etiqueta de autenticación de 16 bytes. La encapsulación se utiliza como AAD; no se cifra mediante AES.

**Paso 6. Construcción y retorno del paquete.** Los valores obtenidos se incorporan a `PaqueteMlkem768`.

| Dato | Resultado |
|---|---|
| Mensaje original | `[72 79 76 65]` |
| `ValorDatosAutenticados` | 1088 bytes |
| `ValorNonce` | 12 bytes |
| `ValorDatosCifrados` | 20 bytes (4 del mensaje y 16 de la etiqueta) |
| Error | `nil` |

Los campos contienen bytes, no cadenas de texto. Sus valores dependen de las claves, la encapsulación y el nonce generados.

### 3.2. Ejemplo: recuperar el mensaje

**Operación:**

```go
mensajeDescifrado, err := RecuperarPaqueteMLKEM768(llavePrivada, paqueteCifrado)
```

**Paso 1. Validación.** La función comprueba que la clave privada y el paquete no sean `nil`, y que la encapsulación tenga exactamente 1088 bytes.

**Paso 2. Recuperación del secreto compartido.** Se entrega `ValorDatosAutenticados` a `llavePrivada.Decapsulate()` para recuperar el secreto compartido de 32 bytes.

**Paso 3. Derivación de la clave AES.** Se utiliza el mismo método HKDF-SHA256, contexto vacío y longitud de 32 bytes utilizados durante el cifrado.

**Paso 4. Descifrado.** Se entregan la clave AES derivada y los tres campos del paquete a `aes.DescifrarAes256gcm`. La encapsulación se utiliza nuevamente como AAD.

**Paso 5. Retorno.** Si la autenticación y el descifrado se completan correctamente, se recupera el mensaje original:

```text
[72 79 76 65]
```

| Dato | Resultado |
|---|---|
| Mensaje recuperado | `HOLA` |
| Longitud devuelta | 4 bytes |
| Error | `nil` |

### 3.3. Funcionamiento con ML-KEM-1024

La variante ML-KEM-1024 realiza los mismos pasos utilizando sus propias funciones y tipos.

| Operación | ML-KEM-768 | ML-KEM-1024 |
|---|---|---|
| Generar claves | `GenerarLlavesMLKEM768` | `GenerarLlavesMLKEM1024` |
| Preparar paquete | `PrepararPaqueteMLKEM768` | `PrepararPaqueteMLKEM1024` |
| Recuperar paquete | `RecuperarPaqueteMLKEM768` | `RecuperarPaqueteMLKEM1024` |
| Encapsulación | 1088 bytes | 1568 bytes |
| Secreto compartido | 32 bytes | 32 bytes |
| Clave AES derivada | 32 bytes | 32 bytes |

La longitud de la encapsulación cambia según la variante. La derivación HKDF-SHA256 y el cifrado AES-256-GCM mantienen los mismos parámetros.

## 4. Otros ejemplos de resultado

Los siguientes ejemplos muestran las longitudes de los campos devueltos al preparar paquetes con mensajes de diferentes tamaños.

| Variante | Mensaje original | `ValorDatosAutenticados` | `ValorNonce` | `ValorDatosCifrados` |
|---|---:|---:|---:|---:|
| ML-KEM-768 | 2 bytes | 1088 bytes | 12 bytes | 18 bytes |
| ML-KEM-768 | 4 bytes | 1088 bytes | 12 bytes | 20 bytes |
| ML-KEM-768 | 10 bytes | 1088 bytes | 12 bytes | 26 bytes |
| ML-KEM-1024 | 2 bytes | 1568 bytes | 12 bytes | 18 bytes |
| ML-KEM-1024 | 4 bytes | 1568 bytes | 12 bytes | 20 bytes |
| ML-KEM-1024 | 10 bytes | 1568 bytes | 12 bytes | 26 bytes |

El mensaje `Hola mundo`, utilizado en las pruebas, contiene 10 bytes y produce 26 bytes de datos cifrados en ambas variantes.

## 5. Validaciones y manejo de errores

Las funciones de las dos variantes aplican las mismas validaciones, utilizando la longitud de encapsulación correspondiente.

### 5.1. Generación de claves

| Situación | Clave privada | Clave pública | Error |
|---|---|---|---|
| Generación correcta | Clave generada | Clave correspondiente | `nil` |
| Fallo de generación | `nil` | `nil` | Error de generación de claves. |

### 5.2. Preparación del paquete

| Situación | Paquete devuelto | Error |
|---|---|---|
| Clave pública válida y cifrado correcto | Paquete cifrado | `nil` |
| Clave pública nula | `nil` | Error de clave pública nula. |
| Fallo de derivación HKDF | `nil` | Error devuelto por `hkdf`. |
| Fallo de cifrado AES-GCM | `nil` | Error devuelto por `aes`. |

### 5.3. Recuperación del paquete

| Situación | Datos devueltos | Error |
|---|---|---|
| Clave privada y paquete correctos | Mensaje original | `nil` |
| Clave privada nula | `nil` | Error de clave privada nula. |
| Paquete cifrado nulo | `nil` | Error de paquete cifrado nulo. |
| Encapsulación de longitud incorrecta | `nil` | Error de longitud inválida (1088 o 1568 bytes, según la variante). |
| Fallo de desencapsulación o derivación | `nil` | Error correspondiente a la operación. |
| Fallo de autenticación AES-GCM | `nil` | Error devuelto por `aes`. |

Una encapsulación modificada de longitud correcta no necesariamente produce un error en `Decapsulate`: ML-KEM puede obtener un secreto diferente. En ese caso se espera que falle la autenticación AES-GCM y que no se recupere el mensaje.

La aplicación que consuma estas funciones debe comprobar el valor de `error` antes de utilizar los resultados.

## 6. Seguridad y consideraciones técnicas

- **Clave privada:** debe permanecer secreta. La clave pública puede compartirse, pero debe verificarse que corresponda al receptor esperado.
- **Encapsulación:** se genera nuevamente durante cada operación de preparación del paquete. No contiene directamente el mensaje ni debe confundirse con la clave AES.
- **Secreto compartido:** tiene 32 bytes en ambas variantes y se utiliza para derivar la clave AES mediante HKDF-SHA256. No se incluye en el paquete cifrado.
- **Derivación:** utiliza un contexto vacío (`""`) y una longitud de 32 bytes. Deben conservarse los mismos parámetros para recuperar el mensaje.
- **Nonce y autenticación:** el paquete `aes` genera el nonce y autentica la encapsulación como AAD, además del mensaje cifrado. Los tres campos del paquete deben conservarse íntegros.
- **Protección poscuántica:** ML-KEM está diseñado para resistir ataques de computadoras cuánticas. La seguridad del mensaje también depende del cifrado, la derivación y la protección de las claves.
- **Autenticación del remitente:** una clave pública permite preparar paquetes para su receptor, pero por sí sola no acredita la identidad de quien los genera.
- **Responsabilidad del consumidor:** la distribución confiable de claves públicas y la protección de claves privadas corresponden a la aplicación que utiliza el paquete.

## 7. Dependencias

El paquete utiliza componentes de la biblioteca estándar de Go y dos paquetes internos de Encripta-Go.

| Biblioteca | Uso |
|---|---|
| `crypto/mlkem` | Generación de claves, encapsulación y desencapsulación ML-KEM-768 y ML-KEM-1024. |
| `errors` | Creación de errores de validación. |
| `fmt` | Construcción de errores con información de contexto. |
| `github.com/opendesarrollo/encripta-go/hkdf` | Derivación de la clave AES de 32 bytes mediante HKDF-SHA256. |
| `github.com/opendesarrollo/encripta-go/aes` | Cifrado y descifrado autenticado mediante AES-256-GCM. |

## 8. Pruebas unitarias y comandos de ejecución

Las pruebas están definidas en `mlkem/mlkem768_test.go` y `mlkem/mlkem1024_test.go`. Utilizan `testing`, la biblioteca estándar de pruebas de Go, y comprueban las funciones públicas del paquete, sus valores de retorno y sus validaciones.

| Prueba ML-KEM-768 | Prueba ML-KEM-1024 | Propósito |
|---|---|---|
| `TestGenerarLlavesMLKEM768` | `TestGenerarLlavesMLKEM1024` | Comprueba que se devuelva un par de claves correspondiente. |
| `TestPrepararYRecuperarPaqueteMLKEM768` | `TestPrepararYRecuperarPaqueteMLKEM1024` | Comprueba los campos del paquete y que se recupere el mensaje original. |
| `TestEntradasInvalidasMLKEM768` | `TestEntradasInvalidasMLKEM1024` | Comprueba el rechazo de claves nulas, paquete nulo y encapsulación de longitud incorrecta. |
| `TestAutenticacionFallidaMLKEM768` | `TestAutenticacionFallidaMLKEM1024` | Comprueba que la recuperación devuelva un error y ningún mensaje si se modifican los datos cifrados. |

**Ejecuta los siguientes comandos desde la raíz del repositorio.**

### 8.1. Ejecutar todas las pruebas de `mlkem`

```bash
go test ./mlkem -v
```

### 8.2. Ejecutar únicamente las pruebas de una variante

**ML-KEM-768:**

```bash
go test ./mlkem -run 'MLKEM768$' -v
```

**ML-KEM-1024:**

```bash
go test ./mlkem -run 'MLKEM1024$' -v
```

### 8.3. Repetir las pruebas sin utilizar resultados en caché

```bash
go test ./mlkem -v -count=1
```

### 8.4. Consultar la cobertura de pruebas del paquete

```bash
go test ./mlkem -cover
```

### 8.5. Ejecutar todas las pruebas del módulo

```bash
go test ./... -v
```

**Significado de las opciones:** `-v` muestra información detallada, `-run` selecciona pruebas por su nombre, `-count=1` evita reutilizar resultados de pruebas almacenados en caché y `-cover` informa de la cobertura de sentencias.

---

**Proyecto:** [Encripta-Go](https://github.com/opendesarrollo/encripta-go) · **Paquete:** `mlkem`