package hkdf

import (
	"crypto/hkdf"
	"crypto/sha256"
	"fmt"
)

// DerivarClaveHkdfSha256 deriva una clave criptográfica de longitud
// variable utilizando HKDF (HMAC-based Key Derivation Function)
// con SHA-256.
//
// HKDF permite derivar material criptográfico a partir de un secreto
// de entrada, como el secreto compartido generado mediante X25519.
//
// La derivación utiliza HMAC-SHA256 y se realiza en dos etapas:
//
//   - Extract: procesa el secreto de entrada (IKM) junto con
//     un salt mediante HMAC-SHA256 y obtiene una clave
//     pseudaleatoria intermedia (PRK).
//
//   - Expand: utiliza la PRK, el contexto (info) y la longitud
//     solicitada para generar la clave criptográfica derivada.
//
// Parámetros:
//
//   - secretoCompartido: secuencia de bytes que contiene el
//     material secreto de entrada (IKM).
//     En el esquema X25519, corresponde al resultado del
//     acuerdo de claves ECDH.
//     Debe provenir de una fuente criptográficamente segura
//     y mantenerse confidencial.
//
//   - contexto: información adicional (info) utilizada para
//     identificar el propósito criptográfico de la derivación.
//     Permite obtener claves distintas a partir del mismo
//     secreto cuando se utilizan contextos diferentes.
//     Puede ser una cadena vacía ("") cuando no se necesita
//     separación adicional de dominios criptográficos.
//     No necesita mantenerse secreto.
//     Debe ser idéntico para reproducir la misma clave.
//
//   - longitud: cantidad de bytes que tendrá la clave derivada.
//     Para AES-256 se utilizan 32 bytes (256 bits).
//     Con SHA-256, HKDF permite generar como máximo
//     8160 bytes (255 bloques de 32 bytes).
//
// Parámetros de derivación:
//
//   - hash: SHA-256, utilizado internamente por HMAC.
//     Produce una salida de 32 bytes (256 bits).
//
//   - salt: se establece en nil.
//     Durante la etapa Extract, HKDF utiliza un salt
//     equivalente a una secuencia de ceros de longitud
//     igual al tamaño de salida del hash.
//     Para HKDF-SHA256 corresponde a 32 bytes.
//     El salt no necesita mantenerse secreto.
//     La omisión de un salt explícito es válida cuando
//     el protocolo lo permite y el secreto de entrada
//     posee las propiedades criptográficas adecuadas.
//
//   - info: corresponde al parámetro contexto.
//     Permite separar criptográficamente diferentes usos
//     de un mismo material secreto.
//     Si contexto es una cadena vacía (""), no se incorpora
//     información contextual adicional a la derivación.
//
// Valores de retorno:
//
//   - claveDerivada: secuencia de bytes obtenida mediante
//     HKDF-SHA256 con la longitud solicitada.
//
//   - error: error si la longitud solicitada es inválida,
//     supera el límite permitido por HKDF-SHA256 o falla
//     la operación de derivación.
//
// Seguridad:
//
// HKDF es una función determinista: el mismo secreto de entrada,
// salt, contexto y longitud producen exactamente la misma clave.
//
// HKDF no está diseñado para procesar directamente contraseñas
// de baja entropía. Para derivar claves desde contraseñas se
// recomienda utilizar funciones especializadas como Argon2id.
//
// El contexto no agrega entropía ni constituye un secreto.
// Su finalidad es proporcionar separación de dominios
// criptográficos entre diferentes usos del mismo material
// de entrada.
//
// La utilización de contextos diferentes produce claves
// criptográficamente independientes bajo las propiedades
// de seguridad de HKDF, siempre que el secreto de entrada
// posea las características criptográficas requeridas.
//
// La seguridad de la clave derivada depende principalmente
// de la calidad, impredecibilidad y confidencialidad del
// material secreto utilizado como entrada.
//
// En el esquema X25519, se recomienda utilizar claves
// efímeras independientes para cada operación de cifrado
// cuando el diseño del protocolo así lo requiera.
//
// Para reproducir la misma clave durante el descifrado,
// se deben utilizar el mismo secreto compartido,
// contexto y longitud empleados durante el cifrado.
func DerivarClaveHkdfSha256(secretoCompartido []byte, contexto string, longitud int) ([]byte, error) {
	claveDerivada, err := hkdf.Key(sha256.New, secretoCompartido, nil, contexto, longitud)
	if err != nil {
		return nil, fmt.Errorf("derivar clave hkdf sha256: no se pudo derivar la clave criptográfica: %w", err)
	}
	
	return claveDerivada, nil
}