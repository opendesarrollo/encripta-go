package argon2

import (
	"errors"
	"golang.org/x/crypto/argon2"
)

// DerivarClaveArgon2id deriva una clave criptográfica de 32 bytes
// (256 bits) a partir de una contraseña y un salt mediante Argon2id.
//
// Argon2id es una función de derivación de claves basada en contraseñas
// que utiliza memoria y recursos computacionales para dificultar
// los ataques de fuerza bruta y de diccionario.
//
// Parámetros:
//
//   - contrasena: secuencia de bytes que contiene la contraseña
//     a partir de la cual se derivará la clave criptográfica.
//     Constituye el secreto de entrada y no puede estar vacía.
//
//   - salt: valor que se utiliza junto con la contraseña durante
//     la derivación de la clave criptográfica.
//     Su propósito es evitar que contraseñas iguales produzcan
//     la misma clave cuando se utilizan salts diferentes, así
//     como dificultar los ataques basados en tablas precalculadas.
//     Debe tener al menos 16 bytes (128 bits).
//     Se recomienda generar un salt aleatorio e independiente
//     para cada nueva derivación.
//     No necesita mantenerse secreto, pero debe conservarse
//     para poder reproducir la misma clave posteriormente.
//
// Parámetros de derivación:
//
//   - iteraciones: número de pasadas de procesamiento que
//     realiza Argon2id sobre la memoria asignada.
//     Se establece en 3.
//
//   - memoria: cantidad de memoria utilizada durante el
//     proceso de derivación. Se establece en 65 536 KiB
//     (64 MiB), aumentando el costo de los ataques masivos.
//
//   - hilos: grado de paralelismo utilizado por Argon2id.
//     Se establece en 4, permitiendo distribuir el trabajo
//     entre varias unidades de procesamiento.
//
//   - longitud: tamaño de la clave criptográfica resultante.
//     Se establece en 32 bytes (256 bits).
//
// Valores de retorno:
//
//   - clave: secuencia de 32 bytes obtenida mediante Argon2id
//     a partir de la contraseña, el salt y los parámetros
//     de derivación establecidos.
//
//   - error: error si la contraseña está vacía o si el salt
//     tiene una longitud inferior a 16 bytes.
//
// Seguridad:
//
// Argon2id es una función determinista: la misma contraseña,
// el mismo salt y los mismos parámetros de derivación producen
// exactamente la misma clave criptográfica.
//
// Utilizar un salt aleatorio diferente para cada nueva derivación
// reduce la posibilidad de obtener claves iguales a partir
// de contraseñas idénticas y dificulta los ataques precalculados.
//
// El salt no es una clave secreta y puede almacenarse junto
// con los datos que se necesiten para recuperar la clave.
//
// La seguridad de la clave derivada depende de la fortaleza
// de la contraseña y de los parámetros configurados.
// Argon2id dificulta los ataques de adivinación, pero no
// convierte una contraseña débil en una contraseña segura.
func DerivarClaveArgon2id(contrasena []byte, salt []byte) ([]byte, error) {

	if len(contrasena) == 0 {
		return nil, errors.New("derivar clave argon2id: contraseña vacía")
	}

	if len(salt) < 16 {
		return nil, errors.New("derivar clave argon2id: salt: longitud inválida (mínima: 16 bytes)")
	}

	const iteraciones uint32 = 3
	const memoria uint32 = 64 * 1024
	const hilos uint8  = 4
	const longitud uint32 = 32

	clave := argon2.IDKey(contrasena, salt, iteraciones, memoria, hilos, longitud)
	
	return clave, nil
}