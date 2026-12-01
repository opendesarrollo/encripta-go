package sha2

import (
	"crypto/sha256"
	"crypto/subtle"
)

// CalcularHashSHA256 recibe cualquier conjunto de bytes
// y calcula su hash utilizando SHA-256.
//
// SHA-256 siempre produce:
//     256 bits
//
// Como:
//
//     256 bits / 8 = 32 bytes
//
// esta función siempre devuelve exactamente 32 bytes.
func CalcularHashSHA256(datos []byte) []byte {

	// Calculamos el hash SHA-256 de los datos.
	//
	// Sum256 devuelve un arreglo:
	//
	//     [32]byte
	//
	hashCalculado := sha256.Sum256(datos)

	// Convertimos:
	//
	//     [32]byte
	//
	// a:
	//
	//     []byte
	//
	// para que sea más cómodo utilizarlo fuera
	// de esta función.
	hashBytes := hashCalculado[:]

	return hashBytes
}

// VerificarHashSHA256 comprueba si unos datos corresponden
// a un hash SHA-256 esperado.
//
// La lógica es:
//
//     datos
//       ↓
//     SHA-256
//       ↓
//     hash calculado
//
// después:
//
//     hash calculado
//          ==
//     hash esperado
//
// Si son iguales:
//     return true
//
// Si son diferentes:
//     return false
func VerificarHashSHA256(datos []byte, hashEsperado []byte) bool {

	// ============================================================
	// 1. VALIDAR EL TAMAÑO DEL HASH ESPERADO
	// ============================================================

	// Un hash SHA-256 siempre debe medir exactamente 32 bytes.
	//
	// sha256.Size vale:
	//
	//     32
	//
	if len(hashEsperado) != sha256.Size {
		return false
	}

	// ============================================================
	// 2. CALCULAR EL HASH DE LOS DATOS RECIBIDOS
	// ============================================================

	// Volvemos a calcular SHA-256 sobre los datos.
	//
	// Esto produce el hash que deberían tener esos datos.
	hashCalculado := sha256.Sum256(datos)

	// ============================================================
	// 3. CONVERTIR EL HASH CALCULADO A []byte
	// ============================================================

	hashCalculadoBytes := hashCalculado[:]

	// ============================================================
	// 4. COMPARAR LOS DOS HASHES
	// ============================================================

	// Comparamos:
	//
	//     hashCalculadoBytes
	//
	// con:
	//
	//     hashEsperado
	//
	// ConstantTimeCompare devuelve:
	//
	//     1 → son iguales
	//     0 → son diferentes
	resultadoComparacion := subtle.ConstantTimeCompare(
		hashCalculadoBytes,
		hashEsperado,
	)

	// ============================================================
	// 5. DEVOLVER EL RESULTADO
	// ============================================================

	hashEsValido := resultadoComparacion == 1

	return hashEsValido
}