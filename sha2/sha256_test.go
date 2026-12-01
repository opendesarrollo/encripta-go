package sha2

import (
	"bytes"
	"testing"
)

// TestCalcularHashSHA256 comprueba que la función devuelva
// un hash de 32 bytes y el mismo resultado para los mismos datos.
func TestCalcularHashSHA256(t *testing.T) {
	datos := []byte("Hola mundo")

	// 1. CALCULAR EL HASH
	hash := CalcularHashSHA256(datos)

	// 2. CALCULAR NUEVAMENTE EL HASH
	hashCalculado := CalcularHashSHA256(datos)

	// 3. MOSTRAR LOS RESULTADOS
	t.Logf("Datos originales: %s", datos)
	t.Logf("Hash:             %v", hash)
	t.Logf("Hash HEX:         %X", hash)
	t.Logf("Longitud:         %d bytes", len(hash))

	// 4. VALIDAR LOS RESULTADOS
	if len(hash) != 32 {
		t.Fatal("El hash debe contener 32 bytes")
	}

	if !bytes.Equal(hash, hashCalculado) {
		t.Fatal("Los hashes calculados no coinciden")
	}
}

// TestVerificarHashSHA256 comprueba la verificación de los datos
// originales y el rechazo de datos modificados.
func TestVerificarHashSHA256(t *testing.T) {
	datos := []byte("Hola mundo")
	datosModificados := []byte("Hola Mundo")
	hash := CalcularHashSHA256(datos)

	// 1. VERIFICAR LOS DATOS ORIGINALES
	hashEsValido := VerificarHashSHA256(datos, hash)
	if !hashEsValido {
		t.Fatal("El hash de los datos originales debe ser válido")
	}

	// 2. VERIFICAR LOS DATOS MODIFICADOS
	hashModificadoEsValido := VerificarHashSHA256(datosModificados, hash)
	if hashModificadoEsValido {
		t.Fatal("El hash no debe coincidir con los datos modificados")
	}

	// 3. MOSTRAR LOS RESULTADOS
	t.Logf("Datos originales:          %s", datos)
	t.Logf("Datos modificados:         %s", datosModificados)
	t.Logf("Hash esperado HEX:         %X", hash)
	t.Logf("Datos originales válidos:  %t", hashEsValido)
	t.Logf("Datos modificados válidos: %t", hashModificadoEsValido)
}

// TestHashInvalido comprueba que la función rechace hashes
// cuya longitud sea diferente de 32 bytes.
func TestHashInvalido(t *testing.T) {
	datos := []byte("Hola mundo")

	for _, longitud := range []int{0, 31, 33} {
		hashEsperado := make([]byte, longitud)
		hashEsValido := VerificarHashSHA256(datos, hashEsperado)

		t.Logf("Longitud del hash: %d bytes | Válido: %t", longitud, hashEsValido)

		if hashEsValido {
			t.Fatalf("Se esperaba false para un hash de %d bytes", longitud)
		}
	}
}
