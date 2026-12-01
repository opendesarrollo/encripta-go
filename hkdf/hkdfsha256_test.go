package hkdf

import (
	"bytes"
	"testing"

	"github.com/opendesarrollo/encripta-go/aleatorio"
)

// TestDerivarClaveHkdfSha256 comprueba la derivación y recuperación
// de la misma clave utilizando el mismo secreto, contexto y longitud.
func TestDerivarClaveHkdfSha256(t *testing.T) {
	contexto := "encripta-go"
	longitud := 32

	// 1. GENERAR EL SECRETO COMPARTIDO DE PRUEBA
	secretoCompartido, err := aleatorio.BytesAleatorios(32)
	if err != nil {
		t.Fatal(err)
	}

	// 2. DERIVAR LA CLAVE
	clave, err := DerivarClaveHkdfSha256(secretoCompartido, contexto, longitud)
	if err != nil {
		t.Fatal(err)
	}

	// 3. DERIVAR NUEVAMENTE LA CLAVE
	claveRecuperada, err := DerivarClaveHkdfSha256(secretoCompartido, contexto, longitud)
	if err != nil {
		t.Fatal(err)
	}

	// 4. MOSTRAR LOS RESULTADOS
	t.Logf("Longitud del secreto: %d bytes", len(secretoCompartido))
	t.Logf("Contexto:             %s", contexto)
	t.Logf("Longitud solicitada:  %d bytes", longitud)
	t.Logf("Longitud de clave:    %d bytes", len(clave))
	t.Logf("Claves iguales:       %t", bytes.Equal(clave, claveRecuperada))

	// 5. VALIDAR LOS RESULTADOS
	if len(clave) != longitud || len(claveRecuperada) != longitud {
		t.Fatal("La clave derivada no tiene la longitud solicitada")
	}

	if !bytes.Equal(clave, claveRecuperada) {
		t.Fatal("Las claves derivadas no coinciden")
	}
}

// TestLongitudesValidas comprueba que la función respete la longitud
// solicitada y permita utilizar un contexto vacío.
func TestLongitudesValidas(t *testing.T) {
	secretoCompartido, err := aleatorio.BytesAleatorios(32)
	if err != nil {
		t.Fatal(err)
	}

	for _, longitud := range []int{16, 32, 64} {
		clave, err := DerivarClaveHkdfSha256(secretoCompartido, "", longitud)
		if err != nil {
			t.Fatal(err)
		}

		if len(clave) != longitud {
			t.Fatalf("Longitud esperada: %d bytes, recibida: %d bytes", longitud, len(clave))
		}

		t.Logf("Longitud solicitada: %d bytes | Longitud devuelta: %d bytes", longitud, len(clave))
	}
}

// TestLongitudInvalida comprueba el manejo del error cuando se solicita
// una clave que supera el límite de HKDF-SHA256.
func TestLongitudInvalida(t *testing.T) {
	secretoCompartido, err := aleatorio.BytesAleatorios(32)
	if err != nil {
		t.Fatal(err)
	}

	longitud := 8161

	clave, err := DerivarClaveHkdfSha256(secretoCompartido, "encripta-go", longitud)
	if err == nil {
		t.Fatal("Se esperaba un error por longitud inválida")
	}

	if clave != nil {
		t.Fatal("No se debe devolver una clave")
	}

	t.Logf("Longitud solicitada: %d bytes", longitud)
	t.Logf("Error esperado:      %v", err)
}