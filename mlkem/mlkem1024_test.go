package mlkem

import (
	"bytes"
	"crypto/mlkem"
	"testing"
)

// TestGenerarLlavesMLKEM1024 comprueba que la función devuelva
// un par de claves válido y correspondiente.
func TestGenerarLlavesMLKEM1024(t *testing.T) {
	llavePrivada, llavePublica, err := GenerarLlavesMLKEM1024()
	if err != nil {
		t.Fatal(err)
	}

	if llavePrivada == nil || llavePublica == nil {
		t.Fatal("No se generó el par de claves")
	}

	if !bytes.Equal(llavePrivada.EncapsulationKey().Bytes(), llavePublica.Bytes()) {
		t.Fatal("La clave pública no corresponde a la clave privada")
	}

	t.Logf("Clave privada generada: %t", llavePrivada != nil)
	t.Logf("Clave pública generada: %t", llavePublica != nil)
	t.Logf("Longitud de clave pública: %d bytes", len(llavePublica.Bytes()))
}

// TestPrepararYRecuperarPaqueteMLKEM1024 comprueba que los métodos
// permitan cifrar un mensaje y recuperar los bytes originales.
func TestPrepararYRecuperarPaqueteMLKEM1024(t *testing.T) {
	mensaje := []byte("Hola mundo")

	// 1. GENERAR LAS CLAVES
	llavePrivada, llavePublica, err := GenerarLlavesMLKEM1024()
	if err != nil {
		t.Fatal(err)
	}

	// 2. PREPARAR EL PAQUETE CIFRADO
	paqueteCifrado, err := PrepararPaqueteMLKEM1024(llavePublica, mensaje)
	if err != nil {
		t.Fatal(err)
	}
	if paqueteCifrado == nil {
		t.Fatal("No se devolvió el paquete cifrado")
	}

	// 3. VALIDAR LOS CAMPOS DEL PAQUETE
	if len(paqueteCifrado.ValorDatosAutenticados) != mlkem.CiphertextSize1024 {
		t.Fatal("La longitud de los datos autenticados no es correcta")
	}
	if len(paqueteCifrado.ValorNonce) != 12 {
		t.Fatal("El nonce debe contener 12 bytes")
	}
	if len(paqueteCifrado.ValorDatosCifrados) != len(mensaje)+16 {
		t.Fatal("La longitud de los datos cifrados no es correcta")
	}

	// 4. RECUPERAR EL MENSAJE
	descifrado, err := RecuperarPaqueteMLKEM1024(llavePrivada, paqueteCifrado)
	if err != nil {
		t.Fatal(err)
	}

	// 5. MOSTRAR LOS RESULTADOS
	t.Logf("Mensaje original:    %s", mensaje)
	t.Logf("Datos autenticados:  %d bytes", len(paqueteCifrado.ValorDatosAutenticados))
	t.Logf("Nonce:               %v", paqueteCifrado.ValorNonce)
	t.Logf("Nonce HEX:           %X", paqueteCifrado.ValorNonce)
	t.Logf("Mensaje cifrado:     %v", paqueteCifrado.ValorDatosCifrados)
	t.Logf("Mensaje cifrado HEX: %X", paqueteCifrado.ValorDatosCifrados)
	t.Logf("Mensaje descifrado:  %s", descifrado)

	// 6. COMPROBAR EL MENSAJE RECUPERADO
	if !bytes.Equal(descifrado, mensaje) {
		t.Fatal("El mensaje descifrado no coincide con el original")
	}
}

// TestEntradasInvalidasMLKEM1024 comprueba las validaciones
// de claves nulas, paquete nulo y longitud de encapsulación.
func TestEntradasInvalidasMLKEM1024(t *testing.T) {
	llavePrivada, llavePublica, err := GenerarLlavesMLKEM1024()
	if err != nil {
		t.Fatal(err)
	}

	paquete, err := PrepararPaqueteMLKEM1024(llavePublica, []byte("Hola mundo"))
	if err != nil {
		t.Fatal(err)
	}

	t.Run("ClavePublicaNula", func(t *testing.T) {
		resultado, err := PrepararPaqueteMLKEM1024(nil, []byte("Hola mundo"))
		if err == nil || resultado != nil {
			t.Fatal("Se esperaba un error y un paquete nulo")
		}
		t.Logf("Error esperado: %v", err)
	})

	t.Run("ClavePrivadaNula", func(t *testing.T) {
		descifrado, err := RecuperarPaqueteMLKEM1024(nil, paquete)
		if err == nil || descifrado != nil {
			t.Fatal("Se esperaba un error y ningún dato descifrado")
		}
		t.Logf("Error esperado: %v", err)
	})

	t.Run("PaqueteNulo", func(t *testing.T) {
		descifrado, err := RecuperarPaqueteMLKEM1024(llavePrivada, nil)
		if err == nil || descifrado != nil {
			t.Fatal("Se esperaba un error por paquete nulo")
		}
		t.Logf("Error esperado: %v", err)
	})

	t.Run("EncapsulacionInvalida", func(t *testing.T) {
		paqueteInvalido := *paquete
		paqueteInvalido.ValorDatosAutenticados = []byte{1, 2, 3}

		descifrado, err := RecuperarPaqueteMLKEM1024(llavePrivada, &paqueteInvalido)
		if err == nil || descifrado != nil {
			t.Fatal("Se esperaba un error por longitud inválida")
		}
		t.Logf("Error esperado: %v", err)
	})
}

// TestAutenticacionFallidaMLKEM1024 comprueba que el método
// de recuperación devuelva un error si el paquete fue modificado.
func TestAutenticacionFallidaMLKEM1024(t *testing.T) {
	llavePrivada, llavePublica, err := GenerarLlavesMLKEM1024()
	if err != nil {
		t.Fatal(err)
	}

	paquete, err := PrepararPaqueteMLKEM1024(llavePublica, []byte("Hola mundo"))
	if err != nil {
		t.Fatal(err)
	}

	// Modificar una copia de los datos cifrados.
	paqueteModificado := *paquete
	paqueteModificado.ValorDatosCifrados = bytes.Clone(paquete.ValorDatosCifrados)
	paqueteModificado.ValorDatosCifrados[0] ^= 1

	descifrado, err := RecuperarPaqueteMLKEM1024(llavePrivada, &paqueteModificado)
	if err == nil || descifrado != nil {
		t.Fatal("Se esperaba un error de autenticación y ningún dato descifrado")
	}

	t.Logf("Error esperado: %v", err)
}