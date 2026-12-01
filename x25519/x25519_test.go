package x25519

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"testing"
)

// TestGenerarLlavesX25519 comprueba que la función devuelva
// un par de claves X25519 correspondiente.
func TestGenerarLlavesX25519(t *testing.T) {
	llavePrivada, llavePublica, err := GenerarLlavesX25519()
	if err != nil {
		t.Fatal(err)
	}

	if llavePrivada == nil || llavePublica == nil {
		t.Fatal("No se generó el par de claves")
	}

	if llavePrivada.Curve() != ecdh.X25519() || llavePublica.Curve() != ecdh.X25519() {
		t.Fatal("Las claves deben corresponder a X25519")
	}

	if len(llavePrivada.Bytes()) != 32 || len(llavePublica.Bytes()) != 32 {
		t.Fatal("Las claves deben contener 32 bytes")
	}

	if !bytes.Equal(llavePrivada.PublicKey().Bytes(), llavePublica.Bytes()) {
		t.Fatal("La clave pública no corresponde a la clave privada")
	}

	t.Logf("Longitud de clave privada: %d bytes", len(llavePrivada.Bytes()))
	t.Logf("Longitud de clave pública: %d bytes", len(llavePublica.Bytes()))
	t.Logf("Clave pública:             %X", llavePublica.Bytes())
}

// TestPrepararYRecuperarPaqueteX25519 comprueba que los métodos
// permitan cifrar un mensaje y recuperar los bytes originales.
func TestPrepararYRecuperarPaqueteX25519(t *testing.T) {
	mensaje := []byte("Hola mundo")

	// 1. GENERAR LAS CLAVES
	llavePrivada, llavePublica, err := GenerarLlavesX25519()
	if err != nil {
		t.Fatal(err)
	}

	// 2. PREPARAR EL PAQUETE CIFRADO
	paqueteCifrado, err := PrepararPaqueteX25519(llavePublica, mensaje)
	if err != nil {
		t.Fatal(err)
	}
	if paqueteCifrado == nil {
		t.Fatal("No se devolvió el paquete cifrado")
	}

	// 3. VALIDAR LOS CAMPOS DEL PAQUETE
	if len(paqueteCifrado.ValorDatosAutenticados) != 32 {
		t.Fatal("La clave pública efímera debe contener 32 bytes")
	}
	if len(paqueteCifrado.ValorNonce) != 12 {
		t.Fatal("El nonce debe contener 12 bytes")
	}
	if len(paqueteCifrado.ValorDatosCifrados) != len(mensaje)+16 {
		t.Fatal("La longitud de los datos cifrados no es correcta")
	}

	// 4. RECUPERAR EL MENSAJE
	descifrado, err := RecuperarPaqueteX25519(llavePrivada, paqueteCifrado)
	if err != nil {
		t.Fatal(err)
	}

	// 5. MOSTRAR LOS RESULTADOS
	t.Logf("Mensaje original:    %s", mensaje)
	t.Logf("Datos autenticados:  %v", paqueteCifrado.ValorDatosAutenticados)
	t.Logf("Datos autenticados HEX: %X", paqueteCifrado.ValorDatosAutenticados)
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

// TestEntradasInvalidasX25519 comprueba las validaciones de
// claves nulas, curvas incorrectas y paquetes inválidos.
func TestEntradasInvalidasX25519(t *testing.T) {
	llavePrivada, llavePublica, err := GenerarLlavesX25519()
	if err != nil {
		t.Fatal(err)
	}

	mensaje := []byte("Hola mundo")
	paquete, err := PrepararPaqueteX25519(llavePublica, mensaje)
	if err != nil {
		t.Fatal(err)
	}

	// Generar una clave de otra curva para comprobar la validación.
	llaveOtraCurva, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("ClavePublicaNula", func(t *testing.T) {
		resultado, err := PrepararPaqueteX25519(nil, mensaje)
		if err == nil || resultado != nil {
			t.Fatal("Se esperaba un error y un paquete nulo")
		}
		t.Logf("Error esperado: %v", err)
	})

	t.Run("ClavePublicaOtraCurva", func(t *testing.T) {
		resultado, err := PrepararPaqueteX25519(llaveOtraCurva.PublicKey(), mensaje)
		if err == nil || resultado != nil {
			t.Fatal("Se esperaba un error por clave pública de otra curva")
		}
		t.Logf("Error esperado: %v", err)
	})

	t.Run("ClavePrivadaNula", func(t *testing.T) {
		descifrado, err := RecuperarPaqueteX25519(nil, paquete)
		if err == nil || descifrado != nil {
			t.Fatal("Se esperaba un error y ningún dato descifrado")
		}
		t.Logf("Error esperado: %v", err)
	})

	t.Run("ClavePrivadaOtraCurva", func(t *testing.T) {
		descifrado, err := RecuperarPaqueteX25519(llaveOtraCurva, paquete)
		if err == nil || descifrado != nil {
			t.Fatal("Se esperaba un error por clave privada de otra curva")
		}
		t.Logf("Error esperado: %v", err)
	})

	t.Run("PaqueteNulo", func(t *testing.T) {
		descifrado, err := RecuperarPaqueteX25519(llavePrivada, nil)
		if err == nil || descifrado != nil {
			t.Fatal("Se esperaba un error por paquete nulo")
		}
		t.Logf("Error esperado: %v", err)
	})

	t.Run("ClavePublicaEfimeraInvalida", func(t *testing.T) {
		paqueteInvalido := *paquete
		paqueteInvalido.ValorDatosAutenticados = []byte{1, 2, 3}

		descifrado, err := RecuperarPaqueteX25519(llavePrivada, &paqueteInvalido)
		if err == nil || descifrado != nil {
			t.Fatal("Se esperaba un error al reconstruir la clave pública efímera")
		}
		t.Logf("Error esperado: %v", err)
	})
}

// TestAutenticacionFallidaX25519 comprueba que el método de
// recuperación devuelva un error si el paquete fue modificado.
func TestAutenticacionFallidaX25519(t *testing.T) {
	llavePrivada, llavePublica, err := GenerarLlavesX25519()
	if err != nil {
		t.Fatal(err)
	}

	paquete, err := PrepararPaqueteX25519(llavePublica, []byte("Hola mundo"))
	if err != nil {
		t.Fatal(err)
	}

	// Modificar una copia de los datos cifrados.
	paqueteModificado := *paquete
	paqueteModificado.ValorDatosCifrados = bytes.Clone(paquete.ValorDatosCifrados)
	paqueteModificado.ValorDatosCifrados[0] ^= 1

	descifrado, err := RecuperarPaqueteX25519(llavePrivada, &paqueteModificado)
	if err == nil || descifrado != nil {
		t.Fatal("Se esperaba un error de autenticación y ningún dato descifrado")
	}

	t.Logf("Error esperado: %v", err)
}