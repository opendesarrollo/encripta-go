package aes

import (
	"bytes"
	"testing"

	"github.com/opendesarrollo/encripta-go/aleatorio"
)

// TestCifrarYDescifrar comprueba que los métodos recuperen el mensaje original.
func TestCifrarYDescifrar(t *testing.T) {
	mensaje := []byte("Hola mundo")
	datosAutenticacion := []byte("encripta-go")

	clave, err := aleatorio.BytesAleatorios(32)
	if err != nil {
		t.Fatal(err)
	}

	nonce, cifrado, err := CifrarAes256gcm(clave, mensaje, datosAutenticacion)
	if err != nil {
		t.Fatal(err)
	}

	descifrado, err := DescifrarAes256gcm(clave, nonce, cifrado, datosAutenticacion)
	if err != nil {
		t.Fatal(err)
	}

	t.Logf("Mensaje original:    %s", mensaje)
	t.Logf("Longitud de clave:   %d bytes", len(clave))
	t.Logf("Datos autenticados:  %s", datosAutenticacion)
	t.Logf("Nonce:               %v", nonce)
	t.Logf("Nonce HEX:           %X", nonce)
	t.Logf("Mensaje cifrado:     %v", cifrado)
	t.Logf("Mensaje cifrado HEX: %X", cifrado)
	t.Logf("Mensaje descifrado:  %s", descifrado)

	if len(nonce) != 12 {
		t.Fatal("El nonce debe contener 12 bytes")
	}

	if len(cifrado) != len(mensaje)+16 {
		t.Fatal("La longitud del cifrado no es correcta")
	}

	if !bytes.Equal(descifrado, mensaje) {
		t.Fatal("El mensaje descifrado no coincide con el original")
	}
}

// TestClaveInvalida comprueba la validación de la clave en ambos métodos.
func TestClaveInvalida(t *testing.T) {
	clave := make([]byte, 16)
	mensaje := []byte("Hola mundo")

	nonce, cifrado, err := CifrarAes256gcm(clave, mensaje, nil)
	if err == nil || nonce != nil || cifrado != nil {
		t.Fatal("Se esperaba un error por clave inválida y resultados nulos")
	}

	t.Logf("Error de cifrado esperado: %v", err)

	descifrado, err := DescifrarAes256gcm(clave, make([]byte, 12), nil, nil)
	if err == nil || descifrado != nil {
		t.Fatal("Se esperaba un error por clave inválida y un resultado nulo")
	}

	t.Logf("Error de descifrado esperado: %v", err)
}

// TestNonceInvalido comprueba la validación del nonce en el descifrado.
func TestNonceInvalido(t *testing.T) {
	clave, err := aleatorio.BytesAleatorios(32)
	if err != nil {
		t.Fatal(err)
	}

	_, cifrado, err := CifrarAes256gcm(clave, []byte("Hola mundo"), nil)
	if err != nil {
		t.Fatal(err)
	}

	nonce := make([]byte, 8)
	descifrado, err := DescifrarAes256gcm(clave, nonce, cifrado, nil)
	if err == nil || descifrado != nil {
		t.Fatal("Se esperaba un error por nonce inválido y un resultado nulo")
	}

	t.Logf("Error esperado: %v", err)
}

// TestAutenticacionFallida comprueba que el método devuelva el error
// de autenticación y no entregue datos descifrados.
func TestAutenticacionFallida(t *testing.T) {
	clave, err := aleatorio.BytesAleatorios(32)
	if err != nil {
		t.Fatal(err)
	}

	mensaje := []byte("Hola mundo")
	datosAutenticacion := []byte("encripta-go")

	nonce, cifrado, err := CifrarAes256gcm(clave, mensaje, datosAutenticacion)
	if err != nil {
		t.Fatal(err)
	}

	descifrado, err := DescifrarAes256gcm(clave, nonce, cifrado, []byte("Datos diferentes"))
	if err == nil {
		t.Fatal("Se esperaba un error de autenticación")
	}

	if descifrado != nil {
		t.Fatal("No se deben devolver datos descifrados")
	}

	t.Logf("Error esperado: %v", err)
}