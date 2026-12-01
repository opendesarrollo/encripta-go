package argon2

import (
	"bytes"
	"testing"

	"github.com/opendesarrollo/encripta-go/aleatorio"
)

// TestDerivarClaveArgon2id comprueba la derivación y recuperación
// de la misma clave utilizando la misma contraseña y el mismo salt.
func TestDerivarClaveArgon2id(t *testing.T) {
	contrasena := []byte("Hola mundo")

	// 1. GENERAR EL SALT
	salt, err := aleatorio.BytesAleatorios(16)
	if err != nil {
		t.Fatal(err)
	}

	// 2. DERIVAR LA CLAVE
	clave, err := DerivarClaveArgon2id(contrasena, salt)
	if err != nil {
		t.Fatal(err)
	}

	// 3. DERIVAR NUEVAMENTE LA CLAVE
	claveRecuperada, err := DerivarClaveArgon2id(contrasena, salt)
	if err != nil {
		t.Fatal(err)
	}

	// 4. MOSTRAR LOS RESULTADOS
	t.Logf("Salt:                %v", salt)
	t.Logf("Salt HEX:            %X", salt)
	t.Logf("Longitud del salt:   %d bytes", len(salt))
	t.Logf("Longitud de clave:   %d bytes", len(clave))
	t.Logf("Claves iguales:      %t", bytes.Equal(clave, claveRecuperada))

	// 5. VALIDAR LOS RESULTADOS
	if len(clave) != 32 || len(claveRecuperada) != 32 {
		t.Fatal("La clave derivada debe contener 32 bytes")
	}

	if !bytes.Equal(clave, claveRecuperada) {
		t.Fatal("Las claves derivadas no coinciden")
	}
}

// TestContrasenaVacia comprueba la validación de la contraseña.
func TestContrasenaVacia(t *testing.T) {
	contrasena := []byte{}

	salt, err := aleatorio.BytesAleatorios(16)
	if err != nil {
		t.Fatal(err)
	}

	clave, err := DerivarClaveArgon2id(contrasena, salt)
	if err == nil {
		t.Fatal("Se esperaba un error por contraseña vacía")
	}

	if clave != nil {
		t.Fatal("No se debe devolver una clave")
	}

	t.Logf("Error esperado: %v", err)
}

// TestSaltInvalido comprueba la validación de la longitud del salt.
func TestSaltInvalido(t *testing.T) {
	contrasena := []byte("Hola mundo")
	salt := make([]byte, 8)

	clave, err := DerivarClaveArgon2id(contrasena, salt)
	if err == nil {
		t.Fatal("Se esperaba un error por salt inválido")
	}

	if clave != nil {
		t.Fatal("No se debe devolver una clave")
	}

	t.Logf("Longitud del salt: %d bytes", len(salt))
	t.Logf("Error esperado:    %v", err)
}