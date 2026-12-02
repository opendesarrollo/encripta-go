package mldsa

import (
	"bytes"
	"crypto/mldsa"
	"testing"
)

// TestGenerarLlavesMLDSA87 comprueba que las claves generadas
// sean válidas, correspondientes y de la variante esperada.
func TestGenerarLlavesMLDSA87(t *testing.T) {
	llavePrivada, llavePublica, err := GenerarLlavesMLDSA87()
	if err != nil {
		t.Fatal(err)
	}

	if llavePrivada == nil || llavePublica == nil {
		t.Fatal("No se generó el par de claves")
	}
	if !bytes.Equal(llavePrivada.PublicKey().Bytes(), llavePublica.Bytes()) {
		t.Fatal("La clave pública no corresponde a la clave privada")
	}
	if llavePublica.Parameters() != mldsa.MLDSA87() {
		t.Fatal("La variante de la clave pública no es correcta")
	}
	if len(llavePrivada.Bytes()) != mldsa.PrivateKeySize {
		t.Fatal("La longitud de la semilla privada no es correcta")
	}
	if len(llavePublica.Bytes()) != mldsa.MLDSA87PublicKeySize {
		t.Fatal("La longitud de la clave pública no es correcta")
	}

	t.Logf("Clave privada generada: %t", llavePrivada != nil)
	t.Logf("Clave pública generada: %t", llavePublica != nil)
	t.Logf("Longitud de clave pública: %d bytes", len(llavePublica.Bytes()))
}

// TestFirmarYVerificarMLDSA87 comprueba que una firma válida
// pueda verificarse con la clave pública correspondiente.
func TestFirmarYVerificarMLDSA87(t *testing.T) {
	mensaje := []byte("Hola mundo")

	// 1. GENERAR LAS CLAVES
	llavePrivada, llavePublica, err := GenerarLlavesMLDSA87()
	if err != nil {
		t.Fatal(err)
	}

	// 2. GENERAR LA FIRMA
	firma, err := FirmarMLDSA87(llavePrivada, mensaje)
	if err != nil {
		t.Fatal(err)
	}

	// 3. VALIDAR LA LONGITUD DE LA FIRMA
	if len(firma) != mldsa.MLDSA87SignatureSize {
		t.Fatal("La longitud de la firma no es correcta")
	}

	// 4. VERIFICAR LA FIRMA
	err = VerificarFirmaMLDSA87(llavePublica, mensaje, firma)
	if err != nil {
		t.Fatal(err)
	}

	// Comprobar la compatibilidad con la biblioteca estándar.
	err = mldsa.Verify(llavePublica, mensaje, firma, nil)
	if err != nil {
		t.Fatal(err)
	}

	// 5. MOSTRAR LOS RESULTADOS
	t.Logf("Mensaje original:    %s", mensaje)
	t.Logf("Longitud de firma:   %d bytes", len(firma))
	t.Logf("Firma válida:        %t", err == nil)
}

// TestEntradasInvalidasMLDSA87 comprueba las validaciones
// de claves nulas, claves no inicializadas, variantes y tamaños.
func TestEntradasInvalidasMLDSA87(t *testing.T) {
	mensaje := []byte("Hola mundo")
	llavePrivada, llavePublica, err := GenerarLlavesMLDSA87()
	if err != nil {
		t.Fatal(err)
	}
	firma, err := FirmarMLDSA87(llavePrivada, mensaje)
	if err != nil {
		t.Fatal(err)
	}
	otraPrivada, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}

	t.Run("ClavePrivadaNula", func(t *testing.T) {
		resultado, err := FirmarMLDSA87(nil, mensaje)
		if err == nil || resultado != nil {
			t.Fatal("Se esperaba un error y ninguna firma")
		}
		t.Logf("Error esperado: %v", err)
	})
	t.Run("ClavePrivadaNoInicializada", func(t *testing.T) {
		resultado, err := FirmarMLDSA87(new(mldsa.PrivateKey), mensaje)
		if err == nil || resultado != nil {
			t.Fatal("Se esperaba un error y ninguna firma")
		}
		t.Logf("Error esperado: %v", err)
	})
	t.Run("ClavePrivadaVarianteIncorrecta", func(t *testing.T) {
		resultado, err := FirmarMLDSA87(otraPrivada, mensaje)
		if err == nil || resultado != nil {
			t.Fatal("Se esperaba un error por variante incorrecta")
		}
		t.Logf("Error esperado: %v", err)
	})
	t.Run("ClavePublicaNula", func(t *testing.T) {
		err := VerificarFirmaMLDSA87(nil, mensaje, firma)
		if err == nil {
			t.Fatal("Se esperaba un error por clave pública nula")
		}
		t.Logf("Error esperado: %v", err)
	})
	t.Run("ClavePublicaNoInicializada", func(t *testing.T) {
		err := VerificarFirmaMLDSA87(new(mldsa.PublicKey), mensaje, firma)
		if err == nil {
			t.Fatal("Se esperaba un error por clave pública no inicializada")
		}
		t.Logf("Error esperado: %v", err)
	})
	t.Run("ClavePublicaVarianteIncorrecta", func(t *testing.T) {
		err := VerificarFirmaMLDSA87(otraPrivada.PublicKey(), mensaje, firma)
		if err == nil {
			t.Fatal("Se esperaba un error por variante incorrecta")
		}
		t.Logf("Error esperado: %v", err)
	})
	t.Run("FirmaNula", func(t *testing.T) {
		err := VerificarFirmaMLDSA87(llavePublica, mensaje, nil)
		if err == nil {
			t.Fatal("Se esperaba un error por firma nula")
		}
		t.Logf("Error esperado: %v", err)
	})
	t.Run("FirmaTruncada", func(t *testing.T) {
		err := VerificarFirmaMLDSA87(llavePublica, mensaje, firma[:len(firma)-1])
		if err == nil {
			t.Fatal("Se esperaba un error por longitud inválida")
		}
		t.Logf("Error esperado: %v", err)
	})
}

// TestAutenticacionFallidaMLDSA87 comprueba que no se acepten
// mensajes alterados, firmas modificadas ni claves de otro firmante.
func TestAutenticacionFallidaMLDSA87(t *testing.T) {
	mensaje := []byte("Hola mundo")
	llavePrivada, llavePublica, err := GenerarLlavesMLDSA87()
	if err != nil {
		t.Fatal(err)
	}
	firma, err := FirmarMLDSA87(llavePrivada, mensaje)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("MensajeModificado", func(t *testing.T) {
		mensajeModificado := bytes.Clone(mensaje)
		mensajeModificado[0] ^= 1
		err := VerificarFirmaMLDSA87(llavePublica, mensajeModificado, firma)
		if err == nil {
			t.Fatal("No se debe aceptar un mensaje modificado")
		}
		t.Logf("Error esperado: %v", err)
	})
	t.Run("FirmaModificada", func(t *testing.T) {
		firmaModificada := bytes.Clone(firma)
		firmaModificada[0] ^= 1
		err := VerificarFirmaMLDSA87(llavePublica, mensaje, firmaModificada)
		if err == nil {
			t.Fatal("No se debe aceptar una firma modificada")
		}
		t.Logf("Error esperado: %v", err)
	})
	t.Run("ClavePublicaIncorrecta", func(t *testing.T) {
		_, otraPublica, err := GenerarLlavesMLDSA87()
		if err != nil {
			t.Fatal(err)
		}
		err := VerificarFirmaMLDSA87(otraPublica, mensaje, firma)
		if err == nil {
			t.Fatal("No se debe aceptar la clave de otro firmante")
		}
		t.Logf("Error esperado: %v", err)
	})
}

// TestImportarYExportarLlavesMLDSA87 comprueba que sea posible
// reconstruir las claves mediante las representaciones de Go.
func TestImportarYExportarLlavesMLDSA87(t *testing.T) {
	llavePrivada, llavePublica, err := GenerarLlavesMLDSA87()
	if err != nil {
		t.Fatal(err)
	}

	// 1. RECONSTRUIR LAS CLAVES
	privadaRecuperada, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), llavePrivada.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	publicaRecuperada, err := mldsa.NewPublicKey(mldsa.MLDSA87(), llavePublica.Bytes())
	if err != nil {
		t.Fatal(err)
	}

	// 2. FIRMAR Y VERIFICAR CON LAS CLAVES RECUPERADAS
	mensaje := []byte("Hola mundo")
	firma, err := FirmarMLDSA87(privadaRecuperada, mensaje)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerificarFirmaMLDSA87(publicaRecuperada, mensaje, firma); err != nil {
		t.Fatal(err)
	}
}

// TestMensajeVacioMLDSA87 comprueba que se puedan firmar
// y verificar mensajes de longitud cero.
func TestMensajeVacioMLDSA87(t *testing.T) {
	llavePrivada, llavePublica, err := GenerarLlavesMLDSA87()
	if err != nil {
		t.Fatal(err)
	}
	firma, err := FirmarMLDSA87(llavePrivada, []byte{})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerificarFirmaMLDSA87(llavePublica, []byte{}, firma); err != nil {
		t.Fatal(err)
	}
}