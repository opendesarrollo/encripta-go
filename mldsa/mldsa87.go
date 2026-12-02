package mldsa

import (
	"crypto/mldsa"
	"errors"
	"fmt"
)

func GenerarLlavesMLDSA87() (*mldsa.PrivateKey, *mldsa.PublicKey, error) {
	// ============================================================
	// 1. SELECCIONAR ML-DSA-87
	// ============================================================

	llavePrivada, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, nil, fmt.Errorf("generar llaves mldsa87: no se pudieron generar las claves: %w", err)
	}

	// ============================================================
	// 2. GENERAR CLAVES
	// ============================================================

	llavePublica := llavePrivada.PublicKey()

	return llavePrivada, llavePublica, nil
}


func FirmarMLDSA87(llavePrivada *mldsa.PrivateKey, mensaje []byte) ([]byte, error) {
	// ============================================================
	// 1. VALIDAR CLAVE PRIVADA
	// ============================================================

	if llavePrivada == nil {
		return nil, errors.New("firmar mldsa87: clave privada nula")
	}

	if *llavePrivada == (mldsa.PrivateKey{}) {
		return nil, errors.New("firmar mldsa87: clave privada no inicializada")
	}

	if llavePrivada.PublicKey().Parameters() != mldsa.MLDSA87() {
		return nil, errors.New("firmar mldsa87: la clave privada no corresponde a ML-DSA-87")
	}

	// ============================================================
	// 2. GENERAR FIRMA DIGITAL
	// ============================================================

	// Firmar el mensaje original utilizando un contexto vacío.
	// La aleatoriedad es administrada por crypto/mldsa.
	firma, err := llavePrivada.Sign(nil, mensaje, nil)
	if err != nil {
		return nil, fmt.Errorf("firmar mldsa87: no se pudo generar la firma: %w", err)
	}

	return firma, nil
}


func VerificarFirmaMLDSA87(llavePublica *mldsa.PublicKey, mensaje []byte, firma []byte) error {
	// ============================================================
	// 1. VALIDAR ENTRADAS
	// ============================================================

	if llavePublica == nil {
		return errors.New("verificar firma mldsa87: clave pública nula")
	}

	if *llavePublica == (mldsa.PublicKey{}) {
		return errors.New("verificar firma mldsa87: clave pública no inicializada")
	}

	if llavePublica.Parameters() != mldsa.MLDSA87() {
		return errors.New("verificar firma mldsa87: la clave pública no corresponde a ML-DSA-87")
	}

	if len(firma) != mldsa.MLDSA87SignatureSize {
		return fmt.Errorf("verificar firma mldsa87: longitud inválida (esperada: %d bytes, recibida: %d bytes)", mldsa.MLDSA87SignatureSize, len(firma))
	}

	// ============================================================
	// 2. VERIFICAR FIRMA DIGITAL
	// ============================================================

	err := mldsa.Verify(llavePublica, mensaje, firma, nil)
	if err != nil {
		return fmt.Errorf("verificar firma mldsa87: firma inválida: %w", err)
	}

	return nil
}