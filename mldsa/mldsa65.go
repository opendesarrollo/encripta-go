package mldsa

import (
	"crypto/mldsa"
	"errors"
	"fmt"
)

func GenerarLlavesMLDSA65() (*mldsa.PrivateKey, *mldsa.PublicKey, error) {
	// ============================================================
	// 1. SELECCIONAR ML-DSA-65
	// ============================================================

	llavePrivada, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, nil, fmt.Errorf("generar llaves mldsa65: no se pudieron generar las claves: %w", err)
	}

	// ============================================================
	// 2. GENERAR CLAVES
	// ============================================================

	llavePublica := llavePrivada.PublicKey()

	return llavePrivada, llavePublica, nil
}


func FirmarMLDSA65(llavePrivada *mldsa.PrivateKey, mensaje []byte) ([]byte, error) {
	// ============================================================
	// 1. VALIDAR CLAVE PRIVADA
	// ============================================================

	if llavePrivada == nil {
		return nil, errors.New("firmar mldsa65: clave privada nula")
	}

	if *llavePrivada == (mldsa.PrivateKey{}) {
		return nil, errors.New("firmar mldsa65: clave privada no inicializada")
	}

	if llavePrivada.PublicKey().Parameters() != mldsa.MLDSA65() {
		return nil, errors.New("firmar mldsa65: la clave privada no corresponde a ML-DSA-65")
	}

	// ============================================================
	// 2. GENERAR FIRMA DIGITAL
	// ============================================================

	// Firmar el mensaje original utilizando un contexto vacío.
	// La aleatoriedad es administrada por crypto/mldsa.
	firma, err := llavePrivada.Sign(nil, mensaje, nil)
	if err != nil {
		return nil, fmt.Errorf("firmar mldsa65: no se pudo generar la firma: %w", err)
	}

	return firma, nil
}


func VerificarFirmaMLDSA65(llavePublica *mldsa.PublicKey, mensaje []byte, firma []byte) error {
	// ============================================================
	// 1. VALIDAR ENTRADAS
	// ============================================================

	if llavePublica == nil {
		return errors.New("verificar firma mldsa65: clave pública nula")
	}

	if *llavePublica == (mldsa.PublicKey{}) {
		return errors.New("verificar firma mldsa65: clave pública no inicializada")
	}

	if llavePublica.Parameters() != mldsa.MLDSA65() {
		return errors.New("verificar firma mldsa65: la clave pública no corresponde a ML-DSA-65")
	}

	if len(firma) != mldsa.MLDSA65SignatureSize {
		return fmt.Errorf("verificar firma mldsa65: longitud inválida (esperada: %d bytes, recibida: %d bytes)", mldsa.MLDSA65SignatureSize, len(firma))
	}

	// ============================================================
	// 2. VERIFICAR FIRMA DIGITAL
	// ============================================================

	err := mldsa.Verify(llavePublica, mensaje, firma, nil)
	if err != nil {
		return fmt.Errorf("verificar firma mldsa65: firma inválida: %w", err)
	}

	return nil
}