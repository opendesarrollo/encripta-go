package mlkem

import (
    "errors"
	"crypto/mlkem"
	"fmt"

	"github.com/opendesarrollo/encripta-go/aes"
	"github.com/opendesarrollo/encripta-go/hkdf"
)

type PaqueteMlkem768 struct {
    ValorDatosAutenticados []byte
    ValorNonce []byte
    ValorDatosCifrados []byte
}


func GenerarLlavesMLKEM768() (*mlkem.DecapsulationKey768, *mlkem.EncapsulationKey768, error) {
    // ============================================================
    // 1. SELECCIONAR ML-KEM-768
    // ============================================================

    llavePrivada, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, fmt.Errorf("generar llaves mlkem768: no se pudieron generar las claves: %w", err)
	}

    // ============================================================
    // 2. GENERAR CLAVES
    // ============================================================

    llavePublica := llavePrivada.EncapsulationKey()

    return llavePrivada, llavePublica, nil
}


func PrepararPaqueteMLKEM768(llavePublica *mlkem.EncapsulationKey768, mensaje []byte) (*PaqueteMlkem768, error) {

    // ============================================================
    // 1. VALIDAR CLAVE PÚBLICA
    // ============================================================

    if llavePublica == nil {
        return nil, errors.New("preparar paquete mlkem768: clave pública nula")
    }

    // ============================================================
    // 2. GENERAR NUEVA ENCAPSULACIÓN
    // ============================================================

	secretoCompartido, textoCifrado := llavePublica.Encapsulate()

    // ============================================================
    // 3. DERIVAR CLAVE AES-256
    // ============================================================

    claveAES, err := hkdf.DerivarClaveHkdfSha256(secretoCompartido, "", 32)
    if err != nil {
        return nil, err
    }

    // ============================================================
    // 4. CIFRAR CON AES-256-GCM
    // ============================================================

    // Autenticar la encapsulación como AAD.
    nonce, datosCifrados, err := aes.CifrarAes256gcm(claveAES, mensaje, textoCifrado)
    if err != nil {
        return nil, err
    }

    // ============================================================
    // 5. CONSTRUIR PAQUETE
    // ============================================================

    resultado := &PaqueteMlkem768{
        ValorDatosAutenticados: textoCifrado,
        ValorNonce: nonce,
        ValorDatosCifrados: datosCifrados,
    }

    return resultado, nil
}


func RecuperarPaqueteMLKEM768(llavePrivada *mlkem.DecapsulationKey768, paqueteCifrado *PaqueteMlkem768) ([]byte, error) {

    // ============================================================
    // 1. VALIDAR ENTRADAS
    // ============================================================

    if llavePrivada == nil {
        return nil, errors.New("recuperar paquete mlkem768: clave privada nula")
    }

    if paqueteCifrado == nil {
        return nil, errors.New("recuperar paquete mlkem768: paquete cifrado nulo")
    }

	if len(paqueteCifrado.ValorDatosAutenticados) != mlkem.CiphertextSize768 {
		return nil, fmt.Errorf("recuperar paquete mlkem768: texto cifrado: longitud inválida (esperada: %d bytes, recibida: %d bytes)", mlkem.CiphertextSize768, len(paqueteCifrado.ValorDatosAutenticados))
	}

    // ============================================================
    // 2. RECUPERAR SECRETO COMPARTIDO
    // ============================================================

    secretoCompartido, err := llavePrivada.Decapsulate(paqueteCifrado.ValorDatosAutenticados)
    if err != nil {
        return nil, fmt.Errorf("recuperar paquete mlkem768: no se pudo recuperar el secreto compartido: %w", err)
    }

    // ============================================================
    // 3. DERIVAR NUEVAMENTE CLAVE AES-256
    // ============================================================

    claveAES, err := hkdf.DerivarClaveHkdfSha256(secretoCompartido, "", 32)
    if err != nil {
        return nil, err
    }

    // ============================================================
    // 4. DESCIFRAR CON AES-256-GCM
    // ============================================================

    mensajeDescifrado, err := aes.DescifrarAes256gcm(
        claveAES,
        paqueteCifrado.ValorNonce,
        paqueteCifrado.ValorDatosCifrados,
        paqueteCifrado.ValorDatosAutenticados,
    )

    if err != nil {
        return nil, err
    }

    return mensajeDescifrado, nil
}