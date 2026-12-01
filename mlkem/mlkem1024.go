package mlkem

import (
    "errors"
	"crypto/mlkem"
    "fmt"
	
	"github.com/opendesarrollo/encripta-go/aes"
	"github.com/opendesarrollo/encripta-go/hkdf"
)

type PaqueteMlkem1024 struct {
	ValorDatosAutenticados []byte
	ValorNonce []byte
	ValorDatosCifrados []byte
}


func GenerarLlavesMLKEM1024() (*mlkem.DecapsulationKey1024, *mlkem.EncapsulationKey1024, error) {
    // ============================================================
    // 1. SELECCIONAR ML-KEM-1024
    // ============================================================

    llavePrivada, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, nil, fmt.Errorf("generar llaves mlkem1024: no se pudieron generar las claves: %w", err)
	}

    // ============================================================
    // 2. GENERAR CLAVES
    // ============================================================

    llavePublica := llavePrivada.EncapsulationKey()

    return llavePrivada, llavePublica, nil
}


func PrepararPaqueteMLKEM1024(llavePublica *mlkem.EncapsulationKey1024, mensaje []byte) (*PaqueteMlkem1024, error) {

    // ============================================================
    // 1. VALIDAR CLAVE PÚBLICA
    // ============================================================

    if llavePublica == nil {
        return nil, errors.New("preparar paquete mlkem1024: clave pública nula")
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

    resultado := &PaqueteMlkem1024{
        ValorDatosAutenticados: textoCifrado,
        ValorNonce: nonce,
        ValorDatosCifrados: datosCifrados,
    }

    return resultado, nil
}


func RecuperarPaqueteMLKEM1024(llavePrivada *mlkem.DecapsulationKey1024, paqueteCifrado *PaqueteMlkem1024) ([]byte, error) {

    // ============================================================
    // 1. VALIDAR ENTRADAS
    // ============================================================

    if llavePrivada == nil {
        return nil, errors.New("recuperar paquete mlkem1024: clave privada nula")
    }

    if paqueteCifrado == nil {
        return nil, errors.New("recuperar paquete mlkem1024: paquete cifrado nulo")
    }

	if len(paqueteCifrado.ValorDatosAutenticados) != mlkem.CiphertextSize1024 {
		return nil, fmt.Errorf("recuperar paquete mlkem1024: texto cifrado: longitud inválida (esperada: %d bytes, recibida: %d bytes)", mlkem.CiphertextSize1024, len(paqueteCifrado.ValorDatosAutenticados))
	}

    // ============================================================
    // 2. RECUPERAR SECRETO COMPARTIDO
    // ============================================================

    secretoCompartido, err := llavePrivada.Decapsulate(paqueteCifrado.ValorDatosAutenticados)
    if err != nil {
        return nil, fmt.Errorf("recuperar paquete mlkem1024: no se pudo recuperar el secreto compartido: %w", err)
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