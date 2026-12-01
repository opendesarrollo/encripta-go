package aes

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"

	"github.com/opendesarrollo/encripta-go/aleatorio"
)

// CifrarAes256gcm cifra datos mediante AES-256-GCM.
//
// AES-256-GCM es un algoritmo de cifrado autenticado que proporciona
// confidencialidad para los datos cifrados e integridad y autenticidad
// para los datos cifrados y los datos autenticados adicionales (AAD).
//
// Parámetros:
//
//   - clave: clave simétrica de exactamente 32 bytes (256 bits).
//     Debe mantenerse secreta.
//
//   - datos: secuencia de bytes que se desea cifrar.
//
//   - datosAutenticacion: datos autenticados adicionales (AAD).
//     Pueden contener cualquier secuencia de bytes. Estos datos
//     no se cifran, pero se incluyen en la autenticación para
//     detectar modificaciones durante el descifrado.
//     Puede ser nil si no se necesitan datos adicionales.
//
// Valores de retorno:
//
//   - nonce: valor aleatorio de 12 bytes (96 bits), generado
//     para esta operación. No necesita mantenerse secreto,
//     pero no debe repetirse con la misma clave.
//
//   - datosCifrados: secuencia de bytes que contiene el texto
//     cifrado y una etiqueta de autenticación de 16 bytes
//     (128 bits), añadida automáticamente por GCM.
//
//   - error: error si la clave tiene una longitud inválida,
//     falla la inicialización del cifrador o no es posible
//     generar el nonce.
//
// Para descifrar se necesitan la misma clave, el nonce,
// los datos cifrados y los mismos datos autenticados adicionales.
//
// Seguridad:
//
// La reutilización de un nonce con la misma clave compromete
// la seguridad de AES-GCM.
//
// El nonce se genera mediante aleatorio.BytesAleatorios, que utiliza
// crypto/rand para obtener bytes aleatorios criptográficamente
// seguros y reducir la probabilidad de colisiones.
func CifrarAes256gcm(clave []byte, datos []byte, datosAutenticacion []byte) ([]byte, []byte, error) {

	// ============================================================
	// 1. VALIDAR LA CLAVE AES-256
	// ============================================================

	// AES-256 necesita una clave de exactamente:
	//
	//     256 bits
	//
	// Como:
	//
	//     256 / 8 = 32 bytes
	//
	if len(clave) != 32 {
		return nil, nil, errors.New("cifrar aes256gcm: clave AES-256: longitud inválida (esperada: 32 bytes)")
	}

	// ============================================================
	// 2. CREAR AES-256
	// ============================================================

	cifradorBloques, err := aes.NewCipher(clave)
	if err != nil {
		return nil, nil, fmt.Errorf("cifrar aes256gcm: no se pudo inicializar el cifrador AES-256: %w", err)
	}

	// ============================================================
	// 3. CREAR AES-256-GCM
	// ============================================================

	inicializar, err := cipher.NewGCM(cifradorBloques)
	if err != nil {
		return nil, nil, fmt.Errorf("cifrar aes256gcm: no se pudo inicializar el modo GCM: %w", err)
	}

	// ============================================================
	// 4. GENERAR EL NONCE
	// ============================================================

	nonce, err := aleatorio.BytesAleatorios(inicializar.NonceSize())
	if err != nil {
		return nil, nil, err
	}

	// ============================================================
	// 5. CIFRAR LOS DATOS
	// ============================================================

	datosCifrados := inicializar.Seal(nil, nonce, datos, datosAutenticacion)

	// ============================================================
	// 6. DEVOLVER RESULTADO
	// ============================================================

	return nonce, datosCifrados, nil
}


// DescifrarAes256gcm descifra y autentica datos mediante AES-256-GCM.
//
// La función verifica la etiqueta de autenticación antes de
// devolver los datos originales. Si la verificación falla,
// no se devuelve ningún contenido descifrado.
//
// Parámetros:
//
//   - clave: clave simétrica de exactamente 32 bytes (256 bits).
//     Debe ser la misma utilizada durante el cifrado.
//
//   - nonce: valor de 12 bytes (96 bits) utilizado durante
//     el cifrado. Debe corresponder a los datos cifrados.
//
//   - datosCifrados: secuencia de bytes que contiene el texto
//     cifrado y su etiqueta de autenticación de 16 bytes.
//
//   - datosAutenticacion: datos autenticados adicionales (AAD).
//     Deben coincidir exactamente con los proporcionados durante
//     el cifrado. No se descifran porque no están cifrados.
//     Puede ser nil si no se utilizaron datos adicionales.
//
// Valores de retorno:
//
//   - mensajeDescifrado: datos originales recuperados después
//     de verificar correctamente la autenticación.
//
//   - error: error si la clave o el nonce tienen una longitud
//     inválida, falla la inicialización del cifrador o no se
//     puede verificar la autenticidad de los datos.
//
// Seguridad:
//
// La autenticación requiere que la clave, el nonce, los datos
// cifrados y los datos autenticados adicionales correspondan
// a una operación de cifrado válida.
//
// Si la etiqueta de autenticación no es válida, la función
// devuelve nil y un error, sin entregar datos descifrados.
func DescifrarAes256gcm(clave []byte, nonce []byte, datosCifrados []byte, datosAutenticacion []byte) ([]byte, error) {

	// ============================================================
	// 1. VALIDAR LA CLAVE AES-256
	// ============================================================

	if len(clave) != 32 {
		return nil, errors.New("descifrar aes256gcm: clave AES-256: longitud inválida (esperada: 32 bytes)")
	}

	// ============================================================
	// 2. CREAR AES-256
	// ============================================================

	cifradorBloques, err := aes.NewCipher(clave)
	if err != nil {
		return nil, fmt.Errorf("descifrar aes256gcm: no se pudo inicializar el cifrador AES-256: %w", err)
	}

	// ============================================================
	// 3. CREAR AES-256-GCM
	// ============================================================

	inicializar, err := cipher.NewGCM(cifradorBloques)
	if err != nil {
		return nil, fmt.Errorf("descifrar aes256gcm: no se pudo inicializar el modo GCM: %w", err)
	}

	// ============================================================
	// 4. VALIDAR EL NONCE
	// ============================================================

	if len(nonce) != inicializar.NonceSize() {
		return nil, errors.New("descifrar aes256gcm: nonce: longitud inválida (esperada: 12 bytes)")
	}

	// ============================================================
	// 5. DESCIFRAR EL MENSAJE
	// ============================================================

	mensajeDescifrado, err := inicializar.Open(nil, nonce, datosCifrados, datosAutenticacion)
	if err != nil {
		return nil, fmt.Errorf("descifrar aes256gcm: no se pudo autenticar o descifrar el mensaje: %w", err)
	}

	// ============================================================
	// 6. DEVOLVER MENSAJE ORIGINAL
	// ============================================================
	
	return mensajeDescifrado, nil
}