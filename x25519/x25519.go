package x25519

import (
	"crypto/ecdh"
	"errors"
	"fmt"

	"github.com/opendesarrollo/encripta-go/aleatorio"
	"github.com/opendesarrollo/encripta-go/aes"
	"github.com/opendesarrollo/encripta-go/hkdf"
)

type PaqueteX25519 struct {
	ValorDatosAutenticados []byte
	ValorNonce             []byte
	ValorDatosCifrados     []byte
}


// GenerarLlavesX25519 genera un nuevo par de claves criptográficas
// utilizando X25519.
//
// La función obtiene 32 bytes aleatorios mediante
// aleatorio.BytesAleatorios(), los utiliza para crear una clave
// privada X25519 y calcula su clave pública correspondiente.
//
// El par generado puede utilizarse como un par de claves
// permanente o efímero, dependiendo de cómo se gestione.
//
// Devuelve:
//
//     llavePrivada
//         Clave privada X25519 que debe mantenerse secreta.
//
//     llavePublica
//         Clave pública X25519 correspondiente, que puede
//         compartirse con otros participantes.
//
//     error
//         Error ocurrido durante la generación de los bytes
//         aleatorios o la creación de la clave privada.
func GenerarLlavesX25519() (*ecdh.PrivateKey, *ecdh.PublicKey, error) {

	// ============================================================
	// 1. SELECCIONAR X25519
	// ============================================================

	curve := ecdh.X25519()

	// ============================================================
	// 2. GENERAR 32 BYTES ALEATORIOS
	// ============================================================

	datosAleatorios, err := aleatorio.BytesAleatorios(32)
	if err != nil {
		return nil, nil, err
	}

	// ============================================================
	// 3. CREAR LA CLAVE PRIVADA X25519
	// ============================================================

	llavePrivada, err := curve.NewPrivateKey(datosAleatorios)
	if err != nil {
		return nil, nil, fmt.Errorf("generar llaves x25519: no se pudo crear la clave privada: %w", err)
	}

	// ============================================================
	// 4. OBTENER LA CLAVE PÚBLICA X25519
	// ============================================================

	// La clave pública se obtiene matemáticamente
	// a partir de la clave privada.
	//
	llavePublica := llavePrivada.PublicKey()

	// ============================================================
	// 5. DEVOLVER LAS CLAVES
	// ============================================================

	return llavePrivada, llavePublica, nil
}


// PrepararPaqueteX25519 cifra un mensaje utilizando X25519,
// HKDF y AES-256-GCM.
//
// La función genera un nuevo par de claves X25519 efímero
// para cada operación de cifrado.
//
// Utiliza la clave privada efímera y la clave pública del
// receptor para calcular un secreto compartido mediante ECDH.
//
// A partir de ese secreto, HKDF deriva una clave de 32 bytes
// que se utiliza para cifrar el mensaje con AES-256-GCM.
//
// La clave pública efímera se utiliza como dato autenticado
// adicional (AAD) y se incluye en el paquete cifrado para
// que el receptor pueda calcular el mismo secreto compartido.
//
// Parámetros:
//
//     llavePublica
//         Clave pública X25519 del receptor, utilizada para
//         calcular el secreto compartido.
//
//     mensaje
//         Datos originales que se desean cifrar.
//
// Devuelve:
//
//     *PaqueteX25519
//         Paquete que contiene la clave pública efímera,
//         el nonce y los datos cifrados con su etiqueta
//         de autenticación AES-GCM.
//
//     error
//         Error ocurrido durante la generación de claves,
//         el acuerdo X25519, la derivación HKDF o el cifrado.
//
// La clave privada efímera y el secreto compartido
// no se incluyen en el paquete cifrado.
func PrepararPaqueteX25519(llavePublica *ecdh.PublicKey, mensaje []byte) (*PaqueteX25519, error) {

	// ============================================================
	// 1. VALIDAR LA CLAVE PÚBLICA DEL RECEPTOR
	// ============================================================

	if llavePublica == nil {
		return nil, errors.New("preparar paquete x25519: clave pública del receptor nula")
	}

	if llavePublica.Curve() != ecdh.X25519() {
		return nil, errors.New("preparar paquete x25519: clave pública no corresponde a X25519")
	}

	// ============================================================
	// 3. CREAR LA CLAVES EFIMERAS
	// ============================================================

	llavePrivadaEfimera, llavePublicaEfimera, err := GenerarLlavesX25519()
	if err != nil {
		return nil, err
	}

	// ============================================================
	// 6. OBTENER EL SECRETO COMPARTIDO X25519
	// ============================================================

	secretoCompartido, err := llavePrivadaEfimera.ECDH(llavePublica)
	if err != nil {
		return nil, fmt.Errorf("preparar paquete x25519: no se pudo obtener el secreto compartido: %w", err)
	}

	// ============================================================
	// 7. DERIVAR LA CLAVE AES-256
	// ============================================================

	claveAES, err := hkdf.DerivarClaveHkdfSha256(secretoCompartido, "", 32)

	if err != nil {
		return nil, err
	}

	// ============================================================
	// 8. CIFRAR EL MENSAJE CON AES-256-GCM
	// ============================================================

	nonce, datosCifrados, err := aes.CifrarAes256gcm(claveAES, mensaje, llavePublicaEfimera.Bytes())

	if err != nil {
		return nil, err
	}

	// ============================================================
	// 9. CONSTRUIR EL PAQUETE CIFRADO
	// ============================================================

	resultado := &PaqueteX25519{
		ValorDatosAutenticados: llavePublicaEfimera.Bytes(),
		ValorNonce: nonce,
		ValorDatosCifrados: datosCifrados,
	}

	// ============================================================
	// 10. DEVOLVER EL PAQUETE CIFRADO
	// ============================================================

	return resultado, nil
}


// RecuperarPaqueteX25519 descifra un paquete generado mediante
// X25519, HKDF y AES-256-GCM.
//
// La función reconstruye la clave pública efímera del emisor
// a partir de los bytes almacenados en el paquete cifrado.
//
// Utiliza esa clave pública y la clave privada del receptor
// para calcular mediante ECDH el mismo secreto compartido
// que se obtuvo durante el cifrado.
//
// A continuación, HKDF deriva nuevamente la misma clave
// AES-256 de 32 bytes, siempre que se utilicen los mismos
// parámetros de derivación.
//
// Finalmente, AES-256-GCM verifica la autenticidad de los
// datos utilizando la clave pública efímera como AAD y,
// si la verificación es correcta, recupera el mensaje.
//
// Parámetros:
//
//     llavePrivada
//         Clave privada X25519 del receptor, necesaria
//         para reconstruir el secreto compartido.
//
//     paqueteCifrado
//         Paquete que contiene la clave pública efímera,
//         el nonce y los datos cifrados con su etiqueta
//         de autenticación.
//
// Devuelve:
//
//     []byte
//         Mensaje original recuperado correctamente.
//
//     error
//         Error ocurrido durante la validación del paquete,
//         la reconstrucción de la clave pública efímera,
//         el acuerdo X25519, la derivación HKDF o el
//         descifrado y la verificación AES-GCM.
//
// Si la autenticación AES-GCM falla, la función devuelve
// un error y no entrega el mensaje descifrado.
func RecuperarPaqueteX25519(llavePrivada *ecdh.PrivateKey, paqueteCifrado *PaqueteX25519) ([]byte, error) {

	// ============================================================
	// 1. VALIDAR LA CLAVE PRIVADA
	// ============================================================

	if llavePrivada == nil {
		return nil, errors.New("recuperar paquete x25519: clave privada del receptor nula")
	}

	if llavePrivada.Curve() != ecdh.X25519() {
		return nil, errors.New("recuperar paquete x25519: clave privada no corresponde a X25519")
	}
	
	// ============================================================
	// 2. VALIDAR EL PAQUETE CIFRADO
	// ============================================================

	if paqueteCifrado == nil {
		return nil, errors.New("recuperar paquete x25519: paquete cifrado nulo")
	}

	// ============================================================
	// 12. SELECCIONAR X25519
	// ============================================================

	curve := ecdh.X25519()

	// ============================================================
	// 13. RECONSTRUIR LA CLAVE PÚBLICA EFÍMERA
	// ============================================================

	llavePublicaEfimera, err := curve.NewPublicKey(paqueteCifrado.ValorDatosAutenticados)

	if err != nil {
		return nil, fmt.Errorf("recuperar paquete x25519: no se pudo reconstruir la clave pública efímera: %w", err)
	}

	// ============================================================
	// 14. RECONSTRUIR EL SECRETO COMPARTIDO
	// ============================================================
	
	secretoCompartido, err := llavePrivada.ECDH(llavePublicaEfimera)

	if err != nil {
		return nil, fmt.Errorf("recuperar paquete x25519: no se pudo obtener el secreto compartido: %w", err)
	}

	// ============================================================
	// 15. DERIVAR NUEVAMENTE LA MISMA CLAVE AES-256
	// ============================================================

	claveAES, err := hkdf.DerivarClaveHkdfSha256(secretoCompartido, "", 32)

	if err != nil {
		return nil, err
	}

	// ============================================================
	// 16. DESCIFRAR CON AES-256-GCM
	// ============================================================

	mensajeDescifrado, err := aes.DescifrarAes256gcm(claveAES, paqueteCifrado.ValorNonce, paqueteCifrado.ValorDatosCifrados, paqueteCifrado.ValorDatosAutenticados)

	if err != nil {
		return nil, err
	}

	// ============================================================
	// 17. DEVOLVER EL MENSAJE ORIGINAL
	// ============================================================

	return mensajeDescifrado, nil
}