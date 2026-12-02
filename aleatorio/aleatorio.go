package aleatorio

import (
    "crypto/rand"
    "errors"
	"fmt"
)

// BytesAleatorios genera una secuencia de bytes aleatorios
// criptográficamente seguros.
//
// La función utiliza crypto/rand para obtener bytes aleatorios
// mediante el generador criptográfico del sistema operativo.
//
// Parámetros:
//
//   - longitud: cantidad de bytes aleatorios que se desea generar.
//     Debe ser un número entero mayor que cero.
//
// Valores de retorno:
//
//   - bytesAleatorios: secuencia de bytes aleatorios
//     con exactamente la longitud solicitada.
//
//   - error: error si la longitud solicitada es inválida.
//     Se conserva también el manejo del error de crypto/rand.Read.
//
// Seguridad:
//
// Los bytes generados pueden utilizarse para crear claves
// criptográficas, nonces, salts y otros valores que requieran
// aleatoriedad criptográficamente segura.
//
// La longitud debe seleccionarse de acuerdo con los requisitos
// de seguridad del algoritmo criptográfico que los utilizará.
func BytesAleatorios(longitud int) ([]byte, error) {
    if longitud <= 0 {
        return nil, errors.New("generar bytes aleatorios: longitud inválida (debe ser mayor que cero)")
    }

    bytesAleatorios := make([]byte, longitud)
    _, err := rand.Read(bytesAleatorios)
    if err != nil {
        return nil, fmt.Errorf("generar bytes aleatorios: no se pudieron generar los bytes aleatorios: %w", err)
    }

    return bytesAleatorios, nil
}