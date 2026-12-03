package com.SA.encriptacion;

/**
 * Contenedor inmutable de los datos criptográficos generados durante una operación.
 *
 * @param algorithm            algoritmo utilizado (ej. AES-256-GCM o RSA-2048-OAEP-SHA256)
 * @param ivOrNonceBase64      vector de inicialización (IV/nonce) en Base64, si aplica
 * @param cipherTextBase64     texto cifrado codificado en Base64
 * @param integrityDigestBase64 hash SHA-256 o firma digital en Base64 para validar integridad
 */
public record CryptoPayload(
        String algorithm,
        String ivOrNonceBase64,
        String cipherTextBase64,
        String integrityDigestBase64
) {
    /**
     * Devuelve una representación legible para consola o capturas de evidencia.
     *
     * @return texto formateado del payload
     */
    public String toFormattedReport() {
        StringBuilder sb = new StringBuilder();
        sb.append("Algoritmo          : ").append(algorithm).append(System.lineSeparator());
        if (ivOrNonceBase64 != null && !ivOrNonceBase64.isBlank()) {
            sb.append("IV / Nonce (Base64): ").append(ivOrNonceBase64).append(System.lineSeparator());
        }
        sb.append("Texto cifrado (B64): ").append(cipherTextBase64).append(System.lineSeparator());
        sb.append("Integridad (Base64): ").append(integrityDigestBase64);
        return sb.toString();
    }
}