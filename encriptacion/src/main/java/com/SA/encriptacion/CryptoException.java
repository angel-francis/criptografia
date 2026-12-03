package com.SA.encriptacion;

/**
 * Excepción de dominio lanzada cuando ocurre un fallo durante
 * la generación de llaves, el cifrado, el descifrado o la validación de integridad.
 */
public class CryptoException extends RuntimeException {

    /**
     * Crea una excepción con mensaje descriptivo.
     *
     * @param message detalle del error ocurrido
     */
    public CryptoException(String message) {
        super(message);
    }

    /**
     * Crea una excepción envolviendo una causa técnica subyacente.
     *
     * @param message detalle del error ocurrido
     * @param cause   excepción original
     */
    public CryptoException(String message, Throwable cause) {
        super(message, cause);
    }
}