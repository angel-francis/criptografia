package com.SA.encriptacion;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Base64;

/**
 * Servicio encargado de calcular y verificar la integridad de los mensajes
 * mediante resumen criptográfico SHA-256 y firma digital asimétrica RSA.
 */
public class IntegrityService {

    private static final String HASH_ALGORITHM = "SHA-256";
    private static final String SIGNATURE_ALGORITHM = "SHA256withRSA";

    /**
     * Calcula el resumen SHA-256 de un texto en UTF-8 y lo retorna en Base64.
     *
     * @param plainText texto original a resumir
     * @return digest SHA-256 codificado en Base64
     */
    public String computeSha256Base64(String plainText) {
        try {
            MessageDigest digest = MessageDigest.getInstance(HASH_ALGORITHM);
            byte[] hashBytes = digest.digest(plainText.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(hashBytes);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Error al calcular el hash SHA-256", e);
        }
    }

    /**
     * Verifica de forma constante en tiempo si un texto coincide con un digest SHA-256 esperado.
     *
     * @param plainText            texto a verificar
     * @param expectedDigestB64 digest SHA-256 esperado en Base64
     * @return {@code true} si el mensaje es íntegro; {@code false} en caso contrario
     */
    public boolean verifySha256(String plainText, String expectedDigestB64) {
        byte[] actual = computeSha256Base64(plainText).getBytes(StandardCharsets.UTF_8);
        byte[] expected = expectedDigestB64.getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(actual, expected);
    }

    /**
     * Genera una firma digital SHA256withRSA sobre el texto plano usando la llave privada.
     *
     * @param plainText  mensaje original
     * @param privateKey llave privada RSA del emisor
     * @return firma digital codificada en Base64
     */
    public String signMessage(String plainText, PrivateKey privateKey) {
        try {
            Signature signature = Signature.getInstance(SIGNATURE_ALGORITHM);
            signature.initSign(privateKey);
            signature.update(plainText.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(signature.sign());
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Error al firmar digitalmente el mensaje", e);
        }
    }

    /**
     * Valida la autenticidad e integridad de un mensaje mediante firma digital RSA.
     *
     * @param plainText         mensaje descifrado a validar
     * @param signatureBase64 firma en Base64
     * @param publicKey       llave pública RSA correspondiente
     * @return {@code true} si la firma es válida y el mensaje no fue alterado
     */
    public boolean verifySignature(String plainText, String signatureBase64, PublicKey publicKey) {
        try {
            Signature signature = Signature.getInstance(SIGNATURE_ALGORITHM);
            signature.initVerify(publicKey);
            signature.update(plainText.getBytes(StandardCharsets.UTF_8));
            byte[] signatureBytes = Base64.getDecoder().decode(signatureBase64);
            return signature.verify(signatureBytes);
        } catch (IllegalArgumentException | GeneralSecurityException e) {
            throw new CryptoException("Error al verificar la firma digital", e);
        }
    }
}