package com.SA.encriptacion;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Cipher;

/**
 * Implementación de cifrado y descifrado asimétrico utilizando RSA-2048
 * con relleno OAEP basado en SHA-256, complementado con firma digital para integridad.
 */
public class RsaOaepCipherService {

    private static final String KEY_ALGORITHM = "RSA";
    private static final String TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    private static final int RSA_KEY_SIZE_BITS = 2048;

    private final IntegrityService integrityService;

    /**
     * Construye el servicio inyectando el gestor de integridad.
     *
     * @param integrityService servicio de firma y verificación criptográfica
     */
    public RsaOaepCipherService(IntegrityService integrityService) {
        this.integrityService = integrityService;
    }

    /**
     * Genera un par de llaves RSA (pública y privada) de 2048 bits.
     *
     * @return par de llaves RSA
     */
    public KeyPair generateKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(KEY_ALGORITHM);
            generator.initialize(RSA_KEY_SIZE_BITS, new SecureRandom());
            return generator.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Error al generar el par de llaves RSA-2048", e);
        }
    }

    /**
     * Cifra un mensaje con la llave pública RSA y lo firma con la llave privada para integridad.
     *
     * @param plainText  mensaje original
     * @param publicKey  llave pública del destinatario
     * @param privateKey llave privada del emisor para firmar
     * @return {@link CryptoPayload} con texto cifrado y firma digital en Base64
     */
    public CryptoPayload encryptAndSign(String plainText, PublicKey publicKey, PrivateKey privateKey) {
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, publicKey);

            byte[] cipherBytes = cipher.doFinal(plainText.getBytes(StandardCharsets.UTF_8));
            String signatureB64 = integrityService.signMessage(plainText, privateKey);

            return new CryptoPayload(
                    "RSA-2048-OAEP-SHA256",
                    null,
                    Base64.getEncoder().encodeToString(cipherBytes),
                    signatureB64
            );
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Error durante el cifrado RSA-OAEP", e);
        }
    }

    /**
     * Descifra el mensaje con la llave privada RSA y verifica su firma digital con la llave pública.
     *
     * @param payload    datos cifrados y firma en Base64
     * @param privateKey llave privada del destinatario
     * @param publicKey  llave pública del emisor para validar la firma
     * @return mensaje descifrado tras verificar la integridad
     */
    public String decryptAndVerify(CryptoPayload payload, PrivateKey privateKey, PublicKey publicKey) {
        try {
            byte[] cipherBytes = Base64.getDecoder().decode(payload.cipherTextBase64());

            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, privateKey);

            byte[] plainBytes = cipher.doFinal(cipherBytes);
            String decryptedText = new String(plainBytes, StandardCharsets.UTF_8);

            boolean validSignature = integrityService.verifySignature(
                    decryptedText,
                    payload.integrityDigestBase64(),
                    publicKey
            );

            if (!validSignature) {
                throw new CryptoException("Fallo de integridad: la firma digital RSA no es válida.");
            }

            return decryptedText;
        } catch (IllegalArgumentException | GeneralSecurityException e) {
            throw new CryptoException("Error al descifrar o validar la firma en RSA-OAEP", e);
        }
    }
}