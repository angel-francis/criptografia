package com.SA.encriptacion;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Implementación de cifrado y descifrado simétrico utilizando AES-256 en modo GCM
 * (Galois/Counter Mode), que provee confidencialidad y autenticación del cifrado.
 */
public class AesGcmCipherService {

    private static final String KEY_ALGORITHM = "AES";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int AES_KEY_SIZE_BITS = 256;
    private static final int GCM_IV_LENGTH_BYTES = 12;
    private static final int GCM_TAG_LENGTH_BITS = 128;

    private final SecureRandom secureRandom = new SecureRandom();
    private final IntegrityService integrityService;

    /**
     * Construye el servicio inyectando el gestor de integridad.
     *
     * @param integrityService servicio para cálculo/verificación de digest SHA-256
     */
    public AesGcmCipherService(IntegrityService integrityService) {
        this.integrityService = integrityService;
    }

    /**
     * Genera una llave simétrica AES de 256 bits criptográficamente segura.
     *
     * @return clave secreta AES
     */
    public SecretKey generateKey() {
        try {
            KeyGenerator keyGenerator = KeyGenerator.getInstance(KEY_ALGORITHM);
            keyGenerator.init(AES_KEY_SIZE_BITS, secureRandom);
            return keyGenerator.generateKey();
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Error al generar la clave AES-256", e);
        }
    }

    /**
     * Cifra un texto plano con AES-256-GCM generando un IV aleatorio por cada operación.
     *
     * @param plainText mensaje original
     * @param secretKey clave simétrica AES
     * @return objeto {@link CryptoPayload} con IV, texto cifrado y hash SHA-256 en Base64
     */
    public CryptoPayload encrypt(String plainText, SecretKey secretKey) {
        try {
            byte[] iv = new byte[GCM_IV_LENGTH_BYTES];
            secureRandom.nextBytes(iv);

            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv);
            cipher.init(Cipher.ENCRYPT_MODE, secretKey, spec);

            byte[] cipherBytes = cipher.doFinal(plainText.getBytes(StandardCharsets.UTF_8));
            String hashB64 = integrityService.computeSha256Base64(plainText);

            return new CryptoPayload(
                    "AES-256-GCM",
                    Base64.getEncoder().encodeToString(iv),
                    Base64.getEncoder().encodeToString(cipherBytes),
                    hashB64
            );
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Error durante el cifrado AES-GCM", e);
        }
    }

    /**
     * Descifra un {@link CryptoPayload} con AES-256-GCM y valida la integridad del texto resultante.
     *
     * @param payload   datos cifrados con IV y hash esperado
     * @param secretKey clave simétrica AES
     * @return texto plano recuperado tras validar la integridad
     */
    public String decryptAndVerify(CryptoPayload payload, SecretKey secretKey) {
        try {
            byte[] iv = Base64.getDecoder().decode(payload.ivOrNonceBase64());
            byte[] cipherBytes = Base64.getDecoder().decode(payload.cipherTextBase64());

            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv);
            cipher.init(Cipher.DECRYPT_MODE, secretKey, spec);

            byte[] plainBytes = cipher.doFinal(cipherBytes);
            String decryptedText = new String(plainBytes, StandardCharsets.UTF_8);

            if (!integrityService.verifySha256(decryptedText, payload.integrityDigestBase64())) {
                throw new CryptoException("Fallo de integridad: el hash SHA-256 del mensaje no coincide.");
            }

            return decryptedText;
        } catch (IllegalArgumentException | GeneralSecurityException e) {
            throw new CryptoException("Error al descifrar o validar integridad en AES-GCM", e);
        }
    }
}