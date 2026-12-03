package com.SA.encriptacion;

import java.security.KeyPair;
import java.util.Scanner;
import javax.crypto.SecretKey;

/**
 * Clase principal del proyecto {@code encriptacion} para ejecutar y evidenciar
 * el cifrado y descifrado simétrico (AES-256-GCM) y asimétrico (RSA-2048-OAEP)
 * con validación de integridad en Java 25.
 */
public class EncriptacionApplication {

    public static void main(String[] args) {
        IntegrityService integrityService = new IntegrityService();
        AesGcmCipherService aesService = new AesGcmCipherService(integrityService);
        RsaOaepCipherService rsaService = new RsaOaepCipherService(integrityService);

        try (Scanner scanner = new Scanner(System.in)) {
            System.out.println("=== PROYECTO ENCRIPTACION (com.SA.encriptacion - JAVA 25) ===");
            System.out.print("Ingrese el mensaje a proteger: ");
            String originalMessage = scanner.nextLine();

            if (originalMessage == null || originalMessage.isBlank()) {
                System.out.println("El mensaje no puede estar vacío.");
                return;
            }

            System.out.println("\n--- 1. MENSAJE ORIGINAL ---");
            System.out.println(originalMessage);

            // --- CIFRADO Y DESCIFRADO SIMÉTRICO (AES-256-GCM) ---
            SecretKey aesKey = aesService.generateKey();
            CryptoPayload aesPayload = aesService.encrypt(originalMessage, aesKey);
            String aesDecrypted = aesService.decryptAndVerify(aesPayload, aesKey);

            System.out.println("\n--- 2. CIFRADO SIMETRICO (AES-256-GCM) ---");
            System.out.println(aesPayload.toFormattedReport());
            System.out.println("Mensaje descifrado : " + aesDecrypted);
            System.out.println("Integridad validada: OK (SHA-256 + tag GCM verificados)");

            // --- CIFRADO Y DESCIFRADO ASIMÉTRICO (RSA-2048-OAEP) ---
            KeyPair rsaKeyPair = rsaService.generateKeyPair();
            CryptoPayload rsaPayload = rsaService.encryptAndSign(
                    originalMessage,
                    rsaKeyPair.getPublic(),
                    rsaKeyPair.getPrivate()
            );
            String rsaDecrypted = rsaService.decryptAndVerify(
                    rsaPayload,
                    rsaKeyPair.getPrivate(),
                    rsaKeyPair.getPublic()
            );

            System.out.println("\n--- 3. CIFRADO ASIMETRICO (RSA-2048-OAEP) ---");
            System.out.println(rsaPayload.toFormattedReport());
            System.out.println("Mensaje descifrado : " + rsaDecrypted);
            System.out.println("Integridad validada: OK (Firma SHA256withRSA verificada)");

        } catch (CryptoException e) {
            System.err.println("Error criptográfico: " + e.getMessage());
        }
    }
}