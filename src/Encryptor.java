import javax.crypto.*;
import javax.crypto.spec.IvParameterSpec;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.*;

public class Encryptor {

    public static void main(String[] args) {
        String inputFile = "message.txt";
        String encryptedFile = "encrypted.dat";

        try {
            String plainText = readFile(inputFile);

            System.out.println();
            System.out.println("Программа шифрования");
            System.out.println();
            System.out.println("Исходный текст из файла " + inputFile + ":");
            System.out.println(plainText);
            System.out.println();

            // Работа с KeyStore
            KeyStore keyStore = KeyStore.getInstance("JCEKS");
            File ksFile = new File("mykeystore.jceks");

            if (ksFile.exists()) {
                try (FileInputStream fis = new FileInputStream(ksFile)) {
                    keyStore.load(fis, "storepass".toCharArray());
                }
            } else {
                keyStore.load(null, "storepass".toCharArray());
            }

            // Получаем или создаем ключ
            SecretKey secretKey;
            if (keyStore.containsAlias("aeskey")) {
                KeyStore.ProtectionParameter protParam = new KeyStore.PasswordProtection("keypass".toCharArray());
                SecretKey key = (SecretKey) keyStore.getKey("aeskey", "keypass".toCharArray());
                secretKey = key;
                System.out.println("Ключ загружен из KeyStore");
            } else {
                KeyGenerator keyGen = KeyGenerator.getInstance("AES");
                keyGen.init(128);
                secretKey = keyGen.generateKey();

                KeyStore.SecretKeyEntry keyEntry = new KeyStore.SecretKeyEntry(secretKey);
                KeyStore.ProtectionParameter protParam = new KeyStore.PasswordProtection("keypass".toCharArray());
                keyStore.setEntry("aeskey", keyEntry, protParam);

                try (FileOutputStream fos = new FileOutputStream("mykeystore.jceks")) {
                    keyStore.store(fos, "storepass".toCharArray());
                }
                System.out.println("Создан и сохранен новый ключ в KeyStore");
            }
            System.out.println();

            System.out.println("Начало шифрования:");
            System.out.println("─────────────────────────────────────────────────");

            encryptAES(plainText, secretKey, "AES/ECB/PKCS5Padding", null, encryptedFile + ".ecb");
            encryptAES(plainText, secretKey, "AES/CBC/PKCS5Padding", generateIV(), encryptedFile + ".cbc");
            encryptAES(plainText, secretKey, "AES/CFB/PKCS5Padding", generateIV(), encryptedFile + ".cfb");
            encryptAES(plainText, secretKey, "AES/OFB/PKCS5Padding", generateIV(), encryptedFile + ".ofb");

            System.out.println("─────────────────────────────────────────────────");
            System.out.println("Шифрование завершено!");
            System.out.println();

        } catch (Exception e) {
            System.out.println("Ошибка: " + e.getMessage());
            e.printStackTrace();
        }
    }

    private static String readFile(String filePath) throws IOException {
        StringBuilder content = new StringBuilder();
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(new FileInputStream(filePath), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (content.length() > 0) {
                    content.append("\n");
                }
                content.append(line);
            }
        }
        return content.toString();
    }

    private static IvParameterSpec generateIV() {
        byte[] iv = new byte[16];
        SecureRandom random = new SecureRandom();
        random.nextBytes(iv);
        return new IvParameterSpec(iv);
    }

    private static void encryptAES(String plainText, SecretKey key, String transformation,
                                   IvParameterSpec iv, String outputFile) throws Exception {
        Cipher cipher = Cipher.getInstance(transformation);

        if (iv != null) {
            cipher.init(Cipher.ENCRYPT_MODE, key, iv);
            saveIV(iv, outputFile + ".iv");
        } else {
            cipher.init(Cipher.ENCRYPT_MODE, key);
        }

        byte[] encryptedBytes = cipher.doFinal(plainText.getBytes(StandardCharsets.UTF_8));

        try (FileOutputStream fos = new FileOutputStream(outputFile)) {
            fos.write(encryptedBytes);
        }

        String mode = transformation.split("/")[1];
        System.out.println("  Режим " + mode + " → " + outputFile);
    }

    private static void saveIV(IvParameterSpec iv, String ivFile) throws IOException {
        try (ObjectOutputStream oos = new ObjectOutputStream(new FileOutputStream(ivFile))) {
            oos.writeObject(iv.getIV());
        }
    }
}