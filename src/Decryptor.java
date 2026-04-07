import javax.crypto.*;
import javax.crypto.spec.IvParameterSpec;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;

public class Decryptor {

    public static void main(String[] args) {
        String originalFile = "message.txt";

        try {
            String originalText = readFile(originalFile);
            System.out.println("Исходный текст message.txt:");
            System.out.println(originalText);

            // Загружаем ключ из KeyStore
            KeyStore keyStore = KeyStore.getInstance("JCEKS");
            try (FileInputStream fis = new FileInputStream("mykeystore.jceks")) {
                keyStore.load(fis, "storepass".toCharArray());
            }

            KeyStore.ProtectionParameter protParam = new KeyStore.PasswordProtection("keypass".toCharArray());
            SecretKey secretKey = (SecretKey) keyStore.getKey("aeskey", "keypass".toCharArray());

            System.out.println("Ключ загружен из KeyStore");
            System.out.println();

            System.out.println("Начало дешифрования");
            System.out.println();

            decryptAES(secretKey, "AES/ECB/PKCS5Padding", null,
                    "encrypted.dat.ecb", "decrypted_ecb.txt");
            decryptAES(secretKey, "AES/CBC/PKCS5Padding", loadIV("encrypted.dat.cbc.iv"),
                    "encrypted.dat.cbc", "decrypted_cbc.txt");
            decryptAES(secretKey, "AES/CFB/PKCS5Padding", loadIV("encrypted.dat.cfb.iv"),
                    "encrypted.dat.cfb", "decrypted_cfb.txt");
            decryptAES(secretKey, "AES/OFB/PKCS5Padding", loadIV("encrypted.dat.ofb.iv"),
                    "encrypted.dat.ofb", "decrypted_ofb.txt");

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

    private static IvParameterSpec loadIV(String ivFile) throws IOException, ClassNotFoundException {
        try (ObjectInputStream ois = new ObjectInputStream(new FileInputStream(ivFile))) {
            byte[] iv = (byte[]) ois.readObject();
            return new IvParameterSpec(iv);
        }
    }

    private static void decryptAES(SecretKey key, String transformation,
                                   IvParameterSpec iv, String inputFile, String outputFile) throws Exception {
        byte[] encryptedBytes = readBytesFromFile(inputFile);

        Cipher cipher = Cipher.getInstance(transformation);
        if (iv != null) {
            cipher.init(Cipher.DECRYPT_MODE, key, iv);
        } else {
            cipher.init(Cipher.DECRYPT_MODE, key);
        }

        byte[] decryptedBytes = cipher.doFinal(encryptedBytes);
        String decryptedText = new String(decryptedBytes, StandardCharsets.UTF_8);

        try (BufferedWriter writer = new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(outputFile), StandardCharsets.UTF_8))) {
            writer.write(decryptedText);
        }

        String mode = transformation.split("/")[1];
        System.out.println("\nРежим " + mode + ":");
        System.out.println("  Расшифрованный текст: " + decryptedText);
    }

    private static byte[] readBytesFromFile(String filePath) throws IOException {
        try (FileInputStream fis = new FileInputStream(filePath);
             BufferedInputStream bis = new BufferedInputStream(fis)) {
            byte[] data = new byte[fis.available()];
            bis.read(data);
            return data;
        }
    }
}