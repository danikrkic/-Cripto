import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

public class Hash {

    // Calcular SHA-256 como arreglo de bytes
    public static byte[] sha256(byte[] datos) {

        try {

            return MessageDigest
                .getInstance("SHA-256")
                .digest(datos);

        } catch (NoSuchAlgorithmException e) {

            throw new IllegalStateException(
                "SHA-256 no disponible", e
            );
        }
    }

    // Obtener el hash en hexadecimal
    public static String calcularSHA256(byte[] datos) {

        return HexFormat.of().formatHex(
            sha256(datos)
        );
    }

    // Comparar los hashes de dos arreglos
    public static boolean comparar(
            byte[] original, byte[] recuperado) {

        return MessageDigest.isEqual(
            sha256(original),
            sha256(recuperado)
        );
    }
}
