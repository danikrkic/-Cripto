import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.util.HexFormat;

public class LlavesSimetricas {

    // Todas las llaves se representan como bytes.
    public static byte[] generar(String algoritmo, int bits)
            throws GeneralSecurityException {
        switch (algoritmo) {
            case "Hill":
                if (bits != 72) throw new IllegalArgumentException("Hill requiere 72 bits de representacion");
                int[][] matriz = Hill.generarLlave();
                byte[] llave = new byte[9];
                for (int i = 0; i < 9; i++) {
                    llave[i] = (byte) matriz[i / 3][i % 3];
                }
                return llave;
            case "DES":
                if (bits != 56) throw new IllegalArgumentException("DES requiere 56 bits efectivos");
                return DES.generarLlave();
            case "AES":
                return AES.generarLlave(bits);
            default:
                throw new IllegalArgumentException("Algoritmo simetrico no permitido");
        }
    }

    // Crear y validar un cifrador a partir de su llave.
    public static CifradoBloque crear(String algoritmo, byte[] llave)
            throws GeneralSecurityException {
        if (llave == null) throw new IllegalArgumentException("Falta la llave");
        switch (algoritmo) {
            case "Hill":
                if (llave.length != 9) throw new IllegalArgumentException("Hill requiere 9 bytes");
                int[][] matriz = new int[3][3];
                for (int i = 0; i < 9; i++) {
                    matriz[i / 3][i % 3] = Byte.toUnsignedInt(llave[i]);
                }
                return new Hill(matriz);
            case "DES": return new DES(llave);
            case "AES": return new AES(llave);
            default: throw new IllegalArgumentException("Algoritmo simetrico no permitido");
        }
    }

    public static int bitsLlave(String algoritmo, byte[] llave) {
        if (llave == null) throw new IllegalArgumentException("Falta la llave");
        switch (algoritmo) {
            case "Hill":
                if (llave.length == 9) return 72;
                break;
            case "DES":
                if (llave.length == 8) return 56;
                break;
            case "AES":
                if (llave.length == 16 || llave.length == 24 || llave.length == 32) {
                    return llave.length * 8;
                }
                break;
        }
        throw new IllegalArgumentException("Algoritmo o longitud de llave incorrectos");
    }

    public static String aHex(byte[] llave) {
        return HexFormat.of().formatHex(llave);
    }

    public static byte[] desdeHex(String algoritmo, String texto)
            throws GeneralSecurityException {
        byte[] llave = HexFormat.of().parseHex(texto.strip());
        crear(algoritmo, llave);
        return llave;
    }

    // Los archivos de llave son binarios y NO estan protegidos por contrasena.
    public static void guardar(String algoritmo, byte[] llave, Path ruta)
            throws IOException, GeneralSecurityException {
        crear(algoritmo, llave);
        Files.write(ruta, llave, StandardOpenOption.CREATE_NEW);
    }

    public static byte[] cargar(String algoritmo, Path ruta)
            throws IOException, GeneralSecurityException {
        if (Files.size(ruta) > 32) throw new IOException("Archivo de llave demasiado grande");
        byte[] llave = Files.readAllBytes(ruta);
        crear(algoritmo, llave);
        return llave;
    }
}
