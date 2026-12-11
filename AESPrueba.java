import java.awt.image.BufferedImage;
import java.util.Arrays;
import java.util.HexFormat;

/**
 * Pruebas de la clase AES.
 * Ejecutar con: javac --release 21 *.java  y luego  java AESPrueba
 */
public class AESPrueba {

    private static int fallos = 0;

    public static void main(String[] args) throws Exception {
        System.out.println("== Vectores oficiales FIPS-197 (Apéndice C) ==");
        String texto = "00112233445566778899aabbccddeeff";
        probarVector("AES-128",
            "000102030405060708090a0b0c0d0e0f",
            texto, "69c4e0d86a7b0430d8cdb78070b4c55a");
        probarVector("AES-192",
            "000102030405060708090a0b0c0d0e0f1011121314151617",
            texto, "dda97ca4864cdfe06eaf70a0ec0d7191");
        probarVector("AES-256",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            texto, "8ea2b7ca516745bfeafc49904b496089");

        System.out.println("\n== Ida y vuelta con imagen.png en ECB ==");
        BufferedImage imagen = Imagen.cargar("imagen.png");
        byte[] datos = Imagen.extraerRGB(imagen);
        // Aún no hay padding: se usa solo la parte que forma bloques completos de 16
        byte[] completos = Arrays.copyOf(datos, datos.length - datos.length % 16);
        for (int bits : new int[] {128, 192, 256}) {
            AES aes = new AES(AES.generarLlave(bits));
            byte[] cifrados = Modos.ECB(completos, aes, true);
            byte[] descifrados = Modos.ECB(cifrados, aes, false);
            verificar("ECB con llave de " + bits + " bits recupera los datos",
                Arrays.equals(completos, descifrados)
                    && !Arrays.equals(completos, cifrados));
        }

        System.out.println("\n== Validación de llaves ==");
        esperarRechazo("llave null", null);
        esperarRechazo("llave vacía", new byte[0]);
        esperarRechazo("llave de 15 bytes", new byte[15]);
        esperarRechazo("llave de 17 bytes", new byte[17]);
        esperarRechazo("llave de 64 bytes", new byte[64]);

        System.out.println(fallos == 0
            ? "\nTodas las pruebas pasaron"
            : "\nPruebas fallidas: " + fallos);
    }

    private static void probarVector(String nombre, String llaveHex,
            String textoHex, String esperadoHex) throws Exception {
        HexFormat hex = HexFormat.of();
        AES aes = AES.desdeHex(llaveHex);
        byte[] cifrado = aes.cifrarBloque(hex.parseHex(textoHex));
        byte[] descifrado = aes.descifrarBloque(cifrado);
        verificar(nombre + " cifra igual que el estándar",
            hex.formatHex(cifrado).equals(esperadoHex));
        verificar(nombre + " descifra al texto original",
            hex.formatHex(descifrado).equals(textoHex));
    }

    private static void esperarRechazo(String caso, byte[] llave) {
        try {
            new AES(llave);
            verificar(caso + " es rechazada", false);
        } catch (IllegalArgumentException e) {
            verificar(caso + " es rechazada (" + e.getMessage() + ")", true);
        } catch (Exception e) {
            verificar(caso + " es rechazada con IllegalArgumentException, no "
                + e.getClass().getSimpleName(), false);
        }
    }

    private static void verificar(String descripcion, boolean ok) {
        System.out.println((ok ? "  [OK]    " : "  [FALLA] ") + descripcion);
        if (!ok) {
            fallos++;
        }
    }
}
