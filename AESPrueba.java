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

        System.out.println("\n== Padding PKCS#7 ==");
        HexFormat hex = HexFormat.of();
        verificar("13 bytes -> se agregan 03 03 03",
            hex.formatHex(AES.agregarPadding(new byte[13])).endsWith("030303")
                && AES.agregarPadding(new byte[13]).length == 16);
        verificar("16 bytes -> se agrega un bloque completo de 0x10",
            AES.agregarPadding(new byte[16]).length == 32
                && hex.formatHex(AES.agregarPadding(new byte[16])).endsWith("10".repeat(16)));
        for (int largo : new int[] {0, 1, 15, 16, 17, 31, 32}) {
            byte[] original = new byte[largo];
            Arrays.fill(original, (byte) 0x41);
            byte[] conPadding = AES.agregarPadding(original);
            verificar(largo + " bytes: múltiplo de 16 y se recupera igual",
                conPadding.length % 16 == 0
                    && Arrays.equals(original, AES.quitarPadding(conPadding)));
        }

        System.out.println("\n== Imagen COMPLETA con padding (" + datos.length + " bytes) ==");
        AES aesImagen = new AES(AES.generarLlave(256));
        byte[] ecb = Modos.ECB(AES.agregarPadding(datos), aesImagen, true);
        verificar("ECB cifra y recupera la imagen completa",
            Arrays.equals(datos, AES.quitarPadding(Modos.ECB(ecb, aesImagen, false))));
        byte[] iv = Modos.generarIV(aesImagen.tamBloque());
        byte[] cbc = Modos.CBC(AES.agregarPadding(datos), aesImagen, iv, true);
        verificar("CBC cifra y recupera la imagen completa",
            Arrays.equals(datos, AES.quitarPadding(Modos.CBC(cbc, aesImagen, iv, false))));

        System.out.println("\n== Rechazo de padding corrupto ==");
        rechazarPadding("último byte 00", bloqueQueTermina("00"));
        rechazarPadding("último byte 11 (17, más que un bloque)", bloqueQueTermina("11"));
        rechazarPadding("último byte ff", bloqueQueTermina("ff"));
        rechazarPadding("dice 02 pero el anterior no es 02", bloqueQueTermina("0102"));
        rechazarPadding("dice 03 pero solo hay 03 03", bloqueQueTermina("070303"));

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

    // Bloque de 16 bytes con 0x41 ('A') al inicio y los bytes finales indicados en hex
    private static byte[] bloqueQueTermina(String finalHex) {
        byte[] fin = HexFormat.of().parseHex(finalHex);
        byte[] bloque = new byte[16];
        Arrays.fill(bloque, (byte) 0x41);
        System.arraycopy(fin, 0, bloque, 16 - fin.length, fin.length);
        return bloque;
    }

    private static void rechazarPadding(String caso, byte[] datos) {
        try {
            AES.quitarPadding(datos);
            verificar(caso + " es rechazado", false);
        } catch (IllegalArgumentException e) {
            verificar(caso + " es rechazado (" + e.getMessage() + ")", true);
        } catch (Exception e) {
            verificar(caso + " es rechazado con IllegalArgumentException, no "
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
