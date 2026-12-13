import java.awt.image.BufferedImage;
import java.util.Arrays;
import java.util.HexFormat;

/**
 * Pruebas de la clase DES.
 * Ejecutar con: javac --release 21 *.java  y luego  java DESPrueba
 */
public class DESPrueba {

    private static int fallos = 0;

    public static void main(String[] args) throws Exception {
        System.out.println("== Vectores de prueba conocidos de DES ==");
        // Ejemplo clásico del libro de Stallings / tutorial de Grabbe
        probarVector("Vector 1",
            "133457799bbcdff1", "0123456789abcdef", "85e813540f0ab405");
        // Ejemplo de Grabbe: un texto que se cifra a puros ceros
        probarVector("Vector 2",
            "0e329232ea6d0d73", "8787878787878787", "0000000000000000");

        System.out.println("\n== Ida y vuelta con imagen.png en ECB ==");
        BufferedImage imagen = Imagen.cargar("imagen.png");
        byte[] datos = Imagen.extraerRGB(imagen);
        // Aún no hay padding: se usa solo la parte que forma bloques completos de 8
        byte[] completos = Arrays.copyOf(datos, datos.length - datos.length % 8);
        DES des = new DES(DES.generarLlave());
        byte[] cifrados = Modos.ECB(completos, des, true);
        byte[] descifrados = Modos.ECB(cifrados, des, false);
        verificar("ECB recupera los datos con la llave " + des.getLlaveHex(),
            Arrays.equals(completos, descifrados)
                && !Arrays.equals(completos, cifrados));

        System.out.println("\n== Validación de llaves ==");
        esperarRechazo("llave null", null);
        esperarRechazo("llave vacía", new byte[0]);
        esperarRechazo("llave de 7 bytes", new byte[7]);
        esperarRechazo("llave de 16 bytes", new byte[16]);
        esperarRechazo("llave débil 0101010101010101",
            HexFormat.of().parseHex("0101010101010101"));

        System.out.println(fallos == 0
            ? "\nTodas las pruebas pasaron"
            : "\nPruebas fallidas: " + fallos);
    }

    private static void probarVector(String nombre, String llaveHex,
            String textoHex, String esperadoHex) throws Exception {
        HexFormat hex = HexFormat.of();
        DES des = DES.desdeHex(llaveHex);
        byte[] cifrado = des.cifrarBloque(hex.parseHex(textoHex));
        byte[] descifrado = des.descifrarBloque(cifrado);
        verificar(nombre + " cifra igual que el estándar",
            hex.formatHex(cifrado).equals(esperadoHex));
        verificar(nombre + " descifra al texto original",
            hex.formatHex(descifrado).equals(textoHex));
    }

    private static void esperarRechazo(String caso, byte[] llave) {
        try {
            new DES(llave);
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
