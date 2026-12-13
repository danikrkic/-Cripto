import java.awt.image.BufferedImage;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Comparator;
import javax.imageio.ImageIO;

public class PruebaFinal {

    public static void main(String[] args) throws Exception {
        Path carpeta = Files.createTempDirectory("cripto-final-");
        try {
            probar(carpeta);
        } finally {
            try (var rutas = Files.walk(carpeta)) {
                for (Path ruta : rutas.sorted(Comparator.reverseOrder()).toList()) {
                    Files.deleteIfExists(ruta);
                }
            }
        }
    }

    private static void probar(Path carpeta) throws Exception {
        BufferedImage imagen = new BufferedImage(17, 13, BufferedImage.TYPE_INT_RGB);
        for (int y = 0; y < imagen.getHeight(); y++) {
            for (int x = 0; x < imagen.getWidth(); x++) {
                imagen.setRGB(x, y, (x * 13 << 16) | (y * 17 << 8) | ((x + y) * 7));
            }
        }
        byte[][] llavesAES = {LlavesSimetricas.generar("AES", 192),
            LlavesSimetricas.generar("AES", 256)};
        RSA[] llavesRSA = {new RSA(3072), new RSA(4096)};
        // Los tamanos restantes de llave que no cubria PruebaGeneral.
        int total = 0;
        for (String extension : new String[]{"bmp", "png", "jpg", "jpeg"}) {
            Path ruta = carpeta.resolve("original." + extension);
            if (!ImageIO.write(imagen, extension.equals("jpg") ? "jpeg" : extension,
                    ruta.toFile())) throw new IOException("No se pudo crear imagen");
            byte[] original = Imagen.leerBytes(ruta.toString());
            for (byte[] llave : llavesAES) {
                for (String modo : new String[]{"ECB", "CBC", "CFB"}) {
                    ArchivoCifrado archivo = GestorCifrado.cifrar(ruta, "AES", modo, llave);
                    comprobar(original, GestorCifrado.descifrar(persistir(archivo, carpeta), llave));
                    System.out.println("AES-" + archivo.getBits() + " " + modo + " " + extension + ": OK");
                    total++;
                }
            }
            for (RSA rsa : llavesRSA) {
                ArchivoCifrado archivo = GestorCifrado.cifrar(ruta, rsa.obtenerLlavePublica());
                comprobar(original, GestorCifrado.descifrar(persistir(archivo, carpeta), rsa.obtenerLlavePrivada()));
                System.out.println("RSA-" + archivo.getBits() + " OAEP " + extension + ": OK");
                total++;
            }
        }
        System.out.println("Combinaciones adicionales verificadas: " + total);

        byte[] datos = new byte[600];
        for (int i = 0; i < datos.length; i++) datos[i] = (byte) i;
        byte[] copia = datos.clone();
        Path salida = carpeta.resolve("vista.png");
        Visualizacion.guardar(datos, salida);
        BufferedImage vista = ImageIO.read(salida.toFile());
        if (vista.getWidth() != 512 || vista.getHeight() != 2) {
            throw new AssertionError("Dimensiones de vista previa");
        }
        for (int i = 0; i < datos.length; i++) {
            if (vista.getRaster().getSample(i % 512, i / 512, 0) != Byte.toUnsignedInt(datos[i])) {
                throw new AssertionError("Pixel de vista previa incorrecto");
            }
        }
        if (!Arrays.equals(copia, datos)) throw new AssertionError("Se modificaron los datos cifrados");
        BufferedImage limitada = Visualizacion.crear(new byte[512 * 512 + 1]);
        if (limitada.getWidth() != 512 || limitada.getHeight() != 512) {
            throw new AssertionError("Limite de vista previa incorrecto");
        }
        try {
            Visualizacion.guardar(datos, salida);
            throw new AssertionError("Se sobrescribio la vista previa");
        } catch (java.nio.file.FileAlreadyExistsException esperado) {
            System.out.println("Sobrescritura de vista previa: rechazada");
        }
        System.out.println("Vista previa PNG y conservacion de datos: OK");
        System.out.println("Pruebas finales completadas");
    }

    private static ArchivoCifrado persistir(ArchivoCifrado archivo, Path carpeta) throws IOException {
        Path ruta = carpeta.resolve("prueba.cripto");
        archivo.guardar(ruta);
        try {
            return ArchivoCifrado.cargar(ruta);
        } finally {
            Files.deleteIfExists(ruta);
        }
    }

    private static void comprobar(byte[] original, byte[] recuperado) {
        if (!Arrays.equals(original, recuperado) || !Hash.comparar(original, recuperado)) {
            throw new AssertionError("Recuperacion incorrecta");
        }
    }
}
