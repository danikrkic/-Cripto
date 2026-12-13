import java.awt.image.BufferedImage;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.PrivateKey;
import java.util.Arrays;
import java.util.Comparator;
import javax.imageio.ImageIO;

public class PruebaGeneral {

    public static void main(String[] args) throws Exception {
        Path carpeta = Files.createTempDirectory("cripto-general-");
        try {
            probar(carpeta);
        } finally {
            // Eliminar solo los archivos creados en la carpeta de pruebas.
            try (var rutas = Files.walk(carpeta)) {
                for (Path ruta : rutas.sorted(Comparator.reverseOrder()).toList()) {
                    Files.deleteIfExists(ruta);
                }
            }
        }
    }

    private static void probar(Path carpeta) throws Exception {
        String[] algoritmos = {"Hill", "DES", "AES"};
        int[] bits = {72, 56, 128};
        byte[][] llaves = new byte[3][];
        for (int i = 0; i < algoritmos.length; i++) {
            String algoritmo = algoritmos[i];
            byte[] llave = LlavesSimetricas.generar(algoritmo, bits[i]);
            Path ruta = carpeta.resolve(algoritmo + ".key");
            LlavesSimetricas.guardar(algoritmo, llave, ruta);
            llaves[i] = LlavesSimetricas.cargar(algoritmo, ruta);
            comprobar(Arrays.equals(llave, llaves[i]), "Llave guardada");
            comprobar(Arrays.equals(llave, LlavesSimetricas.desdeHex(algoritmo,
                LlavesSimetricas.aHex(llave))), "Llave hexadecimal");
            System.out.println(algoritmo + " importacion/exportacion de llave: OK");
        }
        RSA rsa = new RSA(2048);
        Path publica = carpeta.resolve("publica.key");
        Path privada = carpeta.resolve("privada.key");
        rsa.guardarLlaves(publica, privada);
        PublicKey llavePublica = RSA.cargarPublica(publica);
        PrivateKey llavePrivada = RSA.cargarPrivada(privada);

        BufferedImage imagen = new BufferedImage(17, 13, BufferedImage.TYPE_INT_RGB);
        for (int y = 0; y < imagen.getHeight(); y++) {
            for (int x = 0; x < imagen.getWidth(); x++) {
                imagen.setRGB(x, y, (x * 13 << 16) | (y * 17 << 8) | ((x + y) * 7));
            }
        }
        int total = 0;
        for (String extension : new String[]{"bmp", "png", "jpg", "jpeg"}) {
            Path ruta = carpeta.resolve("original." + extension);
            String formato = extension.equals("jpg") ? "jpeg" : extension;
            if (!ImageIO.write(imagen, formato, ruta.toFile())) {
                throw new IOException("No se pudo crear la imagen de prueba");
            }
            byte[] original = Imagen.leerBytes(ruta.toString());
            for (int i = 0; i < algoritmos.length; i++) {
                for (String modo : new String[]{"ECB", "CBC", "CFB"}) {
                    String nombre = algoritmos[i] + " " + modo + " " + extension;
                    ArchivoCifrado archivo = GestorCifrado.cifrar(ruta, algoritmos[i], modo, llaves[i]);
                    ArchivoCifrado cargado = guardarYCargar(archivo, carpeta);
                    byte[] recuperado = GestorCifrado.descifrar(cargado, llaves[i]);
                    verificar(original, recuperado, cargado, ruta, formato, carpeta);
                    System.out.println(nombre + ": OK");
                    total++;
                }
            }
            ArchivoCifrado archivo = GestorCifrado.cifrar(ruta, llavePublica);
            ArchivoCifrado cargado = guardarYCargar(archivo, carpeta);
            verificar(original, GestorCifrado.descifrar(cargado, llavePrivada), cargado,
                ruta, formato, carpeta);
            System.out.println("RSA OAEP " + extension + ": OK");
            total++;
        }
        System.out.println("Combinaciones de imagen verificadas: " + total);

        Path ruta = carpeta.resolve("original.png");
        ArchivoCifrado archivo = GestorCifrado.cifrar(ruta, "AES", "CFB", llaves[2]);
        byte[] otra = llaves[2].clone();
        otra[0] ^= 1;
        rechazar(() -> GestorCifrado.descifrar(archivo, otra), "Llave AES incorrecta");
        rechazar(() -> GestorCifrado.descifrar(archivo, new byte[24]), "Tamano de llave incompatible");
        byte[] alterado = archivo.getDatos();
        alterado[0] ^= 1;
        ArchivoCifrado corrupto = new ArchivoCifrado(archivo.getAlgoritmo(), archivo.getModo(),
            archivo.getNombre(), archivo.getFormato(), archivo.getBits(), archivo.getLongitudOriginal(),
            archivo.getIV(), archivo.getHash(), alterado);
        rechazar(() -> GestorCifrado.descifrar(corrupto, llaves[2]), "Cifrado alterado");
        rechazar(() -> GestorCifrado.cifrar(ruta, "AES", "OAEP", llaves[2]), "Modo incompatible");
        rechazar(() -> LlavesSimetricas.desdeHex("Hill", "000000000000000000"), "Llave Hill no invertible");
        rechazar(() -> Padding.quitar(new byte[16], 16), "Padding invalido");
        Path texto = carpeta.resolve("falsa.png");
        Files.writeString(texto, "No es una imagen");
        rechazar(() -> GestorCifrado.cifrar(texto, "AES", "CBC", llaves[2]), "Imagen invalida");
        ArchivoCifrado cifradoRSA = GestorCifrado.cifrar(ruta, llavePublica);
        RSA otroRSA = new RSA(2048);
        rechazar(() -> GestorCifrado.descifrar(cifradoRSA, otroRSA.obtenerLlavePrivada()), "Llave RSA incorrecta");
        System.out.println("Pruebas generales completadas");
    }

    private static ArchivoCifrado guardarYCargar(ArchivoCifrado archivo, Path carpeta)
            throws IOException {
        Path ruta = carpeta.resolve("imagen.cripto");
        archivo.guardar(ruta);
        ArchivoCifrado cargado = ArchivoCifrado.cargar(ruta);
        Files.delete(ruta);
        return cargado;
    }

    private static void verificar(byte[] original, byte[] recuperado,
            ArchivoCifrado archivo, Path rutaOriginal, String formato, Path carpeta)
            throws IOException {
        comprobar(Arrays.equals(original, recuperado), "Bytes originales");
        comprobar(Hash.comparar(original, recuperado), "SHA-256");
        comprobar(archivo.getFormato().equals(formato), "Formato");
        comprobar(archivo.getNombre().equals(rutaOriginal.getFileName().toString()), "Nombre original");
        Path salida = carpeta.resolve("recuperada." + formato);
        Imagen.guardarBytes(recuperado, salida.toString());
        comprobar(Arrays.equals(original, Imagen.leerBytes(salida.toString())), "Archivo guardado");
        BufferedImage a = Imagen.cargar(rutaOriginal.toString());
        BufferedImage b = Imagen.cargar(salida.toString());
        comprobar(a.getWidth() == b.getWidth() && a.getHeight() == b.getHeight(), "Dimensiones");
        comprobar(Arrays.equals(Imagen.extraerRGB(a), Imagen.extraerRGB(b)), "RGB");
        Files.delete(salida);
    }

    private static void comprobar(boolean condicion, String mensaje) {
        if (!condicion) throw new AssertionError(mensaje);
    }

    private interface Operacion { void ejecutar() throws Exception; }

    private static void rechazar(Operacion operacion, String nombre) throws Exception {
        try {
            operacion.ejecutar();
            throw new AssertionError(nombre + ": aceptado");
        } catch (IllegalArgumentException | GeneralSecurityException | IOException esperado) {
            System.out.println(nombre + ": rechazada");
        }
    }
}
