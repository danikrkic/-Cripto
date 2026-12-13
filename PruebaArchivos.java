import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.awt.image.BufferedImage;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import javax.imageio.ImageIO;

public class PruebaArchivos {

    public static void main(String[] args) throws Exception {
        // Probar llaves aleatorias y la copia defensiva
        byte[] bloque = {0, (byte) 200, (byte) 255};
        for (int i = 0; i < 100; i++) {
            Hill hill = new Hill(Hill.generarLlave());
            int[][] llave = hill.getLlave();
            Hill copia = new Hill(llave);
            llave[0][0] ^= 1;
            comprobar(Arrays.equals(bloque,
                copia.descifrarBloque(hill.cifrarBloque(bloque))),
                "Llave Hill");
        }
        System.out.println("100 llaves Hill y copias: OK");
        try {
            new Hill(new int[3][3]);
            throw new AssertionError("Acepto una matriz no invertible");
        } catch (IllegalArgumentException esperado) {
            System.out.println("Matriz no invertible: rechazada");
        }

        // Crear una imagen pequena en memoria para las pruebas
        BufferedImage imagen = new BufferedImage(32, 32,
            BufferedImage.TYPE_INT_RGB);
        for (int y = 0; y < imagen.getHeight(); y++) {
            for (int x = 0; x < imagen.getWidth(); x++) {
                imagen.setRGB(x, y, (x * 7 << 16) | (y * 7 << 8) | ((x + y) * 4));
            }
        }
        ByteArrayOutputStream salida = new ByteArrayOutputStream();
        if (!ImageIO.write(imagen, "png", salida)) {
            throw new IOException("No se pudo crear PNG de prueba");
        }
        byte[] original = salida.toByteArray();
        Path temporal = Files.createTempDirectory("cripto-archivos-");
        Path ruta = temporal.resolve("prueba.cripto");

        try {
            CifradoBloque[] algoritmos = {
                new Hill(Hill.generarLlave()),
                new DES(DES.generarLlave()),
                new AES(AES.generarLlave(128))
            };
            String[] nombres = {"Hill", "DES", "AES"};
            int[] bits = {72, 56, 128};

            for (int i = 0; i < algoritmos.length; i++) {
                CifradoBloque algoritmo = algoritmos[i];
                int tam = algoritmo.tamBloque();
                for (String modo : new String[]{"ECB", "CBC", "CFB"}) {
                    byte[] iv = modo.equals("ECB") ? new byte[0] : Modos.generarIV(tam);
                    byte[] datos = modo.equals("CFB") ? original : Padding.agregar(original, tam);
                    byte[] cifrado = procesar(datos, algoritmo, modo, iv, true);
                    ArchivoCifrado archivo = new ArchivoCifrado(nombres[i], modo,
                        "prueba.png", "png", bits[i], original.length, iv,
                        Hash.sha256(original), cifrado);
                    archivo.guardar(ruta);
                    ArchivoCifrado cargado = ArchivoCifrado.cargar(ruta);
                    verificarMetadatos(archivo, cargado);
                    byte[] recuperado = procesar(cargado.getDatos(), algoritmo,
                        cargado.getModo(), cargado.getIV(), false);
                    if (!modo.equals("CFB")) recuperado = Padding.quitar(recuperado, tam);
                    verificarRecuperacion(original, recuperado, cargado);
                    Files.delete(ruta);
                    System.out.println(nombres[i] + " " + modo + ": OK");
                }
            }

            RSA rsa = new RSA(2048);
            byte[] cifrado = rsa.cifrarOAEP(original);
            ArchivoCifrado archivo = new ArchivoCifrado("RSA", "OAEP", "prueba.png",
                "png", rsa.bitsLlave(), original.length, new byte[0],
                Hash.sha256(original), cifrado);
            archivo.guardar(ruta);
            ArchivoCifrado cargado = ArchivoCifrado.cargar(ruta);
            verificarMetadatos(archivo, cargado);
            verificarRecuperacion(original, rsa.descifrarOAEP(cargado.getDatos()), cargado);
            System.out.println("RSA OAEP: OK");

            try {
                archivo.guardar(ruta);
                throw new AssertionError("Sobrescritura permitida");
            } catch (java.nio.file.FileAlreadyExistsException esperado) {
                System.out.println("Sobrescritura: rechazada");
            }
            byte[] contenido = Files.readAllBytes(ruta);
            Files.write(ruta, Arrays.copyOf(contenido, contenido.length - 1));
            comprobarRechazo(ruta, "Archivo truncado");
            Files.write(ruta, Arrays.copyOf(contenido, contenido.length + 1));
            comprobarRechazo(ruta, "Bytes adicionales");
            contenido[0] ^= 1;
            Files.write(ruta, contenido);
            comprobarRechazo(ruta, "Identificador incorrecto");
            try {
                new ArchivoCifrado("AES", "CBC", "prueba.png", "png", 128,
                    original.length, new byte[3], Hash.sha256(original),
                    new byte[Padding.agregar(original, 16).length]);
                throw new AssertionError("IV incorrecto aceptado");
            } catch (IllegalArgumentException esperado) {
                System.out.println("IV incorrecto: rechazado");
            }
        } finally {
            Files.deleteIfExists(ruta);
            Files.deleteIfExists(temporal);
        }
        System.out.println("Pruebas de archivos completadas");
    }

    private static byte[] procesar(byte[] datos, CifradoBloque algoritmo,
            String modo, byte[] iv, boolean cifrar) throws Exception {
        switch (modo) {
            case "ECB": return Modos.ECB(datos, algoritmo, cifrar);
            case "CBC": return Modos.CBC(datos, algoritmo, iv, cifrar);
            case "CFB": return Modos.CFB(datos, algoritmo, iv, cifrar);
            default: throw new IllegalArgumentException("Modo incorrecto");
        }
    }

    private static void verificarMetadatos(ArchivoCifrado a, ArchivoCifrado b) {
        comprobar(a.getAlgoritmo().equals(b.getAlgoritmo())
            && a.getModo().equals(b.getModo()) && a.getNombre().equals(b.getNombre())
            && a.getFormato().equals(b.getFormato()) && a.getBits() == b.getBits()
            && a.getLongitudOriginal() == b.getLongitudOriginal()
            && Arrays.equals(a.getIV(), b.getIV()) && Arrays.equals(a.getHash(), b.getHash())
            && Arrays.equals(a.getDatos(), b.getDatos()), "Metadatos y cifrado");
    }

    private static void verificarRecuperacion(byte[] original, byte[] recuperado,
            ArchivoCifrado archivo) {
        comprobar(Arrays.equals(original, recuperado)
            && Arrays.equals(archivo.getHash(), Hash.sha256(recuperado)), "Recuperacion");
    }

    private static void comprobarRechazo(Path ruta, String nombre) throws IOException {
        try {
            ArchivoCifrado.cargar(ruta);
            throw new AssertionError(nombre + ": aceptado");
        } catch (IOException esperado) {
            System.out.println(nombre + ": rechazado");
        }
    }

    private static void comprobar(boolean valido, String nombre) {
        if (!valido) throw new AssertionError(nombre + ": fallo");
    }
}
