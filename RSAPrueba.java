import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.HexFormat;
import javax.imageio.ImageIO;
import java.io.ByteArrayInputStream;

public class RSAPrueba {

    private static void comprobar(boolean condicion, String prueba) {
        if (!condicion) {
            throw new AssertionError("FALLO: " + prueba);
        }
        System.out.println("OK: " + prueba);
    }

    private static byte[] hash(byte[] datos) throws GeneralSecurityException {
        return MessageDigest.getInstance("SHA-256").digest(datos);
    }

    private static void probarDatos(RSA rsa, byte[] original, String nombre)
            throws GeneralSecurityException {
        byte[] cifrado = rsa.cifrarOAEP(original);
        byte[] recuperado = rsa.descifrarOAEP(cifrado);
        int bloques = (original.length + rsa.tamBloqueOAEP() - 1)
                       / rsa.tamBloqueOAEP();
        comprobar(cifrado.length == bloques * rsa.tamBloqueCifrado()
                  && Arrays.equals(original, recuperado), nombre);
    }

    // Crear imagenes pequenas, sin depender de archivos externos
    private static byte[] crearImagen(String formato) throws IOException {
        BufferedImage imagen = new BufferedImage(32, 24, BufferedImage.TYPE_INT_RGB);
        for (int y = 0; y < imagen.getHeight(); y++) {
            for (int x = 0; x < imagen.getWidth(); x++) {
                int rojo = x * 7;
                int verde = y * 9;
                int azul = (x + y) * 4;
                imagen.setRGB(x, y, (rojo << 16) | (verde << 8) | azul);
            }
        }
        ByteArrayOutputStream salida = new ByteArrayOutputStream();
        if (!ImageIO.write(imagen, formato, salida)) {
            throw new IOException("Formato no disponible: " + formato);
        }
        return salida.toByteArray();
    }

    private static void probarImagen(PublicKey publica, PrivateKey privada,
                                     byte[] original, String nombre) throws Exception {
        BufferedImage imagen = ImageIO.read(new ByteArrayInputStream(original));
        comprobar(imagen != null, nombre + ": lectura de imagen");
        byte[] cifrado = RSA.cifrarOAEP(original, publica);
        byte[] recuperado = RSA.descifrarOAEP(cifrado, privada);
        BufferedImage resultado = ImageIO.read(new ByteArrayInputStream(recuperado));
        comprobar(Arrays.equals(original, recuperado)
                  && Arrays.equals(hash(original), hash(recuperado)),
                  nombre + ": bytes y SHA-256");
        comprobar(resultado != null && imagen.getWidth() == resultado.getWidth()
                  && imagen.getHeight() == resultado.getHeight()
                  && Arrays.equals(imagen.getRGB(0, 0, imagen.getWidth(), imagen.getHeight(),
                                       null, 0, imagen.getWidth()),
                                   resultado.getRGB(0, 0, resultado.getWidth(), resultado.getHeight(),
                                       null, 0, resultado.getWidth())),
                  nombre + ": dimensiones y pixeles");
    }

    public static void main(String[] args) throws Exception {
        RSA rsa = new RSA(2048);
        for (int bits : new int[]{2048, 3072, 4096}) {
            RSA actual = bits == 2048 ? rsa : new RSA(bits);
            comprobar(actual.validarLlaves() && actual.bitsLlave() == bits,
                      "Llaves RSA-" + bits);
            int tam = actual.tamBloqueOAEP();
            for (int longitud : new int[]{0, 1, tam, tam + 1, 2 * tam + 7}) {
                byte[] datos = new byte[longitud];
                for (int i = 0; i < longitud; i++) {
                    datos[i] = (byte) i;
                }
                probarDatos(actual, datos, bits + " bits / " + longitud + " bytes");
            }
        }
        try {
            new RSA(1024);
            throw new AssertionError("Se acepto una llave de 1024 bits");
        } catch (IllegalArgumentException esperado) {
            comprobar(true, "Rechazo de tamano de llave no permitido");
        }

        byte[] mensaje = {0, 0, 65, 65, (byte) 255};
        byte[] cifrado = rsa.cifrarOAEP(mensaje);
        comprobar(!Arrays.equals(cifrado, rsa.cifrarOAEP(mensaje)),
                  "OAEP aleatorio con el mismo mensaje y llave");
        try {
            rsa.descifrarOAEP(Arrays.copyOf(cifrado, cifrado.length - 1));
            throw new AssertionError("Se acepto un bloque incompleto");
        } catch (IllegalArgumentException esperado) {
            comprobar(true, "Rechazo de bloque incompleto");
        }
        try {
            rsa.descifrarOAEP(new byte[rsa.tamBloqueCifrado()]);
            throw new AssertionError("Se acepto un bloque OAEP invalido");
        } catch (GeneralSecurityException esperado) {
            comprobar(true, "Rechazo de bloque OAEP invalido");
        }
        RSA otra = new RSA(2048);
        try {
            otra.descifrarOAEP(cifrado);
            throw new AssertionError("Se acepto una llave privada incorrecta");
        } catch (GeneralSecurityException | IllegalArgumentException esperado) {
            comprobar(true, "Rechazo de llave privada incorrecta");
        }
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
        ec.initialize(256);
        try {
            RSA.cifrarOAEP(mensaje, ec.generateKeyPair().getPublic());
            throw new AssertionError("Se acepto una llave no RSA");
        } catch (IllegalArgumentException esperado) {
            comprobar(true, "Rechazo de llave no RSA");
        }

        // Exportar e importar sin modificar archivos del usuario
        Path carpeta = Files.createTempDirectory("prueba-rsa-");
        Path rutaPublica = carpeta.resolve("publica.key");
        Path rutaPrivada = carpeta.resolve("privada.key");
        try {
            rsa.guardarLlaves(rutaPublica, rutaPrivada);
            PublicKey publica = RSA.cargarPublica(rutaPublica);
            PrivateKey privada = RSA.cargarPrivada(rutaPrivada);
            comprobar(Arrays.equals(mensaje,
                      RSA.descifrarOAEP(RSA.cifrarOAEP(mensaje, publica), privada)),
                      "Exportacion e importacion de llaves");
            try {
                rsa.guardarLlaves(rutaPublica, rutaPrivada);
                throw new AssertionError("Se sobrescribieron las llaves");
            } catch (IOException esperado) {
                comprobar(true, "Proteccion contra sobrescritura de llaves");
            }
            probarImagen(publica, privada, crearImagen("bmp"), "BMP");
            probarImagen(publica, privada, crearImagen("png"), "PNG");
            probarImagen(publica, privada, crearImagen("jpeg"), "JPG/JPEG");
            if (args.length > 0) {
                byte[] original = Files.readAllBytes(Path.of(args[0]));
                probarImagen(publica, privada, original, args[0]);
                System.out.println("SHA-256: " + HexFormat.of().formatHex(hash(original)));
            }
        } finally {
            Files.deleteIfExists(rutaPrivada);
            Files.deleteIfExists(rutaPublica);
            Files.deleteIfExists(carpeta);
        }
        System.out.println("Todas las pruebas finalizaron correctamente.");
    }
}
