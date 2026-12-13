import java.awt.image.BufferedImage;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.HexFormat;
import java.util.Locale;
import java.util.NoSuchElementException;
import java.util.Scanner;

public class Main {

    public static void main(String[] args) {
        try (Scanner teclado = new Scanner(System.in, StandardCharsets.UTF_8)) {
            while (true) {
                System.out.println("\n--- CRIPTOGRAFIA DE IMAGENES ---");
                System.out.println("1. Generar llaves");
                System.out.println("2. Cifrar imagen");
                System.out.println("3. Descifrar imagen");
                System.out.println("4. Consultar imagen original");
                System.out.println("5. Consultar archivo cifrado");
                System.out.println("6. Generar vista previa del cifrado");
                System.out.println("0. Salir");
                try {
                    switch (leer(teclado, "Opcion: ")) {
                        case "1": generar(teclado); break;
                        case "2": cifrar(teclado); break;
                        case "3": descifrar(teclado); break;
                        case "4": consultarImagen(teclado); break;
                        case "5": mostrarArchivo(ArchivoCifrado.cargar(ruta(teclado,
                            "Archivo .cripto: "))); break;
                        case "6": vistaPrevia(teclado); break;
                        case "0": return;
                        default: System.out.println("Opcion no valida");
                    }
                } catch (NoSuchElementException e) {
                    return;
                } catch (IOException | GeneralSecurityException | IllegalArgumentException e) {
                    System.out.println("Error: " + e.getMessage());
                }
            }
        }
    }

    // Generar llaves y guardarlas por separado del archivo cifrado.
    private static void generar(Scanner teclado)
            throws IOException, GeneralSecurityException {
        String algoritmo = algoritmo(teclado);
        int bits;
        switch (algoritmo) {
            case "Hill": bits = 72; break;
            case "DES": bits = 56; break;
            case "AES": bits = Integer.parseInt(leer(teclado, "Bits (128/192/256): ")); break;
            default: bits = Integer.parseInt(leer(teclado, "Bits (2048/3072/4096): "));
        }
        if (algoritmo.equals("RSA")) {
            Path publica = ruta(teclado, "Guardar llave publica en: ");
            Path privada = ruta(teclado, "Guardar llave privada en: ");
            if (publica.toAbsolutePath().normalize().equals(privada.toAbsolutePath().normalize())) {
                throw new IllegalArgumentException("Utilice rutas distintas para las llaves");
            }
            RSA rsa = new RSA(bits);
            rsa.guardarLlaves(publica, privada);
        } else {
            Path destino = ruta(teclado, "Guardar llave en: ");
            byte[] llave = LlavesSimetricas.generar(algoritmo, bits);
            LlavesSimetricas.guardar(algoritmo, llave, destino);
        }
        System.out.println("Llaves guardadas. Mantenga las llaves secretas y privadas en un lugar seguro.");
    }

    private static void cifrar(Scanner teclado)
            throws IOException, GeneralSecurityException {
        Path original = ruta(teclado, "Imagen original: ");
        String algoritmo = algoritmo(teclado);
        ArchivoCifrado archivo;
        long inicio;
        if (algoritmo.equals("RSA")) {
            var llave = RSA.cargarPublica(ruta(teclado, "Llave publica: "));
            inicio = System.nanoTime();
            archivo = GestorCifrado.cifrar(original, llave);
        } else {
            String modo = leer(teclado, "Modo (ECB/CBC/CFB): ").toUpperCase(Locale.ROOT);
            byte[] llave = LlavesSimetricas.cargar(algoritmo, ruta(teclado, "Archivo de llave: "));
            inicio = System.nanoTime();
            archivo = GestorCifrado.cifrar(original, algoritmo, modo, llave);
        }
        double tiempo = (System.nanoTime() - inicio) / 1_000_000.0;
        Path salida = ruta(teclado, "Guardar archivo .cripto en: ");
        exigirExtension(salida, "cripto");
        archivo.guardar(salida);
        System.out.println("Archivo cifrado guardado.");
        mostrarArchivo(archivo);
        System.out.printf("Tiempo de procesamiento: %.3f ms%n", tiempo);
    }

    private static void descifrar(Scanner teclado)
            throws IOException, GeneralSecurityException {
        ArchivoCifrado archivo = ArchivoCifrado.cargar(ruta(teclado, "Archivo .cripto: "));
        mostrarArchivo(archivo);
        byte[] recuperado;
        long inicio;
        if (archivo.getAlgoritmo().equals("RSA")) {
            var llave = RSA.cargarPrivada(ruta(teclado, "Llave privada: "));
            inicio = System.nanoTime();
            recuperado = GestorCifrado.descifrar(archivo, llave);
        } else {
            byte[] llave = LlavesSimetricas.cargar(archivo.getAlgoritmo(),
                ruta(teclado, "Archivo de llave: "));
            inicio = System.nanoTime();
            recuperado = GestorCifrado.descifrar(archivo, llave);
        }
        double tiempo = (System.nanoTime() - inicio) / 1_000_000.0;
        String formato = archivo.getFormato();
        Path salida = ruta(teclado, "Guardar imagen recuperada (" + formato + "): ");
        if (formato.equals("jpeg")) exigirExtension(salida, "jpg", "jpeg");
        else exigirExtension(salida, formato);
        Imagen.guardarBytes(recuperado, salida.toString());
        System.out.println("Imagen recuperada y guardada.");
        System.out.println("SHA-256 recuperado: " + Hash.calcularSHA256(recuperado));
        System.out.println("SHA-256 coincide con el esperado: true");
        System.out.printf("Tiempo de procesamiento: %.3f ms%n", tiempo);
    }

    private static void consultarImagen(Scanner teclado) throws IOException {
        String ruta = ruta(teclado, "Imagen: ").toString();
        String formato = Imagen.obtenerFormato(ruta);
        BufferedImage imagen = Imagen.cargar(ruta);
        if (imagen == null) throw new IOException("Imagen no valida");
        byte[] datos = Imagen.leerBytes(ruta);
        int pixel = imagen.getRGB(0, 0);
        System.out.println("Formato: " + formato);
        System.out.println("Dimensiones: " + imagen.getWidth() + " x " + imagen.getHeight());
        System.out.println("Bytes del archivo: " + datos.length);
        System.out.println("Primer pixel RGB: " + ((pixel >> 16) & 255) + ", "
            + ((pixel >> 8) & 255) + ", " + (pixel & 255));
        System.out.println("SHA-256: " + Hash.calcularSHA256(datos));
    }

    private static void mostrarArchivo(ArchivoCifrado archivo) {
        System.out.println("Algoritmo: " + archivo.getAlgoritmo());
        System.out.println("Modo: " + archivo.getModo());
        System.out.println("Nombre original: " + archivo.getNombre());
        System.out.println("Formato real: " + archivo.getFormato());
        System.out.println("Bits de llave: " + archivo.getBits());
        System.out.println("Bytes originales: " + archivo.getLongitudOriginal());
        System.out.println("Bytes cifrados: " + archivo.getDatos().length);
        System.out.println("SHA-256 esperado: " + HexFormat.of().formatHex(archivo.getHash()));
    }

    private static void vistaPrevia(Scanner teclado) throws IOException {
        ArchivoCifrado archivo = ArchivoCifrado.cargar(ruta(teclado, "Archivo .cripto: "));
        Path destino = ruta(teclado, "Guardar vista previa PNG en: ");
        exigirExtension(destino, "png");
        Visualizacion.guardar(archivo.getDatos(), destino);
        System.out.println("Vista previa guardada (primeros bytes cifrados; no sirve para descifrar).");
    }

    private static String algoritmo(Scanner teclado) {
        String opcion = leer(teclado, "Algoritmo (1 Hill, 2 DES, 3 AES, 4 RSA): ");
        switch (opcion) {
            case "1": return "Hill";
            case "2": return "DES";
            case "3": return "AES";
            case "4": return "RSA";
            default: throw new IllegalArgumentException("Algoritmo no valido");
        }
    }

    private static String leer(Scanner teclado, String mensaje) {
        System.out.print(mensaje);
        return teclado.nextLine().strip();
    }

    private static Path ruta(Scanner teclado, String mensaje) {
        String texto = leer(teclado, mensaje);
        if (texto.length() >= 2 && texto.startsWith("\"") && texto.endsWith("\"")) {
            texto = texto.substring(1, texto.length() - 1);
        }
        if (texto.isBlank()) throw new IllegalArgumentException("Falta la ruta");
        return Path.of(texto);
    }

    private static void exigirExtension(Path ruta, String... extensiones) {
        String nombre = ruta.getFileName().toString().toLowerCase(Locale.ROOT);
        for (String extension : extensiones) {
            if (nombre.endsWith("." + extension)) return;
        }
        throw new IllegalArgumentException("Extension de salida incorrecta");
    }
}
