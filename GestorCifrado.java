import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.PrivateKey;
import java.security.interfaces.RSAKey;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import javax.imageio.ImageIO;

public class GestorCifrado {

    private static final long MAX_DATOS = 64L * 1024 * 1024;

    // Cifrar con Hill, DES o AES.
    public static ArchivoCifrado cifrar(Path ruta, String algoritmo,
            String modo, byte[] llave) throws IOException, GeneralSecurityException {
        CifradoBloque cifrador = LlavesSimetricas.crear(algoritmo, llave);
        int bits = LlavesSimetricas.bitsLlave(algoritmo, llave);
        int tam = cifrador.tamBloque();
        if (!"ECB".equals(modo) && !"CBC".equals(modo) && !"CFB".equals(modo)) {
            throw new IllegalArgumentException("Modo no permitido");
        }
        long longitud = Imagen.obtenerTamano(ruta.toString());
        long esperado = "CFB".equals(modo) ? longitud : (longitud / tam + 1) * tam;
        validarLongitud(longitud, esperado);
        String formato = Imagen.obtenerFormato(ruta.toString());
        byte[] original = leerImagen(ruta);
        byte[] iv = modo.equals("ECB") ? new byte[0] : Modos.generarIV(tam);
        byte[] datos = modo.equals("CFB") ? original : Padding.agregar(original, tam);
        byte[] cifrado = procesar(datos, cifrador, modo, iv, true);
        return new ArchivoCifrado(algoritmo, modo, ruta.getFileName().toString(),
            formato, bits, original.length, iv, Hash.sha256(original), cifrado);
    }

    // Cifrar con RSA: solo hace falta la llave publica.
    public static ArchivoCifrado cifrar(Path ruta, PublicKey llave)
            throws IOException, GeneralSecurityException {
        int bits = bitsRSA(llave);
        int tam = bits / 8;
        long longitud = Imagen.obtenerTamano(ruta.toString());
        long esperado = ((longitud + tam - 67) / (tam - 66)) * tam;
        validarLongitud(longitud, esperado);
        String formato = Imagen.obtenerFormato(ruta.toString());
        byte[] original = leerImagen(ruta);
        byte[] cifrado = RSA.cifrarOAEP(original, llave);
        return new ArchivoCifrado("RSA", "OAEP", ruta.getFileName().toString(),
            formato, bits, original.length, new byte[0], Hash.sha256(original), cifrado);
    }

    // Descifrar con una llave simetrica. El modo y el IV se leen del archivo.
    public static byte[] descifrar(ArchivoCifrado archivo, byte[] llave)
            throws GeneralSecurityException {
        String algoritmo = archivo.getAlgoritmo();
        if ("RSA".equals(algoritmo)) throw new IllegalArgumentException("RSA requiere una llave privada");
        CifradoBloque cifrador = LlavesSimetricas.crear(algoritmo, llave);
        if (LlavesSimetricas.bitsLlave(algoritmo, llave) != archivo.getBits()) {
            throw new IllegalArgumentException("Tamano de llave distinto al del archivo");
        }
        String modo = archivo.getModo();
        byte[] datos = procesar(archivo.getDatos(), cifrador, modo, archivo.getIV(), false);
        if (!modo.equals("CFB")) datos = Padding.quitar(datos, cifrador.tamBloque());
        verificar(archivo, datos);
        return datos;
    }

    // Descifrar con RSA: solo hace falta la llave privada.
    public static byte[] descifrar(ArchivoCifrado archivo, PrivateKey llave)
            throws GeneralSecurityException {
        if (!"RSA".equals(archivo.getAlgoritmo()) || bitsRSA(llave) != archivo.getBits()) {
            throw new IllegalArgumentException("Llave incompatible con el archivo");
        }
        byte[] datos = RSA.descifrarOAEP(archivo.getDatos(), llave);
        verificar(archivo, datos);
        return datos;
    }

    private static byte[] procesar(byte[] datos, CifradoBloque cifrador,
            String modo, byte[] iv, boolean cifrar) throws GeneralSecurityException {
        switch (modo) {
            case "ECB": return Modos.ECB(datos, cifrador, cifrar);
            case "CBC": return Modos.CBC(datos, cifrador, iv, cifrar);
            case "CFB": return Modos.CFB(datos, cifrador, iv, cifrar);
            default: throw new IllegalArgumentException("Modo no permitido");
        }
    }

    // No devolver datos recuperados si la longitud o el SHA-256 no coinciden.
    private static void verificar(ArchivoCifrado archivo, byte[] datos)
            throws GeneralSecurityException {
        if (datos.length != archivo.getLongitudOriginal()
                || !MessageDigest.isEqual(archivo.getHash(), Hash.sha256(datos))) {
            throw new GeneralSecurityException("La imagen recuperada no coincide con el original");
        }
    }

    private static byte[] leerImagen(Path ruta) throws IOException {
        byte[] datos = Imagen.leerBytes(ruta.toString());
        if (datos.length == 0 || datos.length > MAX_DATOS) throw new IOException("Tamano de imagen incorrecto");
        BufferedImage imagen = ImageIO.read(new ByteArrayInputStream(datos));
        if (imagen == null) throw new IOException("Imagen no valida");
        return datos;
    }

    private static int bitsRSA(java.security.Key llave) {
        if (!(llave instanceof RSAKey rsa)) throw new IllegalArgumentException("Llave RSA requerida");
        int bits = rsa.getModulus().bitLength();
        if (bits != 2048 && bits != 3072 && bits != 4096) throw new IllegalArgumentException("Tamano RSA incorrecto");
        return bits;
    }

    private static void validarLongitud(long original, long cifrado) throws IOException {
        if (original <= 0 || original > MAX_DATOS || cifrado > MAX_DATOS) {
            throw new IOException("La imagen o el cifrado supera el limite del formato .cripto");
        }
    }
}
