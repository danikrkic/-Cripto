import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

public class ArchivoCifrado {

    private static final int MAGIC = 0x43525054; // CRPT
    private static final int VERSION = 1;
    private static final int MAX_DATOS = 64 * 1024 * 1024;

    private final String algoritmo, modo, nombre, formato;
    private final int bits, longitudOriginal;
    private final byte[] iv, hash, datos;

    public ArchivoCifrado(String algoritmo, String modo,
            String nombre, String formato, int bits,
            int longitudOriginal, byte[] iv, byte[] hash,
            byte[] datos) {

        if (nombre == null || nombre.isBlank() || nombre.length() > 255
            || nombre.contains("/") || nombre.contains("\\")
            || nombre.contains(":") || nombre.equals(".") || nombre.equals("..")) {
            throw new IllegalArgumentException("Nombre de archivo incorrecto");
        }
        if (!"bmp".equals(formato) && !"png".equals(formato)
                && !"jpeg".equals(formato)) {
            throw new IllegalArgumentException("Formato no permitido");
        }
        if (algoritmo == null || modo == null || longitudOriginal <= 0 || longitudOriginal > MAX_DATOS
                || hash == null || hash.length != 32 || iv == null
                || datos == null || datos.length > MAX_DATOS) {
            throw new IllegalArgumentException("Datos o metadatos incorrectos");
        }
        validarConfiguracion(algoritmo, modo, bits, longitudOriginal,
            iv.length, datos.length);

        this.algoritmo = algoritmo;
        this.modo = modo;
        this.nombre = nombre;
        this.formato = formato;
        this.bits = bits;
        this.longitudOriginal = longitudOriginal;
        this.iv = iv.clone();
        this.hash = hash.clone();
        this.datos = datos.clone();
    }

    private static void validarConfiguracion(String algoritmo, String modo,
            int bits, int original, int tamIV, int cifrado) {
        if (original <= 0 || original > MAX_DATOS) {
            throw new IllegalArgumentException("Longitud original incorrecta");
        }
        int tam;
        switch (algoritmo) {
            case "Hill":
                if (bits != 72) throw new IllegalArgumentException("Llave Hill incorrecta");
                tam = 3;
                break;
            case "DES":
                if (bits != 56) throw new IllegalArgumentException("Llave DES incorrecta");
                tam = 8;
                break;
            case "AES":
                if (bits != 128 && bits != 192 && bits != 256)
                    throw new IllegalArgumentException("Llave AES incorrecta");
                tam = 16;
                break;
            case "RSA":
                if (bits != 2048 && bits != 3072 && bits != 4096)
                    throw new IllegalArgumentException("Llave RSA incorrecta");
                tam = bits / 8;
                int capacidad = tam - 66;
                long esperado = ((original + (long) capacidad - 1) / capacidad) * tam;
                if (!"OAEP".equals(modo) || tamIV != 0 || cifrado != esperado)
                    throw new IllegalArgumentException("Configuracion RSA incorrecta");
                return;
            default:
                throw new IllegalArgumentException("Algoritmo no permitido");
        }

        if ("ECB".equals(modo) || "CBC".equals(modo)) {
            long esperado = (original / (long) tam + 1) * tam;
            if (tamIV != ("ECB".equals(modo) ? 0 : tam) || cifrado != esperado)
                throw new IllegalArgumentException("Configuracion ECB/CBC incorrecta");
        } else if ("CFB".equals(modo)) {
            if (tamIV != tam || cifrado != original)
                throw new IllegalArgumentException("Configuracion CFB incorrecta");
        } else {
            throw new IllegalArgumentException("Modo no permitido");
        }
    }

    // Guardar el encabezado y los datos cifrados
    public void guardar(Path ruta) throws IOException {
        try (DataOutputStream salida = new DataOutputStream(
                Files.newOutputStream(ruta, StandardOpenOption.CREATE_NEW))) {
            salida.writeInt(MAGIC);
            salida.writeInt(VERSION);
            salida.writeUTF(algoritmo);
            salida.writeUTF(modo);
            salida.writeUTF(nombre);
            salida.writeUTF(formato);
            salida.writeInt(bits);
            salida.writeInt(longitudOriginal);
            salida.writeInt(iv.length);
            salida.write(iv);
            salida.write(hash);
            salida.writeInt(datos.length);
            salida.write(datos);
        }
    }

    // Leer un archivo .cripto y validar su estructura
    public static ArchivoCifrado cargar(Path ruta) throws IOException {
        long longitud = Files.size(ruta);
        if (longitud > MAX_DATOS + 4096L) {
            throw new IOException("Archivo cifrado demasiado grande");
        }
        try (DataInputStream entrada = new DataInputStream(
                Files.newInputStream(ruta))) {
            if (entrada.readInt() != MAGIC || entrada.readInt() != VERSION) {
                throw new IOException("Archivo o version no reconocidos");
            }
            String algoritmo = entrada.readUTF();
            String modo = entrada.readUTF();
            String nombre = entrada.readUTF();
            String formato = entrada.readUTF();
            int bits = entrada.readInt();
            int original = entrada.readInt();
            int tamIV = entrada.readInt();
            if (tamIV < 0 || tamIV > 16) {
                throw new IOException("Longitud de IV incorrecta");
            }
            byte[] iv = new byte[tamIV];
            entrada.readFully(iv);
            byte[] hash = new byte[32];
            entrada.readFully(hash);
            int tam = entrada.readInt();
            if (tam < 0 || tam > MAX_DATOS || tam > longitud) {
                throw new IOException("Longitud de cifrado incorrecta");
            }
            validarConfiguracion(algoritmo, modo, bits, original, tamIV, tam);
            byte[] datos = new byte[tam];
            entrada.readFully(datos);
            if (entrada.read() != -1) {
                throw new IOException("Datos adicionales no esperados");
            }
            return new ArchivoCifrado(algoritmo, modo, nombre, formato,
                bits, original, iv, hash, datos);
        } catch (IllegalArgumentException e) {
            throw new IOException("Encabezado incorrecto", e);
        }
    }

    public String getAlgoritmo() { return algoritmo; }
    public String getModo() { return modo; }
    public String getNombre() { return nombre; }
    public String getFormato() { return formato; }
    public int getBits() { return bits; }
    public int getLongitudOriginal() { return longitudOriginal; }
    public byte[] getIV() { return iv.clone(); }
    public byte[] getHash() { return hash.clone(); }
    public byte[] getDatos() { return datos.clone(); }
}
