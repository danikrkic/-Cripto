import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.HexFormat;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.spec.SecretKeySpec;

/**
 * AES como cifrador de bloque "puro": procesa exactamente 16 bytes por llamada.
 * Los modos de operación (ECB, CBC, CFB) y el padding se manejan en Modos.java,
 * por eso aquí se usa AES/ECB/NoPadding, que equivale a aplicar AES a un solo bloque.
 */
public class AES implements CifradoBloque {

    private static final int TAM_BLOQUE = 16;
    private static final String TRANSFORMACION = "AES/ECB/NoPadding";

    private final byte[] llave;
    private final Cipher cifrador;
    private final Cipher descifrador;

    // Constructor que recibe la llave en bytes (16, 24 o 32 bytes)
    public AES(byte[] llave) throws GeneralSecurityException {
        
        if(llave == null || (llave.length != 16 && llave.length != 24 && llave.length != 32)) {
            throw new IllegalArgumentException(
                "AES solo admite llaves de 128, 192 o 256 bits"
            );
        }

        this.llave = llave.clone();
        SecretKeySpec spec = new SecretKeySpec(this.llave, "AES");

        // Se crean una sola vez: crear un Cipher por bloque sería muy lento
        cifrador = Cipher.getInstance(TRANSFORMACION);
        cifrador.init(Cipher.ENCRYPT_MODE, spec);

        descifrador = Cipher.getInstance(TRANSFORMACION);
        descifrador.init(Cipher.DECRYPT_MODE, spec);
    }

    // Crear el cifrador a partir de una llave escrita en hexadecimal (útil para la GUI)
    public static AES desdeHex(String llaveHex) throws GeneralSecurityException {
        byte[] llave = HexFormat.of().parseHex(llaveHex.strip());
        return new AES(llave);
    }

    // Generar una llave aleatoria segura de 128, 192 o 256 bits
    public static byte[] generarLlave(int bits) throws NoSuchAlgorithmException {
        if (bits != 128 && bits != 192 && bits != 256) {
            throw new IllegalArgumentException(
                "AES solo admite llaves de 128, 192 o 256 bits"
            );
        }
        KeyGenerator generador = KeyGenerator.getInstance("AES");
        generador.init(bits, new SecureRandom());
        return generador.generateKey().getEncoded();
    }

    public byte[] getLlave() {
        return llave.clone();
    }

    public String getLlaveHex() {
        return HexFormat.of().formatHex(llave);
    }

    public int bitsLlave() {
        return llave.length * 8;
    }

    @Override
    public int tamBloque() {
        return TAM_BLOQUE;
    }

    @Override
    public byte[] cifrarBloque(byte[] bloque) throws GeneralSecurityException {
        validarBloque(bloque);
        return cifrador.doFinal(bloque);
    }

    @Override
    public byte[] descifrarBloque(byte[] bloque) throws GeneralSecurityException {
        validarBloque(bloque);
        return descifrador.doFinal(bloque);
    }

    // Agregar padding PKCS#7 utilizando la clase compartida
    public static byte[] agregarPadding(byte[] datos) {

        if (datos == null) {
            throw new IllegalArgumentException(
                "Los datos no pueden ser nulos"
            );
        }

        return Padding.agregar(datos, TAM_BLOQUE);
    }

    // Eliminar y validar el padding PKCS#7
    public static byte[] quitarPadding(byte[] datos) {

        if (datos == null) {
            throw new IllegalArgumentException(
                "Los datos no pueden ser nulos"
            );
        }

        return Padding.quitar(datos, TAM_BLOQUE);
    }


    private void validarBloque(byte[] bloque) {
        if (bloque == null || bloque.length != TAM_BLOQUE) {
            throw new IllegalArgumentException(
                "AES requiere bloques de " + TAM_BLOQUE + " bytes"
            );
        }
    }
}
