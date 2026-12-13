import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.HexFormat;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.DESKeySpec;


public class DES implements CifradoBloque {

    private static final int TAM_BLOQUE = 8;
    private static final int TAM_LLAVE = 8;
    private static final String TRANSFORMACION = "DES/ECB/NoPadding";

    private final byte[] llave;
    private final Cipher cifrador;
    private final Cipher descifrador;

    // Constructor que recibe la llave en bytes (exactamente 8 bytes)
    public DES(byte[] llave) throws GeneralSecurityException {

        if (llave == null || llave.length != TAM_LLAVE) {
            throw new IllegalArgumentException(
                "DES solo admite llaves de 8 bytes (64 bits, 56 efectivos)"
            );
        }

        // Las llaves débiles hacen que cifrar dos veces devuelva el original
        if (DESKeySpec.isWeak(llave, 0)) {
            throw new IllegalArgumentException(
                "La llave es una llave débil de DES, elige otra"
            );
        }

        this.llave = llave.clone();
        SecretKey clave = SecretKeyFactory.getInstance("DES")
            .generateSecret(new DESKeySpec(this.llave));

        // Se crean una sola vez: crear un Cipher por bloque sería muy lento
        cifrador = Cipher.getInstance(TRANSFORMACION);
        cifrador.init(Cipher.ENCRYPT_MODE, clave);

        descifrador = Cipher.getInstance(TRANSFORMACION);
        descifrador.init(Cipher.DECRYPT_MODE, clave);
    }

    // Crear el cifrador a partir de una llave escrita en hexadecimal (útil para la GUI)
    public static DES desdeHex(String llaveHex) throws GeneralSecurityException {
        byte[] llave = HexFormat.of().parseHex(llaveHex.strip());
        return new DES(llave);
    }

    // Generar una llave aleatoria (KeyGenerator ya evita las llaves débiles)
    public static byte[] generarLlave() throws NoSuchAlgorithmException {
        KeyGenerator generador = KeyGenerator.getInstance("DES");
        generador.init(new SecureRandom());
        return generador.generateKey().getEncoded();
    }

    public byte[] getLlave() {
        return llave.clone();
    }

    public String getLlaveHex() {
        return HexFormat.of().formatHex(llave);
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

    private void validarBloque(byte[] bloque) {
        if (bloque == null || bloque.length != TAM_BLOQUE) {
            throw new IllegalArgumentException(
                "DES requiere bloques de " + TAM_BLOQUE + " bytes"
            );
        }
    }
}
