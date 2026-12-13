import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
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

    // ===== Padding PKCS#7 para AES (se usa con ECB y CBC; CFB no lo necesita) =====
    // Uso:  cifrar    -> Modos.CBC(AES.agregarPadding(datos), aes, iv, true)
    //       descifrar -> AES.quitarPadding(Modos.CBC(cifrados, aes, iv, false))

    // Agrega de 1 a 16 bytes; cada byte agregado vale la cantidad agregada.
    // Si los datos ya miden un múltiplo de 16, se agrega un bloque completo (16 bytes 0x10)
    // para que al quitarlo nunca haya ambigüedad.
    public static byte[] agregarPadding(byte[] datos) {
        if (datos == null) {
            throw new IllegalArgumentException("Los datos no pueden ser nulos");
        }
        int relleno = TAM_BLOQUE - (datos.length % TAM_BLOQUE);
        byte[] resultado = Arrays.copyOf(datos, datos.length + relleno);
        Arrays.fill(resultado, datos.length, resultado.length, (byte) relleno);
        return resultado;
    }

    // Quita el padding PKCS#7 leyendo el último byte, que indica cuántos bytes se agregaron
    public static byte[] quitarPadding(byte[] datos) {
        if (datos == null || datos.length == 0 || datos.length % TAM_BLOQUE != 0) {
            throw new IllegalArgumentException(
                "Los datos con padding deben medir un múltiplo de " + TAM_BLOQUE + " bytes"
            );
        }
        int relleno = datos[datos.length - 1] & 0xFF;   // & 0xFF: leerlo como 0..255

        // Revisión 1: el relleno debe estar entre 1 y 16
if (relleno < 1 || relleno > TAM_BLOQUE) {
    throw new IllegalArgumentException("Padding inválido");
}

// Revisión 2: los últimos 'relleno' bytes deben valer todos 'relleno'
for (int i = datos.length - relleno; i < datos.length; i++) {
    if ((datos[i] & 0xFF) != relleno) {
        throw new IllegalArgumentException("Padding inválido");
    }
}

        return Arrays.copyOf(datos, datos.length - relleno);
    }

    private void validarBloque(byte[] bloque) {
        if (bloque == null || bloque.length != TAM_BLOQUE) {
            throw new IllegalArgumentException(
                "AES requiere bloques de " + TAM_BLOQUE + " bytes"
            );
        }
    }
}
