import java.util.Arrays;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;

public class Modos {

    public static byte[] ECB(byte[] datos, CifradoBloque algoritmo, boolean cifrar)
        throws GeneralSecurityException {
            //automáticamente obtendrá el tamaño del bloque correspondiente, por lo q
            //se puede usar con DES y AES, pero falta agregar el padding para esos
            int tam = algoritmo.tamBloque();
            if (datos.length % tam != 0) {
                throw new IllegalArgumentException(
                    "Los datos no forman bloques completos"
                );
            }

            byte[] resultado = new byte[datos.length];
            for (int i = 0; i < datos.length; i += tam) {
                // Extraer un bloque
                byte[] bloque = Arrays.copyOfRange(
                    datos, i, i + tam
                );
                byte[] nuevoBloque;
                if (cifrar) {
                    nuevoBloque = algoritmo.cifrarBloque(bloque);
                } else {
                    nuevoBloque = algoritmo.descifrarBloque(bloque);
                }

                // Guardar el bloque procesado
                System.arraycopy(nuevoBloque, 0, resultado, i, tam);
            }

            return resultado;
    }

    // CBC: C[i] = E(P[i] XOR C[i-1]), con C[0] = IV
    // Descifrar: P[i] = D(C[i]) XOR C[i-1]
    // Igual que ECB, los datos deben formar bloques completos (el padding va fuera)
    public static byte[] CBC(byte[] datos, CifradoBloque algoritmo, byte[] iv, boolean cifrar)
        throws GeneralSecurityException {
            int tam = algoritmo.tamBloque();
            if (datos.length % tam != 0) {
                throw new IllegalArgumentException(
                    "Los datos no forman bloques completos"
                );
            }
            validarIV(iv, tam);

            byte[] resultado = new byte[datos.length];
            byte[] anterior = iv.clone();
            for (int i = 0; i < datos.length; i += tam) {
                byte[] bloque = Arrays.copyOfRange(datos, i, i + tam);
                byte[] nuevoBloque;
                if (cifrar) {
                    nuevoBloque = algoritmo.cifrarBloque(xor(bloque, anterior));
                    anterior = nuevoBloque;          // el siguiente usa el bloque cifrado
                } else {
                    nuevoBloque = xor(algoritmo.descifrarBloque(bloque), anterior);
                    anterior = bloque;               // el bloque cifrado original
                }
                System.arraycopy(nuevoBloque, 0, resultado, i, tam);
            }

            return resultado;
    }

    // CFB: C[i] = P[i] XOR E(C[i-1]), con C[0] = IV
    // Descifrar: P[i] = C[i] XOR E(C[i-1])
    // En CFB SIEMPRE se usa cifrarBloque (también al descifrar).
    // Funciona con cualquier longitud: no necesita bloques completos ni padding.
    public static byte[] CFB(byte[] datos, CifradoBloque algoritmo, byte[] iv, boolean cifrar)
        throws GeneralSecurityException {
            int tam = algoritmo.tamBloque();
            validarIV(iv, tam);

            byte[] resultado = new byte[datos.length];
            byte[] registro = iv.clone();
            for (int i = 0; i < datos.length; i += tam) {
                int largo = Math.min(tam, datos.length - i);
                byte[] flujo = algoritmo.cifrarBloque(registro);
                for (int j = 0; j < largo; j++) {
                    resultado[i + j] = (byte) (datos[i + j] ^ flujo[j]);
                }
                if (largo == tam) {
                    // el siguiente registro es el bloque CIFRADO
                    registro = Arrays.copyOfRange(cifrar ? resultado : datos, i, i + tam);
                }
            }

            return resultado;
    }

    // Genera un IV aleatorio del tamaño del bloque (para CBC y CFB)
    public static byte[] generarIV(int tam) {
        byte[] iv = new byte[tam];
        new SecureRandom().nextBytes(iv);
        return iv;
    }

    private static byte[] xor(byte[] a, byte[] b) {
        byte[] r = new byte[a.length];
        for (int i = 0; i < a.length; i++) {
            r[i] = (byte) (a[i] ^ b[i]);
        }
        return r;
    }

    private static void validarIV(byte[] iv, int tam) {
        if (iv == null || iv.length != tam) {
            throw new IllegalArgumentException(
                "El IV debe medir " + tam + " bytes"
            );
        }
    }
}
