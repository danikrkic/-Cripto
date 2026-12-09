import java.util.Arrays;
import java.security.GeneralSecurityException;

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
}