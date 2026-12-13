import java.util.Arrays;

public class Padding {

    // Agregar relleno PKCS#7
    public static byte[] agregar(byte[] datos, int tam) {

        validarTam(tam);

        int relleno = tam - datos.length % tam;

        byte[] resultado = Arrays.copyOf(
            datos, datos.length + relleno
        );

        Arrays.fill(
            resultado, datos.length,
            resultado.length, (byte) relleno
        );

        return resultado;
    }

    // Eliminar relleno PKCS#7
    public static byte[] quitar(byte[] datos, int tam) {

        validarTam(tam);

        if (datos.length == 0 || datos.length % tam != 0) {

            throw new IllegalArgumentException(
                "Longitud de padding incorrecta"
            );
        }

        int relleno = Byte.toUnsignedInt(
            datos[datos.length - 1]
        );

        if (relleno < 1 || relleno > tam) {

            throw new IllegalArgumentException(
                "Padding incorrecto"
            );
        }

        // Comprobar todos los bytes de relleno
        for (int i = datos.length - relleno;
             i < datos.length; i++) {

            if (Byte.toUnsignedInt(datos[i]) != relleno) {

                throw new IllegalArgumentException(
                    "Padding incorrecto"
                );
            }
        }

        return Arrays.copyOf(
            datos, datos.length - relleno
        );
    }

    private static void validarTam(int tam) {

        if (tam < 1 || tam > 255) {

            throw new IllegalArgumentException(
                "Tamaño de bloque incorrecto"
            );
        }
    }
}
