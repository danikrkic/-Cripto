import java.util.Arrays;
import java.nio.file.Files;
import java.nio.file.Path;

public class PruebaModos {

    public static void main(String[] args) throws Exception {

        String ruta = "imagen.png";

        byte[] original = Imagen.leerBytes(ruta);

        System.out.println("--- IMAGEN ORIGINAL ---");

        System.out.println("Formato real: "
            + Imagen.obtenerFormato(ruta));

        System.out.println("Tamano: "
            + Imagen.obtenerTamano(ruta));

        System.out.println("SHA-256: "
            + Hash.calcularSHA256(original));

        // Crear los tres cifradores de bloque
        CifradoBloque[] algoritmos = {
            new Hill(),
            new DES(DES.generarLlave()),
            new AES(AES.generarLlave(128))
        };

        String[] nombres = {"Hill", "DES", "AES"};

        for (int i = 0; i < algoritmos.length; i++) {

            CifradoBloque algoritmo = algoritmos[i];

            int tam = algoritmo.tamBloque();

            byte[] iv = Modos.generarIV(tam);

            byte[] datos = Padding.agregar(original, tam);

            // ECB
            byte[] ecb = Modos.ECB(
                datos, algoritmo, true
            );

            comprobar(
                nombres[i] + " ECB",
                original,
                Padding.quitar(
                    Modos.ECB(ecb, algoritmo, false), tam
                )
            );

            // CBC
            byte[] cbc = Modos.CBC(
                datos, algoritmo, iv, true
            );

            comprobar(
                nombres[i] + " CBC",
                original,
                Padding.quitar(
                    Modos.CBC(cbc, algoritmo, iv, false), tam
                )
            );

            // CFB: no necesita padding
            byte[] ivCFB = Modos.generarIV(tam);

            byte[] cfb = Modos.CFB(
                original, algoritmo, ivCFB, true
            );

            byte[] recuperado = Modos.CFB(
                cfb, algoritmo, ivCFB, false
            );

            comprobar(
                nombres[i] + " CFB",
                original, recuperado
            );

            // Probar diferentes longitudes de padding
            for (int largo : new int[] {
                    0, 1, tam - 1, tam, tam + 1
                }) {

                byte[] muestra = new byte[largo];

                comprobar(
                    nombres[i] + " padding " + largo,
                    muestra,
                    Padding.quitar(
                        Padding.agregar(muestra, tam), tam
                    )
                );
            }
        }

        // Comprobar el almacenamiento del archivo
        Path temporal = Files.createTempDirectory(
            "cripto-prueba-"
        );

        Path salida = temporal.resolve("recuperada.jpg");

        try {

            Imagen.guardarBytes(
                original, salida.toString()
            );

            comprobar(
                "Archivo guardado",
                original,
                Imagen.leerBytes(salida.toString())
            );

        } finally {

            Files.deleteIfExists(salida);
            Files.deleteIfExists(temporal);
        }
    }

    // Validar los bytes y SHA-256
    private static void comprobar(
            String nombre,
            byte[] original,
            byte[] recuperado) {

        if (!Arrays.equals(original, recuperado)
            || !Hash.comparar(original, recuperado)) {

            throw new AssertionError(nombre + ": fallo");
        }

        System.out.println(nombre + ": OK");
    }
}
