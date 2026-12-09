import java.awt.image.BufferedImage;
import java.util.Arrays;

public class Main {
    public static void main(String[] args) {
        try {
            // Cargar imagen original
            BufferedImage original = Imagen.cargar("imagen.png");
            if (original == null) {
                System.out.println("Imagen no valida");
                return;
            }
            int ancho = original.getWidth();
            int alto = original.getHeight();

            // Extraer los pixeles
            byte[] datos = Imagen.extraerRGB(original);

            // Crear algoritmo Hill
            int[][] llave = {
                {1, 2, 3},
                {0, 1, 4},
                {2, 0, 1}
            };

            Hill hill = new Hill(llave);

            // CIFRADO
            byte[] cifrados = Modos.ECB(datos, hill, true);

            BufferedImage imagenCifrada = Imagen.reconstruir(
                cifrados, ancho, alto
            );
            Imagen.guardar(imagenCifrada, "cifrada.png");

            System.out.println("Imagen cifrada correctamente");

            // Leer la imagen cifrada desde el archivo
            BufferedImage archivoCifrado = Imagen.cargar(
                "cifrada.png"
            );

            byte[] datosCifrados = Imagen.extraerRGB(
                archivoCifrado
            );

            // DESCIFRADO
            byte[] descifrados = Modos.ECB(
                datosCifrados, hill, false
            );

            BufferedImage imagenDescifrada = Imagen.reconstruir(
                descifrados, ancho, alto
            );

            Imagen.guardar(imagenDescifrada, "descifrada.png");

            System.out.println("Imagen descifrada correctamente");

            // Comprobar resultados
            System.out.println("Datos RGB iguales: " +
                Arrays.equals(datos, descifrados));

        } catch (Exception e) {
            System.out.println("Error: " + e.getMessage());
        }
    }
}