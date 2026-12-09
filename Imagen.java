import java.awt.image.BufferedImage;
import java.io.File;
import java.io.IOException;
import javax.imageio.ImageIO;

public class Imagen {
    // Leer una imagen
    public static BufferedImage cargar(String ruta) 
        throws IOException {
            return ImageIO.read(new File(ruta));
        }

    // Convertir una imagen a un arreglo de bytes
    public static byte[] extraerRGB(BufferedImage imagen) {
        int ancho = imagen.getWidth();
        int alto = imagen.getHeight();

        //Tamaño del arreglo de todos los pixeles
        byte[] datos = new byte[ancho * alto * 3];

        int indice = 0;
        for (int y = 0; y < alto; y++) {
            for (int x = 0; x < ancho; x++) {
                int pixel = imagen.getRGB(x, y);
                int rojo = (pixel >> 16) & 0xFF;
                int verde = (pixel >> 8) & 0xFF;
                int azul = pixel & 0xFF;
                //Utilizamos indice para ir llenando el arreglo consecutivamente, 
                //sin importar en qué fila o columna de la imagen nos encontremos
                datos[indice++] = (byte) rojo;
                datos[indice++] = (byte) verde;
                datos[indice++] = (byte) azul;
            }
        }
        return datos;
    }

    // Reconstruir una imagen a partir de los bytes
    public static BufferedImage reconstruir(byte[] datos, int ancho, int alto) {
        BufferedImage imagen = new BufferedImage(
            ancho, alto, BufferedImage.TYPE_INT_RGB
        );

        int indice = 0;

        for (int y = 0; y < alto; y++) {
            for (int x = 0; x < ancho; x++) {
                int rojo = datos[indice++] & 0xFF;
                int verde = datos[indice++] & 0xFF;
                int azul = datos[indice++] & 0xFF;
                //para juntar los pixeles
                int pixel = (rojo << 16) | (verde << 8) | azul;
                //Colocamos el píxel reconstruido en su posición correspondiente
                imagen.setRGB(x, y, pixel);
            }
        }
        return imagen;
    }

    // Guardar una imagen en formato PNG
    public static void guardar(BufferedImage imagen, String ruta) throws IOException {
        ImageIO.write(imagen, "png", new File(ruta));
    }
}