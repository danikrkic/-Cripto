import java.awt.image.BufferedImage;
import java.io.File;
import java.io.IOException;
import javax.imageio.ImageIO;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Iterator;
import javax.imageio.ImageReader;
import javax.imageio.stream.ImageInputStream;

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

    // Leer los bytes originales sin modificar el formato
    public static byte[] leerBytes(String ruta)
            throws IOException {

        return Files.readAllBytes(Path.of(ruta));
    }

    // Obtener el tamaño del archivo en bytes
    public static long obtenerTamano(String ruta)
            throws IOException {

        return Files.size(Path.of(ruta));
    }

    // Detectar el formato real de la imagen
    public static String obtenerFormato(String ruta)
            throws IOException {

        try (ImageInputStream entrada =
                ImageIO.createImageInputStream(new File(ruta))) {

            if (entrada == null) {

                throw new IOException(
                    "No se pudo abrir la imagen"
                );
            }

            Iterator<ImageReader> lectores =
                ImageIO.getImageReaders(entrada);

            if (!lectores.hasNext()) {

                throw new IOException(
                    "Formato de imagen no reconocido"
                );
            }

            ImageReader lector = lectores.next();

            try {

                String formato = lector.getFormatName()
                    .toLowerCase(java.util.Locale.ROOT);

                if (!formato.equals("bmp")
                    && !formato.equals("png")
                    && !formato.equals("jpeg")
                    && !formato.equals("jpg")) {

                    throw new IOException(
                        "Formato de imagen no permitido"
                    );
                }

                return formato.equals("jpg") ? "jpeg" : formato;

            } finally {

                lector.dispose();
            }
        }
    }

    // Guardar los bytes sin recodificar la imagen
    public static void guardarBytes(byte[] datos, String ruta)
            throws IOException {

        Files.write(
            Path.of(ruta),
            datos,
            StandardOpenOption.CREATE_NEW
        );
    }

}