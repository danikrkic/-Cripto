import java.awt.image.BufferedImage;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import javax.imageio.ImageIO;

public class Visualizacion {

    private static final int ANCHO = 512;
    private static final int MAX_BYTES = ANCHO * ANCHO;

    // Representar cada byte cifrado como un pixel en escala de grises.
    // Solo es una vista previa: no reemplaza el archivo .cripto.
    public static BufferedImage crear(byte[] datos) {
        if (datos == null || datos.length == 0) {
            throw new IllegalArgumentException("No hay datos cifrados");
        }
        int cantidad = Math.min(datos.length, MAX_BYTES);
        int ancho = Math.min(ANCHO, cantidad);
        int alto = (cantidad + ancho - 1) / ancho;
        BufferedImage imagen = new BufferedImage(ancho, alto,
            BufferedImage.TYPE_BYTE_GRAY);

        for (int i = 0; i < cantidad; i++) {
            int valor = Byte.toUnsignedInt(datos[i]);
            imagen.getRaster().setSample(i % ancho, i / ancho, 0, valor);
        }
        return imagen;
    }

    public static void guardar(byte[] datos, Path ruta) throws IOException {
        BufferedImage imagen = crear(datos);
        try (OutputStream salida = Files.newOutputStream(ruta, StandardOpenOption.CREATE_NEW)) {
            if (!ImageIO.write(imagen, "png", salida)) {
                throw new IOException("No se pudo guardar la vista previa");
            }
        }
    }
}
