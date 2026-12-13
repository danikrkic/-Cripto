import java.awt.Graphics2D;
import java.awt.event.MouseEvent;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.Deque;
import java.util.List;
import java.util.function.Supplier;
import java.util.stream.Stream;
import javax.imageio.ImageIO;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.SwingUtilities;

/**
 * Prueba de la interfaz gráfica: pulsa los botones reales de Ventana con doClick()
 * y sustituye los diálogos (elegir archivo, errores, confirmaciones) por respuestas fijas.
 * Todos los archivos se crean en una carpeta temporal que se borra al final.
 *
 * Ejecutar desde la raíz del repositorio (usa imagen.png):
 *   java -cp build PruebaVentana                 (opcional: rutas .png para guardar capturas)
 */
public class PruebaVentana {

    // Ventana con los diálogos simulados
    static class VentanaPrueba extends Ventana {
        final Deque<Path> rutas = new ArrayDeque<>();
        final List<String> errores = new ArrayList<>();
        boolean aceptarSobrescritura = true;

        @Override
        protected Path elegirArchivo(boolean guardar, String titulo, String descripcion,
                String... extensiones) {
            return rutas.poll();
        }

        @Override
        protected void mostrarError(String mensaje) {
            errores.add(mensaje);
        }

        @Override
        protected boolean confirmar(String mensaje) {
            return aceptarSobrescritura;
        }
    }

    private static VentanaPrueba v;
    private static Path carpeta;
    private static int fallos = 0;
    private static int pruebas = 0;

    public static void main(String[] args) throws Exception {
        carpeta = Files.createTempDirectory("cripto-ventana-");
        try {
            SwingUtilities.invokeAndWait(() -> {
                Ventana.prepararAspecto();
                v = new VentanaPrueba();
                v.setSize(1400, 860);
                v.validate();
            });

            Path foto = carpeta.resolve("foto.png");          // JPEG con extensión .png
            Files.copy(Path.of("imagen.png"), foto);
            Path png = crearImagen("png");
            Path bmp = crearImagen("bmp");
            Path jpg = crearImagen("jpg");

            System.out.println("== Estado inicial ==");
            verificar("Cifrar y Descifrar deshabilitados sin imagen ni archivo",
                !leer(() -> v.btnCifrar.isEnabled()) && !leer(() -> v.btnDescifrar.isEnabled()));

            System.out.println("\n== Todos los algoritmos y modos con imagen.png (JPEG de "
                + String.format("%,d", Files.size(foto)) + " bytes) ==");
            for (String alg : new String[] {"Hill", "DES"}) {
                for (String modo : new String[] {"ECB", "CBC", "CFB"}) {
                    flujoCompleto(alg, null, modo, foto);
                }
            }
            for (int bits : new int[] {128, 192, 256}) {
                for (String modo : new String[] {"ECB", "CBC", "CFB"}) {
                    flujoCompleto("AES", bits, modo, foto);
                }
            }
            for (int bits : new int[] {2048, 3072, 4096}) {
                flujoCompleto("RSA", bits, null, foto);
            }

            System.out.println("\n== Formatos PNG, BMP y JPG reales ==");
            for (Path imagen : new Path[] {png, bmp, jpg}) {
                flujoCompleto("AES", 128, "CBC", imagen);
                flujoCompleto("Hill", null, "CFB", imagen);
                flujoCompleto("RSA", 2048, null, imagen);
            }

            System.out.println("\n== Información de la imagen y RGB del píxel bajo el cursor ==");
            probarInformacion(foto);

            System.out.println("\n== Errores y validaciones ==");
            probarErrores(foto);

            // Dejar la ventana con un resultado completo para las capturas
            flujoCompleto("AES", 256, "CBC", foto);
            if (args.length > 0) {
                capturar(Path.of(args[0]));
            }
            if (args.length > 1) {
                flujoCompleto("RSA", 2048, null, foto);
                capturar(Path.of(args[1]));
            }
        } finally {
            borrarCarpeta(carpeta);
        }

        System.out.println(fallos == 0
            ? "\nTodas las pruebas de la interfaz pasaron (" + pruebas + ")"
            : "\nPruebas fallidas: " + fallos + " de " + pruebas);
        System.exit(fallos == 0 ? 0 : 1);   // Swing mantiene viva la JVM
    }

    // Recorre la interfaz como un usuario: imagen -> llave -> cifrar -> guardar todo ->
    // olvidar lo que hay en memoria -> cargar llave -> abrir .cripto -> descifrar -> guardar imagen
    private static void flujoCompleto(String alg, Integer bits, String modo, Path imagen) throws Exception {
        String nombre = alg + (bits != null ? "-" + bits : "") + " " + (modo != null ? modo : "OAEP")
            + " · " + imagen.getFileName();
        String base = nombre.replaceAll("[^A-Za-z0-9-]", "_");
        long inicio = System.nanoTime();
        v.errores.clear();
        List<String> pasosFallidos = new ArrayList<>();

        seleccionar(imagen);
        hacer(() -> {
            v.cbAlgoritmo.setSelectedItem(alg);
            if (bits != null) {
                v.cbTamano.setSelectedItem(bits + " bits");
            }
            if (modo != null) {
                v.cbModo.setSelectedItem(modo);
            }
        });
        clic(v.btnGenerar);
        clic(v.btnCifrar);
        ArchivoCifrado archivo = leer(() -> v.archivoActual);
        if (archivo == null || !archivo.getAlgoritmo().equals(alg)
                || !archivo.getModo().equals(modo != null ? modo : "OAEP")
                || (bits != null && archivo.getBits() != bits)
                || leer(() -> v.panelCifrado.getImagen()) == null) {
            pasosFallidos.add("cifrar");
        }

        Path cripto = carpeta.resolve(base + ".cripto");
        Path llave = carpeta.resolve(base + ".key");
        Path publica = carpeta.resolve(base + "-publica.key");
        Path privada = carpeta.resolve(base + "-privada.key");
        v.rutas.add(cripto);
        clic(v.btnGuardarCripto);
        if (alg.equals("RSA")) {
            v.rutas.add(publica);
            v.rutas.add(privada);
        } else {
            v.rutas.add(llave);
        }
        clic(v.btnGuardarLlave);
        boolean guardado = Files.exists(cripto) && (alg.equals("RSA")
            ? Files.exists(publica) && Files.exists(privada) : Files.exists(llave));
        if (!guardado) {
            pasosFallidos.add("guardar .cripto/llave");
        }

        // Como si fuera otra sesión: nada en memoria salvo la imagen original
        hacer(() -> {
            v.archivoActual = null;
            v.txtLlave.setText("");
            v.llavePublica = null;
            v.llavePrivada = null;
            v.rsaGenerado = null;
            v.limpiarRecuperada();
            v.actualizarLlavesRSA();
            v.cbAlgoritmo.setSelectedItem(alg.equals("Hill") ? "DES" : "Hill");  // otro algoritmo
            v.actualizarBotones();
        });

        v.rutas.add(cripto);
        clic(v.btnAbrirCripto);
        if (leer(() -> v.archivoActual) == null || !alg.equals(leer(() -> v.cbAlgoritmo.getSelectedItem()))) {
            pasosFallidos.add("abrir .cripto");
        }
        if (alg.equals("RSA")) {
            v.rutas.add(privada);
            clic(v.btnCargarPrivada);
        } else {
            v.rutas.add(llave);
            clic(v.btnCargarLlave);
        }
        clic(v.btnDescifrar);
        String veredicto = leer(() -> v.lblResultado.getText());
        if (leer(() -> v.bytesRecuperados) == null || leer(() -> v.panelRecuperada.getImagen()) == null
                || !veredicto.contains("idéntico al original") || !veredicto.contains("Píxeles distintos: 0 ")) {
            pasosFallidos.add("descifrar/verificar (" + veredicto + ")");
        }

        String formato = archivo == null ? "png" : archivo.getFormato();
        Path recuperada = carpeta.resolve(base + "-recuperada." + (formato.equals("jpeg") ? "jpg" : formato));
        v.rutas.add(recuperada);
        clic(v.btnGuardarRecuperada);
        boolean mismoHash = Files.exists(recuperada)
            && Arrays.equals(Hash.sha256(Files.readAllBytes(imagen)), Hash.sha256(Files.readAllBytes(recuperada)));
        if (!mismoHash) {
            pasosFallidos.add("guardar recuperada / SHA-256 del archivo");
        }
        if (!v.errores.isEmpty()) {
            pasosFallidos.add("errores inesperados " + v.errores);
        }
        boolean controles = leer(() -> v.btnCifrar.isEnabled() && v.btnGuardarCripto.isEnabled()
            && v.btnDescifrar.isEnabled() && v.btnGuardarRecuperada.isEnabled()
            && v.cbModo.isEnabled() == !alg.equals("RSA") && !v.barra.isVisible());
        if (!controles) {
            pasosFallidos.add("estado de botones al terminar");
        }

        double segundos = (System.nanoTime() - inicio) / 1e9;
        verificar(String.format("%-28s cifra, guarda, reabre, descifra y SHA-256 idéntico (%.1f s)",
            nombre, segundos), pasosFallidos.isEmpty());
        if (!pasosFallidos.isEmpty()) {
            System.out.println("            pasos con problema: " + pasosFallidos);
        }
    }

    private static void probarInformacion(Path foto) throws Exception {
        seleccionar(foto);
        BufferedImage original = ImageIO.read(foto.toFile());
        verificar("Muestra formato real (JPEG aunque la extensión sea .png)",
            leer(() -> v.lblFormato.getText()).startsWith("JPEG (aunque la extensión diga .png)"));
        verificar("Muestra dimensiones " + original.getWidth() + " × " + original.getHeight(),
            leer(() -> v.lblDimensiones.getText()).equals(
                original.getWidth() + " × " + original.getHeight() + " píxeles"));
        verificar("Muestra el tamaño del archivo en bytes",
            leer(() -> v.lblTamano.getText()).equals(String.format("%,d bytes", Files.size(foto))));
        verificar("Muestra la secuencia RGB (ancho × alto × 3 bytes)",
            leer(() -> v.lblRGB.getText()).startsWith(
                String.format("%,d bytes", (long) original.getWidth() * original.getHeight() * 3)));
        verificar("Muestra el SHA-256 del archivo original",
            leer(() -> v.txtHashOriginal.getText()).equals(Hash.calcularSHA256(Files.readAllBytes(foto))));

        // Pintar para que el panel calcule dónde quedó la imagen y mover el "ratón" a su centro
        capturarEnMemoria();
        String pixel = leer(() -> {
            Ventana.PanelImagen panel = v.panelOriginal;
            java.awt.Insets b = panel.getInsets();   // centro del área de la imagen, sin el título
            int cx = b.left + (panel.getWidth() - b.left - b.right) / 2;
            int cy = b.top + (panel.getHeight() - b.top - b.bottom) / 2;
            panel.dispatchEvent(new MouseEvent(panel, MouseEvent.MOUSE_MOVED, System.currentTimeMillis(),
                0, cx, cy, 0, false));
            return v.lblPixel.getText();
        });
        int x = original.getWidth() / 2;
        int y = original.getHeight() / 2;
        boolean coordenadasCercanas = false;
        java.util.regex.Matcher m = java.util.regex.Pattern
            .compile("Píxel \\((\\d+), (\\d+)\\).*R = (\\d+)\\s+G = (\\d+)\\s+B = (\\d+)").matcher(pixel);
        if (m.find()) {
            int px = Integer.parseInt(m.group(1));
            int py = Integer.parseInt(m.group(2));
            int rgb = original.getRGB(px, py);
            // El título del panel desplaza un poco la imagen: se admite un 5 % alrededor del centro,
            // pero el RGB mostrado debe ser exactamente el del píxel reportado
            coordenadasCercanas = Math.abs(px - x) <= original.getWidth() / 20
                && Math.abs(py - y) <= original.getHeight() / 20
                && Integer.parseInt(m.group(3)) == ((rgb >> 16) & 0xFF)
                && Integer.parseInt(m.group(4)) == ((rgb >> 8) & 0xFF)
                && Integer.parseInt(m.group(5)) == (rgb & 0xFF);
        }
        verificar("Al pasar el cursor muestra el RGB correcto del píxel  [" + pixel + "]", coordenadasCercanas);
    }

    private static void probarErrores(Path foto) throws Exception {
        // a) Llave AES equivocada
        seleccionar(foto);
        hacer(() -> {
            v.cbAlgoritmo.setSelectedItem("AES");
            v.cbTamano.setSelectedItem("256 bits");
            v.cbModo.setSelectedItem("CBC");
        });
        clic(v.btnGenerar);
        clic(v.btnCifrar);
        Path cripto = carpeta.resolve("errores.cripto");
        Path llave = carpeta.resolve("errores.key");
        v.rutas.add(cripto);
        clic(v.btnGuardarCripto);
        v.rutas.add(llave);
        clic(v.btnGuardarLlave);
        clic(v.btnGenerar);                       // otra llave distinta
        v.errores.clear();
        clic(v.btnDescifrar);
        verificar("Llave AES equivocada: avisa y no entrega imagen",
            unError("llave no corresponde") && leer(() -> v.bytesRecuperados) == null
                && !leer(() -> v.btnGuardarRecuperada.isEnabled()));

        // b) Llave de otro algoritmo (DES) para un archivo AES
        hacer(() -> v.txtLlave.setText("133457799bbcdff1"));
        v.errores.clear();
        clic(v.btnDescifrar);
        verificar("Llave de DES para un archivo AES: avisa que no es válida para AES", unError("AES"));

        // c) Texto que no es hexadecimal
        hacer(() -> v.txtLlave.setText("hola mundo"));
        v.errores.clear();
        clic(v.btnCifrar);
        verificar("Llave que no es hexadecimal: avisa", unError("hexadecimal"));
        verificar("La validación en vivo marca la llave en rojo",
            leer(() -> v.lblInfoLlave.getForeground().equals(Ventana.ROJO)));

        // d) Matriz de Hill no invertible (det = 0)
        hacer(() -> {
            v.cbAlgoritmo.setSelectedItem("Hill");
            v.txtLlave.setText("010203040506070809");
        });
        v.errores.clear();
        clic(v.btnCifrar);
        verificar("Matriz de Hill no invertible: avisa", unError("invertible"));

        // e) Matriz de Hill válida: la validación en vivo muestra la matriz
        hacer(() -> v.txtLlave.setText("010203000104020001"));
        verificar("Matriz de Hill válida: se muestra la matriz",
            leer(() -> v.lblInfoLlave.getText()).contains("Matriz invertible"));

        // f) .cripto con un byte de datos alterado
        byte[] contenido = Files.readAllBytes(cripto);
        byte[] alterado = contenido.clone();
        alterado[alterado.length - 20] ^= 0x01;
        Path criptoAlterado = carpeta.resolve("alterado.cripto");
        Files.write(criptoAlterado, alterado);
        v.rutas.add(criptoAlterado);
        clic(v.btnAbrirCripto);
        v.rutas.add(llave);
        clic(v.btnCargarLlave);
        v.errores.clear();
        clic(v.btnDescifrar);
        verificar("Un byte alterado en el .cripto: se detecta y no entrega imagen",
            unError("dañado") && leer(() -> v.bytesRecuperados) == null);

        // g) .cripto truncado
        Path truncado = carpeta.resolve("truncado.cripto");
        Files.write(truncado, Arrays.copyOf(contenido, contenido.length - 1));
        v.errores.clear();
        v.rutas.add(truncado);
        clic(v.btnAbrirCripto);
        verificar("Un .cripto truncado: no se abre", unError("no es un archivo .cripto válido"));

        // h) Archivo que no es imagen
        Path texto = carpeta.resolve("nota.png");
        Files.writeString(texto, "esto no es una imagen");
        v.errores.clear();
        seleccionar(texto);
        verificar("Archivo que no es imagen: avisa", v.errores.size() == 1);

        // i) RSA: descifrar con la privada de otro par
        seleccionar(foto);
        hacer(() -> {
            v.cbAlgoritmo.setSelectedItem("RSA");
            v.cbTamano.setSelectedItem("2048 bits");
        });
        clic(v.btnGenerar);
        clic(v.btnCifrar);
        clic(v.btnGenerar);                       // par nuevo: la privada ya no corresponde
        v.errores.clear();
        clic(v.btnDescifrar);
        verificar("RSA con la llave privada de otro par: avisa y no entrega imagen",
            unError("llave no corresponde") && leer(() -> v.bytesRecuperados) == null);

        // j) RSA sin llave privada
        hacer(() -> v.llavePrivada = null);
        v.errores.clear();
        clic(v.btnDescifrar);
        verificar("RSA sin llave privada: pide cargarla", unError("privada"));

        // k) No reemplazar un archivo si el usuario dice que no
        v.aceptarSobrescritura = false;
        v.rutas.add(cripto);
        clic(v.btnGuardarCripto);
        verificar("Guardar sobre un archivo existente y responder «No»: no lo modifica",
            Arrays.equals(contenido, Files.readAllBytes(cripto)));
        v.aceptarSobrescritura = true;
    }

    // ----- utilidades -----

    private static boolean unError(String fragmento) {
        return v.errores.size() == 1 && v.errores.get(0).toLowerCase().contains(fragmento.toLowerCase());
    }

    private static void seleccionar(Path imagen) throws Exception {
        v.rutas.add(imagen);
        clic(v.btnSeleccionar);
    }

    private static void clic(JButton boton) throws Exception {
        boolean[] habilitado = new boolean[1];
        SwingUtilities.invokeAndWait(() -> {
            habilitado[0] = boton.isEnabled();
            boton.doClick(0);
        });
        esperar();
        if (!habilitado[0]) {
            System.out.println("            (aviso: el botón «" + boton.getText() + "» estaba deshabilitado)");
        }
    }

    // Espera a que termine el SwingWorker en curso
    private static void esperar() throws Exception {
        long limite = System.currentTimeMillis() + 240_000;
        while (leer(() -> v.ocupado)) {
            if (System.currentTimeMillis() > limite) {
                throw new AssertionError("La interfaz no terminó a tiempo");
            }
            Thread.sleep(15);
        }
    }

    private static <T> T leer(Supplier<T> lectura) throws Exception {
        List<T> resultado = new ArrayList<>(1);
        SwingUtilities.invokeAndWait(() -> resultado.add(lectura.get()));
        return resultado.get(0);
    }

    private static void hacer(Runnable accion) throws Exception {
        SwingUtilities.invokeAndWait(accion);
    }

    private static BufferedImage capturarEnMemoria() throws Exception {
        return leer(() -> {
            JComponent contenido = (JComponent) v.getContentPane();
            BufferedImage imagen = new BufferedImage(contenido.getWidth(), contenido.getHeight(),
                BufferedImage.TYPE_INT_RGB);
            Graphics2D g = imagen.createGraphics();
            contenido.printAll(g);
            g.dispose();
            return imagen;
        });
    }

    private static void capturar(Path destino) throws Exception {
        ImageIO.write(capturarEnMemoria(), "png", destino.toFile());
        System.out.println("Captura guardada en " + destino);
    }

    private static Path crearImagen(String formato) throws IOException {
        BufferedImage imagen = new BufferedImage(160, 120, BufferedImage.TYPE_INT_RGB);
        for (int y = 0; y < imagen.getHeight(); y++) {
            for (int x = 0; x < imagen.getWidth(); x++) {
                imagen.setRGB(x, y, ((x * 3) << 16) | ((y * 2) << 8) | ((x + y) & 0xFF));
            }
        }
        Path ruta = carpeta.resolve("prueba." + formato);
        if (!ImageIO.write(imagen, formato, ruta.toFile())) {
            throw new IOException("No se pudo crear la imagen " + formato);
        }
        return ruta;
    }

    private static void verificar(String descripcion, boolean ok) {
        pruebas++;
        System.out.println((ok ? "  [OK]    " : "  [FALLA] ") + descripcion);
        if (!ok) {
            fallos++;
        }
    }

    private static void borrarCarpeta(Path ruta) throws IOException {
        if (ruta == null || !Files.exists(ruta)) {
            return;
        }
        try (Stream<Path> archivos = Files.walk(ruta)) {
            for (Path p : archivos.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(p);
            }
        }
    }
}
