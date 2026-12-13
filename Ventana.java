import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.GradientPaint;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GraphicsEnvironment;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.GridLayout;
import java.awt.Insets;
import java.awt.Rectangle;
import java.awt.RenderingHints;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutionException;
import javax.imageio.ImageIO;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.ButtonModel;
import javax.swing.BoxLayout;
import javax.swing.DefaultComboBoxModel;
import javax.swing.Icon;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JProgressBar;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.UIManager;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.filechooser.FileNameExtensionFilter;
import javax.swing.plaf.FontUIResource;

/**
 * Hecho por Carlo Alexander Espin Carreño 
 * Introducción a la Criptografía
 * Interfaz gráfica (Swing) del cifrador de imágenes.
 *
 * Ejecutar con:  java -cp build Ventana
 */
public class Ventana extends JFrame {

    // ---- Paleta y tipografía ----
    private static final Color FONDO = new Color(0xF3F5F9);
    private static final Color TARJETA = Color.WHITE;
    private static final Color BORDE = new Color(0xE2E6EE);
    private static final Color TEXTO = new Color(0x1F2937);
    private static final Color SECUNDARIO = new Color(0x6B7280);
    private static final Color ACENTO = new Color(0x4F46E5);
    private static final Color AREA_IMAGEN = new Color(0xF1F3F8);
    private static final Color CAMPO = new Color(0xF8FAFC);
    static final Color VERDE = new Color(0x15803D);
    private static final Color VERDE_FONDO = new Color(0xDCFCE7);
    static final Color ROJO = new Color(0xB91C1C);
    private static final Color ROJO_FONDO = new Color(0xFEE2E2);
    private static final Color AMBAR = new Color(0x92400E);
    private static final Color AMBAR_FONDO = new Color(0xFEF3C7);

    private static final String FAMILIA = familiaDisponible("Segoe UI", Font.SANS_SERIF);
    private static final Font FUENTE = new Font(FAMILIA, Font.PLAIN, 13);
    private static final Font NEGRITA = new Font(FAMILIA, Font.BOLD, 13);
    private static final Font MONO = new Font(familiaDisponible("Consolas", Font.MONOSPACED), Font.PLAIN, 12);

    private static final HexFormat HEX = HexFormat.of();
    private static final String AYUDA_PIXEL =
        "Pasa el cursor sobre la imagen original o la recuperada para ver el RGB de cada píxel.";

    // ---- Estado (sin modificador: visible para PruebaVentana) ----
    Path rutaImagen;
    byte[] bytesOriginal;
    byte[] rgbOriginal;
    BufferedImage imagenOriginal;
    ArchivoCifrado archivoActual;
    byte[] bytesRecuperados;
    byte[] rgbRecuperado;
    BufferedImage imagenRecuperada;
    RSA rsaGenerado;
    PublicKey llavePublica;
    PrivateKey llavePrivada;
    String origenPublica = "";
    String origenPrivada = "";
    volatile boolean ocupado;
    private Path ultimaCarpeta;

    // ---- 1. Imagen ----
    final Boton btnSeleccionar = new Boton("Seleccionar imagen…", true);
    final JLabel lblRuta = new JLabel("Ninguna imagen seleccionada");
    final JLabel lblFormato = valor();
    final JLabel lblDimensiones = valor();
    final JLabel lblTamano = valor();
    final JLabel lblRGB = valor();

    // ---- 2. Configuración ----
    final JComboBox<String> cbAlgoritmo =
        new JComboBox<>(new String[] {"Hill", "DES", "AES", "RSA"});
    final JComboBox<String> cbModo = new JComboBox<>();
    final JComboBox<String> cbTamano = new JComboBox<>();

    // ---- 3. Llaves ----
    final CardLayout tarjetasLlave = new CardLayout();
    final JPanel panelTarjetas = transparente(new JPanel(tarjetasLlave));
    final JTextField txtLlave = new JTextField();
    final JLabel lblInfoLlave = new JLabel(" ");
    final JLabel lblPublica = new JLabel();
    final JLabel lblPrivada = new JLabel();
    final Boton btnGenerar = new Boton("Generar", false);
    final Boton btnGuardarLlave = new Boton("Guardar…", false);
    final Boton btnCargarLlave = new Boton("Cargar…", false);
    final Boton btnCargarPublica = new Boton("Cargar pública…", false);
    final Boton btnCargarPrivada = new Boton("Cargar privada…", false);

    // ---- 4. Cifrado y descifrado ----
    final Boton btnCifrar = new Boton("Cifrar", true);
    final Boton btnGuardarCripto = new Boton("Guardar .cripto…", false);
    final Boton btnAbrirCripto = new Boton("Abrir .cripto…", false);
    final Boton btnDescifrar = new Boton("Descifrar", true);
    final Boton btnGuardarRecuperada = new Boton("Guardar imagen recuperada…", false);

    // ---- Resultados ----
    final PanelImagen panelOriginal =
        new PanelImagen("Original", "", "Selecciona una imagen", true);
    final PanelImagen panelCifrado =
        new PanelImagen("Cifrada", "vista de los bytes", "Aún no se ha cifrado", false);
    final PanelImagen panelRecuperada =
        new PanelImagen("Recuperada", "", "Aún no se ha descifrado", true);
    private final MuestraColor muestraPixel = new MuestraColor();
    final JLabel lblPixel = new JLabel(AYUDA_PIXEL);
    final JTextArea txtDetalles = new JTextArea(6, 40);
    final JTextField txtHashOriginal = campoHash();
    final JTextField txtHashEsperado = campoHash();
    final JTextField txtHashRecuperado = campoHash();
    final Insignia lblResultado = new Insignia();
    final JLabel lblEstado = new JLabel("Listo. Empieza seleccionando una imagen.");
    final JProgressBar barra = new JProgressBar();

    public Ventana() {
        super("Cifrador de imágenes — Hill · DES · AES · RSA");
        setDefaultCloseOperation(EXIT_ON_CLOSE);

        JPanel cuerpo = new JPanel(new BorderLayout(14, 0));
        cuerpo.setBackground(FONDO);
        cuerpo.setBorder(BorderFactory.createEmptyBorder(14, 14, 14, 14));
        cuerpo.add(crearControles(), BorderLayout.WEST);
        cuerpo.add(crearResultados(), BorderLayout.CENTER);

        JPanel raiz = new JPanel(new BorderLayout());
        raiz.setBackground(FONDO);
        raiz.add(new Encabezado(), BorderLayout.NORTH);
        raiz.add(cuerpo, BorderLayout.CENTER);
        raiz.add(crearBarraEstado(), BorderLayout.SOUTH);
        setContentPane(raiz);

        conectarEventos();
        alCambiarAlgoritmo();
        actualizarLlavesRSA();
        setMinimumSize(new Dimension(1100, 700));
        pack();
        // Que no se salga de la pantalla en monitores pequeños o con escala alta
        Rectangle pantalla = GraphicsEnvironment.getLocalGraphicsEnvironment().getMaximumWindowBounds();
        setSize(Math.min(getWidth(), pantalla.width), Math.min(getHeight(), pantalla.height));
        setLocationRelativeTo(null);
    }

    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> {
            prepararAspecto();
            new Ventana().setVisible(true);
        });
    }

    // Aspecto nativo de Windows para combos, campos y diálogos, con la tipografía del sistema
    static void prepararAspecto() {
        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Exception ignorada) {
            // Si falla, se usa el aspecto por defecto de Swing
        }
        List<Object> claves = new ArrayList<>(Collections.list(UIManager.getDefaults().keys()));
        for (Object clave : claves) {
            if (UIManager.get(clave) instanceof FontUIResource) {
                UIManager.put(clave, new FontUIResource(FUENTE));
            }
        }
    }

    // =====================================================================
    // Construcción de la interfaz
    // =====================================================================

    private JComponent crearControles() {
        JPanel columna = transparente(new JPanel());
        columna.setLayout(new BoxLayout(columna, BoxLayout.Y_AXIS));

        Tarjeta imagen = new Tarjeta("1", "Imagen");
        int f = 0;
        agregar(imagen, btnSeleccionar, 0, f++, 2);
        lblRuta.setFont(NEGRITA);
        lblRuta.setForeground(TEXTO);
        agregar(imagen, lblRuta, 0, f++, 2);
        fila(imagen, f++, "Formato", lblFormato);
        fila(imagen, f++, "Dimensiones", lblDimensiones);
        fila(imagen, f++, "Tamaño", lblTamano);
        fila(imagen, f++, "Secuencia RGB", lblRGB);
        columna.add(imagen);
        columna.add(Box.createVerticalStrut(8));

        Tarjeta configuracion = new Tarjeta("2", "Configuración");
        f = 0;
        fila(configuracion, f++, "Algoritmo", cbAlgoritmo);
        fila(configuracion, f++, "Modo de operación", cbModo);
        fila(configuracion, f++, "Tamaño de llave", cbTamano);
        columna.add(configuracion);
        columna.add(Box.createVerticalStrut(8));

        Tarjeta llave = new Tarjeta("3", "Llave");
        JPanel simetrica = transparente(new JPanel(new BorderLayout(0, 6)));
        txtLlave.setFont(MONO);
        txtLlave.setToolTipText("Hexadecimal. Hill: 9 bytes (matriz 3×3 por filas), "
            + "DES: 8 bytes, AES: 16, 24 o 32 bytes");
        JLabel etiquetaLlave = new JLabel("Llave en hexadecimal");
        etiquetaLlave.setForeground(SECUNDARIO);
        JPanel campoLlave = transparente(new JPanel(new BorderLayout(0, 6)));
        campoLlave.add(etiquetaLlave, BorderLayout.NORTH);
        campoLlave.add(txtLlave, BorderLayout.CENTER);
        // Arriba y con su alto natural: la tarjeta RSA es más alta y no debe estirar el campo
        simetrica.add(campoLlave, BorderLayout.NORTH);
        txtLlave.setPreferredSize(new Dimension(100, 30));
        JPanel rsa = transparente(new JPanel(new GridBagLayout()));
        lblPublica.setForeground(TEXTO);
        lblPrivada.setForeground(TEXTO);
        fila(rsa, 0, "Pública", lblPublica);
        fila(rsa, 1, "Privada", lblPrivada);
        agregar(rsa, filaBotones(btnCargarPublica, btnCargarPrivada), 0, 2, 2);
        panelTarjetas.add(simetrica, "SIM");
        panelTarjetas.add(rsa, "RSA");
        agregar(llave, panelTarjetas, 0, 0, 2);
        // "Cargar…" solo se ve con Hill/DES/AES; en RSA se usan los botones de pública y privada
        JPanel botonesLlave = transparente(new JPanel(new GridLayout(1, 0, 8, 0)));
        botonesLlave.add(btnGenerar);
        botonesLlave.add(btnCargarLlave);
        botonesLlave.add(btnGuardarLlave);
        agregar(llave, botonesLlave, 0, 1, 2);
        agregar(llave, lblInfoLlave, 0, 2, 2);
        columna.add(llave);
        columna.add(Box.createVerticalStrut(8));

        Tarjeta operaciones = new Tarjeta("4", "Cifrar y descifrar");
        agregar(operaciones, filaBotones(btnCifrar, btnGuardarCripto), 0, 0, 2);
        agregar(operaciones, filaBotones(btnAbrirCripto, btnDescifrar), 0, 1, 2);
        agregar(operaciones, btnGuardarRecuperada, 0, 2, 2);
        columna.add(operaciones);

        btnCifrar.setToolTipText("Cifra la imagen seleccionada con el algoritmo, modo y llave elegidos");
        btnAbrirCripto.setToolTipText("Abre un archivo .cripto guardado antes");
        btnDescifrar.setToolTipText("Descifra el archivo actual y verifica su SHA-256");
        btnGuardarLlave.setToolTipText("Guarda la llave para poder descifrar más tarde");

        JPanel envoltura = new AnchoDeVista();
        envoltura.setBackground(FONDO);
        envoltura.add(columna, BorderLayout.NORTH);
        // Ancho fijo; alto = el que necesitan las 4 tarjetas (si la pantalla es baja, aparece la barra)
        JScrollPane desplazable = new JScrollPane(envoltura,
            JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED, JScrollPane.HORIZONTAL_SCROLLBAR_NEVER) {
            @Override
            public Dimension getPreferredSize() {
                return new Dimension(380, envoltura.getPreferredSize().height + 2);
            }
        };
        desplazable.setBorder(null);
        desplazable.getViewport().setBackground(FONDO);
        desplazable.getVerticalScrollBar().setUnitIncrement(16);
        return desplazable;
    }

    private JComponent crearResultados() {
        JPanel centro = transparente(new JPanel(new BorderLayout(0, 12)));

        JPanel imagenes = transparente(new JPanel(new GridLayout(1, 3, 12, 0)));
        imagenes.add(panelOriginal);
        imagenes.add(panelCifrado);
        imagenes.add(panelRecuperada);
        panelCifrado.setToolTipText("Cada byte cifrado se dibuja como un píxel gris. "
            + "Es solo una vista: no sirve para descifrar.");
        centro.add(imagenes, BorderLayout.CENTER);

        JPanel abajo = transparente(new JPanel(new BorderLayout(0, 12)));
        lblPixel.setForeground(SECUNDARIO);
        lblPixel.setIconTextGap(8);
        abajo.add(lblPixel, BorderLayout.NORTH);

        Tarjeta detalles = new Tarjeta(null, "Detalles del cifrado");
        txtDetalles.setEditable(false);
        txtDetalles.setFont(MONO);
        txtDetalles.setForeground(TEXTO);
        txtDetalles.setBorder(null);
        JScrollPane desplazable = new JScrollPane(txtDetalles);
        desplazable.setBorder(null);
        GridBagConstraints c = new GridBagConstraints();
        c.fill = GridBagConstraints.BOTH;
        c.weightx = 1;
        c.weighty = 1;
        detalles.add(desplazable, c);
        abajo.add(detalles, BorderLayout.CENTER);

        Tarjeta verificacion = new Tarjeta(null, "Verificación SHA-256");
        fila(verificacion, 0, "Original (imagen cargada)", txtHashOriginal);
        fila(verificacion, 1, "Esperado (guardado en el .cripto)", txtHashEsperado);
        fila(verificacion, 2, "Recuperado", txtHashRecuperado);
        agregar(verificacion, lblResultado, 0, 3, 2);
        abajo.add(verificacion, BorderLayout.SOUTH);

        centro.add(abajo, BorderLayout.SOUTH);
        return centro;
    }

    private JComponent crearBarraEstado() {
        JPanel estado = new JPanel(new BorderLayout(12, 0));
        estado.setBackground(Color.WHITE);
        estado.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createMatteBorder(1, 0, 0, 0, BORDE),
            BorderFactory.createEmptyBorder(7, 16, 7, 16)));
        lblEstado.setForeground(SECUNDARIO);
        estado.add(lblEstado, BorderLayout.CENTER);
        barra.setPreferredSize(new Dimension(180, 14));
        barra.setVisible(false);
        estado.add(barra, BorderLayout.EAST);
        return estado;
    }

    private void conectarEventos() {
        cbAlgoritmo.addActionListener(e -> alCambiarAlgoritmo());
        txtLlave.getDocument().addDocumentListener(new DocumentListener() {
            @Override public void insertUpdate(DocumentEvent e) { actualizarInfoLlave(); }
            @Override public void removeUpdate(DocumentEvent e) { actualizarInfoLlave(); }
            @Override public void changedUpdate(DocumentEvent e) { actualizarInfoLlave(); }
        });
        btnSeleccionar.addActionListener(e -> seleccionarImagen());
        btnGenerar.addActionListener(e -> generarLlave());
        btnGuardarLlave.addActionListener(e -> guardarLlave());
        btnCargarLlave.addActionListener(e -> cargarLlaveSimetrica());
        btnCargarPublica.addActionListener(e -> cargarPublica());
        btnCargarPrivada.addActionListener(e -> cargarPrivada());
        btnCifrar.addActionListener(e -> cifrar());
        btnGuardarCripto.addActionListener(e -> guardarCripto());
        btnAbrirCripto.addActionListener(e -> abrirCripto());
        btnDescifrar.addActionListener(e -> descifrar());
        btnGuardarRecuperada.addActionListener(e -> guardarRecuperada());
        panelOriginal.alMoverCursor = (x, y) -> mostrarPixel(imagenOriginal, "original", x, y);
        panelRecuperada.alMoverCursor = (x, y) -> mostrarPixel(imagenRecuperada, "recuperada", x, y);
    }

    // =====================================================================
    // 1. Imagen
    // =====================================================================

    private record ImagenLeida(String formato, byte[] bytes, BufferedImage imagen,
                               byte[] rgb, String hash) { }

    private void seleccionarImagen() {
        Path ruta = elegirArchivo(false, "Seleccionar imagen",
            "Imágenes (BMP, PNG, JPG, JPEG)", "bmp", "png", "jpg", "jpeg");
        if (ruta == null) {
            return;
        }
        enSegundoPlano("Leyendo la imagen…", () -> {
            String formato = Imagen.obtenerFormato(ruta.toString());
            byte[] bytes = Imagen.leerBytes(ruta.toString());
            BufferedImage imagen = ImageIO.read(new ByteArrayInputStream(bytes));
            if (imagen == null) {
                throw new IOException("El archivo no es una imagen válida");
            }
            return new ImagenLeida(formato, bytes, imagen,
                Imagen.extraerRGB(imagen), Hash.calcularSHA256(bytes));
        }, leida -> {
            rutaImagen = ruta;
            bytesOriginal = leida.bytes();
            imagenOriginal = leida.imagen();
            rgbOriginal = leida.rgb();
            int ancho = imagenOriginal.getWidth();
            int alto = imagenOriginal.getHeight();

            lblRuta.setText(ruta.getFileName().toString());
            lblRuta.setToolTipText(ruta.toString());
            String extension = extensionDe(ruta);
            String formato = leida.formato().toUpperCase(Locale.ROOT);
            boolean coincide = leida.formato().equals(extension)
                || (leida.formato().equals("jpeg") && extension.equals("jpg"));
            lblFormato.setText(coincide ? formato
                : formato + " (aunque la extensión diga ." + extension + ")");
            lblDimensiones.setText(ancho + " × " + alto + " píxeles");
            lblTamano.setText(String.format("%,d bytes", bytesOriginal.length));
            lblRGB.setText(String.format("%,d bytes (%d × %d × 3)", rgbOriginal.length, ancho, alto));
            panelOriginal.setImagen(imagenOriginal);
            txtHashOriginal.setText(leida.hash());

            // Con una imagen nueva se empieza de cero
            archivoActual = null;
            panelCifrado.setImagen(null);
            txtDetalles.setText("");
            txtHashEsperado.setText("");
            limpiarRecuperada();
            estado("Imagen cargada. Elige algoritmo, modo y llave, y pulsa «Cifrar».");
        });
    }

    private void mostrarPixel(BufferedImage imagen, String nombre, int x, int y) {
        if (imagen == null || x < 0 || y < 0) {
            lblPixel.setIcon(null);
            lblPixel.setText(AYUDA_PIXEL);
            return;
        }
        int pixel = imagen.getRGB(x, y);
        muestraPixel.color = new Color(pixel & 0xFFFFFF);
        lblPixel.setIcon(muestraPixel);
        lblPixel.setText(String.format("Píxel (%d, %d) de la imagen %s:   R = %d   G = %d   B = %d",
            x, y, nombre, (pixel >> 16) & 0xFF, (pixel >> 8) & 0xFF, pixel & 0xFF));
    }

    // =====================================================================
    // 2. Configuración
    // =====================================================================

    private String algoritmo() {
        return (String) cbAlgoritmo.getSelectedItem();
    }

    private boolean esRSA() {
        return "RSA".equals(algoritmo());
    }

    private int bitsSeleccionados() {
        return Integer.parseInt(((String) cbTamano.getSelectedItem()).split(" ")[0]);
    }

    private void alCambiarAlgoritmo() {
        String alg = algoritmo();
        String modoPrevio = (String) cbModo.getSelectedItem();
        if (esRSA()) {
            cbModo.setModel(new DefaultComboBoxModel<>(new String[] {"OAEP"}));
            cbModo.setToolTipText("RSA usa relleno OAEP; los modos ECB, CBC y CFB no aplican");
        } else {
            cbModo.setModel(new DefaultComboBoxModel<>(new String[] {"ECB", "CBC", "CFB"}));
            cbModo.setSelectedItem(modoPrevio == null || modoPrevio.equals("OAEP") ? "CBC" : modoPrevio);
            cbModo.setToolTipText("ECB: cada bloque por separado · CBC: encadena con XOR · "
                + "CFB: convierte el bloque en flujo");
        }
        String[] tamanos = switch (alg) {
            case "Hill" -> new String[] {"72 bits (matriz 3×3)"};
            case "DES" -> new String[] {"56 bits efectivos (64 con paridad)"};
            case "AES" -> new String[] {"128 bits", "192 bits", "256 bits"};
            default -> new String[] {"2048 bits", "3072 bits", "4096 bits"};
        };
        cbTamano.setModel(new DefaultComboBoxModel<>(tamanos));
        if (alg.equals("AES")) {
            cbTamano.setSelectedItem("256 bits");
        }
        tarjetasLlave.show(panelTarjetas, esRSA() ? "RSA" : "SIM");
        btnGenerar.setText(esRSA() ? "Generar par" : "Generar");
        btnCargarLlave.setVisible(!esRSA());
        actualizarInfoLlave();
        actualizarBotones();
    }

    // =====================================================================
    // 3. Llaves
    // =====================================================================

    // Lee y valida la llave hexadecimal para el algoritmo indicado
    private byte[] leerLlaveSimetrica(String alg) throws GeneralSecurityException {
        String texto = txtLlave.getText().strip().replace(" ", "");
        if (texto.isEmpty()) {
            throw new IllegalArgumentException("Falta la llave: genérala, escríbela o cárgala");
        }
        if (!texto.matches("[0-9a-fA-F]+") || texto.length() % 2 != 0) {
            throw new IllegalArgumentException(
                "La llave debe estar en hexadecimal (0-9, a-f) con un número par de dígitos");
        }
        return LlavesSimetricas.desdeHex(alg, texto);
    }

    private void actualizarInfoLlave() {
        if (esRSA()) {
            info("Cifrar usa la llave pública; descifrar, la privada.", SECUNDARIO, null);
            return;
        }
        if (txtLlave.getText().isBlank()) {
            info("Genera, escribe o carga una llave.", SECUNDARIO, null);
            return;
        }
        try {
            byte[] llave = leerLlaveSimetrica(algoritmo());
            info(describirLlave(algoritmo(), llave), VERDE, true);
        } catch (Exception e) {
            info("<html><body style='width:270px'>" + escaparHtml(mensaje(e)).replace("\n", "<br>")
                + "</body></html>", ROJO, false);
        }
    }

    private static String escaparHtml(String texto) {
        return texto.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    private String describirLlave(String alg, byte[] llave) throws GeneralSecurityException {
        switch (alg) {
            case "Hill": {
                int[][] m = ((Hill) LlavesSimetricas.crear("Hill", llave)).getLlave();
                StringBuilder sb = new StringBuilder("<html>Matriz invertible módulo 256:<tt>");
                for (int[] fila : m) {
                    sb.append("<br>")
                      .append(String.format("[%3d %3d %3d]", fila[0], fila[1], fila[2])
                          .replace(" ", "&nbsp;"));
                }
                return sb.append("</tt></html>").toString();
            }
            case "DES":
                return "Llave DES válida (8 bytes, 56 bits efectivos)";
            default:
                return "Llave AES-" + llave.length * 8 + " válida (" + llave.length + " bytes)";
        }
    }

    // ok: true = marca verde, false = marca roja, null = sin marca
    private void info(String texto, Color color, Boolean ok) {
        lblInfoLlave.setText(texto);
        lblInfoLlave.setForeground(color);
        lblInfoLlave.setIcon(ok == null ? null : new Marca(ok));
    }

    private record ParRSA(RSA rsa, PublicKey publica, PrivateKey privada) { }

    private void generarLlave() {
        String alg = algoritmo();
        int bits = bitsSeleccionados();
        if (esRSA()) {
            enSegundoPlano("Generando llaves RSA de " + bits + " bits (puede tardar unos segundos)…",
                () -> {
                    RSA rsa = new RSA(bits);
                    return new ParRSA(rsa, rsa.obtenerLlavePublica(), rsa.obtenerLlavePrivada());
                },
                par -> {
                    rsaGenerado = par.rsa();
                    llavePublica = par.publica();
                    llavePrivada = par.privada();
                    origenPublica = "generada, sin guardar";
                    origenPrivada = "generada, sin guardar";
                    actualizarLlavesRSA();
                    estado("Par RSA de " + bits + " bits generado. Guárdalo con «Guardar…» "
                        + "para poder descifrar después.");
                });
        } else {
            enSegundoPlano("Generando llave " + alg + "…",
                () -> LlavesSimetricas.generar(alg, bits),
                llave -> {
                    txtLlave.setText(HEX.formatHex(llave));
                    estado("Llave " + alg + " generada. Guárdala con «Guardar…» para poder descifrar después.");
                });
        }
    }

    private void guardarLlave() {
        ejecutar(() -> {
            if (esRSA()) {
                if (rsaGenerado == null) {
                    throw new IllegalArgumentException(
                        "Primero genera un par de llaves RSA (las llaves cargadas ya están en archivos).");
                }
                Path publica = elegirArchivo(true, "Guardar llave PÚBLICA", "Llave (*.key)", "key");
                if (publica == null) {
                    return;
                }
                Path privada = elegirArchivo(true, "Guardar llave PRIVADA", "Llave (*.key)", "key");
                if (privada == null) {
                    return;
                }
                publica = conExtension(publica, "key");
                privada = conExtension(privada, "key");
                if (publica.toAbsolutePath().equals(privada.toAbsolutePath())) {
                    throw new IllegalArgumentException("La llave pública y la privada deben ir en archivos distintos");
                }
                if (!prepararSobrescritura(publica) || !prepararSobrescritura(privada)) {
                    return;
                }
                rsaGenerado.guardarLlaves(publica, privada);
                origenPublica = publica.getFileName().toString();
                origenPrivada = privada.getFileName().toString();
                actualizarLlavesRSA();
                estado("Llaves guardadas. La privada es secreta: no la compartas.");
            } else {
                String alg = algoritmo();
                byte[] llave = leerLlaveSimetrica(alg);
                Path ruta = elegirArchivo(true, "Guardar llave " + alg, "Llave (*.key)", "key");
                if (ruta == null) {
                    return;
                }
                ruta = conExtension(ruta, "key");
                if (!prepararSobrescritura(ruta)) {
                    return;
                }
                LlavesSimetricas.guardar(alg, llave, ruta);
                estado("Llave guardada en " + ruta.getFileName() + ". Es secreta: no la compartas.");
            }
        });
    }

    private void cargarLlaveSimetrica() {
        String alg = algoritmo();
        Path ruta = elegirArchivo(false, "Cargar llave " + alg, "Llave (*.key)", "key");
        if (ruta == null) {
            return;
        }
        ejecutar(() -> {
            byte[] llave = LlavesSimetricas.cargar(alg, ruta);
            txtLlave.setText(HEX.formatHex(llave));
            estado("Llave " + alg + " cargada de " + ruta.getFileName() + ".");
        });
    }

    private void cargarPublica() {
        Path ruta = elegirArchivo(false, "Cargar llave pública RSA", "Llave (*.key)", "key");
        if (ruta == null) {
            return;
        }
        ejecutar(() -> {
            llavePublica = RSA.cargarPublica(ruta);
            origenPublica = ruta.getFileName().toString();
            rsaGenerado = null;
            actualizarLlavesRSA();
            estado("Llave pública cargada.");
        });
    }

    private void cargarPrivada() {
        Path ruta = elegirArchivo(false, "Cargar llave privada RSA", "Llave (*.key)", "key");
        if (ruta == null) {
            return;
        }
        ejecutar(() -> {
            llavePrivada = RSA.cargarPrivada(ruta);
            origenPrivada = ruta.getFileName().toString();
            rsaGenerado = null;
            actualizarLlavesRSA();
            estado("Llave privada cargada.");
        });
    }

    void actualizarLlavesRSA() {
        mostrarLlaveRSA(lblPublica, llavePublica, origenPublica);
        mostrarLlaveRSA(lblPrivada, llavePrivada, origenPrivada);
    }

    private static void mostrarLlaveRSA(JLabel etiqueta, Key llave, String origen) {
        if (llave == null) {
            etiqueta.setText("no cargada");
            etiqueta.setForeground(SECUNDARIO);
            etiqueta.setToolTipText(null);
        } else {
            etiqueta.setText(bitsDe(llave) + " bits · " + origen);
            etiqueta.setForeground(TEXTO);
            etiqueta.setToolTipText(origen);
        }
    }

    private static int bitsDe(Key llave) {
        return ((RSAKey) llave).getModulus().bitLength();
    }

    // =====================================================================
    // 4. Cifrado
    // =====================================================================

    private record Medido<T>(T valor, double ms) { }

    private static <T> Medido<T> cronometrar(Tarea<T> tarea) throws Exception {
        long inicio = System.nanoTime();
        T valor = tarea.ejecutar();
        return new Medido<>(valor, (System.nanoTime() - inicio) / 1_000_000.0);
    }

    private void cifrar() {
        if (rutaImagen == null) {
            mostrarError("Primero selecciona una imagen.");
            return;
        }
        Path ruta = rutaImagen;
        String alg = algoritmo();
        if (esRSA()) {
            if (llavePublica == null) {
                mostrarError("Para cifrar con RSA necesitas la llave pública: genera un par o carga la pública.");
                return;
            }
            PublicKey publica = llavePublica;
            enSegundoPlano("Cifrando con RSA-OAEP…",
                () -> cronometrar(() -> GestorCifrado.cifrar(ruta, publica)), this::alCifrar);
        } else {
            byte[] llave;
            try {
                llave = leerLlaveSimetrica(alg);
            } catch (Exception e) {
                mostrarError("La llave no es válida para " + alg + ":\n" + mensaje(e));
                return;
            }
            String modo = (String) cbModo.getSelectedItem();
            enSegundoPlano("Cifrando con " + alg + " en modo " + modo + "…",
                () -> cronometrar(() -> GestorCifrado.cifrar(ruta, alg, modo, llave)), this::alCifrar);
        }
    }

    private void alCifrar(Medido<ArchivoCifrado> resultado) {
        archivoActual = resultado.valor();
        panelCifrado.setImagen(Visualizacion.crear(archivoActual.getDatos()));
        limpiarRecuperada();
        txtHashEsperado.setText(HEX.formatHex(archivoActual.getHash()));
        txtDetalles.setText(describir(archivoActual)
            + String.format("Tiempo de cifrado:    %.1f ms%n", resultado.ms()));
        txtDetalles.setCaretPosition(0);
        estado(String.format("Cifrado en %.1f ms. Guarda el .cripto o pulsa «Descifrar» para comprobarlo.",
            resultado.ms()));
    }

    private void guardarCripto() {
        if (archivoActual == null) {
            return;
        }
        Path elegida = elegirArchivo(true, "Guardar archivo cifrado", "Archivo cifrado (*.cripto)", "cripto");
        if (elegida == null) {
            return;
        }
        Path ruta = conExtension(elegida, "cripto");
        ejecutar(() -> {
            if (!prepararSobrescritura(ruta)) {
                return;
            }
            archivoActual.guardar(ruta);
            estado("Archivo cifrado guardado en " + ruta.getFileName()
                + ". Recuerda guardar también la llave.");
        });
    }

    private String describir(ArchivoCifrado a) {
        String llave = switch (a.getAlgoritmo()) {
            case "Hill" -> "matriz 3×3 módulo 256";
            case "DES" -> "56 bits efectivos";
            default -> a.getBits() + " bits";
        };
        String modo = switch (a.getModo()) {
            case "ECB", "CBC" -> a.getModo() + " con padding PKCS#7";
            case "CFB" -> "CFB (no necesita padding)";
            default -> "OAEP con SHA-256 (RSA no usa ECB/CBC/CFB)";
        };
        int original = a.getLongitudOriginal();
        int cifrado = a.getDatos().length;
        byte[] iv = a.getIV();
        return String.format("Algoritmo:            %s, llave de %s%n", a.getAlgoritmo(), llave)
            + String.format("Modo:                 %s%n", modo)
            + String.format("Imagen original:      %s (%s), %,d bytes%n",
                a.getNombre(), a.getFormato().toUpperCase(Locale.ROOT), original)
            + String.format("Datos cifrados:       %,d bytes (%+,d respecto al original)%n",
                cifrado, cifrado - original)
            + String.format("Vector de inicio IV:  %s%n", iv.length == 0 ? "no usa" : HEX.formatHex(iv));
    }

    // =====================================================================
    // 4. Descifrado
    // =====================================================================

    private record Descifrado(byte[] bytes, BufferedImage imagen, byte[] rgb, double ms) { }

    private void abrirCripto() {
        Path ruta = elegirArchivo(false, "Abrir archivo cifrado", "Archivo cifrado (*.cripto)", "cripto");
        if (ruta == null) {
            return;
        }
        ejecutar(() -> {
            ArchivoCifrado archivo;
            try {
                archivo = ArchivoCifrado.cargar(ruta);
            } catch (IOException e) {
                throw new IOException("No es un archivo .cripto válido o está dañado.", e);
            }
            archivoActual = archivo;
            cbAlgoritmo.setSelectedItem(archivo.getAlgoritmo());
            if (!archivo.getAlgoritmo().equals("RSA")) {
                cbModo.setSelectedItem(archivo.getModo());
            }
            if (archivo.getAlgoritmo().equals("AES") || archivo.getAlgoritmo().equals("RSA")) {
                cbTamano.setSelectedItem(archivo.getBits() + " bits");
            }
            panelCifrado.setImagen(Visualizacion.crear(archivo.getDatos()));
            limpiarRecuperada();
            txtHashEsperado.setText(HEX.formatHex(archivo.getHash()));
            txtDetalles.setText(describir(archivo));
            txtDetalles.setCaretPosition(0);
            actualizarBotones();
            estado("Archivo " + ruta.getFileName() + " abierto. Indica la llave "
                + (archivo.getAlgoritmo().equals("RSA") ? "privada" : archivo.getAlgoritmo())
                + " y pulsa «Descifrar».");
        });
    }

    private void descifrar() {
        if (archivoActual == null) {
            mostrarError("Primero cifra una imagen o abre un archivo .cripto.");
            return;
        }
        ArchivoCifrado archivo = archivoActual;
        String alg = archivo.getAlgoritmo();
        Tarea<byte[]> tarea;
        if (alg.equals("RSA")) {
            if (llavePrivada == null) {
                mostrarError("Para descifrar con RSA necesitas la llave privada: cárgala o genera un par.");
                return;
            }
            PrivateKey privada = llavePrivada;
            tarea = () -> GestorCifrado.descifrar(archivo, privada);
        } else {
            byte[] llave;
            try {
                llave = leerLlaveSimetrica(alg);
            } catch (Exception e) {
                mostrarError("Este archivo se cifró con " + alg + " y la llave no es válida para "
                    + alg + ":\n" + mensaje(e));
                return;
            }
            tarea = () -> GestorCifrado.descifrar(archivo, llave);
        }
        enSegundoPlano("Descifrando con " + alg + "…", () -> {
            long inicio = System.nanoTime();
            byte[] datos;
            try {
                datos = tarea.ejecutar();
            } catch (GeneralSecurityException | IllegalArgumentException e) {
                throw new GeneralSecurityException(
                    "No se pudo descifrar: la llave no corresponde a este archivo o el archivo está dañado.", e);
            }
            double ms = (System.nanoTime() - inicio) / 1_000_000.0;
            BufferedImage imagen = ImageIO.read(new ByteArrayInputStream(datos));
            return new Descifrado(datos, imagen, imagen == null ? null : Imagen.extraerRGB(imagen), ms);
        }, this::alDescifrar);
    }

    private void alDescifrar(Descifrado d) {
        bytesRecuperados = d.bytes();
        imagenRecuperada = d.imagen();
        rgbRecuperado = d.rgb();
        panelRecuperada.setImagen(imagenRecuperada);
        txtHashRecuperado.setText(Hash.calcularSHA256(bytesRecuperados));
        actualizarVeredicto();
        txtDetalles.append(String.format("Tiempo de descifrado: %.1f ms%n", d.ms()));
        estado(String.format("Descifrado en %.1f ms y verificado con SHA-256. "
            + "Puedes guardar la imagen recuperada.", d.ms()));
    }

    private void actualizarVeredicto() {
        if (bytesRecuperados == null || archivoActual == null) {
            lblResultado.ocultar();
            return;
        }
        boolean coincideEsperado = MessageDigest.isEqual(archivoActual.getHash(), Hash.sha256(bytesRecuperados));
        if (!coincideEsperado) {
            lblResultado.mostrar("El SHA-256 recuperado NO coincide con el guardado en el .cripto.",
                ROJO, ROJO_FONDO, false);
        } else if (bytesOriginal != null && Hash.comparar(bytesOriginal, bytesRecuperados)) {
            String pixeles = "";
            if (rgbOriginal != null && rgbRecuperado != null && rgbOriginal.length == rgbRecuperado.length) {
                pixeles = String.format("  Píxeles distintos: %,d de %,d.",
                    pixelesDistintos(rgbOriginal, rgbRecuperado), rgbOriginal.length / 3);
            }
            lblResultado.mostrar("SHA-256 idéntico al original: la imagen se recuperó sin ningún cambio."
                + pixeles, VERDE, VERDE_FONDO, true);
        } else if (bytesOriginal != null) {
            lblResultado.mostrar("Coincide con el hash del .cripto, pero la imagen de «Original» es otra distinta.",
                AMBAR, AMBAR_FONDO, true);
        } else {
            lblResultado.mostrar("SHA-256 idéntico al guardado en el .cripto: la imagen se recuperó sin cambios.",
                VERDE, VERDE_FONDO, true);
        }
    }

    private static int pixelesDistintos(byte[] a, byte[] b) {
        int distintos = 0;
        for (int i = 0; i < a.length; i += 3) {
            if (a[i] != b[i] || a[i + 1] != b[i + 1] || a[i + 2] != b[i + 2]) {
                distintos++;
            }
        }
        return distintos;
    }

    void limpiarRecuperada() {
        bytesRecuperados = null;
        imagenRecuperada = null;
        rgbRecuperado = null;
        panelRecuperada.setImagen(null);
        txtHashRecuperado.setText("");
        lblResultado.ocultar();
    }

    private void guardarRecuperada() {
        if (bytesRecuperados == null) {
            return;
        }
        String formato = archivoActual.getFormato();
        String[] extensiones = formato.equals("jpeg") ? new String[] {"jpg", "jpeg"} : new String[] {formato};
        Path elegida = elegirArchivo(true, "Guardar imagen recuperada",
            "Imagen " + formato.toUpperCase(Locale.ROOT) + " (*." + String.join(", *.", extensiones) + ")",
            extensiones);
        if (elegida == null) {
            return;
        }
        Path ruta = conExtension(elegida, extensiones);
        byte[] datos = bytesRecuperados;
        ejecutar(() -> {
            if (!prepararSobrescritura(ruta)) {
                return;
            }
            Imagen.guardarBytes(datos, ruta.toString());
            estado("Imagen recuperada guardada en " + ruta.getFileName()
                + " (byte por byte idéntica a la original).");
        });
    }

    // =====================================================================
    // Utilidades
    // =====================================================================

    void actualizarBotones() {
        boolean libre = !ocupado;
        for (JComponent c : new JComponent[] {btnSeleccionar, btnGenerar, btnGuardarLlave, btnCargarLlave,
                btnCargarPublica, btnCargarPrivada, btnAbrirCripto, cbAlgoritmo, txtLlave}) {
            c.setEnabled(libre);
        }
        cbModo.setEnabled(libre && !esRSA());
        cbTamano.setEnabled(libre && cbTamano.getItemCount() > 1);
        btnCifrar.setEnabled(libre && rutaImagen != null);
        btnGuardarCripto.setEnabled(libre && archivoActual != null);
        btnDescifrar.setEnabled(libre && archivoActual != null);
        btnGuardarRecuperada.setEnabled(libre && bytesRecuperados != null);
    }

    interface Tarea<T> {
        T ejecutar() throws Exception;
    }

    interface Accion<T> {
        void con(T valor) throws Exception;
    }

    interface Paso {
        void ejecutar() throws Exception;
    }

    // Ejecuta la tarea fuera del hilo de Swing y luego aplica el resultado en la ventana
    private <T> void enSegundoPlano(String mensaje, Tarea<T> tarea, Accion<T> alTerminar) {
        ocupado = true;
        actualizarBotones();
        barra.setIndeterminate(true);
        barra.setVisible(true);
        setCursor(Cursor.getPredefinedCursor(Cursor.WAIT_CURSOR));
        estado(mensaje);
        new SwingWorker<T, Void>() {
            @Override
            protected T doInBackground() throws Exception {
                return tarea.ejecutar();
            }

            @Override
            protected void done() {
                barra.setIndeterminate(false);
                barra.setVisible(false);
                setCursor(Cursor.getDefaultCursor());
                try {
                    alTerminar.con(get());
                } catch (ExecutionException e) {
                    fallo(e.getCause());
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } catch (Exception e) {
                    fallo(e);
                } finally {
                    ocupado = false;
                    actualizarBotones();
                }
            }
        }.execute();
    }

    // Ejecuta una acción rápida en el hilo de Swing mostrando los errores
    private void ejecutar(Paso paso) {
        try {
            paso.ejecutar();
        } catch (Exception e) {
            fallo(e);
        } finally {
            actualizarBotones();
        }
    }

    private void fallo(Throwable error) {
        String texto = mensaje(error);
        estado("Error: " + texto.lines().findFirst().orElse(texto));
        mostrarError(texto);
    }

    private static String mensaje(Throwable error) {
        String texto = error.getMessage();
        if (error instanceof FileAlreadyExistsException) {
            texto = "El archivo ya existe: " + texto;
        } else if (error instanceof NoSuchFileException) {
            texto = "No se encontró el archivo: " + texto;
        } else if (texto == null || texto.isBlank()) {
            texto = error.getClass().getSimpleName();
        }
        Throwable causa = error.getCause();
        if (causa != null && causa.getMessage() != null && !texto.contains(causa.getMessage())) {
            texto += "\nDetalle: " + causa.getMessage();
        }
        return texto;
    }

    private void estado(String texto) {
        lblEstado.setText(texto);
    }

    private boolean prepararSobrescritura(Path ruta) throws IOException {
        if (!Files.exists(ruta)) {
            return true;
        }
        if (!confirmar("El archivo «" + ruta.getFileName() + "» ya existe. ¿Quieres reemplazarlo?")) {
            estado("No se guardó: el archivo ya existía.");
            return false;
        }
        Files.delete(ruta);
        return true;
    }

    // Asegura la extensión correcta: "foto" -> "foto.jpg", "foto.png" -> "foto.jpg"
    private static Path conExtension(Path ruta, String... extensiones) {
        String nombre = ruta.getFileName().toString();
        String minusculas = nombre.toLowerCase(Locale.ROOT);
        for (String extension : extensiones) {
            if (minusculas.endsWith("." + extension)) {
                return ruta;
            }
        }
        int punto = nombre.lastIndexOf('.');
        String base = punto > 0 ? nombre.substring(0, punto) : nombre;
        return ruta.resolveSibling(base + "." + extensiones[0]);
    }

    private static String extensionDe(Path ruta) {
        String nombre = ruta.getFileName().toString();
        int punto = nombre.lastIndexOf('.');
        return punto < 0 ? "" : nombre.substring(punto + 1).toLowerCase(Locale.ROOT);
    }

    private static String familiaDisponible(String preferida, String alternativa) {
        String[] familias = GraphicsEnvironment.getLocalGraphicsEnvironment().getAvailableFontFamilyNames();
        return Arrays.asList(familias).contains(preferida) ? preferida : alternativa;
    }

    private static JLabel valor() {
        JLabel etiqueta = new JLabel("—");
        etiqueta.setForeground(TEXTO);
        return etiqueta;
    }

    private static JTextField campoHash() {
        JTextField campo = new JTextField(20);
        campo.setEditable(false);
        campo.setFont(MONO);
        campo.setForeground(TEXTO);
        campo.setBackground(CAMPO);
        campo.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(BORDE), BorderFactory.createEmptyBorder(4, 8, 4, 8)));
        return campo;
    }

    private static <T extends JComponent> T transparente(T componente) {
        componente.setOpaque(false);
        return componente;
    }

    private static JPanel filaBotones(JButton a, JButton b) {
        JPanel fila = transparente(new JPanel(new GridLayout(1, 2, 8, 0)));
        fila.add(a);
        fila.add(b);
        return fila;
    }

    private static void fila(JPanel panel, int fila, String etiqueta, JComponent componente) {
        GridBagConstraints c = new GridBagConstraints();
        c.gridx = 0;
        c.gridy = fila;
        c.anchor = GridBagConstraints.WEST;
        c.insets = new Insets(3, 0, 3, 12);
        JLabel texto = new JLabel(etiqueta);
        texto.setForeground(SECUNDARIO);
        texto.setBorder(BorderFactory.createEmptyBorder(0, 0, 0, 6));   // holgura por escalado de pantalla
        panel.add(texto, c);
        // Si falta espacio, que se encoja el valor y nunca la etiqueta (evita "Formatc", "Tamaño de llav")
        componente.setMinimumSize(new Dimension(40, componente.getPreferredSize().height));
        c.gridx = 1;
        c.weightx = 1;
        c.fill = GridBagConstraints.HORIZONTAL;
        c.insets = new Insets(3, 0, 3, 0);
        panel.add(componente, c);
    }

    private static void agregar(JPanel panel, JComponent componente, int x, int y, int ancho) {
        GridBagConstraints c = new GridBagConstraints();
        c.gridx = x;
        c.gridy = y;
        c.gridwidth = ancho;
        c.weightx = 1;
        c.fill = GridBagConstraints.HORIZONTAL;
        c.insets = new Insets(3, 0, 3, 0);
        panel.add(componente, c);
    }

    private static Graphics2D suavizado(Graphics g) {
        Graphics2D g2 = (Graphics2D) g.create();
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
        return g2;
    }

    // Dibuja el fondo blanco redondeado y el título de una tarjeta
    private static void pintarTarjeta(Graphics2D g2, int ancho, int alto, String numero,
                                      String titulo, String subtitulo) {
        g2.setColor(TARJETA);
        g2.fillRoundRect(0, 0, ancho - 1, alto - 1, 14, 14);
        g2.setColor(BORDE);
        g2.drawRoundRect(0, 0, ancho - 1, alto - 1, 14, 14);
        if (titulo == null) {
            return;
        }
        int x = 16;
        int centroY = 21;
        if (numero != null) {
            g2.setColor(ACENTO);
            g2.fillOval(16, centroY - 11, 22, 22);
            g2.setColor(Color.WHITE);
            g2.setFont(NEGRITA.deriveFont(12f));
            FontMetrics fm = g2.getFontMetrics();
            g2.drawString(numero, 16 + (22 - fm.stringWidth(numero)) / 2,
                centroY + (fm.getAscent() - fm.getDescent()) / 2);
            x = 46;
        }
        g2.setColor(TEXTO);
        g2.setFont(NEGRITA.deriveFont(14f));
        FontMetrics fm = g2.getFontMetrics();
        int base = centroY + (fm.getAscent() - fm.getDescent()) / 2;
        g2.drawString(titulo, x, base);
        if (subtitulo != null && !subtitulo.isEmpty()) {
            int xs = x + fm.stringWidth(titulo) + 8;
            g2.setColor(SECUNDARIO);
            g2.setFont(FUENTE.deriveFont(12f));
            g2.drawString(subtitulo, xs, base);
        }
    }

    // ---- Diálogos: métodos separados para que PruebaVentana pueda simularlos ----

    protected Path elegirArchivo(boolean guardar, String titulo, String descripcion, String... extensiones) {
        JFileChooser selector = new JFileChooser(ultimaCarpeta == null ? null : ultimaCarpeta.toFile());
        selector.setDialogTitle(titulo);
        selector.setFileFilter(new FileNameExtensionFilter(descripcion, extensiones));
        int respuesta = guardar ? selector.showSaveDialog(this) : selector.showOpenDialog(this);
        if (respuesta != JFileChooser.APPROVE_OPTION) {
            return null;
        }
        Path ruta = selector.getSelectedFile().toPath();
        ultimaCarpeta = ruta.getParent();
        return ruta;
    }

    protected void mostrarError(String mensaje) {
        JOptionPane.showMessageDialog(this, mensaje, "No se pudo completar", JOptionPane.ERROR_MESSAGE);
    }

    protected boolean confirmar(String mensaje) {
        return JOptionPane.showConfirmDialog(this, mensaje, "Confirmar",
            JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE) == JOptionPane.YES_OPTION;
    }

    // =====================================================================
    // Componentes con aspecto propio
    // =====================================================================

    // Panel que toma el ancho del área visible: así la columna nunca se desborda hacia la derecha
    static class AnchoDeVista extends JPanel implements javax.swing.Scrollable {
        AnchoDeVista() {
            super(new BorderLayout());
        }

        @Override public Dimension getPreferredScrollableViewportSize() { return getPreferredSize(); }
        @Override public int getScrollableUnitIncrement(Rectangle r, int o, int d) { return 16; }
        @Override public int getScrollableBlockIncrement(Rectangle r, int o, int d) { return r.height; }
        @Override public boolean getScrollableTracksViewportWidth() { return true; }
        @Override public boolean getScrollableTracksViewportHeight() { return false; }
    }

    // Banda superior con el nombre de la aplicación
    static class Encabezado extends JPanel {
        Encabezado() {
            setPreferredSize(new Dimension(100, 68));
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = suavizado(g);
            g2.setPaint(new GradientPaint(0, 0, new Color(0x1E1B4B), getWidth(), 0, new Color(0x4338CA)));
            g2.fillRect(0, 0, getWidth(), getHeight());
            g2.setColor(Color.WHITE);
            g2.setFont(NEGRITA.deriveFont(20f));
            g2.drawString("Cifrador de imágenes", 22, 32);
            g2.setColor(new Color(0xC7D2FE));
            g2.setFont(FUENTE.deriveFont(13f));
            g2.drawString("Hill · DES · AES · RSA     ·     Modos ECB, CBC y CFB     ·     Verificación con SHA-256",
                22, 53);
            g2.dispose();
        }
    }

    // Tarjeta blanca con esquinas redondeadas, número de paso y título
    static class Tarjeta extends JPanel {
        private final String numero;
        private final String titulo;

        Tarjeta(String numero, String titulo) {
            super(new GridBagLayout());
            this.numero = numero;
            this.titulo = titulo;
            setOpaque(false);
            setBorder(BorderFactory.createEmptyBorder(titulo == null ? 12 : 38, 16, 12, 16));
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = suavizado(g);
            pintarTarjeta(g2, getWidth(), getHeight(), numero, titulo, null);
            g2.dispose();
        }
    }

    // Botón plano: relleno de color (principal) o blanco con borde (secundario)
    static class Boton extends JButton {
        private final boolean principal;

        Boton(String texto, boolean principal) {
            super(texto);
            this.principal = principal;
            setContentAreaFilled(false);
            setBorderPainted(false);
            setFocusPainted(false);
            setOpaque(false);
            setRolloverEnabled(true);
            setFont(principal ? NEGRITA : FUENTE);
            setBorder(BorderFactory.createEmptyBorder(7, 12, 7, 12));
            setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = suavizado(g);
            ButtonModel m = getModel();
            Color fondo;
            Color borde;
            Color letra;
            if (!isEnabled()) {
                fondo = principal ? new Color(0xC7D2FE) : new Color(0xF9FAFB);
                borde = principal ? fondo : new Color(0xE5E7EB);
                letra = principal ? Color.WHITE : new Color(0x9CA3AF);
            } else if (principal) {
                fondo = m.isPressed() ? new Color(0x3730A3) : m.isRollover() ? new Color(0x4338CA) : ACENTO;
                borde = fondo;
                letra = Color.WHITE;
            } else {
                fondo = m.isPressed() ? new Color(0xE5E7EB) : m.isRollover() ? new Color(0xF3F4F6) : Color.WHITE;
                borde = new Color(0xD1D5DB);
                letra = TEXTO;
            }
            g2.setColor(fondo);
            g2.fillRoundRect(0, 0, getWidth() - 1, getHeight() - 1, 10, 10);
            g2.setColor(borde);
            g2.drawRoundRect(0, 0, getWidth() - 1, getHeight() - 1, 10, 10);
            if (isFocusOwner() && isEnabled()) {
                g2.setColor(new Color(0xA5B4FC));
                g2.drawRoundRect(2, 2, getWidth() - 5, getHeight() - 5, 8, 8);
            }
            g2.setFont(getFont());
            g2.setColor(letra);
            FontMetrics fm = g2.getFontMetrics();
            String texto = getText();
            g2.drawString(texto, (getWidth() - fm.stringWidth(texto)) / 2,
                (getHeight() + fm.getAscent() - fm.getDescent()) / 2);
            g2.dispose();
        }
    }

    // Etiqueta con fondo redondeado de color para el veredicto del SHA-256
    static class Insignia extends JLabel {
        private Color fondo;

        Insignia() {
            super(" ");
            setFont(NEGRITA);
            setBorder(BorderFactory.createEmptyBorder(9, 12, 9, 12));
        }

        void mostrar(String texto, Color letra, Color fondo, boolean ok) {
            setText(texto);
            setForeground(letra);
            setIcon(new Marca(ok));
            this.fondo = fondo;
            repaint();
        }

        void ocultar() {
            setText(" ");
            setIcon(null);
            fondo = null;
            repaint();
        }

        @Override
        protected void paintComponent(Graphics g) {
            if (fondo != null) {
                Graphics2D g2 = suavizado(g);
                g2.setColor(fondo);
                g2.fillRoundRect(0, 0, getWidth(), getHeight(), 10, 10);
                g2.dispose();
            }
            super.paintComponent(g);
        }
    }

    // Círculo con palomita (ok) o con tache; se dibuja para no depender de que la fuente tenga ✓ y ✗
    static class Marca implements Icon {
        private final boolean ok;

        Marca(boolean ok) {
            this.ok = ok;
        }

        @Override
        public void paintIcon(Component c, Graphics g, int x, int y) {
            Graphics2D g2 = suavizado(g);
            g2.setColor(ok ? VERDE : ROJO);
            g2.fillOval(x, y, 16, 16);
            g2.setColor(Color.WHITE);
            g2.setStroke(new java.awt.BasicStroke(2f, java.awt.BasicStroke.CAP_ROUND,
                java.awt.BasicStroke.JOIN_ROUND));
            if (ok) {
                g2.drawPolyline(new int[] {x + 4, x + 7, x + 12}, new int[] {y + 8, y + 11, y + 5}, 3);
            } else {
                g2.drawLine(x + 5, y + 5, x + 11, y + 11);
                g2.drawLine(x + 11, y + 5, x + 5, y + 11);
            }
            g2.dispose();
        }

        @Override
        public int getIconWidth() {
            return 16;
        }

        @Override
        public int getIconHeight() {
            return 16;
        }
    }

    // Cuadrito con el color del píxel bajo el cursor
    static class MuestraColor implements Icon {
        Color color = Color.BLACK;

        @Override
        public void paintIcon(Component c, Graphics g, int x, int y) {
            Graphics2D g2 = suavizado(g);
            g2.setColor(color);
            g2.fillRoundRect(x, y, 16, 16, 5, 5);
            g2.setColor(new Color(0x9CA3AF));
            g2.drawRoundRect(x, y, 15, 15, 5, 5);
            g2.dispose();
        }

        @Override
        public int getIconWidth() {
            return 16;
        }

        @Override
        public int getIconHeight() {
            return 16;
        }
    }

    // Tarjeta que dibuja una imagen escalada y reporta el píxel bajo el cursor
    static class PanelImagen extends JPanel {

        interface OyenteCursor {
            void mover(int x, int y);
        }

        private BufferedImage imagen;
        private final String titulo;
        private final String subtitulo;
        private final String textoVacio;
        private final boolean suave;
        private Rectangle area;
        OyenteCursor alMoverCursor;

        PanelImagen(String titulo, String subtitulo, String textoVacio, boolean suave) {
            this.titulo = titulo;
            this.subtitulo = subtitulo;
            this.textoVacio = textoVacio;
            this.suave = suave;
            setOpaque(false);
            setBorder(BorderFactory.createEmptyBorder(40, 12, 12, 12));
            setPreferredSize(new Dimension(290, 270));
            MouseAdapter raton = new MouseAdapter() {
                @Override
                public void mouseMoved(MouseEvent e) {
                    avisar(e.getX(), e.getY());
                }

                @Override
                public void mouseExited(MouseEvent e) {
                    if (alMoverCursor != null) {
                        alMoverCursor.mover(-1, -1);
                    }
                }
            };
            addMouseMotionListener(raton);
            addMouseListener(raton);
        }

        BufferedImage getImagen() {
            return imagen;
        }

        void setImagen(BufferedImage imagen) {
            this.imagen = imagen;
            area = null;
            repaint();
        }

        private void avisar(int mx, int my) {
            if (alMoverCursor == null) {
                return;
            }
            if (imagen == null || area == null || !area.contains(mx, my)) {
                alMoverCursor.mover(-1, -1);
                return;
            }
            int x = (int) ((long) (mx - area.x) * imagen.getWidth() / area.width);
            int y = (int) ((long) (my - area.y) * imagen.getHeight() / area.height);
            alMoverCursor.mover(Math.min(x, imagen.getWidth() - 1), Math.min(y, imagen.getHeight() - 1));
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = suavizado(g);
            pintarTarjeta(g2, getWidth(), getHeight(), null, titulo, subtitulo);
            Insets bordes = getInsets();
            int x0 = bordes.left;
            int y0 = bordes.top;
            int anchoArea = getWidth() - bordes.left - bordes.right;
            int altoArea = getHeight() - bordes.top - bordes.bottom;
            if (anchoArea <= 0 || altoArea <= 0) {
                g2.dispose();
                return;
            }
            g2.setColor(AREA_IMAGEN);
            g2.fillRoundRect(x0, y0, anchoArea, altoArea, 10, 10);
            int margen = 8;
            int anchoDisponible = anchoArea - 2 * margen;
            int altoDisponible = altoArea - 2 * margen;
            if (imagen == null || anchoDisponible <= 0 || altoDisponible <= 0) {
                area = null;
                g2.setColor(new Color(0x9CA3AF));
                g2.setFont(FUENTE);
                FontMetrics fm = g2.getFontMetrics();
                g2.drawString(textoVacio, x0 + (anchoArea - fm.stringWidth(textoVacio)) / 2,
                    y0 + altoArea / 2 + fm.getAscent() / 2);
            } else {
                double escala = Math.min((double) anchoDisponible / imagen.getWidth(),
                    (double) altoDisponible / imagen.getHeight());
                int ancho = Math.max(1, (int) Math.round(imagen.getWidth() * escala));
                int alto = Math.max(1, (int) Math.round(imagen.getHeight() * escala));
                int x = x0 + margen + (anchoDisponible - ancho) / 2;
                int y = y0 + margen + (altoDisponible - alto) / 2;
                g2.setRenderingHint(RenderingHints.KEY_INTERPOLATION, suave
                    ? RenderingHints.VALUE_INTERPOLATION_BILINEAR
                    : RenderingHints.VALUE_INTERPOLATION_NEAREST_NEIGHBOR);
                g2.drawImage(imagen, x, y, ancho, alto, null);
                area = new Rectangle(x, y, ancho, alto);
            }
            g2.dispose();
        }
    }
}
