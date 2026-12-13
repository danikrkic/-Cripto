import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.interfaces.RSAPublicKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPrivateKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

/** RSA-OAEP por bloques para el proyecto escolar de criptografia. */
public class RSA {

    private static final int TAM_HASH = 32;
    private static final BigInteger EXPONENTE = BigInteger.valueOf(65537);
    private static final String TRANSFORMACION =
        "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";

    private BigInteger p;
    private BigInteger q;
    private BigInteger n;
    private BigInteger phi;
    private BigInteger e;
    private BigInteger d;

    // Generacion matematica de un par de llaves
    public RSA(int bits) {
        validarBits(bits);
        SecureRandom aleatorio = new SecureRandom();
        e = EXPONENTE;

        do {
            p = BigInteger.probablePrime(bits / 2, aleatorio);
            q = BigInteger.probablePrime(bits / 2, aleatorio);
            n = p.multiply(q);
            phi = p.subtract(BigInteger.ONE)
                   .multiply(q.subtract(BigInteger.ONE));
        } while (p.equals(q) || n.bitLength() != bits
                 || !e.gcd(phi).equals(BigInteger.ONE));

        d = e.modInverse(phi);
    }

    private static void validarBits(int bits) {
        if (bits != 2048 && bits != 3072 && bits != 4096) {
            throw new IllegalArgumentException(
                "RSA solo admite llaves de 2048, 3072 o 4096 bits"
            );
        }
    }

    // Comprobacion de las relaciones matematicas de las llaves
    public boolean validarLlaves() {
        return !p.equals(q)
            && p.isProbablePrime(100)
            && q.isProbablePrime(100)
            && n.equals(p.multiply(q))
            && phi.equals(p.subtract(BigInteger.ONE)
                           .multiply(q.subtract(BigInteger.ONE)))
            && e.gcd(phi).equals(BigInteger.ONE)
            && e.multiply(d).mod(phi).equals(BigInteger.ONE);
    }

    public int bitsLlave() {
        return n.bitLength();
    }

    public int tamBloqueCifrado() {
        return (bitsLlave() + 7) / 8;
    }

    public int tamBloqueOAEP() {
        return tamBloqueCifrado() - 2 * TAM_HASH - 2;
    }

    // Convertir los valores matematicos a llaves de Java
    public PublicKey obtenerLlavePublica() throws GeneralSecurityException {
        KeyFactory fabrica = KeyFactory.getInstance("RSA");
        return fabrica.generatePublic(new RSAPublicKeySpec(n, e));
    }

    public PrivateKey obtenerLlavePrivada() throws GeneralSecurityException {
        KeyFactory fabrica = KeyFactory.getInstance("RSA");
        return fabrica.generatePrivate(new RSAPrivateKeySpec(n, d));
    }

    // Guardar llaves sin sobrescribir archivos existentes
    public void guardarLlaves(Path rutaPublica, Path rutaPrivada)
            throws IOException, GeneralSecurityException {
        if (rutaPublica.toAbsolutePath().normalize()
                .equals(rutaPrivada.toAbsolutePath().normalize())
                || Files.exists(rutaPublica) || Files.exists(rutaPrivada)) {
            throw new IOException("Las rutas deben ser distintas y nuevas");
        }
        byte[] publica = obtenerLlavePublica().getEncoded();
        byte[] privada = obtenerLlavePrivada().getEncoded();
        Files.write(rutaPublica, publica, StandardOpenOption.CREATE_NEW);
        Files.write(rutaPrivada, privada, StandardOpenOption.CREATE_NEW);
    }

    public static PublicKey cargarPublica(Path ruta)
            throws IOException, GeneralSecurityException {
        KeyFactory fabrica = KeyFactory.getInstance("RSA");
        PublicKey llave = fabrica.generatePublic(
            new X509EncodedKeySpec(Files.readAllBytes(ruta))
        );
        validarLlave(llave);
        return llave;
    }

    public static PrivateKey cargarPrivada(Path ruta)
            throws IOException, GeneralSecurityException {
        KeyFactory fabrica = KeyFactory.getInstance("RSA");
        PrivateKey llave = fabrica.generatePrivate(
            new PKCS8EncodedKeySpec(Files.readAllBytes(ruta))
        );
        validarLlave(llave);
        return llave;
    }

    // Validar el tipo, tamano y componentes basicos de una llave
    private static int validarLlave(Key llave) {
        if (!(llave instanceof RSAKey rsa)
                || !"RSA".equalsIgnoreCase(llave.getAlgorithm())) {
            throw new IllegalArgumentException("Se requiere una llave RSA");
        }
        BigInteger modulo = rsa.getModulus();
        validarBits(modulo.bitLength());
        if (modulo.signum() <= 0 || !modulo.testBit(0)) {
            throw new IllegalArgumentException("Modulo RSA no valido");
        }
        if (llave instanceof RSAPublicKey publica) {
            BigInteger exp = publica.getPublicExponent();
            if (exp.compareTo(BigInteger.ONE) <= 0 || !exp.testBit(0)
                    || exp.compareTo(modulo) >= 0) {
                throw new IllegalArgumentException("Exponente publico no valido");
            }
        } else if (llave instanceof RSAPrivateKey privada) {
            BigInteger exp = privada.getPrivateExponent();
            if (exp.compareTo(BigInteger.ONE) <= 0 || exp.compareTo(modulo) >= 0) {
                throw new IllegalArgumentException("Exponente privado no valido");
            }
        } else {
            throw new IllegalArgumentException("Tipo de llave RSA no valido");
        }
        return (modulo.bitLength() + 7) / 8;
    }

    // Configurar OAEP con SHA-256 tanto para el hash como para MGF1
    private static Cipher crearCipher(int modo, Key llave)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(TRANSFORMACION);
        OAEPParameterSpec parametros = new OAEPParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256,
            PSource.PSpecified.DEFAULT
        );
        cipher.init(modo, llave, parametros);
        return cipher;
    }

    // Cifrado y descifrado con las llaves del objeto RSA
    public byte[] cifrarOAEP(byte[] datos) throws GeneralSecurityException {
        return cifrarOAEP(datos, obtenerLlavePublica());
    }

    public byte[] descifrarOAEP(byte[] datos) throws GeneralSecurityException {
        return descifrarOAEP(datos, obtenerLlavePrivada());
    }

    // Cifrar con una llave publica, sin necesitar la privada
    public static byte[] cifrarOAEP(byte[] datos, PublicKey llave)
            throws GeneralSecurityException {
        if (datos == null) {
            throw new IllegalArgumentException("Datos no validos");
        }
        int tam = validarLlave(llave) - 2 * TAM_HASH - 2;
        Cipher cipher = crearCipher(Cipher.ENCRYPT_MODE, llave);
        ByteArrayOutputStream resultado = new ByteArrayOutputStream();

        for (int i = 0; i < datos.length;) {
            int longitud = Math.min(tam, datos.length - i);
            byte[] bloque = cipher.doFinal(datos, i, longitud);
            resultado.writeBytes(bloque);
            i += longitud;
        }
        return resultado.toByteArray();
    }

    // Descifrar con una llave privada, sin necesitar la publica
    public static byte[] descifrarOAEP(byte[] datos, PrivateKey llave)
            throws GeneralSecurityException {
        int tam = validarLlave(llave);
        if (datos == null || datos.length % tam != 0) {
            throw new IllegalArgumentException("Longitud de datos cifrados incorrecta");
        }
        Cipher cipher = crearCipher(Cipher.DECRYPT_MODE, llave);
        ByteArrayOutputStream resultado = new ByteArrayOutputStream();

        for (int i = 0; i < datos.length; i += tam) {
            byte[] bloque = cipher.doFinal(datos, i, tam);
            resultado.writeBytes(bloque);
        }
        return resultado.toByteArray();
    }
}
