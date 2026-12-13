import java.security.SecureRandom;

public class Hill implements CifradoBloque {

    private static final int MOD = 256;

    private int[][] llave;
    private int[][] inversa;

    // Constructor con la llave original
    public Hill() {
        this(new int[][] {
            {1, 2, 1},
            {1, 1, 1},
            {2, 1, 1}
        });
    }

    // Constructor para recibir cualquier llave 3x3
    public Hill(int[][] matriz) {
        if (matriz == null || matriz.length != 3) {
            throw new IllegalArgumentException(
                "La matriz debe ser de 3x3"
            );
        }

        llave = new int[3][3];
        for (int i = 0; i < 3; i++) {
            if (matriz[i] == null || matriz[i].length != 3) {
                throw new IllegalArgumentException(
                    "La matriz debe ser de 3x3"
                );
            }

            for (int j = 0; j < 3; j++) {
                llave[i][j] = Math.floorMod(matriz[i][j], MOD);
            }
        }

        inversa = calcularInversa(llave);
    }

    // Generar una matriz invertible modulo 256
    public static int[][] generarLlave() {
        SecureRandom aleatorio = new SecureRandom();
        int[][] matriz = new int[3][3];

        do {
            for (int i = 0; i < 3; i++) {
                for (int j = 0; j < 3; j++) {
                    matriz[i][j] = aleatorio.nextInt(MOD);
                }
            }
        } while (mcd(determinante(matriz), MOD) != 1);

        return matriz;
    }

    // Obtener una copia de la matriz llave
    public int[][] getLlave() {
        int[][] copia = new int[3][3];
        for (int i = 0; i < 3; i++) {
            copia[i] = llave[i].clone();
        }
        return copia;
    }

    @Override
    public int tamBloque() {
        return 3;
    }

    @Override
    public byte[] cifrarBloque(byte[] bloque) {
        return multiplicar(llave, bloque);
    }

    @Override
    public byte[] descifrarBloque(byte[] bloque) {
        return multiplicar(inversa, bloque);
    }

    // Calcular determinante de una matriz 3x3
    private static int determinante(int[][] m) {

        return m[0][0] * (m[1][1]*m[2][2] - m[1][2]*m[2][1])
             - m[0][1] * (m[1][0]*m[2][2] - m[1][2]*m[2][0])
             + m[0][2] * (m[1][0]*m[2][1] - m[1][1]*m[2][0]);
    }

    // Calcular MCD
    private static int mcd(int a, int b) {

        while (b != 0) {
            int residuo = a % b;
            a = b;
            b = residuo;
        }

        return Math.abs(a);
    }

    // Buscar el inverso multiplicativo
    private int inversoMultiplicativo(int numero) {
        numero = Math.floorMod(numero, MOD);

        //Buscando un num que cumpla a*a^-1 ≡ 1(mod 265)
        for (int i = 1; i < MOD; i++) {
            if ((numero * i) % MOD == 1) {
                return i;
            }
        }
        throw new IllegalArgumentException(
            "No existe inverso multiplicativo"
        );
    }

    // Calcular la matriz inversa modular
    private int[][] calcularInversa(int[][] m) {
        int det = determinante(m);
        if (mcd(det, MOD) != 1) {
            throw new IllegalArgumentException(
                "La matriz llave no es invertible modulo 256"
            );
        }

        int invDet = inversoMultiplicativo(det);

        int a = m[0][0];
        int b = m[0][1];
        int c = m[0][2];

        int d = m[1][0];
        int e = m[1][1];
        int f = m[1][2];

        int g = m[2][0];
        int h = m[2][1];
        int i = m[2][2];

        // Matriz adjunta
        int[][] adjunta = {
            {e*i - f*h, c*h - b*i, b*f - c*e},
            {f*g - d*i, a*i - c*g, c*d - a*f},
            {d*h - e*g, b*g - a*h, a*e - b*d}
        };
        int[][] resultado = new int[3][3];
        for (int fila = 0; fila < 3; fila++) {
            for (int col = 0; col < 3; col++) {

                resultado[fila][col] = Math.floorMod(
                    adjunta[fila][col] * invDet, MOD
                );
            }
        }

        return resultado;
    }

    // Multiplicar matriz por vector
    private byte[] multiplicar(int[][] matriz, byte[] bloque) {
        if (bloque.length != 3) {
            throw new IllegalArgumentException(
                "Bloque incorrecto"
            );
        }
        byte[] resultado = new byte[3];

        for (int i = 0; i < 3; i++) {
            int suma = 0;
            for (int j = 0; j < 3; j++) {
                suma += matriz[i][j] * (bloque[j] & 0xFF);
            }
            resultado[i] = (byte) Math.floorMod(suma, MOD);
        }

        return resultado;
    }
}