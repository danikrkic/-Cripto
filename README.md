# Cifrador de imágenes en Java

Proyecto final de Introducción a la Criptografía. Permite cifrar y descifrar archivos de imagen mediante Hill, DES, AES y RSA, generar y validar llaves, conservar los datos cifrados y verificar la recuperación mediante SHA-256.

**Estado:** núcleo criptográfico, interfaz gráfica (Swing) y menú de terminal funcionales.

## Requisitos

- JDK 21 o superior (`java -version` y `javac -version`).
- No se requieren bibliotecas externas ni Maven.
- Formatos admitidos: BMP, PNG, JPG y JPEG. El formato se detecta por el contenido, no solamente por la extensión.

## Algoritmos

| Algoritmo | Llave | Bloque | Modos | Relleno |
|---|---|---|---|---|
| Hill | Matriz 3 × 3 módulo 256 (9 bytes) | 3 B | ECB, CBC, CFB | PKCS#7 en ECB/CBC |
| DES | 8 bytes, 56 bits efectivos | 8 B | ECB, CBC, CFB | PKCS#7 en ECB/CBC |
| AES | 128, 192 o 256 bits | 16 B | ECB, CBC, CFB | PKCS#7 en ECB/CBC |
| RSA | 2048, 3072 o 4096 bits | 256, 384 o 512 B de salida | OAEP (no aplica ECB/CBC/CFB) | OAEP con SHA-256 y MGF1-SHA-256 |

Hill requiere una matriz invertible módulo 256: MCD(det(K), 256) = 1. AES y DES utilizan las primitivas de bloque de Java con NoPadding; Modos.java implementa el encadenamiento. RSA genera los primos con BigInteger y SecureRandom, calcula el módulo y el inverso modular del exponente público 65537, y utiliza Cipher para OAEP. La capacidad de entrada de RSA-OAEP es k − 66 bytes, donde k es el tamaño del módulo en bytes.

## Funcionamiento

1. Se lee y valida el archivo de imagen, sin recodificar sus bytes.
2. Se selecciona el algoritmo, el modo (si corresponde) y la llave.
3. Se genera un IV para CBC o CFB; ECB y RSA no lo necesitan.
4. Se aplica PKCS#7 para ECB/CBC; CFB admite un último segmento parcial.
5. Se cifra y se encapsulan los resultados en un archivo `.cripto`.
6. Se descifra usando los metadatos del archivo y la llave correspondiente.
7. Se comprueba la longitud y el SHA-256 antes de devolver los bytes recuperados.
8. Se guarda la imagen original byte por byte, preservando formato y metadatos.

La extracción RGB y las dimensiones sirven para análisis y visualización. No se sustituye el archivo original por una reconstrucción RGB. La vista previa del cifrado representa los primeros 262144 bytes como muestras en escala de grises; es ilustrativa y no sirve para descifrar.

## Estructura y responsabilidades técnicas

| Archivo | Responsabilidad |
|---|---|
| CifradoBloque.java | Contrato común de Hill, DES y AES: tamaño, cifrado y descifrado de un bloque. |
| Hill.java, DES.java, AES.java | Primitivas de cifrado y administración propia de llaves. |
| RSA.java | Generación, validación, importación/exportación de llaves y cifrado RSA-OAEP. |
| Modos.java | ECB, CBC, CFB y generación de IV. |
| Padding.java | Agregar y validar/eliminar PKCS#7. |
| Imagen.java | Carga, RGB, reconstrucción, formato real y lectura/escritura de bytes. |
| Hash.java | SHA-256 binario y hexadecimal. |
| LlavesSimetricas.java | API común de llaves Hill, DES y AES. |
| ArchivoCifrado.java | Formato binario, lectura, escritura y validación estructural. |
| GestorCifrado.java | Coordina cifrado y descifrado, modos, llaves y comprobación de recuperación. |
| Visualizacion.java | Previsualización de los bytes cifrados. |
| Ventana.java | Interfaz gráfica Swing: carga de imagen, configuración, llaves, cifrado, descifrado y verificación SHA-256. |
| Main.java | Menú de terminal de demostración. |
| AESPrueba.java, DESPrueba.java, RSAPrueba.java | Pruebas de algoritmos individuales. |
| PruebaModos.java, PruebaArchivos.java, PruebaGeneral.java, PruebaFinal.java | Pruebas de integración y validaciones. |
| PruebaVentana.java | Prueba de la interfaz gráfica: pulsa los botones reales con todos los algoritmos, modos y formatos. |

La interfaz gráfica llama a GestorCifrado y los servicios compartidos, sin duplicar la lógica de los algoritmos. Se conserva el trabajo de los integrantes en el historial de Git.

## Compilación y ejecución

Desde la raíz del repositorio, en PowerShell:

```powershell
New-Item -ItemType Directory -Force -Path .\build | Out-Null
$fuentes = @(Get-ChildItem -File -Filter *.java | ForEach-Object { $_.FullName })
javac -encoding UTF-8 --release 21 -d .\build @fuentes
if ($LASTEXITCODE -eq 0) { java -cp .\build Ventana }
```

`Ventana` abre la interfaz gráfica. Para usar el menú de terminal, ejecutar `java -cp .\build Main`.

En Linux o macOS:

```bash
mkdir -p build
javac -encoding UTF-8 --release 21 -d build *.java
java -cp build Ventana
```

### Interfaz gráfica

La ventana se organiza en los módulos pedidos:

1. **Imagen:** seleccionar BMP, PNG, JPG o JPEG; muestra formato real, dimensiones, tamaño en bytes y tamaño de la secuencia RGB. Al pasar el cursor sobre la imagen se muestran los componentes RGB del píxel.
2. **Configuración:** algoritmo (Hill, DES, AES, RSA), modo (ECB, CBC, CFB; RSA usa OAEP) y tamaño de llave.
3. **Llave:** generar, escribir en hexadecimal, cargar y guardar. La llave se valida mientras se escribe; para Hill se muestra la matriz. Para RSA se genera el par y se cargan por separado la pública y la privada.
4. **Cifrar y descifrar:** cifrar, guardar el `.cripto`, abrir un `.cripto`, descifrar y guardar la imagen recuperada.

Las imágenes original, cifrada (vista de los bytes) y recuperada se muestran lado a lado. La sección "Verificación SHA-256" compara el hash de la imagen original, el guardado en el `.cripto` y el de la imagen recuperada, e indica cuántos píxeles difieren. Las operaciones largas (RSA de 3072/4096 bits) corren en segundo plano con una barra de progreso.

### Menú de terminal

El menú permite generar llaves, cifrar, descifrar, consultar imágenes y archivos cifrados y guardar vistas previas. Para no llenar el repositorio con resultados, ejecutar desde otra carpeta de trabajo usando la ruta absoluta del directorio build como classpath.

### Ejemplo desde el menú (AES-256 CBC)

Con una copia de `imagen.png` en la carpeta de trabajo:

| Operación | Entradas en orden |
|---|---|
| Generar llave | `1`, `3`, `256`, `aes.key` |
| Consultar imagen | `4`, `imagen.png` |
| Cifrar | `2`, `imagen.png`, `3`, `CBC`, `aes.key`, `imagen.cripto` |
| Consultar archivo cifrado | `5`, `imagen.cripto` |
| Vista previa | `6`, `imagen.cripto`, `vista.png` |
| Descifrar | `3`, `imagen.cripto`, `aes.key`, `recuperada.jpg` |
| Salir | `0` |

Introducir cada valor por separado. La imagen de ejemplo del repositorio contiene JPEG aunque su extensión sea PNG; por eso se guarda recuperada con extensión JPG. Si se usan otros archivos, ajustar la extensión al formato real. Los archivos de salida no se sobrescriben automáticamente. Es necesario introducir un nombre de archivo, no solo un directorio.

## API para integrar la interfaz gráfica

Los siguientes fragmentos están destinados a métodos que manejen IOException, GeneralSecurityException e IllegalArgumentException. Importar java.nio.file.Path, java.awt.image.BufferedImage y, si se decodifica desde memoria, java.io.ByteArrayInputStream y javax.imageio.ImageIO.

### Hill, DES y AES

```java
byte[] llave = LlavesSimetricas.generar("AES", 256);
LlavesSimetricas.guardar("AES", llave, Path.of("aes.key"));
ArchivoCifrado archivo = GestorCifrado.cifrar(
    Path.of("imagen.png"), "AES", "CBC", llave);
archivo.guardar(Path.of("imagen.cripto"));

ArchivoCifrado leido = ArchivoCifrado.cargar(Path.of("imagen.cripto"));
byte[] importada = LlavesSimetricas.cargar(leido.getAlgoritmo(), Path.of("aes.key"));
byte[] recuperada = GestorCifrado.descifrar(leido, importada);
Imagen.guardarBytes(recuperada, "recuperada.jpg");
```

Usar los nombres exactos `Hill`, `DES`, `AES`, y modos `ECB`, `CBC`, `CFB`. La generación recibe 72 para Hill (representación de la matriz, no nivel de seguridad), 56 para DES y 128/192/256 para AES. Las llaves simétricas también pueden representarse con `LlavesSimetricas.aHex(llave)` e introducirse con `LlavesSimetricas.desdeHex(algoritmo, texto)`.

### RSA

```java
RSA rsa = new RSA(2048);
rsa.guardarLlaves(Path.of("publica.key"), Path.of("privada.key"));
ArchivoCifrado archivoRSA = GestorCifrado.cifrar(
    Path.of("imagen.png"), RSA.cargarPublica(Path.of("publica.key")));
archivoRSA.guardar(Path.of("imagen_rsa.cripto"));

ArchivoCifrado leidoRSA = ArchivoCifrado.cargar(Path.of("imagen_rsa.cripto"));
byte[] recuperadaRSA = GestorCifrado.descifrar(
    leidoRSA, RSA.cargarPrivada(Path.of("privada.key")));
Imagen.guardarBytes(recuperadaRSA, "recuperada_rsa.jpg");
```

RSA utiliza una llave pública X.509 y una privada PKCS#8, ambas en DER binario. No ofrecer selector ECB/CBC/CFB para RSA. El método de descifrado utiliza el algoritmo y modo almacenados, no una nueva selección del usuario.

### Datos para la interfaz

| Operación | Método |
|---|---|
| Imagen original | `Imagen.cargar(ruta)` |
| Formato / tamaño / bytes | `Imagen.obtenerFormato(ruta)`, `Imagen.obtenerTamano(ruta)`, `Imagen.leerBytes(ruta)` |
| RGB | `Imagen.extraerRGB(imagen)` |
| Dimensiones | `imagen.getWidth()`, `imagen.getHeight()` |
| Imagen recuperada en memoria | `ImageIO.read(new ByteArrayInputStream(recuperada))` |
| Vista previa cifrada | `Visualizacion.crear(archivo.getDatos())` |
| Hash hexadecimal | `Hash.calcularSHA256(datos)` |
| Comparar recuperación con original | `Hash.comparar(original, recuperada)` |
| Metadatos del cifrado | `getAlgoritmo()`, `getModo()`, `getBits()`, `getNombre()`, `getFormato()`, `getLongitudOriginal()`, `getIV()`, `getHash()`, `getDatos()` de ArchivoCifrado |

El SHA-256 esperado se obtiene de `archivo.getHash()` (32 bytes); para mostrarlo, utilizar `HexFormat.of().formatHex(archivo.getHash())`. Guardar los bytes recuperados, no una imagen recodificada por ImageIO. La ruta de salida debe ser elegida por el usuario, no derivada automáticamente de un nombre de archivo no confiable. Para Swing, usar SwingWorker para cifrado, descifrado y generación de llaves, evitando bloquear el hilo de eventos. Mostrar errores claros y no guardar resultados que no hayan superado las validaciones.

## Formato de archivo .cripto, versión 1

DataOutputStream/DataInputStream (enteros de 4 bytes big-endian):

| Campo en orden | Representación |
|---|---|
| Identificador | int 0x43525054 (CRPT) |
| Versión | int 1 |
| Algoritmo, modo, nombre original y formato real | cuatro writeUTF (UTF modificado de Java, cada uno con prefijo de longitud de 2 bytes) |
| Bits de llave, longitud original y longitud IV | tres int |
| IV | bytes (0 para ECB y RSA) |
| SHA-256 original | 32 bytes |
| Longitud cifrada | int |
| Contenido cifrado | bytes |

No almacena llaves secretas ni privadas. El límite actual de contenido cifrado es 64 MiB; el tamaño de entrada admisible depende del algoritmo y la expansión de datos. Los metadatos (incluido el nombre original y hash) no están cifrados ni autenticados.

## Pruebas

Después de compilar, ejecutar desde la raíz del repositorio:

```powershell
java -cp .\build AESPrueba
java -cp .\build DESPrueba
java -cp .\build RSAPrueba
java -cp .\build PruebaModos
java -cp .\build PruebaArchivos
java -cp .\build PruebaGeneral
java -cp .\build PruebaFinal
java -cp .\build PruebaVentana
```

PruebaVentana usa `imagen.png`, abre la interfaz sin mostrarla y pulsa sus botones reales: 27 flujos completos (Hill y DES en ECB/CBC/CFB; AES-128/192/256 en ECB/CBC/CFB; RSA-2048/3072/4096; y formatos PNG, BMP y JPG), cada uno cifrando, guardando, reabriendo, descifrando y comparando el SHA-256 del archivo recuperado. También prueba llaves equivocadas, hexadecimal inválido, matriz de Hill no invertible, `.cripto` alterado o truncado, archivos que no son imagen y protección contra sobrescritura.

PruebaModos utiliza `imagen.png`. PruebaGeneral y PruebaFinal cubren 72 combinaciones de cifrado y formatos (40 básicas y 32 adicionales), además de casos de error y generación de vistas previas. La prueba manual del menú con AES-256 CBC recuperó los 174390 bytes originales y produjo el mismo SHA-256 comprobado externamente con PowerShell:

```text
8fabc5664539051d1ea18b6c4ec1dd5200fc8db6242e31d94db1faa9758168e7
```

Las pruebas de recuperación no constituyen una auditoría de seguridad ni sustituyen vectores conocidos de todos los modos. Los tiempos de ejecuciones individuales no son benchmarks controlados.

## Limitaciones y seguridad

- Proyecto académico: Hill es lineal y DES tiene un espacio de llaves insuficiente para uso moderno. ECB revela la repetición de bloques; CBC y CFB no proporcionan autenticación por sí solos. El IV debe generarse para cada cifrado.
- RSA-OAEP directo por bloques es costoso. En aplicaciones reales se prefiere cifrado híbrido con AES-GCM y RSA-OAEP para proteger la llave AES.
- SHA-256 verifica la recuperación frente a una referencia esperada; el hash del encabezado no está autenticado. El archivo no ofrece protección criptográfica integral frente a modificaciones intencionadas.
- Los archivos de llave privados y simétricos se guardan sin contraseña. No compartirlos ni versionarlos. Conservar las llaves necesarias para recuperar archivos existentes.
- La vista previa en escala de grises no es un archivo cifrado recuperable ni demuestra por sí sola la seguridad de los modos. Para estudiar patrones visuales de ECB se necesita una demostración adicional sobre RGB.
- La carga y el procesamiento utilizan arreglos en memoria; no son adecuados para archivos arbitrariamente grandes.

## Pendientes de entrega

- Reporte académico: fundamentos matemáticos, modos de operación, generación y validación de llaves, ventajas, limitaciones y comparación de rendimiento.
