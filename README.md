
# Cifrador de imágenes en Java

Proyecto final de la materia de Criptografía, cuyo objetivo es desarrollar una aplicación que permita cifrar y descifrar imágenes utilizando los algoritmos Hill, AES y DES, mediante los modos de operación ECB, CBC y CFB.

## Funcionamiento del proyecto

El programa trabaja directamente con los componentes RGB de los píxeles de una imagen. Cada componente tiene un valor entre 0 y 255 y ocupa un byte.

El proceso consiste en:

1. Cargar la imagen original.
2. Obtener las dimensiones de la imagen.
3. Extraer los componentes RGB de cada píxel.
4. Almacenar los valores en un arreglo de bytes.
5. Aplicar el algoritmo y modo de operación seleccionado.
6. Reconstruir la imagen con los datos obtenidos.
7. Guardar la imagen resultante en formato PNG.

## Algoritmos y modos de operación

| Algoritmo | ECB | CBC | CFB | Tamaño del bloque |
|---|---|---|---|---|
| Hill | Implementado | Pendiente | Pendiente | 3 bytes |
| AES | Por integrar | Pendiente | Pendiente | 16 bytes |
| DES | Por integrar | Pendiente | Pendiente | 8 bytes |

## Avances del proyecto

- [x] Lectura de imágenes.
- [x] Obtención de las dimensiones de una imagen.
- [x] Extracción de los componentes RGB.
- [x] Almacenamiento de píxeles en arreglos de bytes.
- [x] Reconstrucción de imágenes.
- [x] Almacenamiento de imágenes en formato PNG.
- [x] Creación de una interfaz común para los algoritmos.
- [x] Implementación del cifrado y descifrado Hill.
- [x] Implementación del modo ECB.
- [x] Verificación de los datos RGB después del descifrado.
- [ ] Confirmar las pruebas de matrices llave personalizadas en Hill.
- [ ] Implementación del modo CBC.
- [ ] Implementación del modo CFB.
- [ ] Integración del algoritmo AES.
- [ ] Integración del algoritmo DES.
- [ ] Implementación del padding.
- [ ] Almacenamiento de los datos cifrados.
- [ ] Desarrollo de la interfaz gráfica.
- [ ] Pruebas de funcionamiento finales.

## Estructura del proyecto

| Archivo | Descripción | Responsable |
|---|---|---|
| Imagen.java | Manipulación de imágenes y componentes RGB. | Ambos |
| CifradoBloque.java | Interfaz común para los algoritmos de cifrado. | Ambos |
| Main.java | Programa principal y pruebas de funcionamiento. | Ambos |
| Hill.java | Implementación del algoritmo Hill módulo 256. | Alberto |
| Modos.java | Implementación de los modos ECB, CBC y CFB. | Alberto |
| AES.java | Implementación del algoritmo AES. | Compañero |
| DES.java | Implementación del algoritmo DES. | Compañero |
| ArchivoCifrado.java | Almacenamiento de los datos cifrados. | Compañero |
| Ventana.java | Interfaz gráfica del programa. | Ambos |

## Archivos compartidos

Para evitar la duplicación de código y facilitar la integración de los algoritmos, se utilizarán los siguientes archivos en común.

### Imagen.java

Contiene los métodos necesarios para manipular imágenes, independientemente del algoritmo de cifrado seleccionado.

| Método | Función |
|---|---|
| cargar() | Carga una imagen desde una ruta. |
| extraerRGB() | Extrae los componentes RGB en un arreglo de bytes. |
| reconstruir() | Reconstruye una imagen a partir de un arreglo de bytes. |
| guardar() | Guarda una imagen en formato PNG. |

No es necesario implementar nuevamente estos métodos en los archivos correspondientes a Hill, AES o DES.

### CifradoBloque.java

Es una interfaz que establece los métodos que deben implementar los tres algoritmos de cifrado.

```java
import java.security.GeneralSecurityException;

public interface CifradoBloque {

    int tamBloque();

    byte[] cifrarBloque(byte[] bloque)
            throws GeneralSecurityException;

    byte[] descifrarBloque(byte[] bloque)
            throws GeneralSecurityException;
}
```

Descripción de los métodos:

- tamBloque(): devuelve el tamaño del bloque en bytes.
- cifrarBloque(): recibe un bloque y devuelve el bloque cifrado.
- descifrarBloque(): recibe un bloque cifrado y devuelve el bloque original.

Cada algoritmo deberá implementar esta interfaz:

```java
public class Hill implements CifradoBloque
```

```java
public class AES implements CifradoBloque
```

```java
public class DES implements CifradoBloque
```

Esto permitirá utilizar cualquiera de los tres algoritmos sin modificar la implementación de los modos de operación.

### Modos.java

Contiene los modos de operación que utilizarán los tres algoritmos:

- ECB (Electronic Codebook).
- CBC (Cipher Block Chaining).
- CFB (Cipher Feedback).

Los modos de operación se implementarán una sola vez y funcionarán independientemente del algoritmo seleccionado.

Actualmente se encuentra implementado ECB.

Ejemplo de uso:

```java
// Cifrar
byte[] cifrados = Modos.ECB(datos, hill, true);

// Descifrar
byte[] descifrados = Modos.ECB(datosCifrados, hill, false);
```

Cuando AES y DES estén implementados, podrán utilizar los mismos métodos, siempre que los datos tengan el tamaño adecuado.

Por lo tanto, no es necesario implementar los modos de operación dentro de cada algoritmo.

### Main.java

Es el archivo principal del programa. Actualmente se utiliza para realizar pruebas de lectura, cifrado, descifrado y reconstrucción de imágenes.

Posteriormente permitirá integrar las diferentes funcionalidades del proyecto.

## Implementación de Hill

El algoritmo Hill utiliza una matriz llave de 3x3 y trabaja con aritmética modular.

Como cada componente RGB tiene 256 valores posibles, se utiliza módulo 256.

Cifrado:

C = K * P mod 256

Descifrado:

P = K^(-1) * C mod 256

Donde:

- K: matriz llave.
- P: píxel original.
- C: píxel cifrado.
- K^(-1): matriz inversa modular.

Para que una matriz llave sea válida, su determinante debe ser coprimo con 256.

La implementación contempla:

- Multiplicación de matriz por vector.
- Cálculo del determinante.
- Cálculo del máximo común divisor.
- Cálculo del inverso multiplicativo.
- Cálculo de la matriz inversa modular.
- Validación de matrices llave.

## Integración de AES y DES

Los algoritmos AES y DES deberán implementar la interfaz CifradoBloque y trabajar únicamente con bloques individuales.

| Característica | AES | DES |
|---|---|---|
| Tamaño del bloque | 16 bytes | 8 bytes |
| Tamaño de la llave | 128, 192 o 256 bits | 56 bits efectivos |
| Tipo de cifrado | Simétrico | Simétrico |

En caso de utilizar la biblioteca javax.crypto de Java, se utilizarán las siguientes configuraciones para procesar bloques individuales:

- AES/ECB/NoPadding
- DES/ECB/NoPadding

Los modos de operación completos se manejarán desde Modos.java.

El padding, cuando sea necesario, se manejará fuera de los algoritmos.

## Tecnologías utilizadas

- Java 21 (LTS).
- Java Swing (para la futura interfaz gráfica).
- BufferedImage.
- ImageIO.
- Java Cryptography Architecture (JCA).
- Git y GitHub.

## Requisitos

- Tener instalado el JDK 21 o superior (por ejemplo, Eclipse Temurin 21). Verificar con `java -version` y `javac -version`.
- Contar con una imagen llamada imagen.png para realizar las pruebas.
- Tener los archivos Java dentro de la misma carpeta.

## Compilación y ejecución

Compilar los archivos:

```bash
javac --release 21 *.java
```

La opción `--release 21` garantiza que el código se compile contra la API de Java 21, aunque se use un JDK más nuevo.

Ejecutar el programa:

```bash
java Main
```

Actualmente, el programa genera los siguientes archivos:

- cifrada.png: imagen después del cifrado.
- descifrada.png: imagen recuperada después del descifrado.

El resultado esperado en consola es:

```text
Imagen cifrada correctamente
Imagen descifrada correctamente
Datos RGB iguales: true
```

El valor true indica que los componentes RGB recuperados son iguales a los originales.

## Consideraciones

- Se utiliza el formato PNG para evitar pérdidas en los valores RGB.
- Actualmente no se conserva la transparencia ni los metadatos de la imagen original.
- Los algoritmos trabajan con arreglos de bytes.
- ECB puede conservar patrones visuales de la imagen original.
- CBC y CFB utilizarán vectores de inicialización (IV).
- Se deberán conservar los datos cifrados adicionales cuando se utilice padding.
- Los archivos compartidos no deben modificarse sin comunicar los cambios al otro integrante.
- El proyecto tiene fines académicos, ya que Hill y DES no se consideran seguros actualmente para proteger información sensible.

## Estado del proyecto

Actualmente en desarrollo.
