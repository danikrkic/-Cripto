import java.security.GeneralSecurityException;

public interface CifradoBloque {

    int tamBloque();

    byte[] cifrarBloque(byte[] bloque)
            throws GeneralSecurityException;

    byte[] descifrarBloque(byte[] bloque)
            throws GeneralSecurityException;
}