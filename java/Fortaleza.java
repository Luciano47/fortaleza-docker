import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.*;
// Fortaleza - criptografia autenticada ponta a ponta (Java)
// Mesmo protocolo das 5 linguagens.
// Uso: javac Fortaleza.java && java Fortaleza cifrar "senha" "msg"
//      java Fortaleza decifrar "senha" "base64" | java Fortaleza --teste
public class Fortaleza {
    static final int ITER = 200_000;
    static byte[][] chaves(String senha, byte[] nonce) throws Exception {
        var spec = new PBEKeySpec(senha.toCharArray(), nonce, ITER, 512);
        byte[] dk = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                .generateSecret(spec).getEncoded();
        return new byte[][]{Arrays.copyOfRange(dk, 0, 32), Arrays.copyOfRange(dk, 32, 64)};
    }
    static byte[] hmac(byte[] chave, byte[]... partes) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(chave, "HmacSHA256"));
        for (byte[] p : partes) mac.update(p);
        return mac.doFinal();
    }
    static byte[] fluxo(byte[] chave, byte[] nonce, int n) throws Exception {
        byte[] out = new byte[n];
        int pos = 0, contador = 0;
        while (pos < n) {
            byte[] c = {(byte)(contador >>> 24), (byte)(contador >>> 16),
                        (byte)(contador >>> 8), (byte) contador};
            byte[] bloco = hmac(chave, nonce, c);
            int copia = Math.min(32, n - pos);
            System.arraycopy(bloco, 0, out, pos, copia);
            pos += copia; contador++;
        }
        return out;
    }
    static byte[] xor(byte[] a, byte[] b) {
        byte[] out = new byte[a.length];
        for (int i = 0; i < a.length; i++) out[i] = (byte)(a[i] ^ b[i]);
        return out;
    }
    static String cifrar(String senha, String mensagem) throws Exception {
        byte[] nonce = new byte[16];
        new SecureRandom().nextBytes(nonce);
        byte[][] k = chaves(senha, nonce);
        byte[] dados = mensagem.getBytes(StandardCharsets.UTF_8);
        byte[] cifrado = xor(dados, fluxo(k[0], nonce, dados.length));
        byte[] tag = hmac(k[1], nonce, cifrado);
        byte[] pacote = new byte[48 + cifrado.length];
        System.arraycopy(nonce, 0, pacote, 0, 16);
        System.arraycopy(tag, 0, pacote, 16, 32);
        System.arraycopy(cifrado, 0, pacote, 48, cifrado.length);
        return Base64.getEncoder().encodeToString(pacote);
    }
    static String decifrar(String senha, String pacoteB64) throws Exception {
        byte[] bruto = Base64.getDecoder().decode(pacoteB64);
        if (bruto.length < 48 || !Base64.getEncoder().encodeToString(bruto).equals(pacoteB64))
            throw new SecurityException("pacote invalido");
        byte[] nonce = Arrays.copyOfRange(bruto, 0, 16);
        byte[] tag = Arrays.copyOfRange(bruto, 16, 48);
        byte[] cifrado = Arrays.copyOfRange(bruto, 48, bruto.length);
        byte[][] k = chaves(senha, nonce);
        if (!MessageDigest.isEqual(tag, hmac(k[1], nonce, cifrado)))
            throw new SecurityException("integridade violada ou senha errada");
        return new String(xor(cifrado, fluxo(k[0], nonce, cifrado.length)), StandardCharsets.UTF_8);
    }
    public static void main(String[] args) throws Exception {
        if (args.length == 1 && args[0].equals("--teste")) {
            String pacote = cifrar("senha-forte", "segredo de estado");
            boolean ok = decifrar("senha-forte", pacote).equals("segredo de estado");
            int falhas = 0;
            try { decifrar("errada", pacote); } catch (SecurityException e) { falhas++; }
            byte[] bruto = Base64.getDecoder().decode(pacote);
            bruto[bruto.length - 1] ^= 1;
            try { decifrar("senha-forte", Base64.getEncoder().encodeToString(bruto)); }
            catch (SecurityException e) { falhas++; }
            System.out.println(ok && falhas == 2 ? "OK - todos os testes passaram" : "FALHOU");
            System.exit(ok && falhas == 2 ? 0 : 1);
        } else if (args.length == 3 && args[0].equals("cifrar")) System.out.println(cifrar(args[1], args[2]));
        else if (args.length == 3 && args[0].equals("decifrar")) System.out.println(decifrar(args[1], args[2]));
        else { System.err.println("Uso: cifrar|decifrar senha valor | --teste"); System.exit(2); }
    }
}
