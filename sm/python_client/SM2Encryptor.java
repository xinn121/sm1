import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.Security;
import java.security.SecureRandom;
import org.bouncycastle.crypto.engines.SM2Engine;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.util.PublicKeyFactory;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.encoders.Hex;

public class SM2Encryptor {
    static {
        Security.addProvider(new BouncyCastleProvider());
    }
    
    public static void main(String[] args) {
        try {
            if (args.length < 2) {
                System.err.println("Usage: java SM2Encryptor <pub_key_file> <plaintext_hex>");
                System.exit(1);
            }
            
            String pubKeyFile = args[0];
            String plaintextHex = args[1];
            
            // 读取公钥文件
            String pubKeyHex = new String(Files.readAllBytes(Paths.get(pubKeyFile))).trim();
            System.out.println("[Java] 原始公钥: " + pubKeyHex);
            
            // 如果公钥以0404开头，修复（只保留一个04）
            if (pubKeyHex.startsWith("0404")) {
                pubKeyHex = pubKeyHex.substring(2);
                System.out.println("[Java] 修复后公钥: " + pubKeyHex);
            }
            
            // 执行SM2加密
            byte[] pubKeyBytes = Hex.decode(pubKeyHex);
            byte[] plaintext = Hex.decode(plaintextHex);
            
            System.out.println("[Java] 明文字节长度: " + plaintext.length);
            
            // 使用Bouncy Castle进行SM2加密
            ECPublicKeyParameters pubKey = (ECPublicKeyParameters) 
                PublicKeyFactory.createKey(pubKeyBytes);
            
            SM2Engine engine = new SM2Engine();
            engine.init(true, new ParametersWithRandom(pubKey, new SecureRandom()));
            
            byte[] ciphertext = engine.processBlock(plaintext, 0, plaintext.length);
            
            System.out.println("[Java] 密文字节长度: " + ciphertext.length);
            
            // 输出密文（十六进制）- 只有这一行会被Python捕获
            System.out.println(Hex.toHexString(ciphertext));
            
        } catch (Exception e) {
            e.printStackTrace();
            System.exit(1);
        }
    }
}