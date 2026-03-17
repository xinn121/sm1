package com.example.java_service.config;

import org.bouncycastle.jcajce.provider.asymmetric.ec.BCECPublicKey;
import org.bouncycastle.util.encoders.Hex;
import org.springframework.boot.CommandLineRunner;
import org.springframework.stereotype.Component;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyPair;

@Component
public class KeyGenerator implements CommandLineRunner {

    private final KeyPair signKeyPair;
    private final KeyPair encKeyPair;

    public KeyGenerator(KeyPair signKeyPair, KeyPair encKeyPair) {
        this.signKeyPair = signKeyPair;
        this.encKeyPair = encKeyPair;
    }

    @Override
    public void run(String... args) throws Exception {
        Path keyDir = Paths.get("keys");
        if (!Files.exists(keyDir)) {
            Files.createDirectory(keyDir);
        }

        byte[] signPubPoint = getUncompressedPoint(signKeyPair.getPublic());
        Files.write(keyDir.resolve("pub_sign.hex"), Hex.toHexString(signPubPoint).getBytes());

        byte[] encPubPoint = getUncompressedPoint(encKeyPair.getPublic());
        Files.write(keyDir.resolve("pub_enc.hex"), Hex.toHexString(encPubPoint).getBytes());

        System.out.println("公钥已导出到 keys/ 目录:");
        System.out.println("  pub_sign.hex");
        System.out.println("  pub_enc.hex");
    }

    private byte[] getUncompressedPoint(java.security.PublicKey pubKey) {
        BCECPublicKey bcPub = (BCECPublicKey) pubKey;
        return bcPub.getQ().getEncoded(false);
    }
}
