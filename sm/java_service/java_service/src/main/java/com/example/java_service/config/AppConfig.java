package com.example.java_service.config;

import com.example.java_service.util.CryptoUtil;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import java.security.KeyPair;
import java.security.Security;

@Configuration
public class AppConfig {
    static {
        Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());
    }

    @Bean(name = "signKeyPair")
    public KeyPair signKeyPair() throws Exception {
        return CryptoUtil.generateSM2KeyPair();
    }

    @Bean(name = "encKeyPair")
    public KeyPair encKeyPair() throws Exception {
        return CryptoUtil.generateSM2KeyPair();
    }
}
