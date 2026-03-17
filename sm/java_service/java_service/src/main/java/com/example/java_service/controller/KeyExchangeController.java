package com.example.java_service.controller;

import com.example.java_service.service.SessionManager;
import com.example.java_service.util.CryptoUtil;
import org.bouncycastle.util.encoders.Hex;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.web.bind.annotation.*;

import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/keyexchange")
public class KeyExchangeController {

    @Autowired
    private SessionManager sessionManager;

    @Autowired
    @Qualifier("signKeyPair")
    private KeyPair signKeyPair;

    @Autowired
    @Qualifier("encKeyPair")
    private KeyPair encKeyPair;

    @PostMapping
    public Map<String, String> exchange(@RequestBody Map<String, String> req) {
        try {
            // 1. 获取请求参数
            String username = req.get("username");
            byte[] encryptedKey = Hex.decode(req.get("encrypted_key"));

            // 2. 处理SM2密文的04前缀（核心：还原CryptoUtil的解密逻辑）
            PrivateKey encPrivate = encKeyPair.getPrivate();
            byte[] cipherWithPrefix = encryptedKey;
            // 如果客户端传的密文是112字节（无04前缀），则添加04前缀
            if (encryptedKey.length == 112) {
                cipherWithPrefix = new byte[113];
                cipherWithPrefix[0] = 0x04;
                System.arraycopy(encryptedKey, 0, cipherWithPrefix, 1, encryptedKey.length);
            }

            // 3. SM2解密获取会话密钥（修复重复定义+未定义变量问题）
            byte[] sessionKey = CryptoUtil.decrypt(cipherWithPrefix, encPrivate);

            // 4. 新增打印：验证解密出的sessionKey（核心调试点）
            System.out.println("服务端解密出的sessionKey: " + Hex.toHexString(sessionKey));

            // 5. 存入session（修复重复添加问题）
            sessionManager.addSession(username, sessionKey); // 保留这一行即可

            // 6. 生成服务器随机数并签名
            byte[] serverNonce = new byte[16];
            new SecureRandom().nextBytes(serverNonce);

            byte[] signData = CryptoUtil.concat(username.getBytes(), serverNonce);
            PrivateKey signPrivate = signKeyPair.getPrivate();
            byte[] signature = CryptoUtil.sign(signData, signPrivate);

            // 7. 打印调试日志（位置修正）
            System.out.println("\n========== 密钥交换 ==========");
            System.out.println("用户名: " + username);
            System.out.println("协商的会话密钥: " + Hex.toHexString(sessionKey));
            System.out.println("服务器随机数: " + Hex.toHexString(serverNonce));
            System.out.println("签名: " + Hex.toHexString(signature));
            System.out.println("===============================\n");

            // 8. 构造响应
            Map<String, String> resp = new HashMap<>();
            resp.put("server_nonce", Hex.toHexString(serverNonce));
            resp.put("signature", Hex.toHexString(signature));
            return resp;
        } catch (Exception e) {
            e.printStackTrace();  // 打印完整堆栈到控制台
            throw new RuntimeException(e);  // 重新抛出，保持返回500
        }
    }
}
