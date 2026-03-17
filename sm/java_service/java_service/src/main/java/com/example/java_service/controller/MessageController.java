package com.example.java_service.controller;

import com.example.java_service.service.SessionManager;
import com.example.java_service.util.CryptoUtil;
import org.bouncycastle.util.encoders.Hex;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.*;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/message")
public class MessageController {

    @Autowired
    private SessionManager sessionManager;

    @PostMapping
    public Map<String, String> message(@RequestBody Map<String, Object> req) throws Exception {
        String username = (String) req.get("username");
        long seq = ((Number) req.get("seq")).longValue();
        byte[] iv = Hex.decode((String) req.get("iv"));
        byte[] cipher = Hex.decode((String) req.get("cipher"));
        byte[] mac = Hex.decode((String) req.get("mac"));

        SessionManager.Session session = sessionManager.getSession(username);
        byte[] sessionKey = session.getKey();

        byte[] encKey = Arrays.copyOf(CryptoUtil.sm3(CryptoUtil.concat(sessionKey, "enc".getBytes())), 16);
        byte[] macKey = Arrays.copyOf(CryptoUtil.sm3(CryptoUtil.concat(sessionKey, "mac".getBytes())), 16);

        byte[] macData = CryptoUtil.concat(iv, cipher);
        byte[] computedMac = CryptoUtil.hmacSM3(macKey, macData);
        if (!Arrays.equals(computedMac, mac)) {
            throw new SecurityException("MAC验证失败");
        }

        byte[] plain = CryptoUtil.sm4Decrypt(encKey, iv, cipher);
        long msgSeq = CryptoUtil.bytesToLong(Arrays.copyOf(plain, 8));
        byte[] msgBytes = Arrays.copyOfRange(plain, 8, plain.length);
        String message = new String(msgBytes);

        if (msgSeq <= session.getLastClientSeq()) {
            throw new SecurityException("重放攻击: 序列号 " + msgSeq + " <= " + session.getLastClientSeq());
        }
        session.setLastClientSeq(msgSeq);

        System.out.println("\n========== 收到消息 ==========");
        System.out.println("用户名: " + username);
        System.out.println("客户端序列号: " + msgSeq);
        System.out.println("消息内容: " + message);
        System.out.println("密文: " + Hex.toHexString(cipher));
        System.out.println("IV: " + Hex.toHexString(iv));
        System.out.println("MAC: " + Hex.toHexString(mac));
        System.out.println("==============================\n");

        long respSeq = session.incrementAndGetServerSeq();
        String responseMsg = "Echo: " + message;
        byte[] respPlain = CryptoUtil.concat(CryptoUtil.longToBytes(respSeq), responseMsg.getBytes());

        byte[] respIv = new byte[16];
        new SecureRandom().nextBytes(respIv);
        byte[] respCipher = CryptoUtil.sm4Encrypt(encKey, respIv, respPlain);
        byte[] respMac = CryptoUtil.hmacSM3(macKey, CryptoUtil.concat(respIv, respCipher));

        Map<String, String> resp = new HashMap<>();
        resp.put("username", username);
        resp.put("seq", String.valueOf(respSeq));
        resp.put("iv", Hex.toHexString(respIv));
        resp.put("cipher", Hex.toHexString(respCipher));
        resp.put("mac", Hex.toHexString(respMac));

        return resp;
    }
}
