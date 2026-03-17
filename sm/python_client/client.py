import requests
import secrets
import struct
import subprocess
import tempfile
import os
from gmssl import sm3, sm4
from gmssl.func import bytes_to_list

# ========== 配置参数 ==========
SERVER_ADDR = "127.0.0.1"
PORT = 8080
USERNAME = "test_user"
PUB_KEY_FILE = r"D:\11111\sm\java_service\java_service\keys\pub_enc.hex"
JAVA_WORK_DIR = r"D:\11111\sm\python_client"  # Java工作目录

def sm2_encrypt_java(pub_key_hex, plaintext_hex):
    """使用Java程序进行SM2加密"""
    try:
        # 创建临时文件保存公钥
        with tempfile.NamedTemporaryFile(mode='w', suffix='.hex', delete=False, dir=JAVA_WORK_DIR) as f:
            f.write(pub_key_hex)
            temp_key_file = f.name
            print(f"[调试] 创建临时公钥文件: {temp_key_file}")
        
        # 方法1：使用分号分隔的classpath（Windows格式）
        cmd = [
            'java',
            '-cp', f'{JAVA_WORK_DIR}\\bcprov-jdk15on-1.70.jar;{JAVA_WORK_DIR}',
            'SM2Encryptor',
            temp_key_file,
            plaintext_hex
        ]
        
        print(f"[调试] 执行命令: {' '.join(cmd)}")
        
        result = subprocess.run(cmd, capture_output=True, text=True, cwd=JAVA_WORK_DIR)
        
        # 删除临时文件
        try:
            os.unlink(temp_key_file)
        except:
            pass
        
        if result.returncode != 0:
            print(f"[错误] Java标准错误: {result.stderr}")
            print(f"[错误] Java标准输出: {result.stdout}")
            raise RuntimeError(f"Java加密失败: {result.stderr}")
        
        # 获取最后一行作为密文
        lines = result.stdout.strip().split('\n')
        cipher_hex = lines[-1].strip()
        print(f"[调试] Java输出: {result.stdout}")
        print(f"[调试] 提取的密文: {cipher_hex[:50]}...")
        
        return cipher_hex
        
    except Exception as e:
        print(f"[错误] 调用Java加密失败: {e}")
        raise

def key_exchange():
    """密钥交换：生成session_key并发送到服务端"""
    session_key = secrets.token_bytes(16)
    print(f"[客户端] 生成的会话密钥: {session_key.hex()} (长度: {len(session_key)}字节)")

    # 读取公钥
    with open(PUB_KEY_FILE, 'r') as f:
        pub_key_hex = f.read().strip()
    
    # 直接使用Java加密（跳过gmssl）
    encrypted_key_hex = sm2_encrypt_java(pub_key_hex, session_key.hex())
    
    encrypted_key = bytes.fromhex(encrypted_key_hex)
    print(f"[客户端] 加密的会话密钥长度: {len(encrypted_key)} 字节")

    # 发送密钥交换请求
    url = f'http://{SERVER_ADDR}:{PORT}/keyexchange'
    req = {
        "username": USERNAME,
        "encrypted_key": encrypted_key_hex
    }
    try:
        resp = requests.post(url, json=req)
        resp.raise_for_status()
        resp_data = resp.json()
        print(f"[客户端] 密钥交换响应: {resp_data}")
    except Exception as e:
        print(f"[客户端] 密钥交换失败: {e}")
        raise

    return session_key

def derive_keys(session_key):
    """派生加密密钥和MAC密钥"""
    enc_key_raw = session_key + b'enc'
    enc_key_hex = sm3.sm3_hash(bytes_to_list(enc_key_raw))
    enc_key = bytes.fromhex(enc_key_hex)[:16]
    
    mac_key_raw = session_key + b'mac'
    mac_key_hex = sm3.sm3_hash(bytes_to_list(mac_key_raw))
    mac_key = bytes.fromhex(mac_key_hex)[:16]
    
    return enc_key, mac_key

def hmac_sm3(key, data):
    """SM3 HMAC计算"""
    key_list = bytes_to_list(key)
    data_list = bytes_to_list(data)
    hmac_hex = sm3.sm3_hmac(key_list, data_list)
    return bytes.fromhex(hmac_hex)

def send_message(session_key, seq, message):
    """发送加密消息"""
    enc_key, mac_key = derive_keys(session_key)
    iv = secrets.token_bytes(16)
    seq_bytes = struct.pack('>Q', seq)
    plaintext = seq_bytes + message.encode('utf-8')
    
    # SM4加密
    sm4_crypt = sm4.CryptSM4()
    sm4_crypt.set_key(enc_key, sm4.SM4_ENCRYPT)
    cipher = sm4_crypt.cbc_encrypt(iv, plaintext)
    
    # 计算MAC
    mac_data = iv + cipher
    mac = hmac_sm3(mac_key, mac_data)
    
    # 发送请求
    url = f'http://{SERVER_ADDR}:{PORT}/message'
    req = {
        "username": USERNAME,
        "seq": seq,
        "iv": iv.hex(),
        "cipher": cipher.hex(),
        "mac": mac.hex()
    }
    try:
        resp = requests.post(url, json=req)
        resp.raise_for_status()
        resp_data = resp.json()
        print(f"[客户端] 消息发送响应: {resp_data}")
    except Exception as e:
        print(f"[客户端] 消息发送失败: {e}")

if __name__ == '__main__':
    print("\n" + "=" * 50)
    print("客户端启动 - 使用Java加密")
    print("=" * 50)
    
    try:
        # 1. 密钥交换
        session_key = key_exchange()
        print(f"[主程序] 有效session_key: {session_key.hex()}")
        
        # 2. 派生密钥
        enc_key, mac_key = derive_keys(session_key)
        print(f"[主程序] enc_key: {enc_key.hex()}")
        print(f"[主程序] mac_key: {mac_key.hex()}")
        
        # 3. 发送测试消息
        for i in range(1, 4):
            msg = f"Hello {i}"
            print(f"\n发送第{i}条消息: {msg}")
            send_message(session_key, i, msg)
            
    except Exception as e:
        print(f"\n❌ 程序执行失败: {e}")
        import traceback
        traceback.print_exc()