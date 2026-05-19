import re
import base64
import json
import hmac
import hashlib
import os
import threading
import time
import logging
from typing import List, Dict, Optional, Tuple


class JWTSecurityAnalyzer:
    """
    企业级 JWT (JSON Web Token) 安全深度审计模块。
    支持全流量高精度 Token 嗅探、结构化解析及多线程离线弱密钥爆破。
    """

    def __init__(self, dict_path: str = "jwt_secrets.txt", max_threads: int = 5):
        self.dict_path = dict_path
        self.max_threads = max_threads

        # [核心正则] 高精度匹配 JWT 的三段式结构 (Header.Payload.Signature)
        # 特征：第一段通常以 eyJ 开头 (Base64Url 编码的 {"alg" 或 {"typ")
        # 严格限制字符集为 Base64Url 允许的字符 (A-Z, a-z, 0-9, -, _)
        self.jwt_pattern = re.compile(
            r'(?P<jwt>eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{10,})'
        )

        # 配置专属日志
        self.logger = logging.getLogger("JWTAuditor")
        if not self.logger.handlers:
            handler = logging.StreamHandler()
            formatter = logging.Formatter('\033[1;36m[JWT Auditor] %(asctime)s - %(message)s\033[0m')
            handler.setFormatter(formatter)
            self.logger.addHandler(handler)
            self.logger.setLevel(logging.INFO)

    def _fix_base64_padding(self, b64_string: str) -> str:
        """
        修复 Base64Url 编码丢失的等号填充 (Padding)，防止解码失败。
        """
        padding_needed = len(b64_string) % 4
        if padding_needed:
            b64_string += '=' * (4 - padding_needed)
        return b64_string.replace('-', '+').replace('_', '/')

    def extract_jwts_from_traffic(self, headers: dict, body: str, url: str) -> List[str]:
        """从 HTTP 流量的各个角落精准提取所有 JWT 凭证"""
        found_tokens = set()

        # 1. 扫描 Headers (尤其是 Authorization: Bearer xxx)
        for k, v in headers.items():
            matches = self.jwt_pattern.finditer(str(v))
            for m in matches:
                found_tokens.add(m.group('jwt'))

        # 2. 扫描 Body
        if body:
            matches = self.jwt_pattern.finditer(body)
            for m in matches:
                found_tokens.add(m.group('jwt'))

        # 3. 扫描 URL 参数
        matches = self.jwt_pattern.finditer(url)
        for m in matches:
            found_tokens.add(m.group('jwt'))

        return list(found_tokens)

    def decode_jwt_structure(self, token: str) -> Optional[Dict]:
        """将 JWT 解析为明文的字典结构，用于分析其算法和载荷内容"""
        try:
            parts = token.split('.')
            if len(parts) != 3: return None

            header_json = base64.b64decode(self._fix_base64_padding(parts[0])).decode('utf-8')
            payload_json = base64.b64decode(self._fix_base64_padding(parts[1])).decode('utf-8')

            return {
                "header": json.loads(header_json),
                "payload": json.loads(payload_json),
                "signature": parts[2],
                "raw_header": parts[0],
                "raw_payload": parts[1]
            }
        except Exception as e:
            self.logger.debug(f"JWT 解析失败，可能不是合法的 JSON 载荷: {e}")
            return None

    def _verify_hs256_signature(self, raw_header: str, raw_payload: str, signature: str, secret: str) -> bool:
        """
        使用纯底层哈希算法计算 HMAC-SHA256 签名，并与给定的签名进行防时序攻击的对比。
        """
        message = f"{raw_header}.{raw_payload}".encode('utf-8')
        secret_bytes = secret.encode('utf-8')

        # 计算 HMAC
        computed_hash = hmac.new(secret_bytes, message, hashlib.sha256).digest()
        # 转换为 Base64Url 编码
        computed_signature = base64.urlsafe_b64encode(computed_hash).decode('utf-8').rstrip('=')

        # 使用 hmac.compare_digest 防止时序侧信道攻击 
        return hmac.compare_digest(computed_signature, signature)

    def brute_force_offline(self, token: str) -> Optional[str]:
        """
        基于本地字典库，启动多线程离线弱密钥爆破。
        """
        parsed = self.decode_jwt_structure(token)
        if not parsed: return None

        alg = parsed.get("header", {}).get("alg", "").upper()
        if alg != "HS256":
            self.logger.info(f"暂不支持爆破非 HS256 算法的令牌 (当前为: {alg})。")
            return None

        if not os.path.exists(self.dict_path):
            self.logger.warning(f"密钥字典文件未找到: {self.dict_path}，无法进行爆破。")
            return None

        self.logger.info(f"正在准备读取字典 {self.dict_path} 进行 HS256 离线破解...")

        try:
            with open(self.dict_path, 'r', encoding='utf-8') as f:
                passwords = [line.strip() for line in f if line.strip()]
        except Exception as e:
            self.logger.error(f"读取字典失败: {e}")
            return None

        self.logger.info(f"加载了 {len(passwords)} 个候选密钥，启动 {self.max_threads} 个线程进行审计。")

        found_secret = None
        stop_event = threading.Event()

        def worker(pwd_chunk: List[str]):
            nonlocal found_secret
            for pwd in pwd_chunk:
                if stop_event.is_set(): return
                if self._verify_hs256_signature(parsed['raw_header'], parsed['raw_payload'], parsed['signature'], pwd):
                    found_secret = pwd
                    stop_event.set()  # 通知其他线程停止
                    return

        # 分割任务块并启动多线程
        chunk_size = max(1, len(passwords) // self.max_threads)
        threads = []
        for i in range(0, len(passwords), chunk_size):
            chunk = passwords[i:i + chunk_size]
            t = threading.Thread(target=worker, args=(chunk,))
            threads.append(t)
            t.start()

        for t in threads: t.join()

        if found_secret:
            print("\n\033[1;41m[!!! 严重警告 !!!] 检测到极度高危的 JWT 弱密钥配置！\033[0m")
            print(f"\033[1;31m[*] 目标 Token: {token[:30]}...\033[0m")
            print(f"\033[1;31m[*] 成功爆破出 HMAC-SHA256 签名密钥: '{found_secret}'\033[0m")
            print("\033[1;31m[*] 攻击者利用此密钥可伪造任意用户身份!\033[0m\n")
            return found_secret
        else:
            self.logger.info("审计完成，字典中未发现弱密钥，当前签名相对安全。")
            return None


# ==================== 测试入口（直接运行这个文件即可）====================
if __name__ == "__main__":
    print("=" * 60)
    print("        JWT 安全分析模块 - 独立测试模式")
    print("=" * 60)

    # 1. 在这里放入要测试的 JWT Token
    TEST_JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ"

    # 2. 初始化分析器
    analyzer = JWTSecurityAnalyzer()

    # 3. 解析 JWT 结构
    print("\n[+] 开始解析 JWT...")
    jwt_info = analyzer.decode_jwt_structure(TEST_JWT)
    if jwt_info:
        print("[+] 解析成功！")
        print(f"  ├─ 算法: {jwt_info['header'].get('alg')}")
        print(f"  ├─ 头部: {json.dumps(jwt_info['header'], indent=2)}")
        print(f"  └─ 载荷: {json.dumps(jwt_info['payload'], indent=2)}")
    else:
        print("[-] JWT 格式不合法")
        exit()

    # 4. 开始离线爆破
    print("\n[+] 启动弱密钥爆破...（确保同级目录有 jwt_secrets.txt）")
    secret = analyzer.brute_force_offline(TEST_JWT)

    # 5. 最终结果
    if secret:
        print(f"\n✅ 测试成功！爆破密钥：{secret}")
    else:
        print("\n❌ 测试结束：未在字典中找到密钥")