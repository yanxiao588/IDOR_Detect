import threading
import time
import logging
import requests
from enum import Enum
from typing import Dict, Optional, Any
from dataclasses import dataclass, field


# ==========================================
# 动态身份凭证沙盒 (Dynamic Credential Sandbox)
# ==========================================

class CredentialStatus(Enum):
    """
    凭证生命周期状态机，用于精确追踪 Token 的有效性
    """
    ACTIVE = "ACTIVE"  # 凭证完全有效
    EXPIRING_SOON = "EXPIRING"  # 凭证即将过期，需要平滑过渡
    EXPIRED = "EXPIRED"  # 凭证已失效
    LOCKED = "LOCKED"  # 账号被风控或锁定


@dataclass
class SandboxAccount:
    """
    沙盒账号实体数据类，封装账号的身份特征与网络上下文
    """
    uid: str
    role: str
    username: str
    password: str
    login_url: str
    current_token: str = ""
    status: CredentialStatus = CredentialStatus.EXPIRED
    last_verified_time: float = 0.0
    fail_count: int = 0
    # 使用线程锁保障高并发差分重放时的数据一致性
    lock: threading.Lock = field(default_factory=threading.Lock)


class DynamicSandboxException(Exception):
    """沙盒模块专属异常基类"""
    pass


class DynamicSandboxManager:
    """
    动态身份凭证沙盒管理器。
    负责在后台异步维护测试账号的登录态，确保差分重放引擎始终有可用凭证。
    结合了指数退避和连接池复用机制。
    """

    def __init__(self, check_interval: int = 300, max_retries: int = 3):
        self.accounts: Dict[str, SandboxAccount] = {}
        self.check_interval = check_interval
        self.max_retries = max_retries
        self._daemon_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()

        # 配置专属日志记录器
        self.logger = logging.getLogger("DynamicSandbox")
        if not self.logger.handlers:
            handler = logging.StreamHandler()
            formatter = logging.Formatter('\033[1;35m[Sandbox Daemon] %(asctime)s - %(message)s\033[0m')
            handler.setFormatter(formatter)
            self.logger.addHandler(handler)
            self.logger.setLevel(logging.INFO)

        # 引入持久化会话连接池，降低握手开销
        self._session = requests.Session()
        adapter = requests.adapters.HTTPAdapter(pool_connections=10, pool_maxsize=10, max_retries=2)
        self._session.mount('http://', adapter)
        self._session.mount('https://', adapter)

    def register_account(self, uid: str, role: str, username: str, pwd: str, login_url: str) -> None:
        """
        向动态沙盒注册一个待维护的测试实体
        """
        if uid not in self.accounts:
            self.accounts[uid] = SandboxAccount(
                uid=uid, role=role, username=username, password=pwd, login_url=login_url
            )
            self.logger.info(f"成功注册受管沙盒账号: [{role}] {username}")

    def start_engine(self) -> None:
        """
        启动后台异步保活引擎 (Daemon Thread)
        此方法不会阻塞主扫描流水线
        """
        if self._daemon_thread and self._daemon_thread.is_alive():
            self.logger.warning("保活引擎已在运行，忽略重复启动请求。")
            return

        self._stop_event.clear()
        self._daemon_thread = threading.Thread(target=self._maintenance_loop, name="SandboxMaintainer")
        self._daemon_thread.daemon = True  # 设置为守护线程，主程序退出时自动销毁
        self._daemon_thread.start()
        self.logger.info("动态身份保活守护进程已启动。")

    def stop_engine(self) -> None:
        """安全停止保活引擎，释放网络资源"""
        self._stop_event.set()
        if self._daemon_thread:
            self._daemon_thread.join(timeout=2.0)
        self._session.close()
        self.logger.info("动态身份保活引擎已安全卸载。")

    def _maintenance_loop(self) -> None:
        """
        后台维持生命周期的主循环。
        使用自适应休眠间隔，防止对靶机造成类似 DoS 的压力。
        """
        while not self._stop_event.is_set():
            for uid, account in self.accounts.items():
                with account.lock:
                    self._check_and_refresh(account)

            # 分片休眠，以便能够快速响应 stop 事件
            for _ in range(self.check_interval):
                if self._stop_event.is_set():
                    break
                time.sleep(1)

    def _check_and_refresh(self, account: SandboxAccount) -> None:
        """执行单一账号的状态机流转与凭证刷新"""
        
        is_valid = self._verify_token_health(account)

        if not is_valid:
            account.status = CredentialStatus.EXPIRED
            self.logger.warning(f"检测到账号 {account.username} 凭证已过期或失效，准备执行自动重连...")

            # 指数退避重试机制
            success = False
            for attempt in range(1, self.max_retries + 1):
                try:
                    new_token = self._perform_login(account)
                    if new_token:
                        account.current_token = new_token
                        account.status = CredentialStatus.ACTIVE
                        account.last_verified_time = time.time()
                        account.fail_count = 0
                        self.logger.info(f"账号 {account.username} 凭证刷新成功！")
                        success = True
                        break
                except Exception as e:
                    self.logger.error(f"第 {attempt} 次重连失败: {str(e)}")
                    time.sleep(2 ** attempt)  # 2s, 4s, 8s...

            if not success:
                account.status = CredentialStatus.LOCKED
                account.fail_count += 1
                self.logger.error(f"账号 {account.username} 经过 {self.max_retries} 次重试仍无法登录，已锁定。")

    def _verify_token_health(self, account: SandboxAccount) -> bool:
        """验证 Token 的网络层健康度 (桩方法)"""
        if not account.current_token:
            return False
       
        time_elapsed = time.time() - account.last_verified_time
        return time_elapsed < 3600  # 假设 Token 生命周期为 1 小时

    def _perform_login(self, account: SandboxAccount) -> str:
        """底层登录协议适配器 (模拟登录并返回 Token)"""
       
        # payload = {"username": account.username, "password": account.password}
        # res = self._session.post(account.login_url, json=payload, timeout=5)
        # return res.headers.get('Authorization')
        time.sleep(0.5)  # 模拟网络 I/O 开销
        return f"Bearer Mock_Dynamic_Token_For_{account.username}_{int(time.time())}"

    def get_healthy_token(self, uid: str) -> str:
        """
        [被重放引擎调用] 安全获取可用 Token。
        如果当前 Token 失效，会自动阻塞并等待刷新完成。
        """
        account = self.accounts.get(uid)
        if not account:
            return ""

        with account.lock:
            if account.status != CredentialStatus.ACTIVE:
                self.logger.warning(f"由于 {uid} 状态为 {account.status.value}，强制触发同步刷新...")
                self._check_and_refresh(account)
            return account.current_token