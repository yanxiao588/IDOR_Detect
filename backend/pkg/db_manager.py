# pkg/db_manager.py
import sqlite3
import os
import datetime
from typing import Dict, List, Set

class DatabaseManager:
    """
    轻量级 SQLite 数据库管理器
    用于持久化存储测试账号的身份凭证以及漏洞扫描报告。
    """
    def __init__(self, db_name="idor_testing.db"):
        self.db_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), db_name)
        self.init_db()

    def _get_conn(self):
        return sqlite3.connect(self.db_path, check_same_thread=False)

    def init_db(self):
        """初始化数据库表结构"""
        conn = self._get_conn()
        cursor = conn.cursor()
        
        # 1. 创建账号画像表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS test_accounts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                role_name TEXT UNIQUE NOT NULL,
                user_uid TEXT NOT NULL,
                email TEXT,
                phone TEXT,
                auth_token TEXT NOT NULL
            )
        ''')
        
        # 2. 创建扫描结果报告表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS scan_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                target_url TEXT NOT NULL,
                vuln_parameter TEXT NOT NULL,
                strategy_used TEXT,
                risk_score REAL,
                is_vulnerable BOOLEAN,
                details TEXT
            )
        ''')
        conn.commit()
        conn.close()

   # ================= 账号管理功能 =================
    def add_or_update_account(self, role_name: str, uid: str = "", token: str = "", email: str = "", phone: str = ""):
        
        if not role_name: return 
        
        conn = self._get_conn()
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO test_accounts (role_name, user_uid, email, phone, auth_token)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(role_name) DO UPDATE SET
                user_uid=excluded.user_uid,
                email=excluded.email,
                phone=excluded.phone,
                auth_token=excluded.auth_token
        ''', (role_name, uid, email, phone, token))
        conn.commit()
        conn.close()

    def get_account_features(self, role_name: str) -> Set[str]:
        conn = self._get_conn()
        cursor = conn.cursor()
        cursor.execute('SELECT user_uid, email, phone FROM test_accounts WHERE role_name = ?', (role_name,))
        row = cursor.fetchone()
        conn.close()
        features = set()
        if row:
            for item in row:
                if item: features.add(str(item).strip())
        return features
        
    def get_all_accounts(self) -> List[Dict]:
        conn = self._get_conn()
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM test_accounts WHERE role_name != ""')
        rows = cursor.fetchall()
        conn.close()
        return [dict(row) for row in rows]

    def delete_account(self, role_name: str) -> bool:
        conn = self._get_conn()
        cursor = conn.cursor()
        cursor.execute('DELETE FROM test_accounts WHERE role_name = ?', (role_name,))
        deleted = cursor.rowcount > 0
        conn.commit()
        conn.close()
        return deleted

    # ================= 漏洞报告管理功能 =================
    def save_scan_result(self, url: str, param: str, strategy: str, score: float, is_vuln: bool, details: str):
        conn = self._get_conn()
        cursor = conn.cursor()
        
        # 获取当前操作系统的本地时间 
        local_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        # 将本地时间主动插入到 scan_time 字段中
        cursor.execute('''
            INSERT INTO scan_results (scan_time, target_url, vuln_parameter, strategy_used, risk_score, is_vulnerable, details)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (local_time, url, param, strategy, score, is_vuln, details))
        
        conn.commit()
        conn.close()

    def get_all_results(self) -> List[Dict]:
        conn = self._get_conn()
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM scan_results ORDER BY scan_time DESC')
        rows = cursor.fetchall()
        conn.close()
        return [dict(row) for row in rows]