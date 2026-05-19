# pkg/extractor/sandbox.py
import sys
import os
from typing import Any, Set
import sys
#from pathlib import Path



# 添加上一级目录到 Python 路径
#sys.path.append(str(Path(__file__).parent.parent))

# 假设 db_manager 在上一级目录或同级目录
from ..db_manager import DatabaseManager
from .parser import JsonLeafNode

class SandboxProfile:
    """
    动态身份画像沙盒模型 (基于 SQLite)
    """
    def __init__(self, role_name: str, db: DatabaseManager):
        self.role_name = role_name
        self.db = db
        # 直接从 SQLite 数据库中加载该角色的所有特征
        self.identity_features: Set[str] = self.db.get_account_features(role_name)

    def has_feature(self, value: Any) -> bool:
        """检查某个值是否属于当前主体的身份特征"""
        if value is None:
            return False
        return str(value).strip() in self.identity_features

    def __repr__(self):
        return f"<SandboxProfile [{self.role_name}] Features from DB: {self.identity_features}>"


class Disambiguator:
    """主客体消歧器"""
    def __init__(self, sandbox: SandboxProfile):
        self.sandbox = sandbox
        self.global_noise_values = {'0', '1', 'true', 'false', 'null', 'none', 'undefined'}

    def is_noise_value(self, value: Any) -> bool:
        val_str = str(value).strip().lower()
        if val_str in self.global_noise_values:
            return True
        if len(val_str) > 256:
            return True
        return False

    def disambiguate(self, leaf: JsonLeafNode) -> str:
        if self.is_noise_value(leaf.value):
            return "NOISE"
        
        # 使用从数据库加载的特征进行比对
        if self.sandbox.has_feature(leaf.value):
            return "SUBJECT"
        
        return "OBJECT"
    # 请将这段代码补充到 pkg/extractor/sandbox.py 的 Disambiguator 类中
    def filter_leaves(self, leaves: list[JsonLeafNode]) -> list[JsonLeafNode]:
        """
        批量过滤，仅保留客体 (OBJECT) 节点，剔除主体(自身特征)和全局噪音
        """
        object_leaves = []
        for leaf in leaves:
            # 调用原本就有的消歧方法
            semantic_type = self.disambiguate(leaf)
            
            # 动态打上语义标签
            leaf.semantic_type = semantic_type 
            
            # 如果是客体（外部资源），则保留进入后续重放队列
            if semantic_type == "OBJECT":
                object_leaves.append(leaf)
                
        return object_leaves

# ================= 本地测试 =================
if __name__ == "__main__":
    # 1. 实例化数据库连接
    db = DatabaseManager()
    
    # 2. 从数据库动态构建 User_A 的画像
    # 只要数据库里有数据，这里就会自动拉取 1001, alice@test.com 等特征
    alice_sandbox = SandboxProfile(role_name="User_A", db=db)
    print(f"\033[1;36m[*] 从 SQLite 加载沙盒画像成功: {alice_sandbox}\033[0m\n")

    # 3. 模拟报文解析出的节点
    parsed_leaves = [
        JsonLeafNode("uid", 1001, "$.operator.uid"),
        JsonLeafNode("target_id", "ORD-8848", "$.target")
    ]

    # 4. 执行消歧
    disambiguator = Disambiguator(sandbox=alice_sandbox)
    for leaf in parsed_leaves:
        stype = disambiguator.disambiguate(leaf)
        if stype == "SUBJECT":
            print(f"  ├─ \033[1;33m[剔除 主体]\033[0m {leaf.json_path} = {leaf.value}")
        elif stype == "OBJECT":
            print(f"  ├─ \033[1;32m[保留 客体]\033[0m {leaf.json_path} = {leaf.value}")