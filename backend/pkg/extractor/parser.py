# pkg/extractor/parser.py
import json
from typing import Any, List

class JsonLeafNode:
    """
    数据结构：JSON 叶子节点模型
    用于承载结构化解析后的最小数据单元，记录了它的键名、值以及绝对路径。
    """
    def __init__(self, key_name: str, value: Any, json_path: str):
        self.key_name = key_name      # 键名，例如: 'user_id'
        self.value = value            # 具体的值，例如: '1001' 或 1001
        self.json_path = json_path    # 绝对定位路径，例如: '$.data.user.user_id'
        self.value_type = type(value).__name__ # 数据类型，例如: 'int', 'str' (后续评分会用到)

    def __repr__(self):
        return f"<Leaf [{self.value_type}] {self.key_name}={self.value} | Path: {self.json_path}>"


class SemanticParser:
    """
    结构化解析引擎 (基于 AST 的树状遍历器)
    """
    def __init__(self):
        pass

    def parse(self, raw_body: str) -> List[JsonLeafNode]:
        """
        核心方法：将原始 HTTP 报文体解析为包含绝对路径的叶子节点列表
        """
        leaves: List[JsonLeafNode] = []
        
        if not raw_body or not raw_body.strip():
            return leaves

        try:
            # 1. 尝试将字符串反序列化为 Python 字典/列表 (构建语法树)
            ast_tree = json.loads(raw_body)
            
            # 2. 从根节点 '$' 开始递归遍历
            self._traverse_tree(ast_tree, current_path="$", current_key="root", leaves_collection=leaves)
            
        except json.JSONDecodeError:
            # 如果不是合法的 JSON，记录日志
            print("  [-] Parser: 请求体不是合法的 JSON 格式，跳过结构化解析。")
        except Exception as e:
            print(f"  [-] Parser: 解析过程发生异常 -> {e}")

        return leaves

    def _traverse_tree(self, node: Any, current_path: str, current_key: str, leaves_collection: List[JsonLeafNode]):
        """
        递归遍历语法树，提取所有叶子节点
        """
        # 如果当前节点是字典 (Object)
        if isinstance(node, dict):
            for k, v in node.items():
                # 拼接 JSONPath，例如 $.user + . + id -> $.user.id
                next_path = f"{current_path}.{k}" if current_path != "$" else f"${k}"
                self._traverse_tree(v, next_path, k, leaves_collection)
                
        # 如果当前节点是列表 (Array)
        elif isinstance(node, list):
            for index, item in enumerate(node):
                # 拼接 JSONPath 数组索引，例如 $.orders + [0] -> $.orders[0]
                next_path = f"{current_path}[{index}]"
                self._traverse_tree(item, next_path, current_key, leaves_collection)
                
        # 如果当前节点是基础数据类型 (String, Integer, Float, Boolean, Null) -> 即叶子节点
        else:
            # 实际数据的叶子节点，是后续“语义分析”和“越权替换”的原材料
            leaf = JsonLeafNode(key_name=current_key, value=node, json_path=current_path)
            leaves_collection.append(leaf)


# ================= 本地测试代码 =================
if __name__ == "__main__":
    print("\033[1;36m[+] 结构解析引擎 (SemanticParser) 测试启动...\033[0m")
    
    # 模拟一个非常复杂、嵌套层级深的现代 API JSON 请求体
    raw_json_payload = """
    {
        "action": "update_order",
        "operator": {
            "uid": "Admin_888",
            "role": 1
        },
        "target_resource": {
            "order_id": "ORD-20260506-001",
            "items": [
                {"product_id": 991, "count": 2},
                {"product_id": 992, "count": 1}
            ],
            "metadata": {
                "is_vip": true,
                "notes": null
            }
        }
    }
    """
    
    parser = SemanticParser()
    extracted_leaves = parser.parse(raw_json_payload)
    
    print("\n\033[1;32m[✓] 结构化解析完成，共提取到以下叶子节点：\033[0m")
    for leaf in extracted_leaves:
        # 高亮展示
        if "id" in leaf.key_name.lower() or "uid" in leaf.key_name.lower():
            print(f"  \033[1;31m⚡ [敏感嫌疑] {leaf}\033[0m")
        else:
            print(f"  -> {leaf}")