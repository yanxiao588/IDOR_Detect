# pkg/evaluator/evaluator.py
import json
import math
from typing import Dict, Set, Tuple, Any

class ResponseComparator:
    """
    基于 AST 的结构相似度计算器
    完全对应论文中提到的“提取键名集合，利用余弦相似度算法计算数据结构层面的重合率”。
    """
    def __init__(self):
        pass

    def _extract_key_paths(self, data: Any, current_path: str = "$") -> Set[str]:
        """
        递归解析 JSON，提取所有节点的绝对路径集合
        例如: {"user": {"id": 1, "name": "A"}} -> {"$.user.id", "$.user.name"}
        """
        paths = set()
        if isinstance(data, dict):
            for k, v in data.items():
                next_path = f"{current_path}.{k}"
                paths.add(next_path)
                # 递归子节点
                paths.update(self._extract_key_paths(v, next_path))
        elif isinstance(data, list):
            # 对于数组，统一将索引抽象为 [*]
            next_path = f"{current_path}[*]"
            paths.add(next_path)
            for item in data:
                paths.update(self._extract_key_paths(item, next_path))
        return paths

    def calculate_cosine_similarity(self, json_str1: str, json_str2: str) -> float:
        """
        计算两个 JSON 字符串的结构余弦相似度
        """
        try:
            data1 = json.loads(json_str1)
            data2 = json.loads(json_str2)
        except json.JSONDecodeError:
            # 如果不是 JSON，退化为文本长度比对
            len1, len2 = len(json_str1), len(json_str2)
            if max(len1, len2) == 0: return 1.0
            return min(len1, len2) / max(len1, len2)

        # 提取结构特征集合
        set1 = self._extract_key_paths(data1)
        set2 = self._extract_key_paths(data2)

        if not set1 and not set2:
            return 1.0
        if not set1 or not set2:
            return 0.0

        # 余弦相似度公式: |A ∩ B| / sqrt(|A| * |B|)
        intersection = len(set1.intersection(set2))
        denominator = math.sqrt(len(set1) * len(set2))
        
        return intersection / denominator


class VulnerabilityEvaluator:
    """
    多维复合特征漏洞评估引擎 
    """
    def __init__(self):
        self.comparator = ResponseComparator()
        
        # 负向语义库
        self.negative_keywords = {
            "未授权", "无权限", "权限不足", "非法操作", "登录超时", "无效的",
            "forbidden", "unauthorized", "access denied", "not allowed", "error"
        }
        
        # 公式权重配置 (与论文 R = w1*S_status + w2*S_keyword + w3*S_sim 对应)
        self.w_status = 20    # 状态码权重 20%
        self.w_keyword = 30   # 语义反馈权重 30%
        self.w_sim = 50       # 结构相似度权重 50%
        
        
        self.alert_threshold = 75

    def check_negative_semantics(self, response_body: str) -> Tuple[float, str]:
        """
        扫描响应体是否包含负向拦截语义。
        返回 (得分, 命中的关键字)
        """
        body_lower = response_body.lower()
        for kw in self.negative_keywords:
            if kw in body_lower:
                return 0.0, kw  # 命中拦截词，得分为 0
        return 1.0, ""  # 未被拦截，得满分 1.0

    def evaluate(self, original_status: int, original_body: str, 
                 replayed_status: int, replayed_body: str, strategy_name: str) -> Dict:
        """
        综合评估决策流
        """
        print(f"\n\033[1;35m[🔍] 启动综合评估模块 | 验证策略: {strategy_name}\033[0m")
        
        # 1. 状态码硬性过滤
        s_status = 0.0
        if replayed_status in [401, 403, 405]:
            print("  ├─ \033[1;32m[状态码判定]\033[0m 明确拦截 (状态码 401/403)，阻断成功。")
            s_status = 0.0
        elif replayed_status == 200:
            print("  ├─ [状态码判定] 返回 200 OK，疑似放行，进入深度校验。")
            s_status = 1.0
        else:
            s_status = 0.5  

        # 2. 负向语义扫描 
        s_keyword, hit_kw = self.check_negative_semantics(replayed_body)
        if s_keyword == 0.0:
            print(f"  ├─ \033[1;32m[语义层判定]\033[0m 业务层拦截生效，命中负向语义汇: '{hit_kw}'")
        else:
            print("  ├─ [语义层判定] 未检测到明显的拦截或报错语义词。")

        # 3. 结构相似度量计算 (AST 维度)
        s_sim = self.comparator.calculate_cosine_similarity(original_body, replayed_body)
        print(f"  ├─ [结构层判定] 余弦相似度得分: {s_sim:.2%} (即重放响应与合法响应的数据结构重合率)")

        # 4. 多维复合特征加权计算
        # R = w1 * S_status + w2 * S_keyword + w3 * S_sim
        total_score = (self.w_status * s_status) + (self.w_keyword * s_keyword) + (self.w_sim * s_sim)
        
        print(f"  ├─ \033[1;36m[最终算分 R]\033[0m = {self.w_status}*{s_status} + {self.w_keyword}*{s_keyword} + {self.w_sim}*{s_sim:.2f} = {total_score:.2f} 分")

        # 5. 输出综合判定结果
        is_vuln = total_score >= self.alert_threshold
        
        if is_vuln:
            print(f"  └─ \033[1;41m[⚠️ 告警]\033[0m 综合判定：【存在越权漏洞】！业务数据已被越权读取。")
        else:
            print(f"  └─ \033[1;42m[✅ 安全]\033[0m 综合判定：【防御有效】！未造成实质性数据泄露。")

        return {
            "strategy": strategy_name,
            "is_vulnerable": is_vuln,
            "total_score": total_score,
            "similarity": s_sim,
            "hit_keyword": hit_kw
        }


# ================= 本地测试代码 (模拟三种经典场景) =================
if __name__ == "__main__":
    evaluator = VulnerabilityEvaluator()
    
    # 原始请求返回的合法业务数据
    original_resp_body = """
    {
        "code": 200,
        "data": {
            "order_no": "ORD-123",
            "price": 99.9,
            "user_info": {"name": "Alice", "address": "Beijing"}
        }
    }
    """
    
    print("\n" + "="*50)
    print(" 场景 1：真实的水平越权 (成功窃取他人订单)")
    print("="*50)
    replayed_body_1 = """
    {
        "code": 200,
        "data": {
            "order_no": "ORD-888",
            "price": 500.0,
            "user_info": {"name": "Bob", "address": "Shanghai"}
        }
    }
    """
    # 虽然值变了，但结构100%一样，应该被揪出来
    evaluator.evaluate(200, original_resp_body, 200, replayed_body_1, "水平越权探测")


    print("\n" + "="*50)
    print(" 场景 2：狡猾的伪装 200 拦截 (协议层成功，业务层失败)")
    print("="*50)
    replayed_body_2 = """
    {
        "code": 200,
        "msg": "操作失败，您没有权限查看他人的订单数据",
        "data": null
    }
    """
    # 状态码是 200，但是结构全毁了，且包含了“权限”等字眼，系统不会被骗
    evaluator.evaluate(200, original_resp_body, 200, replayed_body_2, "垂直越权探测")


    print("\n" + "="*50)
    print(" 场景 3：标准的网关拦截 (403 Forbidden)")
    print("="*50)
    replayed_body_3 = """
    {"error": "Access Denied"}
    """
    evaluator.evaluate(200, original_resp_body, 403, replayed_body_3, "水平越权探测")