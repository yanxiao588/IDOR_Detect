# pkg/extractor/lexer.py
import re
from typing import List, Set

class SemanticLexer:
    """
    语义词法分词器
    负责将杂乱无章的参数键名（Key）或 API 路径拆解为标准化的词根集合（Token Set）。
    """
    def __init__(self):
        # 完全遵循论文中的正则表达式设计
        # 匹配逻辑：
        # 1. [/_+\-] : 匹配斜杠、下划线、加号、减号 (处理蛇形命名和路径)
        # 2. (?=[A-Z]) : 零宽正向先行断言，匹配大写字母前面的位置 (处理驼峰命名)
        self.split_pattern = re.compile(r'[/_+\-]|(?=[A-Z])')

        # 停用词词典 (Stop Words)
        # 这些词在业务中极其常见，但不具备“资源归属”的鉴权语义，需要在分词后过滤掉，实现降噪。
        self.stop_words = {
            'api', 'v1', 'v2', 'v3', 'rest', 'service', 'web', 'app',
            'get', 'post', 'put', 'delete', 'req', 'res', 'data', 'info',
            'list', 'query', 'page', 'size', 'sort', 'limit', 'offset' # 论文提到的视图语义
        }

    def tokenize(self, text: str) -> List[str]:
        """
        核心分词函数：将输入的字符串拆解为小写的词根列表，并清洗空字符
        """
        if not text:
            return []

        # 使用正则进行拆分
        raw_tokens = self.split_pattern.split(text)

        tokens = []
        for token in raw_tokens:
            # 清除两端空白并统一转换为小写，消除大小写差异
            clean_token = token.strip().lower()
            
            # 过滤掉空字符串和无意义的单字母（除非是特定的业务缩写）
            if clean_token and len(clean_token) > 1:
                tokens.append(clean_token)
            # 特殊情况保留单字母 'id', 'no'
            elif clean_token in ['id', 'no']:
                tokens.append(clean_token)

        return tokens

    def get_semantic_vector(self, text: str) -> Set[str]:
        """
        获取语义向量（词根集合）：分词 + 去重 + 去停用词降噪
        返回 Set 集合，方便后续直接使用集合交集（intersection）计算命中率
        """
        tokens = self.tokenize(text)
        
        # 转化为集合去重，并利用停用词字典过滤噪音
        semantic_set = {t for t in tokens if t not in self.stop_words}
        
        return semantic_set


# ================= 本地测试代码 =================
if __name__ == "__main__":
    print("\033[1;36m[+] 词法分词引擎 (SemanticLexer) 测试启动...\033[0m\n")
    
    lexer = SemanticLexer()
    
    # 测试用例：涵盖了现代Web开发中各种常见的糟糕命名习惯
    test_cases = [
        ("user_id", "标准的下划线命名 (Snake Case)"),
        ("TargetResourceUID", "不规范的驼峰命名 (Camel Case)"),
        ("order-no", "中划线命名 (Kebab Case)"),
        ("/api/v1/tenant_info/getDetails", "混合了路径与动作的复杂URI"),
        ("page_size", "典型的视图控制参数 (应被降噪过滤)")
    ]

    for raw_text, desc in test_cases:
        print(f"[*] 场景: {desc}")
        print(f"  ├─ 原始输入: '{raw_text}'")
        
        # 第一步：基础分词
        tokens = lexer.tokenize(raw_text)
        print(f"  ├─ 基础分词: {tokens}")
        
        # 第二步：获取纯净的语义向量 (去停用词)
        semantic_vector = lexer.get_semantic_vector(raw_text)
        if not semantic_vector:
            print(f"  └─ \033[1;33m语义向量: [] (完全被降噪，无业务归属语义)\033[0m\n")
        else:
            print(f"  └─ \033[1;32m语义向量: {semantic_vector}\033[0m\n")