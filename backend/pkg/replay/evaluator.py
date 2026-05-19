import difflib
import re
from bs4 import BeautifulSoup


class ResponseEvaluator:
    """
    基于关键字段提取的差分响应判定引擎
    """

    @staticmethod
    def _extract_key_values(html_content: str) -> list:
        """
        [深度提取]：从语法树中只提取业务数据点，丢弃所有静态模板文字
        """
        if not html_content: return []
        data_points = []
        try:
            soup = BeautifulSoup(html_content, 'lxml')
            # 1. 过滤掉所有非业务区域
            for noise in soup(['script', 'style', 'nav', 'footer', 'header', 'aside']):
                noise.decompose()

            # 2. 针对个人信息页面的特征：寻找包含冒号的文本，提取其后的内容
            # 我们所有的 p, span, td, h1-h6 标签
            for tag in soup.find_all(['p', 'span', 'td', 'li', 'h1', 'h2', 'h3']):
                text = tag.get_text(strip=True)
                if ':' in text or '：' in text:
                    # 分割键值对，提取值部分
                    parts = re.split(r'[:：]', text)
                    if len(parts) > 1 and parts[1].strip():
                        data_points.append(parts[1].strip())
                elif tag.name == 'input' and tag.get('value'):
                    # 额外抓取隐藏域或输入框里的值（这也是关键数据）
                    data_points.append(tag.get('value'))

            return data_points
        except:
            return []

    @staticmethod
    def evaluate(strategy_type: str, base_status: int, base_text: str, test_status: int, test_text: str) -> tuple[
        bool, str]:
        if test_status >= 400:
            return False, f"防御生效：HTTP {test_status}"

        # --- 第一步：提取两边的关键数据点列表 ---
        kv_base = ResponseEvaluator._extract_key_values(base_text)
        kv_test = ResponseEvaluator._extract_key_values(test_text)

        # 将列表转为字符串以便比对
        str_base = " ".join(kv_base)
        str_test = " ".join(kv_test)

        # 如果两个页面都没有提取出关键字段，退化到精简文本模式
        if not str_base or not str_test:
            # 这里调用之前的正则精简逻辑
            str_base = re.sub(r'<[^>]+>', '', base_text)[:500]
            str_test = re.sub(r'<[^>]+>', '', test_text)[:500]

        # --- 第二步：计算核心字段的相似度 ---
        similarity = difflib.SequenceMatcher(None, str_base, str_test).ratio()

        # 调试信息：看看提取到了什么关键字段
        # print(f"DEBUG: 关键字段(基准): {kv_base}")
        # print(f"DEBUG: 关键字段(测试): {kv_test}")

        if strategy_type == "Strategy_A":
            # 垂直越权：关键字段完全一致
            if similarity > 0.95:
                return True, f"垂直越权成功：字段内容一致 (相似度: {similarity:.2f})"
            return False, "未发现垂直越权"

        elif strategy_type in ["Strategy_B", "Strategy_C"]:
            # 水平越权：关键字段发生了明显置换
            # 此时相似度会大幅下降
            if 0.1 < similarity < 0.85:
                return True, f"水平越权成功：关键业务字段已置换！(字段相似度: {similarity:.2f})"
            elif similarity <= 0.1:
                return False, f"无效响应：关键字段缺失或页面结构大变"
            else:
                return False, f"未发生越权：字段未变 (相似度: {similarity:.2f})"

        return False, "判定结束"