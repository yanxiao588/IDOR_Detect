import spacy
import re
from typing import List, Any

class FeatureScorer:
    def __init__(self, lexer):
        self.lexer = lexer
        self.threshold = 60.0  
        
        print("\033[1;36m[System] 正在加载 启发式规则引擎 & 双语 NLP 模型...\033[0m")
        try:
            self.nlp_zh = spacy.load("zh_core_web_md")
            self.nlp_en = spacy.load("en_core_web_md")
        except OSError:
            print("\033[1;31m[-] 模型缺失！请确保终端已运行: python -m spacy download en_core_web_md\033[0m")
            raise

        # ================= 1. 扩充的 NLP 基准靶标词 =================
        self.target_words_zh = ["用户", "账号", "订单", "简历", "地址", "评论", "消息", "手机", "邮箱", "编号", "资产", "文件"]
        self.target_words_en = ["user", "account", "order", "resume", "address", "comment", "message", "phone", "email", "id", "wallet", "file"]
        
        self.target_docs_zh = [self.nlp_zh(w) for w in self.target_words_zh]
        self.target_docs_en = [self.nlp_en(w) for w in self.target_words_en]

        # ================= 2. 启发式高危正则规则  =================
        self.heuristic_rules = {
            r"(?i)(user_?id|uid|member_?id|account_?id|cuser\.id|psn_code|cifno|username)": 95.0,
            r"(?i)(order_?id|order_?no|ddbh|package_?id)": 90.0,
            r"(?i)(resume_?id|info_?id)": 88.0,
            r"(?i)(address_?id|contact_?id)": 85.0,
            r"(?i)(comment_?id|note_?id|post_?id|reply_?id|say_?id|^tid$|^gid$)": 80.0,
            r"(?i)(^[a-z]?id$)": 75.0,
            r"(?i)(phone|email|mobile|telephone)": 70.0
        }

    def _is_mostly_english(self, text: str) -> bool:
        """判断是否主要由英文字母构成，决定分发给哪个 NLP 模型"""
        return bool(re.match(r'^[a-zA-Z0-9_\-\.]+$', text))

    def _heuristic_score(self, key_name: str) -> float:
        """启发式快车道：正则匹配实战高危词根"""
        for pattern, score in self.heuristic_rules.items():
            if re.search(pattern, key_name):
                return score
        return 0.0

    def score_leaf(self, leaf) -> Any:
        # 动态创建/初始化候选对象
        candidate = type('CandidateParam', (), {'leaf': leaf, 'total_score': 0.0, 'needs_manual_audit': False})()
        
        # 从 json_path (如 $.user_data.username) 中提取最后真正的参数名
        path_parts = re.findall(r'[^.\[\]]+', leaf.json_path.lstrip('$').lstrip('.'))
        raw_key = path_parts[-1] if path_parts else str(leaf.json_path)
        
        cleaned_key = raw_key.lower().strip()
        
        # ---------------- 阶段 1：启发式打分 ----------------
        h_score = self._heuristic_score(cleaned_key)
        
        # ---------------- 阶段 2：NLP 语义打分 ----------------
        nlp_score = 0.0
        if self._is_mostly_english(cleaned_key):
            doc_key = self.nlp_en(cleaned_key)
            if doc_key.has_vector:
                nlp_score = max([doc_key.similarity(t) * 100 for t in self.target_docs_en], default=0.0)
        else:
            if 'yonghu' in cleaned_key: cleaned_key = '用户'
            if 'dingdan' in cleaned_key: cleaned_key = '订单'
            doc_key = self.nlp_zh(cleaned_key)
            if doc_key.has_vector:
                nlp_score = max([doc_key.similarity(t) * 100 for t in self.target_docs_zh], default=0.0)
                
        # ---------------- 阶段 3：综合裁定 ----------------
        candidate.total_score = max(h_score, nlp_score)
        
        if len(str(leaf.value)) > 24 and not str(leaf.value).isdigit() and " " not in str(leaf.value):
            candidate.needs_manual_audit = True
            
        return candidate

    def rank_candidates(self, object_leaves: List) -> List:
        """核心调度：批量打分，剔除安全参数，按风险降序排列"""
        candidates = []
        for leaf in object_leaves:
            candidate = self.score_leaf(leaf)
            if candidate.total_score >= self.threshold or candidate.needs_manual_audit:
                candidates.append(candidate)
                
        candidates.sort(key=lambda x: x.total_score, reverse=True)
        return candidates