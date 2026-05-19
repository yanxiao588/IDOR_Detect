# IDOR-Detect

基于语义分析的越权漏洞（IDOR）检测引擎。通过解析 HTTP 流量、提取用户/资源语义特征，结合重放攻击和动态沙箱，自动识别越权访问风险。

## 项目声明

| 项目   | 内容                 |
| ---- | ------------------ |
| 项目名称 | 基于语义分析的越权漏洞检测      |
| 项目作者 | Liao Qiang         |
| 作者单位 | 暨南大学网络空间安全学院       |
| 开发语言 | Python+java        |
| 核心技术 | 语义分析、重放攻击检测、图像隐私保护 |

## 目录结构

```
D:.
│
├── backend/                        # Python 后端引擎
│   ├── main.py                     # FastAPI 入口，全局引擎初始化
│   └── pkg/
│       ├── db_manager.py           # 数据库管理
│       ├── auditor/                # 审计模块
│       │   ├── jwt_analyzer.py     # JWT Token 分析
│       │   ├── jwt_secrets.txt     # JWT 弱密钥字典
│       │   └── vue_cracker.py      # Vue 相关破解
│       ├── evaluator/              # 评估模块
│       │   └── evaluator.py        # 漏洞风险评估
│       ├── extractor/              # 语义提取
│       │   ├── lexer.py            # 词法分析
│       │   ├── parser.py           # 语义解析
│       │   ├── sandbox.py          # 沙箱 Profile 与消歧
│       │   └── scorer.py           # 特征评分
│       ├── parser/                 # 流量解析
│       │   └── traffic_parser.py   # HTTP 流量解析
│       ├── replay/                 # 重放引擎
│       │   ├── evaluator.py        # 重放评估
│       │   └── replay_engine.py    # 请求重放核心
│       └── sandbox/                # 动态沙箱
│           └── dynamic_sandbox.py  # 动态沙箱管理器
│
└── frontend/                       # Burp Suite 扩展（Java）
    ├── pom.xml                     # Maven 配置
    └── src/main/java/org/example/
        ├── BurpExtender.java       # Burp 插件入口
        └── Main.java               # 辅助逻辑
```

## 工作流程

1. **流量接入** — Burp 插件捕获 HTTP 请求，转发至后端引擎
2. **语义提取** — 词法/语法分析器提取请求中的用户 ID、资源 ID 等特征
3. **JWT 审计** — 检测 Token 弱密钥、算法漏洞
4. **沙箱判别** — 对用户/资源进行身份消歧与关系建模
5. **重放验证** — 置换凭据后重放请求，观察响应差异
6. **风险评估** — 综合评分，判定是否存在越权漏洞

## 启动

```bash
# 后端
cd backend
pip install fastapi uvicorn pydantic
python main.py

# 前端（Burp 扩展）
cd frontend
mvn package
# 在 Burp Suite → Extender 中加载 target/BurpExtender-*.jar
```
