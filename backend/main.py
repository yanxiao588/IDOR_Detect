# main.py
import uvicorn
import argparse
import sys
from fastapi import FastAPI, BackgroundTasks, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from typing import Dict, Any
import urllib.parse
import json

# 导入底层引擎组件
from pkg.db_manager import DatabaseManager
from pkg.extractor.parser import SemanticParser
from pkg.extractor.lexer import SemanticLexer
from pkg.extractor.sandbox import SandboxProfile, Disambiguator
from pkg.extractor.scorer import FeatureScorer
from pkg.replay.replay_engine import ReplayEngine
from pkg.evaluator.evaluator import VulnerabilityEvaluator

app = FastAPI(title="基于语义分析的越权防御检测引擎")
# 在文件顶部定义一个全局缓存，用于同一流量防抖去重
seen_traffic_hashes = set()

# 全局动态沙盒管理器句柄
dynamic_sandbox_manager = None

# ================= 1. 全局引擎初始化 =================
print("\033[1;36m[System] 正在初始化全局安全扫描引擎...\033[0m")
db_manager = DatabaseManager()
parser = SemanticParser()
lexer = SemanticLexer()
scorer = FeatureScorer(lexer)
evaluator = VulnerabilityEvaluator()
replay_engine = ReplayEngine(db_manager)
print("\033[1;32m[System] 所有基础安全引擎模块初始化完毕！\033[0m")


# ================= 2. 数据模型 =================
class TrafficData(BaseModel):
    current_role: str
    method: str
    url: str
    headers: Dict[str, str]
    body: str


class AccountData(BaseModel):
    role_name: str
    user_uid: str
    email: str = ""
    phone: str = ""
    auth_token: str


def run_scan_pipeline(traffic: TrafficData):
    import hashlib
    import urllib.parse
    import json
    import re
    from collections import namedtuple

    # ---------------- 1. 内存级防抖去重 (Deduplication) ----------------
    traffic_hash = hashlib.md5(f"{traffic.url}_{traffic.body}".encode()).hexdigest()
    if traffic_hash in seen_traffic_hashes:
        return
    seen_traffic_hashes.add(traffic_hash)
    if len(seen_traffic_hashes) > 1000:
        seen_traffic_hashes.clear()

    print(f"\n\033[1;34m[Pipeline] 接收流量，目标: {traffic.url} | 操作者: {traffic.current_role}\033[0m")

    # ---------------- 2. 上下文黑名单降噪 (Context Blacklist) ----------------
    ignore_keywords = ['login', 'signin', 'register', 'signup', 'logout', 'auth']
    if any(kw in traffic.url.lower() for kw in ignore_keywords):
        print("  [-] 命中 URL 黑名单 (登录/注册/认证类接口)，此类接口不适用越权检测，已跳过。")
        return

    # ---------------- 3. 提取所有候选靶标 (双轨制完美融合) ----------------
    all_candidates = []
    Candidate = namedtuple('Candidate', ['leaf', 'total_score'])
    LeafNode = namedtuple('LeafNode', ['json_path', 'value'])

    # 【轨道 A】：提取 URL 路径中的数字 ID
    path_matches = re.finditer(r'/(\d+|[a-zA-Z0-9_-]{12,})(?=/|$)', traffic.url)
    for match in path_matches:
        val = match.group(1)
        node = LeafNode(json_path=f"PATH_PARAM_{match.start(1)}", value=val)
        all_candidates.append(Candidate(leaf=node, total_score=100))  

    # 【轨道 B】：全协议泛化适配与 NLP 语法树分析 
    unified_dict = {}
    query_string = urllib.parse.urlparse(traffic.url).query
    if query_string:
        unified_dict.update(dict(urllib.parse.parse_qsl(query_string)))
    if traffic.body:
        if traffic.body.strip().startswith('{'):
            try:
                unified_dict.update(json.loads(traffic.body))
            except:
                pass
        else:
            unified_dict.update(dict(urllib.parse.parse_qsl(traffic.body)))

    # 只有当 unified_dict 不为空时，才进入 NLP 分析
    if unified_dict:
        unified_json_str = json.dumps(unified_dict, ensure_ascii=False)
        leaves = parser.parse(unified_json_str)
        if leaves:
            sandbox = SandboxProfile(role_name=traffic.current_role, db=db_manager)
            disambiguator = Disambiguator(sandbox=sandbox)
            object_leaves = disambiguator.filter_leaves(leaves)
            if object_leaves:
                body_candidates = scorer.rank_candidates(object_leaves)
                if body_candidates:
                    all_candidates.extend(body_candidates)

    # ---------------- 4. 兜底策略 ----------------
    # 如果既没有路径参数，也没有普通的 GET/POST 参数，塞入一个空节点仅测垂直越权
    if not all_candidates:
        all_candidates.append(Candidate(leaf=LeafNode(json_path="$.GLOBAL_AUTH", value=""), total_score=0))

    # ---------------- 5. 组装请求并执行重放 ----------------
    original_req = {
        "method": traffic.method,
        "url": traffic.url,
        "headers": traffic.headers,
        "body": traffic.body,
        "unified_dict": unified_dict
    }

    # 执行重放引擎
    scan_results = replay_engine.run_differential_test(original_req, all_candidates, current_role=traffic.current_role)

    if not scan_results:
        print("  [-] 引擎返回为空，未发现有效越权结果。")
        return

    # ---------------- 6. 结果入库 ----------------
    for res in scan_results:
        param, strategy, score, is_vuln, details = res
        db_manager.save_scan_result(
            url=traffic.url,
            param=param,
            strategy=strategy,
            score=score,
            is_vuln=is_vuln,
            details=details
        )

    print("\033[1;32m[Pipeline] 安全审计流水线执行完毕，靶标已记录。\033[0m\n")


# ================= 4. Web UI =================
html_content = """
<!DOCTYPE html>
<html lang="zh-CN" data-bs-theme="dark">
<head>
    <meta charset="UTF-8">
    <title>越权漏洞防御审计系统</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet">
    <style>
        body { background-color: #121212; color: #e0e0e0; font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; }
        .card { background-color: #1e1e1e; border: 1px solid #333; margin-bottom: 20px; }
        .nav-tabs .nav-link { color: #aaa; }
        .nav-tabs .nav-link.active { background-color: #1e1e1e; color: #0d6efd; border-color: #333 #333 #1e1e1e; }
        .table { color: #e0e0e0; }
        code { color: #0dcaf0; }
        .badge-vuln { background-color: #dc3545; color: white; }
        .badge-safe { background-color: #198754; color: white; }
        table.table { table-layout: fixed; width: 100%; }
        table.table th:nth-child(2), table.table td:nth-child(2) { width: 35%; word-wrap: break-word; word-break: break-all; white-space: normal; }
        table.table th:nth-child(6), table.table td:nth-child(6) { width: 25%; }
    </style>
</head>
<body>
<div class="container mt-4">
    <h2 class="mb-3 text-primary">🛡️ 越权漏洞防御审计系统 - 控制台</h2>
    <div class="alert alert-warning py-2">
        <strong>⚠️ 安全声明：</strong> 本系统及配置的凭证仅限用于合法合规的、已获授权的渗透测试与防御研究。
    </div>

    <ul class="nav nav-tabs" id="myTab" role="tablist">
        <li class="nav-item" role="presentation">
            <button class="nav-link active" id="sandbox-tab" data-bs-toggle="tab" data-bs-target="#sandbox" type="button" role="tab">👥 沙盒身份池配置</button>
        </li>
        <li class="nav-item" role="presentation">
            <button class="nav-link" id="report-tab" data-bs-toggle="tab" data-bs-target="#report" type="button" role="tab" onclick="loadReports()">📊 漏洞扫描报告</button>
        </li>
    </ul>

    <div class="tab-content mt-3" id="myTabContent">
        <div class="tab-pane fade show active" id="sandbox" role="tabpanel">
            <div class="row">
                <div class="col-md-4">
                    <div class="card shadow-sm">
                        <div class="card-header border-bottom border-secondary"><strong>➕ 录入测试身份</strong></div>
                        <div class="card-body">
                            <form id="accountForm">
                                <div class="mb-2"><label>角色名称 (如: User_A)</label><input type="text" class="form-control form-control-sm bg-dark text-light border-secondary" id="role_name" required></div>
                                <div class="mb-2"><label>核心画像: 账号 UID</label><input type="text" class="form-control form-control-sm bg-dark text-light border-secondary" id="user_uid" required></div>
                                <div class="mb-2"><label>鉴权凭证 (Token/Cookie)</label><textarea class="form-control form-control-sm bg-dark text-light border-secondary" id="auth_token" rows="2" required></textarea></div>
                                <div class="mb-2"><label>辅助画像: 手机号</label><input type="text" class="form-control form-control-sm bg-dark text-light border-secondary" id="phone"></div>
                                <button type="button" class="btn btn-primary btn-sm w-100 mt-2" onclick="saveAccount()">保存入库</button>
                            </form>
                        </div>
                    </div>
                </div>
                <div class="col-md-8">
                    <div class="card shadow-sm">
                        <div class="card-header border-bottom border-secondary"><strong>📜 已配置身份池</strong></div>
                        <div class="card-body p-0">
                            <table class="table table-dark table-hover table-sm m-0">
                                <thead><tr><th>角色</th><th>UID</th><th>手机/邮箱</th><th>Token</th><th>操作</th></tr></thead>
                                <tbody id="accountTableBody"></tbody>
                            </table>
                        </div>
                    </div>
                </div>
            </div>
        </div>

        <div class="tab-pane fade" id="report" role="tabpanel">
            <div class="card shadow-sm">
                <div class="card-header border-bottom border-secondary d-flex justify-content-between align-items-center">
                    <strong>🔍 自动化审计结果 (持久化存储)</strong>
                    <button class="btn btn-sm btn-outline-info" onclick="loadReports()">刷新报告</button>
                </div>
                <div class="card-body p-0">
                    <table class="table table-dark table-striped table-hover m-0">
                        <thead><tr><th>时间</th><th>目标接口</th><th>高危参数</th><th>风险分</th><th>判定结论</th><th>说明</th></tr></thead>
                        <tbody id="reportTableBody"></tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>
</div>

<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js"></script>
<script>
    window.onload = function() { loadAccounts(); };

    // --- 沙盒管理相关 JS ---
    function loadAccounts() {
        fetch('/api/accounts').then(r => r.json()).then(data => {
            const tbody = document.getElementById('accountTableBody');
            tbody.innerHTML = '';
            data.forEach(acc => {
                let tokenSnippet = acc.auth_token.substring(0, 15) + '...';
                tbody.innerHTML += `<tr>
                    <td><span class="badge bg-secondary">${acc.role_name}</span></td>
                    <td><strong>${acc.user_uid}</strong></td>
                    <td>${acc.phone}</td>
                    <td title="${acc.auth_token}"><code>${tokenSnippet}</code></td>
                    <td><button class="btn btn-sm btn-danger py-0" onclick="deleteAccount('${acc.role_name}')">删</button></td>
                </tr>`;
            });
        });
    }
    function saveAccount() {
        const data = {
            role_name: document.getElementById('role_name').value,
            user_uid: document.getElementById('user_uid').value,
            auth_token: document.getElementById('auth_token').value,
            phone: document.getElementById('phone').value
        };
        fetch('/api/accounts', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(data) })
        .then(r => r.json()).then(res => { document.getElementById('accountForm').reset(); loadAccounts(); });
    }
    function deleteAccount(role_name) {
        if(confirm(`确定删除 [${role_name}] 吗？`)) {
            fetch(`/api/accounts/${role_name}`, { method: 'DELETE' }).then(r => r.json()).then(res => { loadAccounts(); });
        }
    }

    // --- 漏洞报告相关 JS ---
    function loadReports() {
        fetch('/api/results').then(r => r.json()).then(data => {
            const tbody = document.getElementById('reportTableBody');
            tbody.innerHTML = '';
            if(data.length === 0) { tbody.innerHTML = '<tr><td colspan="6" class="text-center text-muted">暂无漏洞扫描记录</td></tr>'; return;}
            data.forEach(row => {
                let statusBadge = row.is_vulnerable ? '<span class="badge badge-vuln">存在越权</span>' : '<span class="badge badge-safe">安全/拦截</span>';
                tbody.innerHTML += `<tr>
                    <td class="text-muted small">${row.scan_time}</td>
                    <td>${row.target_url}</td>
                    <td><code>${row.vuln_parameter}</code></td>
                    <td><strong class="text-warning">${row.risk_score.toFixed(1)}</strong></td>
                    <td>${statusBadge}</td>
                    <td class="small text-muted">${row.details}</td>
                </tr>`;
            });
        });
    }
</script>
</body>
</html>
"""


# ================= 5. Web UI 与 API 路由 =================
@app.get("/", response_class=HTMLResponse)
async def serve_web_ui():
    """返回一体化管理面板"""
    return html_content


@app.post("/api/scan")
async def receive_traffic(traffic: TrafficData, background_tasks: BackgroundTasks):
    """引擎接收流量入口"""
    background_tasks.add_task(run_scan_pipeline, traffic)
    return {"status": "success", "msg": "已推入后台扫描流水线"}


@app.get("/api/accounts")
async def get_accounts(): return db_manager.get_all_accounts()


@app.post("/api/accounts")
async def add_account(data: AccountData):
    db_manager.add_or_update_account(data.role_name, data.user_uid, data.auth_token, data.email, data.phone)
    return {"status": "success"}


@app.delete("/api/accounts/{role_name}")
async def delete_account(role_name: str):
    if not db_manager.delete_account(role_name): raise HTTPException(status_code=404)
    return {"status": "success"}


@app.get("/api/results")
async def get_scan_results():
    """获取所有漏洞扫描报告"""
    return db_manager.get_all_results()


# ================= 6. 启动入口与参数解析 =================
def start_system():
    global dynamic_sandbox_manager

    # 初始化 argparse 解析器
    parser = argparse.ArgumentParser(description="企业级自动化越权漏洞审计系统 (合规版)")

    # 基础启动参数
    parser.add_argument('-p', '--port', type=int, default=8000, help='设置监听端口 (默认: 8000)')

    # 论文高级特性开关 1：动态沙盒
    parser.add_argument('--enable-dynamic-sandbox', action='store_true',
                        help='[论文创新点] 开启基于守护进程的动态身份凭证沙盒与自动化会话维护机制')

    # 论文高级特性开关 2：Vue 动态测绘助手
    parser.add_argument('--vue-crack', type=str, metavar='URL',
                        help='[辅助测绘] 传入目标 URL，启动动态无头浏览器提取 Vue 隐藏路由')

    args = parser.parse_args()

    # --------------------------------------------------------------
    # 【核心修改点】：先跑 Vue 测绘逻辑，执行完毕后，继续启动主程序
    # --------------------------------------------------------------
    if args.vue_crack:
        print("\n\033[1;35m" + "=" * 60 + "\033[0m")
        print(f"\033[1;33m[+] 激活辅助安全模块: 动态 Vue 路由高级嗅探引擎\033[0m")
        print(f"[*] 预前置测绘目标: {args.vue_crack}")
        try:
            from pkg.auditor.vue_cracker import EnhancedVueCrack
            print("[*] 正在拉起 Playwright 浏览器内核并注入探针，请稍候...")
            cracker = EnhancedVueCrack(args.vue_crack, headless=True)
            result = cracker.run()

            if result.get("error"):
                print(f"\033[1;31m[!] 测绘中止: {result['error']}\033[0m")
            else:
                print(f"\033[1;32m[+] 测绘成功! 前端 Vue 版本: {result['vue_version']}\033[0m")
                print(f"[*] 提取出 {len(result.get('full_urls', []))} 个隐藏可达路由")

                print("\n\033[1;36m" + "-" * 23 + " 还原的前端暴露路由表 " + "-" * 23 + "\033[0m")
                for idx, item in enumerate(result.get("full_urls", []), 1):
                    print(f"  [{idx:02d}] [{item['name'] or 'Anonymous'}] {item['path']}")
                    print(f"       ➡️ 资产映射: {item['full_url']}")
                print("\033[1;36m" + "-" * 65 + "\033[0m\n")

                # 持久化导出为报告
                cracker.export_result("vue_crack_result.json")
        except ImportError:
            print("\033[1;31m[!] 加载失败: 未在 pkg/auditor/vue_cracker.py 寻获您的检测脚本。\033[0m")
        except Exception as e:
            print(f"\033[1;31m[!] 模块运行异常: {str(e)}\033[0m")
        print("\033[1;35m" + "=" * 60 + "\033[0m")
        print("[*] 前置测绘工作就绪，正在无缝切回主系统流水线...\n")
        # 去掉了之前的 sys.exit(0)，代码将顺序向下执行！

    # --------------------------------------------------------------
    # 系统常规异步启动与服务常驻逻辑
    # --------------------------------------------------------------
    print("\n\033[1;35m====================================================\033[0m")
    print(f"\033[1;32m[+] 后端漏洞审计引擎常驻就绪 | 监听端口: {args.port}\033[0m")

    if args.enable_dynamic_sandbox:
        print("\033[1;33m[+] 已激活论文高级特性: 动态身份凭证沙盒 (自动化会话维护)\033[0m")
        try:
            from pkg.sandbox.dynamic_sandbox import DynamicSandboxManager
            dynamic_sandbox_manager = DynamicSandboxManager(check_interval=60)
            dynamic_sandbox_manager.start_engine()
            print("  [>] 沙盒守护进程已在后台安全挂载。")
        except ImportError:
            print("\033[1;31m[!] 警告: 未找到 pkg.sandbox.dynamic_sandbox 模块。\033[0m")

    print(f"\033[1;36m[+] 请在浏览器打开控制台: http://127.0.0.1:{args.port}\033[0m")
    print("\033[1;35m====================================================\033[0m\n")

    uvicorn.run(app, host="0.0.0.0", port=args.port)


if __name__ == "__main__":
    try:
        start_system()
    except KeyboardInterrupt:
        print("\n\033[1;31m[!] 接收到退出信号，正在安全关闭系统...\033[0m")
        sys.exit(0)