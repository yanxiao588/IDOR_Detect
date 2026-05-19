import json
import re
from typing import Dict, Any
import requests  
from .evaluator import ResponseEvaluator  

class ASTMutator:

    """
    基于抽象语法树的精准载荷修改器 (AST-based Payload Mutator)
    """
    @staticmethod
    def mutate(original_data: dict, json_path: str, new_value: any) -> str:
        import copy
        mutated_data = copy.deepcopy(original_data)
        
        clean_path = json_path.lstrip('$').lstrip('.')
        tokens = re.findall(r'[^.\[\]]+', clean_path)
        
        curr_node = mutated_data
        try:
            for token in tokens[:-1]:
                if token.isdigit():
                    curr_node = curr_node[int(token)]
                else:
                    curr_node = curr_node[token]
            
            last_token = tokens[-1]
            if last_token.isdigit():
                curr_node[int(last_token)] = new_value
            else:
                curr_node[last_token] = new_value
                
            return json.dumps(mutated_data, ensure_ascii=False)
        except Exception as e:
            print(f"      [!] AST 变异失败 (清理后路径: {clean_path}): {e}")
            return json.dumps(original_data, ensure_ascii=False)


class ReplayEngine:
    """
    基于语义感知的防破坏重放引擎 (Differential Replay Engine)
    """
    def __init__(self, db_manager):
        self.db = db_manager

    def _parse_token(self, token_str: str) -> dict:
        """
        将 Token 字符串解析为 HTTP Header 字典
        """
        if not token_str: return {}

        # 处理 Authorization: Bearer xxxx 这种格式
        if ":" in token_str:
            k, v = token_str.split(":", 1)
            return {k.strip(): v.strip()}

        # 处理 PHPSESSID=xxxx 这种格式，存入 Cookie
        if "=" in token_str:
            return {"Cookie": token_str.strip()}

        # 默认兜底：作为 Authorization 字段
        return {"Authorization": token_str.strip()}

    def _get_peer_identity(self, current_role: str) -> dict:
        """
        从沙盒中获取一个与当前操作者不同的对照组账号完整字典
        """
        all_accounts = self.db.get_all_accounts()
        for acc in all_accounts:
            # 严格确保找到不是当前用户的对照组
            if acc.get('role_name') != current_role:
                return acc  # 直接返回字典！不再用无序的 set
        return {}

    def generate_mutated_id(self, original_value: Any) -> Any:
        """
        [策略C核心] 智能边界变异：无需依赖沙盒，基于算法推断平级相邻对象的 ID。
        """
        if isinstance(original_value, int):
            return original_value - 1 if original_value > 1 else original_value + 1
            
        if isinstance(original_value, str) and original_value.isdigit():
            num = int(original_value)
            return str(num - 1 if num > 1 else num + 1)
            
        if isinstance(original_value, str):
            match = re.search(r'(\d+)$', original_value)
            if match:
                num_str = match.group(1)
                num = int(num_str)
                new_num = num - 1 if num > 1 else num + 1
                return original_value[:match.start()] + str(new_num).zfill(len(num_str))
                
        if isinstance(original_value, str) and len(original_value) >= 32 and "-" in original_value:
            last_char = original_value[-1]
            new_char = 'a' if last_char.isdigit() else '1'
            return original_value[:-1] + new_char

        return str(original_value) + "_test"

    # 在 ReplayEngine 类中新增发包助手
    def _send_request(self, method: str, url: str, headers: dict, data_dict: dict):
        # --- 安全闸门逻辑 ---
        destructive_methods = ['DELETE', 'PUT', 'PATCH']

        # 如果是危险方法，且开启了“手动模式”
        if method.upper() in destructive_methods:
            print(f"\n\033[1;33m[⚠️ 拦截] 发现高危破坏性操作: {method} {url}\033[0m")
            

            # 在控制台提示人工输入 (实际毕设中可以做成 Web 端的弹窗确认)
            user_choice = input("是否允许执行此重放操作? (y/n): ").strip().lower()

            if user_choice != 'y':
                print(f"  [X] 人工拒绝执行，跳过此请求。")
                return None  # 返回空，后续不再进行相似度比对

        import urllib.parse
        try:
            # 【核心修复：URL 净化】
            # 剥离原 URL 中自带的 GET 参数，防止与 data_dict 叠加变成 ?a=1&a=2
            parsed = urllib.parse.urlparse(url)
            clean_url = urllib.parse.urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, '', parsed.fragment))

            if method.upper() == 'GET':
                # GET 请求将归一化后的参数字典传入 params
                return requests.get(clean_url, headers=headers, params=data_dict, timeout=5, verify=False)
            else:
                # POST 请求将字典传入 data
                return requests.post(url, headers=headers, data=data_dict, timeout=5, verify=False)
        except Exception as e:
            print(f"      [!] 发包异常: {e}")
            return None

    # 将原来的 run_differential_test 方法替换为以下支持真实发包的版本
    def run_differential_test(self, original_req: dict, candidates: list, current_role: str) -> list:
        """
        全自动化差分重放引擎：支持垂直越权、水平越权及路径参数审计
        """
        # 获取所有的沙盒账号
        all_accounts = self.db.get_all_accounts()
        peer_account = {}

        # 尝试寻找一个 UID 不等于当前 URL 中任何数字的账号
        for acc in all_accounts:
            uid = str(acc.get('user_uid', ''))
            if acc.get('role_name') != current_role and uid not in original_req['url']:
                peer_account = acc
                break

        # 兜底：如果实在没找到完美的，就随便拿一个不同角色的
        if not peer_account:
            for acc in all_accounts:
                if acc.get('role_name') != current_role:
                    peer_account = acc
                    break
        print(f"\n\033[1;36m[🚀] 重放引擎启动 | 目标: {original_req['url']}\033[0m")
        results = []
        from pkg.replay.evaluator import ResponseEvaluator

        # 1. 获取基准响应 (Baseline)
        base_res = self._send_request(
            original_req['method'],
            original_req['url'],
            original_req['headers'],
            original_req['unified_dict']
        )
        if not base_res:
            print("  [!] 无法获取基准响应，跳过此任务")
            return results

        # 2. 获取沙盒中的对照账号 (Peer Account)
        peer_account = self._get_peer_identity(current_role)
        if not peer_account:
            print("  [-] 沙盒中无可用对照组，无法执行越权审计")
            return results

        peer_uid = peer_account.get('user_uid', '')
        peer_role = peer_account.get('role_name', 'Peer')
        # 解析 Token (调用类内私有方法)
        peer_token_header = self._parse_token(peer_account.get('auth_token', ''))

        # ================= [ 第一阶段：垂直越权审计 (Strategy A) ] =================
        # 垂直测试关注身份，与具体参数无关，因此一个 URL 只需测一次
        if peer_token_header:
            print(f"  [>] 正在执行垂直越权审计 (主体替换: 使用 {peer_role} 的凭证)")
            headers_a = original_req['headers'].copy()
            headers_a.update(peer_token_header)

            # 使用原 URL 和原 Payload，仅更换 Token
            test_res_a = self._send_request(
                original_req['method'],
                original_req['url'],
                headers_a,
                original_req['unified_dict']
            )

            if test_res_a:
                is_vuln, details = ResponseEvaluator.evaluate(
                    "Strategy_A",
                    base_res.status_code, base_res.text,
                    test_res_a.status_code, test_res_a.text
                )
                results.append(("GLOBAL_AUTH", "策略A-主体替换", 100, is_vuln, details))
                print(f"    [策略A] 判定结果: {details}")

        # ================= [ 第二阶段：水平越权与变异审计 (Strategy B & C) ] =================
        # 针对每个识别出的候选参数（包括 URL 路径参数）进行变异
        for candidate in candidates:
            json_path = candidate.leaf.json_path
            original_value = str(candidate.leaf.value)

            # 只有高风险参数才值得进行水平重放
            if candidate.total_score >= 80:
                print(f"  [>] 正在审计关键参数: {json_path} (原值: {original_value})")

                # --- 核心：构造变异 URL 和 Payload ---
                target_url = original_req['url']
                mutated_dict = original_req['unified_dict'].copy()

                # 识别路径参数逻辑 
                if "PATH_PARAM_" in json_path:
                    # 将 URL 路径中的旧 ID 精准替换为沙盒中他人的 ID
                    target_url = target_url.replace(original_value, str(peer_uid))
                else:
                    # 正常的 GET/POST 参数替换
                    raw_key = json_path.lstrip('$.')
                    if raw_key in mutated_dict:
                        mutated_dict[raw_key] = peer_uid

                # --- 策略 B: 沙盒资产替换 (已知他人 ID) ---
                if peer_uid and str(peer_uid) != original_value:
                    test_res_b = self._send_request(
                        original_req['method'],
                        target_url,
                        original_req['headers'],
                        mutated_dict
                    )
                    if test_res_b:
                        is_vuln, details = ResponseEvaluator.evaluate(
                            "Strategy_B",
                            base_res.status_code, base_res.text,
                            test_res_b.status_code, test_res_b.text
                        )
                        results.append((json_path, "策略B-资产替换", candidate.total_score, is_vuln, details))
                        print(f"    [策略B] 尝试替换为 {peer_uid} | {details}")

                # --- 策略 C: 探测相邻资产 (边界 Fuzzing) ---
                fuzzed_value = self.generate_mutated_id(original_value)
                fuzzed_url = original_req['url'].replace(original_value,
                                                         str(fuzzed_value)) if "PATH_PARAM_" in json_path else \
                original_req['url']
                fuzzed_dict = original_req['unified_dict'].copy()
                if "PATH_PARAM_" not in json_path:
                    fuzzed_dict[json_path.lstrip('$.')] = fuzzed_value

                test_res_c = self._send_request(original_req['method'], fuzzed_url, original_req['headers'],
                                                fuzzed_dict)
                if test_res_c:
                    is_vuln, details = ResponseEvaluator.evaluate(
                        "Strategy_C",
                        base_res.status_code, base_res.text,
                        test_res_c.status_code, test_res_c.text
                    )
                    results.append((json_path, "策略C-边界变异", candidate.total_score, is_vuln, details))
                    print(f"    [策略C] 探测变异值 {fuzzed_value} | {details}")

        return results

    def _parse_token(self, token_str: str) -> dict:
        """
        解析 Auth Token 为请求头字典
        """
        if not token_str: return {}
        if ":" in token_str:
            k, v = token_str.split(":", 1)
            return {k.strip(): v.strip()}
        if "=" in token_str:
            return {"Cookie": token_str.strip()}
        return {"Authorization": token_str.strip()}