import re


class TrafficParser:
    @staticmethod
    def parse_traffic(raw_data):
        """
        解析原始流量，同时捕获 GET、POST 和 URL 路径参数
        """
        url = raw_data.get('url', '')
        method = raw_data.get('method', 'GET')
        headers = raw_data.get('headers', {})

        # 1. 解析常规参数 (JSON 或 Form)
        unified_dict = raw_data.get('params', {})

        # 2. 解析 URL 路径中的数字 ID (RESTful 风格)
        # 匹配模式：寻找斜杠后的数字，例如 /profile/2342384
        path_id_matches = re.finditer(r'/(\d+)(?=/|$)', url)

        path_params = []
        for match in path_id_matches:
            val = match.group(1)
            # 这里的 json_path 一个特殊的格式，方便 ReplayEngine 识别
            path_params.append({
                'json_path': f'$.PATH_PARAM_{match.start(1)}',
                'value': val,
                'type': 'path_id'
            })

        # 3. 将路径参数也加入到 unified_dict 或单独的存储中
        # 为了不破坏原有逻辑，把路径 ID 存入一个特殊 Key，或者直接返回
        return {
            'url': url,
            'method': method,
            'headers': headers,
            'unified_dict': unified_dict,
            'path_params': path_params  # 确保这个被传下去了
        }