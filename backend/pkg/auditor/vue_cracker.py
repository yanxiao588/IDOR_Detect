import json
import re
from urllib.parse import urljoin, urlparse, unquote
from playwright.sync_api import sync_playwright

# 核心 JS 注入脚本
CRACK_VUE_JS = """
(function() {
    // ======== 核心函数 ========
    function findVueRoot(root, maxDepth = 1000) {
        const queue = [{ node: root, depth: 0 }];
        while (queue.length) {
            const { node, depth } = queue.shift();
            if (depth > maxDepth) break;
            if (node.__vue_app__ || node.__vue__ || node._vnode) {
                return node;
            }
            if (node.nodeType === 1 && node.childNodes) {
                for (let i = 0; i < node.childNodes.length; i++) {
                    queue.push({ node: node.childNodes[i], depth: depth + 1 });
                }
            }
        }
        return null;
    }

    function findVueRouter(vueRoot) {
        try {
            if (vueRoot.__vue_app__) {
                // Vue3 + Router4
                const app = vueRoot.__vue_app__;
                if (app.config?.globalProperties?.$router) return app.config.globalProperties.$router;
                const instance = app._instance;
                if (instance?.appContext?.config?.globalProperties?.$router) return instance.appContext.config.globalProperties.$router;
                if (instance?.ctx?.$router) return instance.ctx.$router;
            }
            if (vueRoot.__vue__) {
                // Vue2 + Router2/3
                const vue = vueRoot.__vue__;
                return vue.$router || vue.$root?.$router || vue.$root?.$options?.router || vue._router;
            }
        } catch (e) {}
        return null;
    }

    function walkRoutes(routes, basePath = '', cb) {
        if (!Array.isArray(routes)) return;
        routes.forEach(route => {
            const fullPath = basePath ? (basePath + (route.path.startsWith('/') ? '' : '/') + route.path).replace(/\/+/g, '/') : route.path;
            cb({
                name: route.name || '',
                path: fullPath,
                meta: route.meta || {},
                raw: route
            });
            if (Array.isArray(route.children) && route.children.length) {
                walkRoutes(route.children, fullPath, cb);
            }
        });
    }

    function listAllRoutes(router) {
        const list = [];
        try {
            // Vue Router 4
            if (typeof router.getRoutes === 'function') {
                walkRoutes(router.getRoutes(), '', item => list.push(item));
                return list;
            }
            // Vue Router 2/3
            if (router.options?.routes) {
                walkRoutes(router.options.routes, '', item => list.push(item));
                return list;
            }
            // 兼容模式
            if (router.matcher?.getRoutes) {
                walkRoutes(router.matcher.getRoutes(), '', item => list.push(item));
                return list;
            }
        } catch (e) {}
        return list;
    }

    function patchRouterGuards(router) {
        try {
            // 清空路由守卫钩子
            ['beforeEach', 'beforeResolve', 'afterEach'].forEach(hook => {
                if (typeof router[hook] === 'function') router[hook] = () => {};
            });
            const guardProps = ['beforeGuards', 'beforeResolveGuards', 'afterGuards', 'beforeHooks', 'resolveHooks', 'afterHooks'];
            guardProps.forEach(prop => {
                if (Array.isArray(router[prop])) router[prop].length = 0;
            });
            // 修改 auth 相关 meta
            const routes = listAllRoutes(router);
            routes.forEach(route => {
                if (route.raw.meta) {
                    Object.keys(route.raw.meta).forEach(key => {
                        if (key.toLowerCase().includes('auth') && (route.raw.meta[key] === true || route.raw.meta[key] === 1 || route.raw.meta[key] === 'true')) {
                            route.raw.meta[key] = false;
                        }
                    });
                }
            });
            return routes.length;
        } catch (e) {}
        return 0;
    }

    // ======== 主执行逻辑 ========
    const result = {
        is_vue: false,
        vue_version: 'unknown',
        has_router: false,
        routes: [],
        modified_routes_count: 0,
        error: ''
    };

    try {
        const vueRoot = findVueRoot(document.body);
        if (!vueRoot) {
            result.error = '未检测到 Vue 实例';
            return result;
        }
        result.is_vue = true;

        // 获取 Vue 版本
        result.vue_version = vueRoot.__vue_app__?.version || 
                            vueRoot.__vue__?.$root?.$options?._base?.version ||
                            window.Vue?.version || 'unknown';

        const router = findVueRouter(vueRoot);
        if (!router) {
            result.error = '检测到 Vue 但未找到 Router 实例';
            return result;
        }
        result.has_router = true;

        // 绕过路由守卫 + 提取路由
        result.modified_routes_count = patchRouterGuards(router);
        result.routes = listAllRoutes(router).map(item => ({
            name: item.name,
            path: item.path,
            meta: item.meta
        }));

    } catch (e) {
        result.error = e.toString();
    }
    return result;
})();
"""


class EnhancedVueCrack:
    def __init__(self, target_url, headless=True):
        self.target_url = target_url
        self.headless = headless
        self.playwright = None
        self.browser = None
        self.page = None
        self.result = {
            "is_vue": False,
            "vue_version": "unknown",
            "has_router": False,
            "routes": [],
            "full_urls": [],
            "modified_routes_count": 0,
            "error": ""
        }

    def _init_browser(self):
        # 初始化 Playwright 浏览器
        self.playwright = sync_playwright().start()
        self.browser = self.playwright.chromium.launch(
            headless=self.headless,
            args=["--disable-web-security", "--no-sandbox"]  # 关闭跨域限制，便于调试
        )
        self.page = self.browser.new_page(
            user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
        )
        # 等待页面完全加载
        self.page.goto(self.target_url, wait_until="networkidle", timeout=30000)

    def _generate_full_urls(self, routes):
        # 根据路由路径生成完整 URL
        parsed_url = urlparse(self.target_url)
        domain = f"{parsed_url.scheme}://{parsed_url.netloc}"
        current_path = parsed_url.path
        full_urls = []

        # 判断路由模式
        is_hash_mode = "#/" in self.target_url or self.page.evaluate("() => window.location.hash.includes('/')")

        for route in routes:
            path = route["path"].strip()
            if not path or path == "/":
                continue
            # 处理路径拼接
            if is_hash_mode:
                # Hash 模式
                base = self.target_url.split("#")[0] if "#" in self.target_url else self.target_url
                full_url = f"{base}#{path}" if path.startswith("/") else f"{base}#/{path}"
            else:
                # History 模式
                full_url = urljoin(f"{domain}{current_path}", path)
            full_urls.append({
                "name": route["name"],
                "path": route["path"],
                "full_url": unquote(full_url),
                "meta": route["meta"]
            })
        return full_urls

    def run(self):
        # 执行完整检测流程
        try:
            # 1. 初始化浏览器并加载页面
            self._init_browser()

            # 2. 注入 JS 执行路由提取
            js_result = self.page.evaluate(CRACK_VUE_JS)
            self.result.update(js_result)

            # 3. 生成完整可访问的 URL
            if self.result["has_router"] and self.result["routes"]:
                self.result["full_urls"] = self._generate_full_urls(self.result["routes"])

        except Exception as e:
            self.result["error"] = f"执行失败: {str(e)}"
        finally:
            # 关闭浏览器
            if self.browser:
                self.browser.close()
            if self.playwright:
                self.playwright.stop()

        return self.result

    def export_result(self, file_path="vue_crack_result.json"):
        # 导出结果到 JSON 文件
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(self.result, f, ensure_ascii=False, indent=2)
        print(f"结果已导出到 {file_path}")


if __name__ == "__main__":
    # 配置目标 URL
    TARGET_URL = "https://test.com/"  # 目标 URL
    # 初始化工具
    cracker = EnhancedVueCrack(TARGET_URL, headless=False)
    # 执行检测
    result = cracker.run()

    # 打印结果
    print("===== Vue 检测结果 =====")
    print(f"是否为 Vue 框架: {result['is_vue']}")
    print(f"Vue 版本: {result['vue_version']}")
    print(f"是否检测到 Router: {result['has_router']}")
    print(f"修改的鉴权路由数: {result['modified_routes_count']}")
    print(f"错误信息: {result['error']}")

    print("\n===== 提取的路由（完整 URL） =====")
    for idx, item in enumerate(result["full_urls"], 1):
        print(f"{idx}. 名称: {item['name'] or '无'} | 路径: {item['path']} | URL: {item['full_url']}")

    # 导出结果
    cracker.export_result()