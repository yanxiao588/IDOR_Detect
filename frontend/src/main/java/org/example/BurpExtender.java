package org.example;

import burp.IBurpExtender;
import burp.IBurpExtenderCallbacks;
import burp.IExtensionHelpers;
import burp.IHttpListener;
import burp.IHttpRequestResponse;
import burp.IHttpService;
import burp.IRequestInfo;

import java.io.OutputStream;
import java.io.PrintWriter;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class BurpExtender implements IBurpExtender, IHttpListener {

    private IExtensionHelpers helpers;
    private PrintWriter stdout;
    private PrintWriter stderr;

    // [配置项] Python 后端 API 地址 (已修正为 /api/scan)
    private static final String API_SERVER_URL = "http://127.0.0.1:8000/api/scan";

    // [配置项] 当前在浏览器端操作的账号角色名 (必须与沙盒中配置的名称一致！)
    private static final String CURRENT_ROLE = "User_Alice";

    // [配置项] 目标作用域关键字，防止转发无关流量
    private static final String TARGET_SCOPE = "";

    // 静态资源后缀黑名单，用于降噪
    private static final String[] STATIC_EXTENSIONS = {
            ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".html"
    };

    // 建立一个单线程池用于异步转发，防止阻塞 Burp 主线程
    private final ExecutorService executorService = Executors.newSingleThreadExecutor();

    @Override
    public void registerExtenderCallbacks(IBurpExtenderCallbacks callbacks) {
        this.helpers = callbacks.getHelpers();
        this.stdout = new PrintWriter(callbacks.getStdout(), true);
        this.stderr = new PrintWriter(callbacks.getStderr(), true);

        callbacks.setExtensionName("Semantic IDOR Probe (Passive)");
        callbacks.registerHttpListener(this);

        stdout.println("[+] Semantic IDOR Probe Loaded Successfully.");
        stdout.println("[+] Acting as Role: " + CURRENT_ROLE);
        stdout.println("[+] Target Scope: " + (TARGET_SCOPE.isEmpty() ? "ALL" : TARGET_SCOPE));
        stdout.println("[+] Backend API: " + API_SERVER_URL);
    }

    @Override
    public void processHttpMessage(int toolFlag, boolean messageIsRequest, IHttpRequestResponse messageInfo) {
        // 只在收到 Response 后才进行处理
        if (messageIsRequest) return;

        try {
            IHttpService httpService = messageInfo.getHttpService();
            String host = httpService.getHost();

            // 1. 过滤域外流量
            if (!TARGET_SCOPE.isEmpty() && !host.contains(TARGET_SCOPE)) return;

            IRequestInfo requestInfo = helpers.analyzeRequest(messageInfo);
            String fullUrl = requestInfo.getUrl().toString();

            // 2. 过滤静态资源
            if (isStaticResource(fullUrl)) return;

            // 3. 提取 HTTP Method
            String method = requestInfo.getMethod();

            // 4. 提取请求体 (Request Body)
            byte[] requestBytes = messageInfo.getRequest();
            int reqBodyOffset = requestInfo.getBodyOffset();
            String requestBody = new String(requestBytes, reqBodyOffset, requestBytes.length - reqBodyOffset, StandardCharsets.UTF_8).trim();

            // 如果请求体为空，或者不是 JSON 格式，直接抛弃，不发给后端浪费算力
//            if (requestBody.isEmpty() || !requestBody.startsWith("{")) {
//                return;
//            }

            // 5. 提取请求头 (Headers)
            List<String> rawHeaders = requestInfo.getHeaders();
            String headersJson = parseHeadersToJson(rawHeaders);

            // 6. 严格按照 Python 端 TrafficData 的格式组装 Payload
            String payload = buildJsonPayload(CURRENT_ROLE, method, fullUrl, headersJson, requestBody);

            // 7. 提交到线程池异步发送
            executorService.submit(() -> sendToPythonBackend(payload, fullUrl));

        } catch (Exception e) {
            stderr.println("[-] Error processing message: " + e.getMessage());
        }
    }

    private boolean isStaticResource(String url) {
        String lowerUrl = url.toLowerCase();
        for (String ext : STATIC_EXTENSIONS) {
            if (lowerUrl.contains(ext) || lowerUrl.endsWith(ext)) {
                return true;
            }
        }
        return false;
    }

    private String parseHeadersToJson(List<String> rawHeaders) {
        StringBuilder sb = new StringBuilder("{");
        boolean first = true;
        for (int i = 1; i < rawHeaders.size(); i++) {
            String header = rawHeaders.get(i);
            int colonIdx = header.indexOf(":");
            if (colonIdx != -1) {
                String key = header.substring(0, colonIdx).trim();
                String value = header.substring(colonIdx + 1).trim();
                if (!first) sb.append(", ");
                sb.append("\"").append(escapeJson(key)).append("\": \"").append(escapeJson(value)).append("\"");
                first = false;
            }
        }
        sb.append("}");
        return sb.toString();
    }

    // [已修复] 完美适配 Python 的 TrafficData BaseModel
    private String buildJsonPayload(String role, String method, String url, String headersJson, String reqBody) {
        return String.format(
                "{\"current_role\": \"%s\", \"method\": \"%s\", \"url\": \"%s\", \"headers\": %s, \"body\": \"%s\"}",
                escapeJson(role),
                escapeJson(method),
                escapeJson(url),
                headersJson,
                escapeJson(reqBody)
        );
    }

    private String escapeJson(String input) {
        if (input == null) return "";
        return input.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\b", "\\b")
                .replace("\f", "\\f")
                .replace("\n", "\\n")
                .replace("\r", "\\r")
                .replace("\t", "\\t");
    }

    private void sendToPythonBackend(String jsonPayload, String debugUrl) {
        try {
            URL url = new URL(API_SERVER_URL);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setRequestProperty("Content-Type", "application/json; utf-8");
            conn.setRequestProperty("Accept", "application/json");
            conn.setDoOutput(true);
            conn.setConnectTimeout(3000);
            conn.setReadTimeout(3000);

            try (OutputStream os = conn.getOutputStream()) {
                byte[] input = jsonPayload.getBytes(StandardCharsets.UTF_8);
                os.write(input, 0, input.length);
            }

            int responseCode = conn.getResponseCode();
            if (responseCode == 200) {
                stdout.println("[+] Pushed to Python Engine: " + debugUrl);
            } else {
                stderr.println("[-] Python Backend rejected with code: " + responseCode);
            }
        } catch (Exception e) {
            stderr.println("[-] Failed to connect. Is main.py running?");
        }
    }
}