# TLS Risk Lens

单站点 HTTPS 防御检查工具，将证书时效、TLS 协议与响应头结合，按优先级输出风险和修复建议。

## 功能

结合证书临期与 HSTS 状态提示风险，并考虑短周期证书的续期窗口。检查 HSTS、CSP、nosniff 等响应头，给出分阶段修复建议。支持 JSON 输出和按严重级别设置退出码。

## 使用

需要 Python 3.10 或更高版本，无第三方依赖。在仓库根目录运行：

`python3 src/lens.py example.com`

`python3 src/lens.py example.com --json --fail-on high`

主机名不含协议；其他选项见 `python3 src/lens.py --help`。请仅检查自己管理或获准检查的网站。

## 测试

`PYTHONPATH=src python3 -m unittest discover -s tests -v`

## 范围与限制

使用系统信任库验证 TLS，向单个源发起 HTTPS 请求；HEAD 不被支持时会改用 GET。不会跟随重定向，文档响应头在重定向上可能无法判断。

这是启发式排查，不是安全保证。证书验证失败或网络错误会报告失败；结果应结合实际配置和业务环境复核。
