# XTLS-Reality SNI 域名猎手 (sniscan)

一个交互式的 SNI 域名猎手脚本，结合 XTLS/RealiTLScanner 用于网段批量扫描，并在扫描结果基础上自动进行 TLS 握手验证、IP/Geo/ASN 注释、自动过滤与优先级排序，以便快速得到优质的 Reality/XTLS serverName 候选。

注意：本仓库默认采用 GPL-3.0 协议（LICENSE 文件）。

主要功能
- 调用 RealiTLScanner 高并发扫描网段（采集可能的 SNI/domain 候选）
- 对候选域名进行 openssl TLS1.3 握手验证，提取 protocol、curve、证书信息
- 使用 ipinfo.io 注释 IP 的 country 与 ASN（可替换为本地 GeoIP）
- 自动过滤：仅保留握手成功且 TLS1.3 的候选（可选仅保留与本机同国家）
- 按优先级排序：同国家+同C段+同ASN 优先，依次降级
- 支持批量结果合并、收藏到 favorites.csv、导出为 Reality 的 serverNames 片段
- 可配置线程、超时、黑名单关键词/后缀/大厂列表

安全与合规提醒
- 主动扫描/握手可能触犯目标的使用政策或法律，请确保你有扫描授权或仅在允许的地址范围/测试网络中执行。
- 大规模并发握手可能触发目标侧风控或 ipinfo 限速；用于大量候选时建议使用本地 GeoIP 或付费 API。

依赖
- curl
- openssl (支持 TLS1.3)
- timeout (coreutils / util-linux)
- dig 或 getent 或 host 或 nslookup（用于 DNS 解析，任一即可）
- awk, sed, grep, xargs

快速一键运行（推荐）

下面这条命令会把脚本下载到当前目录、赋可执行权限并立即运行：

```bash
curl -fsSL -o sniscan.sh https://raw.githubusercontent.com/moonny281/Reality-sni-scanner/main/sniscan.sh && chmod +x sniscan.sh && ./sniscan.sh
```

行为说明（与你交互的关键点）
- 当脚本首次需要使用 RealiTLScanner 时，会自动尝试从 GitHub Releases 获取该工具的最新版并下载到 ~/.sniscan/RealiTLScanner（脚本会在下载前提示并显示所用下载链接）。
- 下载完成后脚本会弹出主菜单（交互式文本菜单），你可以在菜单中选择不同扫描模式或工具项。
- 若你担心自动下载行为，可先手动下载 RealiTLScanner 并放到 ~/.sniscan/RealiTLScanner，脚本检测到可执行文件后将跳过自动下载步骤。

常用菜单操作说明
- 启动菜单：运行 ./sniscan.sh 即可进入交互式菜单
- [1] 精确狙击：对指定 CIDR 扫描
- [2] 本命 C 段：自动识别并扫描本机所在 /24
- [3] 相邻扩容：扫描本机 C 段前后若干个 /24
- [4] B 段轰炸：扫描整 /16（危险操作，谨慎使用）
- [5] 自定义扫描：手动指定网段/端口/线程/超时
- [6] 批量扫描：从文件读取多个 CIDR 逐个扫描
- [7] 结果管理：查看、过滤、收藏扫描结果
- [8] TLS 验证：对单个域名或收藏夹中的域名做 openssl 验证
- [9] 收藏夹：管理你感兴趣的域名并导出为 Reality serverNames
- s: 设置（线程/超时/黑名单等）
- u: 更新脚本（从本仓库 raw 拉取最新脚本）
- 0: 退出

文件与输出
- 默认配置目录：~/.sniscan/
  - config: 持久化配置
  - favorites.csv: 收藏域名
  - results/: 扫描结果 CSV 和增强后的注释文件
  - sniscan.log: 运行日志

示例：一次完整流程
1. 运行脚本（如上 “快速一键运行”）
2. 在菜单选择 [2] 扫描本机 C 段
3. 当脚本提示需要下载 RealiTLScanner 时，输入确认（回车）即可自动下载并继续扫描
4. 扫描完成后脚本会自动对结果做 TLS 验证与 IP/Geo 注释，并生成 annotated 与 filtered CSV
5. 在结果管理中查看并把优质域名加入收藏，导出为 serverNames 用于 Reality

如何参与/贡献
- 欢迎提交 issue、PR、或把你改进的规则/黑名单提交上来。请在 PR 中描述你的更改目的与测试方式。

许可证
本项目采用 GNU GPL v3.0 许可证，详见 LICENSE 文件。
