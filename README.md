# Claude Anti-Ban Network

[![CI](https://github.com/BigDataScholar/claude-antiban-network/actions/workflows/ci.yml/badge.svg)](https://github.com/BigDataScholar/claude-antiban-network/actions/workflows/ci.yml)

> 🛡️ **专为 AI Agent 打造的 Claude / ChatGPT / Gemini 防封专属网络全自动部署套件（原生支持 Windows 10/11 与 macOS）。**
> **纯 Agent 自动化定位**（兼容 **Google Antigravity / Codex / Cursor / Claude Code**）：只需准备一台**全新**海外原生住宅 / 双 ISP VPS，把本仓库交给你的 AI Agent，即可安全、零密码泄露地全自动完成服务端搭建、本地防漏配置生成、系统级排雷与端到端门禁验收。

---

## 🎯 核心特性与工程保障

经过长期实战打磨与多轮独立安全审计（涵盖全新首次部署、上游安装器兼容、非 root 服务账号、事务级回滚、Windows/macOS 双端适配与客户端真实验收），本项目具备以下特性：

* **全新 VPS 优先与事务级失败回滚**：默认仅支持全新 Debian 11+ / Ubuntu 22.04+ VPS（兼容 **x86_64 与 ARM64**）；若检测到已有 Xray 或 WARP，在修改任何系统文件前即刻中止退出；若防火墙、Xray 启动、端口监听或 `node.json` 写入任一环节失败，均自动回滚配置、本次新增的防火墙规则及 `sysctl` 文件与逐网卡实时值，并支持 `ALLOW_EXISTING=true` 干净重试；
* **零凭证进聊天 / 命令参数**：优先使用本机 SSH 密钥 / `ssh-agent`（同时支持 `root` 与普通 `sudo` 用户，通过远端私有 `0700` 暂存目录部署，不使用共享 `/tmp` 固定路径，绝不索要明文密码），服务端全程通过 stdin 处理私钥与 UUID，节点元数据与手机链接全程通过受限文件交接（macOS/Linux `0600`，Windows `icacls` 仅当前用户读写）；
* **Windows 与 macOS 原生双平台兼容**：通过 `.gitattributes` 锁定全仓库 `LF` 换行符（彻底杜绝 Windows Git 自动转 `CRLF` 导致 Linux VPS 脚本报错），提供完整 **PowerShell 5.1+** 原生流程、Windows Clash Verge「服务模式」指引、UTF-8 控制台免疫 GBK 乱码以及 Windows IPv6 禁用状态准确识别；
* **固定供应链版本与最小权限运行**：固定经验证的官方 `XTLS/Xray-install` 提交哈希与 SHA256 校验和及 Xray-core 发行版（`v26.11.9`），保留上游非 root `User=xray` 服务账号（`/usr/local/etc/xray` `0750 root:xray`、`config.json` `0640 root:xray`，备份与元数据严格 `0600`）；
* **双轨隔离与防断流**：Claude / ChatGPT 强制走独享美区原生 IP；Google / Gemini 自动分流走 Cloudflare WARP 解锁 `ZZ` 区域限制；内核级 TCP Keepalive（30s）+ Xray Keepalive（15s）缓解深度思考 `Broken Pipe` 断流；
* **零泄露且不卡顿的本地配置**：实战验证的 `Fake-IP + 基础 fake-ip-filter + geolocation-!cn + GEOIP,CN,DIRECT,no-resolve + UDP 443 阻断` 架构，消除海外域名国内 DNS 泄露、X / YouTube 卡顿以及酒店 Wi-Fi 认证页异常；
* **严谨的端到端客户端门禁**：免疫 `NO_PROXY` 环境变量干扰，从本机直测目标 VPS 入站 TCP 端口（及时发现云安全组拦截），通过 **HTTPS** 精确比对实际出口 IP（支持 NAT VPS 独立入站/出站 IP），并将单次代理 DNS 探针、Cloudflare 浏览器人机挑战与账号人工核验清晰分项报告。

---

## 🏛️ 核心双轨架构

```mermaid
flowchart TD
    Client["本地设备 (Windows / macOS / iOS / Android)<br/>Clash Verge Rev · 系统代理 + TUN 双开 / Fake-IP<br/>关闭公网 IPv6 + Chrome WebRTC Control"] -->|"VLESS Reality · XTLS-rprx-vision / Keepalive 15s"| VPS["全新海外独享原生 / 双ISP VPS<br/>Ubuntu 22.04+ / Debian 11+ (x86_64 / ARM64)<br/>非 root xray 服务 · BBR + Keepalive 30s + 禁 IPv6"]

    VPS -->|"Xray 内部精细分流"| Router{"双轨隔离路由引擎"}
    Router -->|"Claude / ChatGPT / Persona / Turnstile"| Direct["原生独享美区 IP<br/>极致防封 / 零污染"]
    Router -->|"Google / Gemini / AI Studio"| WARP["Cloudflare WARP · 127.0.0.1:40000<br/>无缝解锁 ZZ 地区封锁"]
    Router -->|"UDP 443 · QUIC"| Block["Blackhole 阻断<br/>杜绝 UDP 穿透泄露"]
```

---

## 🚀 3 步全自动部署（纯 AI Agent 驱动）

本项目专为支持 Skill 或自主执行任务的 AI Agent（**Google Antigravity / Codex / Cursor / Claude Code** 等）设计，同时支持 **Windows 10/11** 与 **macOS**。

### 第 1 步：准备前置物料
1. **一台全新海外原生住宅 / 双 ISP VPS**（推荐默认 **Ubuntu 22.04+ 或 Debian 11+**，x86_64 与 ARM64 均可；*注：Ubuntu 即“乌班图”，是业界最标准的轻量 Linux 服务器系统，切勿装成 Windows*）；
2. 记录 VPS 的 **公网 IP 地址**、**SSH 端口号** 与 **SSH 用户名**（`root` 或普通 `sudo` 用户如 `ubuntu`/`debian`；部署时按 Agent 提示在自己本机终端推送一次 SSH 公钥即可，**无需也不建议把密码发进聊天窗口**）；
3. 电脑端安装 **Clash Verge Rev**（手机端可选装 Shadowrocket / Sing-box / Loon）；Windows 用户建议确保已安装 **Python 3.10+** 与 **Git**。

### 第 2 步：按你的 AI Agent 与系统安装全局 Skill（或直接发仓库链接）

#### Google Antigravity
* **macOS / Linux**：
  ```bash
  git clone https://github.com/BigDataScholar/claude-antiban-network.git ~/.gemini/config/skills/claude-antiban-network
  ```
* **Windows（PowerShell）**：
  ```powershell
  git clone https://github.com/BigDataScholar/claude-antiban-network.git "$HOME\.gemini\config\skills\claude-antiban-network"
  ```

#### Codex / Claude Code
* **Codex**：macOS/Linux 克隆到 `~/.codex/skills/claude-antiban-network`；Windows 克隆到 `"$HOME\.codex\skills\claude-antiban-network"`
* **Claude Code**：macOS/Linux 克隆到 `~/.claude/skills/claude-antiban-network`；Windows 克隆到 `"$HOME\.claude\skills\claude-antiban-network"`

#### Cursor 或零配置直接启动（最省事）
直接将本 GitHub 仓库地址（`https://github.com/BigDataScholar/claude-antiban-network`）发给 **Antigravity / Codex / Cursor / Claude Code**，让它克隆到本地并严格按仓库中的 `SKILL.md` 执行即可。

### 第 3 步：一句话启动全自动部署（按需求二选一）

在 Agent 对话框中直接发送对应场景的一句话：

* **场景 A：防 Claude / ChatGPT / Gemini 封号专属网络（美区原生 / 双 ISP VPS）**
  > **“按 `claude-antiban-network` 帮我把这台全新美区 VPS 搭好防封网络并完成验收。”**

* **场景 B：仅搭建普通独享高速节点（不限地区，日本 / 新加坡 / 香港 / 欧美 VPS 均可）**
  > **“按 `claude-antiban-network` 的通用节点模式，帮我把这台全新 VPS 搭成独享节点并生成 Clash 配置。”**
  * *(说明：通用节点模式会跑完同一套安全部署与 Clash / 移动端 VLESS 链接生成，验收时自动附加 `--general-only`，仅核验端口可达、出口 IP 精确匹配你的 VPS、DNS/IPv6 防漏，不限制美国地区、也不卡 Claude/Gemini 校验。)*

Agent 会自动识别你的系统（Windows PowerShell 或 macOS/Linux Bash），牵引你走完完整闭环：
1. **安全建连**：验证本机 SSH 密钥（或引导你在本地终端执行对应系统的推公钥命令），支持 `root` 与普通 `sudo` 用户，零明文密码进聊天；
2. **远程部署**：通过远端私有 `0700` 暂存目录校验并安装固定版 Xray Reality + WARP 双轨分流 + 内核保活，严格校验本地防火墙后部署配置，并将节点元数据写入受限文件；
3. **生成防漏配置**：通过 `scp` 拉取受限元数据文件，在桌面生成受限权限的 `Claude-独享纯美区配置.yaml` 与手机链接文件；
4. **客户端与系统加固**：引导导入 Clash Verge（Windows 先装服务模式）、双开「系统代理 + TUN」、关闭本机公网 IPv6、配置浏览器 `WebRTC Control`；
5. **端到端精确验收**：从本机直测目标 VPS 入站端口、通过 HTTPS 精确核对代理出口 IP（支持 NAT VPS）、检查单次代理 DNS / 本机 IPv6 / Fake-IP，并明确列出需真实浏览器确认的 Turnstile 人机盾与账号登录项。

> 💡 **日常换网体检**：部署完成后，以后每次切换公司 / 家里 / 酒店 Wi-Fi，都可以直接对 Agent 说「帮我按 `claude-antiban-network` 做一次 10 秒防封网络体检」。

---

## 🛡️ 实战防封黄金法则（必读）

### 1. 💳 支付订阅防封（90% 封号重灾区）
* **严禁在网页端强刷国内双币信用卡**：Stripe 对国内卡头拒付率极高，频繁试错极易触发欺诈封号；
* **推荐零风控方案**：在安卓端通过 **Google Play 绑定国内 Visa / Mastercard** 订阅 Claude Pro（官方原价 $20/月，零中间商加价且避开 Stripe 网页风控）；
* 若使用美区虚拟卡在网页订阅，务必在**当前独享节点全程在线**下操作，账单地址填写美区免税州（如俄勒冈 Oregon、特拉华 Delaware）。

### 2. 🖥️ 本机四重防漏闭环
* **Clash Verge 务必「系统代理 + TUN 模式」双开**：
  * **Windows 用户注意**：开启 TUN 前，务必先在 Clash Verge 左侧 **设置 ➔ 服务模式 (Service Mode)** 点一次 **「安装」**，否则 TUN 开关无法开启；
  * 双开**不会变卡、不会套娃减速**；浏览器走系统代理可免疫切换 Wi-Fi 时的路由器 DNS 投毒，终端/命令行由 TUN 底层兜底；
  * 若在 Clash Verge 中开启了全局 DNS 覆写，请务必对本配置**关闭 DNS 覆写**，以免覆写引入直连海外 DoH 导致外网卡顿；
* **关闭本机公网 IPv6 绕行**：国内宽带常默认分配公网 IPv6（如 `2408:` / `240e:`）：
  * **macOS**：`系统设置 ➔ 网络 ➔ Wi-Fi ➔ 详细信息 ➔ TCP/IP ➔ 配置 IPv6` 改为 **「仅本地链接」**；
  * **Windows**：`控制面板 ➔ 网络和共享中心 ➔ 更改适配器设置 ➔ 右键当前网卡「属性」➔ 取消勾选 Internet 协议版本 6 (TCP/IPv6)`；
* **屏蔽浏览器 WebRTC 探测**：Chrome / Edge 安装 **`WebRTC Control`** 插件，点击右上角图标使其保持**蓝色高亮禁用状态**（使用网页版或桌面端 OAuth 登录时生效）；
* **隔离历史封号指纹**：若当前电脑曾有被封账号记录，务必在 Chrome 新建独立 Profile（用户配置）专号专用。

### 3. 🔒 IP 纯净度与业务隔离原则
* **严格一人一机独享**：本人自己的手机、电脑、iPad 同连这台 VPS 登录**同一个** Claude 账号非常安全；**严禁多人多账号拼车共用同一 VPS**（一人违规极易触发 IP 连坐封号）；
* **严禁把高频爬虫混跑在 Claude 独享 IP 上**：若有每天数千次抓取社媒（如 Facebook / X）或大流量下载需求，请让 Agent 在 Clash 中单独拆出策略组走中转节点，保护你宝贵的纯净 Claude IP；
* **严禁找主机商“换解锁 Gemini IP”**：本套件已通过 WARP 自动解锁 Gemini，换来的所谓“解锁 IP”往往是库存里被他人滥用过的高危二手 IP；
* **定期复核**：在 [ip.net.coffee/claude](https://ip.net.coffee/claude) 与 [Scamalytics](https://scamalytics.com) 复核 IP 状态（建议 Fraud Score < 25）。

### 4. 💬 合规与会话稳定
* **使用中文对话 100% 安全**：语言本身不会触发封号，风控核心在于网络纯净度、支付合规与 AUP 内容安全；
* **会话期间勿频繁跳地区**：使用 Claude 期间切忌在多个国家/节点间反复切换；如需切节点跑其他任务，先关闭 Claude 页面再切。

---

## ❓ 常见问题速查 (FAQ)

### 1. 切换 Wi-Fi（公司 ⇄ 热点 ⇄ 家里）后，突然打不开 YouTube 或 Claude 提示「在您所在的地区不可用」？
* **先别慌，这不是封号！** 真正封号提示是 `Your account has been disabled`；提示「地区不可用」只是切网瞬间系统 DNS 被新路由器覆盖或流量短暂漏走国内直连导致的实时地域拦截。
* **3 秒解决方法**：在 Clash Verge 中将 **「TUN 模式」关掉再重新打开一次**，并确保 **「系统代理」** 也处于开启状态，然后点页面「重试」即可秒恢复。

### 2. 部署完提示「客户端直连目标 VPS 入站端口不可达」怎么办？
* 多数云厂商（AWS、GCP、阿里云、腾讯云、部分海外 VPS）在网页控制台还有一层独立于系统的**安全组 / 防火墙**；
* 登录云厂商后台，在安全组入站规则中放行对应的 TCP 端口（默认 `24433`），再重新运行验收脚本即可。

### 3. 电脑同时装了 Tailscale（远程连公司/家里内网）与 Clash Verge 冲突打不开内网？
* 只需在 Clash Verge 中**增量追加**三处排除（不要覆盖现有 `nameserver` / 节点 / 规则，且 Tailscale **切勿**开启 Exit Node）：
  1. `tun.route-exclude-address` 追加 `100.64.0.0/10` 以及你的内网子网（如 `192.168.9.0/24`）；
  2. `dns.fake-ip-filter` 追加你的内网域名（如 `+.internal.example.com`）；
  3. Clash Verge `设置 ➔ 系统代理 ➔ 绕过列表 (Bypass)` 同步加入 `100.64.0.0/10`、内网子网与内网域名（避免浏览器走系统代理被绑回物理网卡）。

### 4. 用中国移动手机热点或晚高峰连美西 VPS 看 YouTube 卡顿怎么办？
* 多数美西 9929 线路主要针对联通 / 电信优化，中国移动直连或部分晚高峰时段可能出现限速/拥堵；
* **解决方法**：在 Clash 里仅把 `🌐 谷歌与Gemini` 临时切到备用中转节点看视频，**始终保持 `🚀 独享-AI与代码` 锁定在你的独享 VPS 不动**。

---

## 📂 项目结构与双平台自动化测试

```text
claude-antiban-network/
├── .gitattributes                    # 强制全平台统一 LF 换行符（防 Windows Git CRLF 破坏脚本）
├── .github/workflows/ci.yml          # GitHub Actions 双平台 CI（ubuntu-latest + windows-latest）
├── SKILL.md                          # AI Agent 全自动执行 SOP（macOS/Linux Bash + Windows PowerShell）
├── README.md                         # 项目介绍、跨 Agent/跨系统安装与防封黄金法则
├── scripts/
│   ├── vps_setup.sh                  # [VPS 端] 全新预检 + SHA256 Xray + x86/ARM WARP + 事务级全回滚
│   ├── generate_clash_config.py      # [本地端] 跨平台受限文件生成防漏 Clash 配置与移动端 VLESS 链接
│   └── verify_environment.py         # [本地端] 跨平台免疫 NO_PROXY 的 HTTPS 端到端门禁脚本
├── templates/
│   ├── xray_server.json.template     # Xray 服务端双轨配置参考模板
│   └── clash_profile.yaml.template   # Clash Verge 客户端防漏配置参考模板
└── tests/
    └── test_suite.py                 # 零依赖 Python 回归测试套件（Linux + Windows 双平台验证）
```

运行内置回归测试：
```bash
# macOS / Linux（全套测试，含服务端沙箱）：
python3 -m unittest discover -s tests -v

# Windows（本地配置生成 + 门禁验证测试）：
python -m unittest tests.test_suite.TestGenerateClashConfig tests.test_suite.TestVerifyEnvironment -v
```

---

## 📄 License & 免责声明

* 本项目基于 [MIT License](LICENSE) 开源。
* 本项目仅用于个人网络环境加固、跨国科研开发协作及合法技术交流，请遵守所在国家与地区的法律法规，切勿用于任何非法用途。
