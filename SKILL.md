---
name: claude-antiban-network
description: >-
  纯 AI Agent 全自动化防封网络搭建技能套件（兼容 macOS / Windows；支持 Google Antigravity / Codex / Cursor / Claude Code）。
  用于将【全新】海外原生住宅/双ISP VPS（Debian 11+ / Ubuntu 22.04+，支持 x86_64 与 ARM64）全自动部署为防 Claude / ChatGPT 封号的高纯净独享网络环境，
  采用 SSH 密钥免密 + 受限文件凭证交接（支持 root 与普通用户 sudo，密码与密钥绝不进入聊天/命令参数）、SHA256 校验固定版本 Xray VLESS Reality、
  非 root xray 服务最小权限、Cloudflare WARP 双轨分流、事务级回滚、HTTPS 出口 IP 精确比对（含 NAT VPS）与本地防泄露门禁验收。
---

# Claude 防封网络全自动化搭建技能 (claude-antiban-network)

## 技能定位与安全红线

本技能面向所有主流 AI Agent（**Google Antigravity / Codex / Cursor / Claude Code** 等），原生兼容 **macOS / Linux（Bash/Zsh）** 与 **Windows 10/11（PowerShell 5.1+ / OpenSSH）**，提供安全、可验证的防封网络全自动交付流程。

### ⚠️ 4 条强制安全与稳定性红线（Agent 必须严格遵守）

1. **默认仅支持全新 VPS（防误伤存量服务）**：
   * `scripts/vps_setup.sh` 会在执行任何 `apt` / `sysctl` / Xray / WARP 改动**之前**检查是否已存在 Xray 或 WARP。若检出已有环境，立即退出（exit 2）且零修改；
   * 仅当用户在维护窗口明确确认覆盖，或系上次安装中途失败修复后重试时，才允许传入 `ALLOW_EXISTING=true`（如需同时轮换凭证，传 `ALLOW_EXISTING=true REGENERATE=true`）。
2. **零凭证泄露（绝不向用户索要明文密码进聊天！）**：
   * **禁止**让用户在聊天窗口粘贴 VPS SSH/sudo 密码；
   * **优先使用本机已有 SSH 密钥 / `ssh-agent`**；若 VPS 仅开通了密码登录，请给用户对应操作系统的推公钥命令，让用户在**自己本机终端亲自输入密码**推上公钥后再交由 Agent 免密接管；
   * **禁止**将含 UUID / PrivateKey 的 JSON 拼进命令行参数，也**禁止**把原始 `vless://` 链接打印到聊天记录；节点凭证全程通过受限文件交接（macOS/Linux `0600`；Windows `icacls` 仅当前用户读写）。
3. **固定供应链版本与最小权限服务账号**：
   * `vps_setup.sh` 已固定经验证的官方 `XTLS/Xray-install` commit SHA、脚本 SHA256 校验和及 Xray-core 版本（`v26.11.9`）；
   * 保留上游非 root `User=xray` systemd 服务账号（`/usr/local/etc/xray` 为 `0750 root:xray`，`config.json` 为 `0640 root:xray`，备份与节点元数据严格 `0600`）；
   * 服务端全程通过标准输入（`openssl pkey` / `jq` stdin）处理密钥与凭证，不将私钥或 UUID 传入子进程命令行参数。
4. **必须从客户端实测入站端口与 HTTPS 精确出口 IP**：
   * 服务端脚本在覆盖 `config.json` 与重启 Xray **之前**校验 UFW / firewalld / iptables；且若 Xray 启动、本地监听检查或 `node.json` 交付任一环节失败，均会完整回滚 `config.json`、本次新增的防火墙规则以及 `sysctl` 文件与逐网卡实时值（绝不留半套状态）；
   * **云厂商控制台安全组独立于 VPS 防火墙**，验收时必须传入 `--node-json`，从本机直连验证入站 TCP 端口可达，并通过 **HTTPS**（非明文 HTTP）精确比对代理出口 IP 等于本次部署的 VPS 出口 IP。

```mermaid
flowchart TD
    Client["本地设备 (Windows / macOS / iOS / Android)<br/>Clash Verge Rev · 系统代理 + TUN 双开 / Fake-IP<br/>禁用公网 IPv6 + Chrome WebRTC Control"] -->|"VLESS Reality · XTLS-rprx-vision / Keepalive 15s"| VPS["全新海外独享原生 / 双ISP VPS<br/>Ubuntu 22.04+ / Debian 11+ (x86_64 / ARM64)<br/>非 root xray 服务 · BBR + Keepalive 30s + 禁 IPv6"]

    VPS -->|"Xray 精细路由"| Router{"双轨隔离引擎"}
    Router -->|"Claude / ChatGPT / Persona / Turnstile"| Direct["原生独享美区 IP<br/>极致防封 / 零污染"]
    Router -->|"Google / Gemini / AI Studio"| WARP["Cloudflare WARP · 127.0.0.1:40000<br/>突破 ZZ 区域封锁"]
    Router -->|"UDP 443 · QUIC"| Block["Blackhole 阻断<br/>防 UDP 穿透泄露"]
```

---

## 目录结构

* `.gitattributes`：强制全平台统一 `LF` 换行符，防止 Windows Git（`core.autocrlf=true`）将 `vps_setup.sh` 转为 `CRLF` 导致 Linux VPS 报错。
* `scripts/vps_setup.sh`：VPS 端部署脚本（支持 x86_64/ARM64、全新 VPS 预检、SHA256 校验固定 Xray 版本、非 root `xray` 服务账号 `0640 root:xray`、stdin 零参数泄露密钥派生、事务级全回滚、NAT 三字段输出）。
* `scripts/generate_clash_config.py`：跨平台（Windows/macOS/Linux）配置生成器（UTF-8 控制台免疫 GBK 报错、基础 `fake-ip-filter` 防酒店认证页/局域网异常、Windows `icacls` / POSIX `0600` 受限落盘）。
* `scripts/verify_environment.py`：跨平台端到端门禁脚本（免疫 `NO_PROXY`、兼容 Windows IPv6 禁用错误码 `WSAEAFNOSUPPORT`/`WSAENETUNREACH`、直测 VPS 入站端口、HTTPS 出口 IP 精确比对）。
* `tests/test_suite.py`：零依赖 Python 回归测试套件（GitHub Actions 自动在 `ubuntu-latest` 与 `windows-latest` 双平台验证）。

---

## Agent 6 步全自动执行 SOP（先判断本机是 macOS/Linux 还是 Windows！）

> **平台与场景路由提示**：Agent 开工前先确认两件事：
> * **操作系统**：**macOS / Linux** 执行 `Bash` 分支（`python3`）；**Windows 10/11** 执行 `PowerShell` 分支（`python` / `py -3`，**切勿**在 Windows 上运行 `ssh-copy-id`、`chmod` 或 `mkdir -p -m 700`）。
> * **使用场景**：
>   * **防 Claude 封号模式（默认）**：第 5 步直接跑 `verify_environment.py --node-json ...`（严格校验美区 US 出口 + Anthropic/Gemini 网关）；
>   * **通用独享节点模式**（用户仅想搭普通独享代理节点、不限地区或不使用 Claude）：第 1~4 步完全一致（第 3 步可按 VPS 地区命名节点，如 `"🇯🇵 独享-东京节点"`），第 5 步给 `verify_environment.py` 加上 **`--general-only`** 参数即可（仍严格校验入站端口、HTTPS 出口精确匹配目标 VPS、DNS/IPv6/Fake-IP，不要求美区或 Claude 校验），第 6 步无需展开 Claude 支付守则。

---

### 第 1 步：采集目标信息并建立免密 SSH（零密码进聊天）

向用户确认以下**非敏感连接信息**：
1. **VPS 公网 IPv4 地址**（确认是全新 Debian 11+ / Ubuntu 22.04+ VPS；若为 NAT VPS，一并确认对外入口与出口 IP）
2. **SSH 端口号**（如主机商提供的自定义高位端口，默认 `22`）
3. **SSH 用户名**（`root` 或普通 `sudo` 用户，如 AWS/GCP/Azure 常见的 `ubuntu` / `debian`）

**建立安全 SSH 连接（严禁要求用户在聊天框发密码）**：
1. Agent 先测试本机已有 SSH 密钥 / `ssh-agent` 能否直接连通（macOS / Linux / Windows 通用）：
   ```bash
   ssh -o BatchMode=yes -o ConnectTimeout=5 -p <SSH_PORT> <SSH_USER>@<VPS_IP> "echo SSH_KEY_OK"
   ```
2. 若尚未配置免密密钥，请引导用户在**自己本机终端**运行一次授权命令（密码仅由用户本人在本地终端输入，不经过 Agent）：
   * **macOS / Linux（终端）**：
     ```bash
     # 若本机尚无公钥先执行：ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519
     ssh-copy-id -p <SSH_PORT> <SSH_USER>@<VPS_IP>
     ```
   * **Windows 10/11（PowerShell，Windows OpenSSH 无 `ssh-copy-id`）**：
     ```powershell
     # 若本机尚无公钥先执行：ssh-keygen -t ed25519 -f "$HOME\.ssh\id_ed25519"
     Get-Content "$HOME\.ssh\id_ed25519.pub" | ssh -p <SSH_PORT> <SSH_USER>@<VPS_IP> "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
     ```
3. 待用户完成后，复测 `BatchMode=yes` 确认免密通道就绪。

---

### 第 2 步：通过私有 `0700` 暂存目录远程部署 VPS 并回收受限元数据

**严禁从共享 `/tmp` 的固定路径提权执行脚本或存放节点文件**；每次部署均在远端用户主目录下创建独立的 `0700` 暂存目录，严格校验返回路径有效后再上传与执行，拉取后立即清理：

#### A. 本机为 macOS / Linux（Bash / Zsh）

* **远端为 `root` 登录**：
  ```bash
  REMOTE_STAGE=$(ssh -p <SSH_PORT> root@<VPS_IP> 'umask 077 && mktemp -d "$HOME/.claude-antiban-stage.XXXXXX"') && \
  case "$REMOTE_STAGE" in
    /*/.claude-antiban-stage.*) ;;
    *) echo "[ERROR] Invalid or empty REMOTE_STAGE: '$REMOTE_STAGE'" >&2; exit 1 ;;
  esac && \
  scp -P <SSH_PORT> <skill-path>/scripts/vps_setup.sh "root@<VPS_IP>:${REMOTE_STAGE}/vps_setup.sh" && \
  ssh -p <SSH_PORT> root@<VPS_IP> \
    "test -s '${REMOTE_STAGE}/vps_setup.sh' && sed -i 's/\r\$//' '${REMOTE_STAGE}/vps_setup.sh' && OUTPUT_FILE='${REMOTE_STAGE}/node.json' bash '${REMOTE_STAGE}/vps_setup.sh'" && \
  mkdir -p -m 700 ~/.claude-antiban && \
  scp -P <SSH_PORT> "root@<VPS_IP>:${REMOTE_STAGE}/node.json" ~/.claude-antiban/node.json && \
  chmod 600 ~/.claude-antiban/node.json && \
  ssh -p <SSH_PORT> root@<VPS_IP> "rm -f '${REMOTE_STAGE}/vps_setup.sh' '${REMOTE_STAGE}/node.json' && rmdir '${REMOTE_STAGE}'"
  ```
* **远端为普通用户 + `sudo`（如 `ubuntu` / `debian`）**：
  ```bash
  REMOTE_STAGE=$(ssh -p <SSH_PORT> <SSH_USER>@<VPS_IP> 'umask 077 && mktemp -d "$HOME/.claude-antiban-stage.XXXXXX"') && \
  case "$REMOTE_STAGE" in
    /*/.claude-antiban-stage.*) ;;
    *) echo "[ERROR] Invalid or empty REMOTE_STAGE: '$REMOTE_STAGE'" >&2; exit 1 ;;
  esac && \
  scp -P <SSH_PORT> <skill-path>/scripts/vps_setup.sh "<SSH_USER>@<VPS_IP>:${REMOTE_STAGE}/vps_setup.sh" && \
  ssh -p <SSH_PORT> <SSH_USER>@<VPS_IP> \
    "test -s '${REMOTE_STAGE}/vps_setup.sh' && sed -i 's/\r\$//' '${REMOTE_STAGE}/vps_setup.sh' && chmod 700 '${REMOTE_STAGE}/vps_setup.sh' && sudo OUTPUT_FILE='${REMOTE_STAGE}/node.json' OUTPUT_OWNER=\"\$USER\" bash '${REMOTE_STAGE}/vps_setup.sh'" && \
  mkdir -p -m 700 ~/.claude-antiban && \
  scp -P <SSH_PORT> "<SSH_USER>@<VPS_IP>:${REMOTE_STAGE}/node.json" ~/.claude-antiban/node.json && \
  chmod 600 ~/.claude-antiban/node.json && \
  ssh -p <SSH_PORT> <SSH_USER>@<VPS_IP> "rm -f '${REMOTE_STAGE}/vps_setup.sh' '${REMOTE_STAGE}/node.json' && rmdir '${REMOTE_STAGE}'"
  # 注：若远端 sudo 需要输入密码，请引导用户在自己本机终端将执行段加 `ssh -t` 运行，勿在聊天收集密码
  ```

#### B. 本机为 Windows 10/11（PowerShell 5.1+ 原生兼容）

```powershell
$ErrorActionPreference = "Stop"
$SSH_HOST = "<SSH_USER>@<VPS_IP>"
$SSH_PORT = "<SSH_PORT>"
$SKILL_DIR = "<skill-path>"   # 例："$HOME\.gemini\config\skills\claude-antiban-network"
$IS_ROOT = ("<SSH_USER>" -eq "root")

# 1. 创建远端私有 0700 暂存目录并严格校验路径有效
$REMOTE_STAGE = (ssh -p $SSH_PORT $SSH_HOST 'umask 077 && mktemp -d "$HOME/.claude-antiban-stage.XXXXXX"').Trim()
if ($LASTEXITCODE -ne 0 -or $REMOTE_STAGE -notmatch '^/.+/\.claude-antiban-stage\.[^/]+$') {
    throw "Invalid or empty REMOTE_STAGE: '$REMOTE_STAGE'"
}

# 2. 上传脚本（先做 CRLF 剥离防 Windows 换行符）并在远端执行
scp -P $SSH_PORT "$SKILL_DIR\scripts\vps_setup.sh" "${SSH_HOST}:${REMOTE_STAGE}/vps_setup.sh"
if ($LASTEXITCODE -ne 0) { throw "scp upload failed" }

if ($IS_ROOT) {
    ssh -p $SSH_PORT $SSH_HOST "test -s '$REMOTE_STAGE/vps_setup.sh' && sed -i 's/\r$//' '$REMOTE_STAGE/vps_setup.sh' && OUTPUT_FILE='$REMOTE_STAGE/node.json' bash '$REMOTE_STAGE/vps_setup.sh'"
} else {
    ssh -p $SSH_PORT $SSH_HOST "test -s '$REMOTE_STAGE/vps_setup.sh' && sed -i 's/\r$//' '$REMOTE_STAGE/vps_setup.sh' && chmod 700 '$REMOTE_STAGE/vps_setup.sh' && sudo OUTPUT_FILE='$REMOTE_STAGE/node.json' OUTPUT_OWNER=`"`$USER`" bash '$REMOTE_STAGE/vps_setup.sh'"
}
if ($LASTEXITCODE -ne 0) { throw "vps_setup.sh failed with exit code $LASTEXITCODE" }

# 3. 拉取节点元数据到本机受限目录并用 icacls 锁定仅当前用户可读写，随后清理远端暂存目录
$LOCAL_DIR = Join-Path $HOME ".claude-antiban"
New-Item -ItemType Directory -Force -Path $LOCAL_DIR | Out-Null
icacls $LOCAL_DIR /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)(F)" | Out-Null

$LOCAL_NODE = Join-Path $LOCAL_DIR "node.json"
scp -P $SSH_PORT "${SSH_HOST}:${REMOTE_STAGE}/node.json" $LOCAL_NODE
if ($LASTEXITCODE -ne 0) { throw "scp download node.json failed" }
icacls $LOCAL_NODE /inheritance:r /grant:r "$($env:USERNAME):(R,W)" | Out-Null

ssh -p $SSH_PORT $SSH_HOST "rm -f '$REMOTE_STAGE/vps_setup.sh' '$REMOTE_STAGE/node.json' && rmdir '$REMOTE_STAGE'"
```

* **NAT VPS（对外入口地址/端口与本机监听端口或出口 IP 不同）**：
  * 执行 `vps_setup.sh` 时显式传入 `PORT=<本机监听端口> INBOUND_HOST=<对外入口地址> INBOUND_PORT=<对外映射端口>`（如出口 IP 需指定可同时传 `EGRESS_IP=<出口IP>`）；
  * `node.json` 会分别记录 `listen_port`、`inbound_host`、`inbound_port` 与 `egress_ip`，后续配置生成与门禁验收会自动各取所需。
* **退出码处理**：
  * 若 `vps_setup.sh` 退出码为 `2`：说明目标 VPS 已有旧 Xray/WARP，向用户汇报并确认是否要显式启用 `ALLOW_EXISTING=true`（或换一台全新 VPS）。
  * 若防火墙、服务启动或 `node.json` 写入报错退出：脚本已自动回滚配置、本次新增的防火墙规则以及 `sysctl` 文件与逐网卡实时值；请直接告知用户具体失败项，修复后可带 `ALLOW_EXISTING=true` 重试，切勿假装部署成功。

---

### 第 3 步：生成本地防漏配置与移动端受限链接文件

使用 `--json-file` 读取受限文件（绝不将 UUID 暴露在命令参数或聊天中）：

* **macOS / Linux**：
  ```bash
  python3 <skill-path>/scripts/generate_clash_config.py \
    --json-file ~/.claude-antiban/node.json \
    --name "🇺🇸 独享-Claude-原生住宅9929" \
    --output "~/Desktop/Claude-独享纯美区配置.yaml"
  ```
* **Windows（PowerShell，自动适配 `OneDrive\Desktop` 等真实桌面路径）**：
  ```powershell
  $DESKTOP = [Environment]::GetFolderPath('Desktop')
  python "<skill-path>\scripts\generate_clash_config.py" `
    --json-file "$HOME\.claude-antiban\node.json" `
    --name "🇺🇸 独享-Claude-原生住宅9929" `
    --output (Join-Path $DESKTOP "Claude-独享纯美区配置.yaml")
  ```
  *(注：若本机未注册 `python`，改用 `py -3` 或提示用户先装 Python 3.10+。)*

产出两个受限文件（macOS/Linux `0600`；Windows 仅当前用户 ACL）：
1. 桌面 `Claude-独享纯美区配置.yaml`（桌面端 Clash Verge Rev 配置，内置基础 `fake-ip-filter` 防酒店 Wi-Fi 认证页与局域网异常）；
2. 桌面 `Claude-独享纯美区配置-mobile-vless.txt`（移动端 Shadowrocket / Sing-box / Loon 导入链接，请用户自行本地打开复制，勿打印到聊天）。

---

### 第 4 步：引导客户端导入与「双开」加固

1. **桌面端（Clash Verge Rev）**：
   * 左侧 **订阅 (Profiles)** ➔ 拖入桌面 `Claude-独享纯美区配置.yaml` ➔ 右键点击 **使用 (Use)**；
   * **Windows 专属必做一步**：先进入左侧 **设置 (Settings) ➔ 服务模式 (Service Mode) ➔ 点击「安装」**（弹出 UAC 管理员权限提示时点「是」），待服务模式显示已安装/运行中后再开 TUN（否则 Windows 下 TUN 开关会灰掉或自动弹回！）；
   * 左侧 **设置 / 主页** ➔ **同时开启「系统代理 (System Proxy)」与「TUN 模式 (Tun Mode)」**；
   * 左侧 **代理 (Proxies)** ➔ 确认 `🚀 独享-AI与代码`、`🌐 谷歌与Gemini`、`🐟 漏网之鱼` 均选中你的独享节点；
   * **避坑提醒**：若用户开启过 Clash Verge 全局 DNS 覆写，务必对该配置**关闭 DNS 覆写**（以免覆写注入直连海外 DoH 导致 X / YouTube 卡死）。
2. **浏览器 WebRTC 防护**（使用网页版 `claude.ai` 或 OAuth 登录时有效）：
   * Chrome / Edge 安装 **`WebRTC Control`** 插件，点击右上角图标点亮**蓝色禁用状态**。

---

### 第 5 步：客户端端到端门禁验收（HTTPS 精确比对目标 VPS）

待用户启动 Clash Verge 后，**必须传入 `--node-json`** 运行门禁验收：

* **macOS / Linux**：
  ```bash
  python3 <skill-path>/scripts/verify_environment.py \
    --proxy http://127.0.0.1:7897 \
    --node-json ~/.claude-antiban/node.json
  ```
* **Windows（PowerShell）**：
  ```powershell
  python "<skill-path>\scripts\verify_environment.py" `
    --proxy http://127.0.0.1:7897 `
    --node-json "$HOME\.claude-antiban\node.json"
  ```
* **通用独享节点模式（不限地区 / 无需 Claude）**：附加 `--general-only`（只验入站端口 + 出口精确匹配目标 VPS + DNS/IPv6/Fake-IP）。
* **NAT VPS 如需临时覆盖入站/出口**：附加 `--inbound-host <HOST> --inbound-port <PORT> --expected-egress-ip <IP>`。

**按故障定位结果闭环处理**：
* **入站 TCP 端口不可达**：定位为**云厂商控制台安全组 / VPS 防火墙**未放行该端口 ➔ 引导用户在云控制台放行 TCP 端口后重测；
* **端口可达但出口 IP 不匹配**：定位为 Clash 未选中新节点、代理端口不对，或 NAT VPS 未分别指定入站/出口参数；
* **检出本机公网 IPv6 绕行**：
  * **macOS**：`系统设置 ➔ 网络 ➔ Wi-Fi ➔ 详细信息 ➔ TCP/IP ➔ 配置 IPv6` 改为 **「仅本地链接」**；
  * **Windows**：`控制面板 ➔ 网络和共享中心 ➔ 更改适配器设置 ➔ 右键当前 Wi-Fi/以太网「属性」➔ 取消勾选 Internet 协议版本 6 (TCP/IPv6) ➔ 确定`；
* **Fake-IP 未接管**：
  * **Windows**：确认已安装 Clash Verge「服务模式」且 TUN 已开启；
  * **通用**：若切换过 Wi-Fi，在 Clash Verge 关开一次 TUN 开关即可；
* **人工确认项**：提醒用户在真实浏览器中打开 `https://claude.ai`（完成 Turnstile 人机校验并确认账号登录可用），并在 `https://ip.net.coffee/claude` 与 `https://scamalytics.com` 人工复核。

---

### 第 6 步：交付《防封行为守则与常见排障》

验收通过后，向用户简明交付：
1. **支付避坑**：安卓端通过 Google Play 绑定国内 Visa/Mastercard 原价订阅 Claude Pro，避免网页端强刷国内双币卡触发 Stripe 风控；
2. **严格独享与业务隔离**：一人一机独享（本人多设备登同一账号安全），严禁多人多账号拼车，严禁把高频爬虫混跑在 Claude 独享 IP 上；
3. **换 Wi-Fi 偶发异常秒解**：若换 Wi-Fi 后外网打不开或 Claude 提示「地区不可用」（非封号），在 Clash Verge 关开一次 TUN 开关即可；
4. **勿向主机商申请“换解锁 Gemini IP”**：本套件已通过 WARP 自动解锁，避免换到被滥用的高危二手 IP。

---

## 快捷场景：日常换网 10 秒安全体检（公司 / 家里 / 酒店）

当已部署完成的用户提出“**帮我检查一下现在这个网络用 Claude 安不安全**”时，Agent 只需直接执行第 5 步的 `verify_environment.py --node-json <node.json>`（如用户未保留 `node.json`，改传 `--expected-ip <VPS_IP> --expected-port <PORT>`），10 秒内返回 8 项防封硬门禁结论并针对性排障，无需重跑 VPS 部署脚本。
