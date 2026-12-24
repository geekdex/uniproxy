# UniProxy

**中文** | [English](README.en.md)

**面向通用 Linux 与路由器的极致轻量透明分流代理。**

> 纯 Rust 静态单文件（~2.9 MB，内存 ~2–3 MB，零 `systemd` 运行依赖），坚持**简单好用、轻量高效、最低入侵**原则，既可直接跑在 **Debian / Ubuntu 等普通 Linux 主机或网关**，也可跑在 **OpenWrt、双网口软路由或特定原厂固件路由器**上。

---

## 后台预览

![UniProxy 控制台首页](homepage.png)

---

## 核心特性

- **极致轻量**：纯 Rust 静态单文件（~2.9 MB，内存 ~2–3 MB），无外部内核与 `systemd` 依赖；隧道类协议空闲自动释放资源，按需静默连接。
- **最低入侵**：不改系统文件、不写磁盘日志、不限安装目录，拷贝即装、删目录即卸；停止或异常退出 `<0.1s` 自动清理防火墙规则，重启默认关闭透明代理。
- **不伤硬件加速**：路由器仅劫持命中规则的流量，**直连流量 100% 走原厂 NPU / FFE 硬件转发**；普通 Linux 自动适配 `nftables` / `iptables`（`OUTPUT` + `SO_MARK`）。
- **原生全协议**：独立纯 Rust 协议栈，支持 **VLESS**、**Trojan**、**Shadowsocks**、**Hysteria2**、**WireGuard**、**OpenVPN**、**SOCKS5**、**HTTP / HTTPS**。
- **开箱即用**：内置 Web 控制台（`:9090`，默认密码 `admin`），支持域名 / IP 分流、节点订阅与测速；`:2334` 混合代理默认关闭，按需启停。

---

## 分流原理

```mermaid
flowchart LR
    APP["本机应用 / 局域网设备"] -->|"UDP 53"| DNS["uniproxy DNS (:15353)<br/>回环过滤 · 故障转移"]
    DNS -->|"直连域名 → 真实 IP"| UPSTREAM["上游 DNS<br/>手动配置 → 系统 DNS → 默认兜底"]
    UPSTREAM --> DIRECT["内核直连 / 路由器 NPU 硬件转发 (0% CPU)"]
    DNS -->|"代理域名 → Fake-IP (198.19.240.x)"| TPROXY["uniproxy 透明代理 (:12345)"]
    APP -->|"直连 IP"| DIRECT
    APP -->|"Fake-IP / 代理 CIDR (TCP)"| TPROXY --> OUT["VLESS / Trojan / SS / Hy2 / WG / OVPN / SOCKS5 / HTTP(S)"]
    APP -.->|"手动代理 (后台按需开启 :2334)"| TPROXY
```

- **路由器 / 网关**：通过 `PREROUTING -i <lan_if>` 拦截转发流量，未命中规则的流量不进用户态。
- **普通 Linux 主机**：通过 `OUTPUT` 链拦截本机出站流量，出站拨号自动打 `SO_MARK` 放行，无回环。
- **DNS 上游与防回环**：默认遵循“手动配置（`--dns-upstream` / `state.json`）→ 系统 DNS（`/etc/resolv.conf`、`systemd-resolved`、OpenWrt `resolv.conf.auto`）→ 可配置默认兜底（`119.29.29.29:53`、`223.5.5.5:53`，可通过 `--dns-fallback` 替换或清空）”优先级；自动过滤自身监听地址、`127.0.0.1`、`0.0.0.0` 及本机/LAN 地址 `:53`，杜绝 DNS 死循环，并支持 1.5s 超时切换、异常节点冷却、4096 字节缓冲及 UDP 截断（TC=1）TCP 回退。

---

## 安装与部署

UniProxy **不限定安装目录**，可部署在任意可读写的持久化目录中。**将以下文件拷贝到你的目标目录即完成安装**：

> 如果此前在路由器或主机上安装过旧版 `zxproxy`，请参考 [从旧版 ZXProxy 迁移指南](docs/migrate-from-zxproxy.md)（保留原有配置并清理旧版残留）。

```text
<安装目录>/
├── uniproxy                 # 程序本体
├── uniproxy.sh              # 通用守护与管理脚本
└── devices/
    └── <设备别名>.sh         # 对应目标平台的开机自启脚本
```

### 支持的设备脚本（`scripts/devices/`）

设备脚本仅负责**对应平台的开机自启管理**（开启、关闭、查看状态），所有运行与守护逻辑均在 `uniproxy.sh` 中统一实现：

| 设备别名 | 适用平台 / 机型 | 建议安装目录 | 自启方式 |
| :--- | :--- | :--- | :--- |
| `generic_linux` | 通用 Linux（Debian / Ubuntu / CentOS / Arch 等） | `/opt/uniproxy` | `systemd` / `/etc/rc.local` / `crontab` |
| `openwrt` | OpenWrt 通用设备 | `/etc/uniproxy` | `/etc/init.d/uniproxy`（或 `/etc/rc.local`） |
| `sr7410` | 中兴问天 BE7200 Pro+ (`ZXSLC SR7410`) | `/Plugin/uniproxy` | `/Plugin/dlspeed_rt/dlspeed_monitor.sh` |
| `sr6211` | 中兴 AX5400 Pro+ (`SR6211`) | `/status/uniproxy` | `/owdptsplugin/bin/owdpts/start.sh` |

> 其他架构匹配的 Linux 路由器原则上也可直接运行，仅暂未内置对应开机自启脚本，欢迎自行验证并提交 PR。

### 常用管理命令

在任意安装目录 `<安装目录>` 中执行：

```bash
<安装目录>/uniproxy.sh start                           # 启动服务（自愈守护，零磁盘日志）
<安装目录>/uniproxy.sh stop                            # 停止服务并清理防火墙规则
<安装目录>/uniproxy.sh restart                         # 重启服务
<安装目录>/uniproxy.sh status                          # 查看运行与透明代理状态
<安装目录>/uniproxy.sh reset-password                  # 重置后台密码为 admin
<安装目录>/uniproxy.sh autostart enable <设备别名>      # 开启开机自启（必须指定设备别名）
<安装目录>/uniproxy.sh autostart disable <设备别名>     # 关闭开机自启（移除自启配置/片段）
<安装目录>/uniproxy.sh autostart status <设备别名>      # 查看开机自启状态
```

> 每个命令仅有一种明确用法：只有 `autostart` 需要传入 `<设备别名>`（脚本会查找 `<安装目录>/devices/<设备别名>.sh`，不存在则直接报错提示），其余命令均无需设备参数。

---

### 一、通用 Linux（建议目录 `/opt/uniproxy`，可替换为任意目录）

#### 方式 1：使用 Release 压缩包

```bash
tar -xzf uniproxy-<tag>-x86_64-unknown-linux-musl.tar.gz
sudo mkdir -p /opt/uniproxy/devices
sudo cp uniproxy uniproxy.sh /opt/uniproxy/
sudo cp devices/generic_linux.sh /opt/uniproxy/devices/
sudo chmod +x /opt/uniproxy/uniproxy /opt/uniproxy/uniproxy.sh

sudo /opt/uniproxy/uniproxy.sh start
sudo /opt/uniproxy/uniproxy.sh autostart enable generic_linux
```

#### 方式 2：从源码编译

支持使用本机默认目标直接编译（适合本机运行，产物位于 `target/release/uniproxy`），也支持使用 `musl` 编译零 `glibc` 依赖的纯静态单文件（便于跨发行版拷贝部署）：

```bash
# 推荐：编译 musl 静态二进制（以 x86_64 为例）
rustup target add x86_64-unknown-linux-musl
sudo apt-get install -y musl-tools
CC_x86_64_unknown_linux_musl=musl-gcc \
cargo build --release --locked --target x86_64-unknown-linux-musl

# 或使用默认目标编译（无需安装 musl-tools，产物为 target/release/uniproxy）
# cargo build --release --locked
```

将编译产物部署到 `/opt/uniproxy`（如使用默认目标编译，将下方二进制路径替换为 `target/release/uniproxy`）：

```bash
sudo mkdir -p /opt/uniproxy/devices
sudo cp target/x86_64-unknown-linux-musl/release/uniproxy scripts/uniproxy.sh /opt/uniproxy/
sudo cp scripts/devices/generic_linux.sh /opt/uniproxy/devices/
sudo chmod +x /opt/uniproxy/uniproxy /opt/uniproxy/uniproxy.sh

sudo /opt/uniproxy/uniproxy.sh start
sudo /opt/uniproxy/uniproxy.sh autostart enable generic_linux
```

浏览器打开 `http://<设备局域网IP>:9090`（本机访问可用 `http://127.0.0.1:9090`，默认密码 `admin`）即可配置节点并开启透明代理。

---

### 二、OpenWrt（建议目录 `/etc/uniproxy`，可替换为任意目录）

```bash
tar -xzf uniproxy-<tag>-aarch64-unknown-linux-musl.tar.gz
mkdir -p /etc/uniproxy/devices
cp uniproxy uniproxy.sh /etc/uniproxy/
cp devices/openwrt.sh /etc/uniproxy/devices/
chmod +x /etc/uniproxy/uniproxy /etc/uniproxy/uniproxy.sh

/etc/uniproxy/uniproxy.sh start
/etc/uniproxy/uniproxy.sh autostart enable openwrt
```

---

### 三、中兴原厂固件路由器（`sr7410` / `sr6211`，离线 SSH 推送）

> AP / 桥接模式下不建议开启全局透明代理，建议使用后台开启 `:2334` 手动代理。
> 中兴原厂固件缺少完整的 HTTPS 下载工具链，建议直接下载 Release 产物或在本机交叉编译后通过 SSH 离线推送（开启持久化 SSH 可参考 [zte-router-telnet-ssh](https://github.com/geekdex/zte-router-telnet-ssh)）。

#### 1. 交叉编译（可选，`aarch64-unknown-linux-musl`）

```bash
rustup target add aarch64-unknown-linux-musl
sudo apt-get install -y gcc-aarch64-linux-gnu

CC_aarch64_unknown_linux_musl=aarch64-linux-gnu-gcc \
AR_aarch64_unknown_linux_musl=aarch64-linux-gnu-ar \
cargo build --release --locked --target aarch64-unknown-linux-musl
```

#### 2. 离线 SSH 推送

以 `sr7410`（建议目录 `/Plugin/uniproxy`）为例；`sr6211` 请将 `/Plugin/uniproxy` 替换为 `/status/uniproxy`，并将 `sr7410` 替换为 `sr6211`：

```bash
# 首次部署（若使用 Release 压缩包，将二进制与脚本路径改为解压目录中的对应文件）
ssh sr7410 'mkdir -p /Plugin/uniproxy/devices && cat > /Plugin/uniproxy/uniproxy && chmod +x /Plugin/uniproxy/uniproxy' < target/aarch64-unknown-linux-musl/release/uniproxy
ssh sr7410 'cat > /Plugin/uniproxy/uniproxy.sh && chmod +x /Plugin/uniproxy/uniproxy.sh' < scripts/uniproxy.sh
ssh sr7410 'cat > /Plugin/uniproxy/devices/sr7410.sh' < scripts/devices/sr7410.sh

# 启动并开启开机自启
ssh sr7410 '/Plugin/uniproxy/uniproxy.sh start && /Plugin/uniproxy/uniproxy.sh autostart enable sr7410'
```

#### 3. 升级更新（保留 `state.json`）

```bash
ssh sr7410 '/Plugin/uniproxy/uniproxy.sh stop'
ssh sr7410 'cat > /Plugin/uniproxy/uniproxy.new && chmod +x /Plugin/uniproxy/uniproxy.new && mv /Plugin/uniproxy/uniproxy.new /Plugin/uniproxy/uniproxy' < target/aarch64-unknown-linux-musl/release/uniproxy
ssh sr7410 'cat > /Plugin/uniproxy/uniproxy.sh && chmod +x /Plugin/uniproxy/uniproxy.sh' < scripts/uniproxy.sh
ssh sr7410 'cat > /Plugin/uniproxy/devices/sr7410.sh' < scripts/devices/sr7410.sh
ssh sr7410 '/Plugin/uniproxy/uniproxy.sh start && /Plugin/uniproxy/uniproxy.sh status'
```

浏览器打开 `http://<路由器IP>:9090`（例如 `http://192.168.1.1:9090` 或 `http://192.168.0.1:9090`，默认密码 `admin`）即可管理。

---

### 四、升级与卸载

- **升级**：执行 `<安装目录>/uniproxy.sh stop`，用新版本覆盖 `uniproxy`、`uniproxy.sh` 及 `devices/<设备别名>.sh`（保留 `state.json`），再执行 `start` 即可。
- **卸载**：先关闭开机自启并停止服务，再删除安装目录即可：

```bash
<安装目录>/uniproxy.sh autostart disable <设备别名>
<安装目录>/uniproxy.sh stop
rm -rf <安装目录>
```

---

## 贡献新设备脚本

欢迎为更多路由器或系统贡献开机自启脚本！只需在 `scripts/devices/` 下新增 `<设备别名>.sh`（全小写，允许字母、数字、`_`、`-`），使用由 `uniproxy.sh` 传入的 `$DIR` 变量，实现以下三个 POSIX `/bin/sh` 函数即可：

- `device_autostart_enable`：写入该平台的开机自启配置（启动 `"$DIR/uniproxy.sh" start`）
- `device_autostart_disable`：干净移除对应的自启配置或代码片段
- `device_autostart_status`：检查并打印当前自启状态

---

## 免责声明与协议

> [!WARNING]
> **免责声明**：这是一个业余项目，风险自负，不提供任何担保。修改设备配置或开启底层权限可能违反厂商条款、运营商条款或当地法律法规。本项目不是商业产品，没有客服，也不提供任何担保；与任何设备厂商及运营商均无关联。操作前请自行备份原厂配置。

- 基于 **[MIT License](https://opensource.org/licenses/MIT)** 开源。
