# luci-app-retuor

面向 **NanoPi R3S / iStoreOS 24.10（OpenWrt 24.10 `fw4/nftables`）** 打造的极简、安全加固型双内核可插拔透明代理管理插件（Route B+：**Mihomo** 默认稳定 + **Concord** 实验性 Rust 低开销内核）。

## 核心特性与边界说明

- **双内核可插拔架构（Mihomo + Concord）**：
  - 通过 UCI `retuor.main.core_type`（`mihomo` 默认 | `concord` 实验）切换 `/etc/retuor/core/{mihomo,concord}`；
  - `yaml_merge.lua` 与 `init.d/retuor` 按内核自动适配启动参数（`mihomo` 传 `-d`/`-f` 与 `SAFE_PATHS`；`concord` 传 `run -c`/`-d` 且校验用 `-t -c`，并自动省略 `external-ui`）；
  - **Zashboard 面板解耦**：通过 `/www/retuor-ui -> /usr/share/retuor/ui/zashboard` 交由 `uhttpd` 独立静态托管，双内核共用同一面板入口；
  - **已知边界**：`concord` (`v0.1.0+3`, Rust + `jemalloc LG_PAGE=12`) 在 R3S 实测启动快 2.9×、峰值内存低 ~51%、下载 CPU 低 ~28%–30%，但目前在 `jp_home`（VPNGate OpenVPN `file` provider）上静默返回 `0` 节点；依赖 OpenVPN provider 时请继续使用默认的 `mihomo`。Concord 构建工作流见 `.github/workflows/build-concord.yml`。
- **零 Ruby、零 Python、零 `luci-compat`**：依赖声明完整（`luci-base`、`luci-lua-runtime`、`kmod-tun`、`kmod-nft-tproxy`、`curl`、`ca-bundle`、`ip-full`），安装包体积约 **2.0 MB**（含完整 Zashboard 面板与 CN IPv4 CIDR 列表）。
- **纯 `fw4 / nftables` 独立表与预检切换**：全部规则收敛在 `table inet retuor`；重载时先经 `nft -c -f` 校验候选规则，校验失败时保留旧表与路由不中断，通过后单次 `nft -f` 替换，并由 `/usr/share/nftables.d/chain-pre/` 与 `fw4` 共存；`dns_prerouting` 限定仅劫持 LAN 入站接口，避免误伤容器或隧道接口；开启 IPv6 Fake-IP 时自动在 `@local_v6 return` 之前标记 `fake_ip_range6`（默认 `fc00::/18`）。（注：内核 `nft -f` 批次原子切换，策略路由与可选 dnsmasq drop-in 随后同步；停用由独立 `stop` 路径清理。）
- **DNS 零持久化污染**：默认采用 nftables 53 端口劫持（或可选 `/tmp/dnsmasq.d` 临时 drop-in / `off` 交给 SmartDNS），**绝不持久化改写 `/etc/config/dhcp`**。
- **事件驱动后台（无常驻 60 秒 watchdog 轮询）**：后台进程保活交由 `procd respawn`，WAN IP 变动由 `/etc/hotplug.d/iface/90-retuor` 触发；带代次校验的异步防火墙激活器在停止/重启/超时时自动取消，不误装拦截规则。（注：LuCI 概览页在前台打开时以 5 秒周期刷新状态，后台标签页自动暂停轮询。）
- **安全与可靠性加固**：
  - 纯 Lua 顶层结构 YAML 合并器（`yaml_merge.lua`）：无反序列化 RCE，支持块级/流式/空集合 `rules:` 合并与前导注释/锚点保留，拒绝多文档与残缺 flow 语法，且严格阻止 `override.yaml` 篡改控制器、密钥、端口、TUN、认证及托管 DNS 等安全不变量；
  - 现代 LuCI JS + `rpcd` ubus ACL 权限分离：`status` 与 `list_configs` 只读接口不返回控制器密钥和原始订阅 token；Zashboard 连接凭据归入写权限 `dashboard_info` 按需获取（局域网访问 Zashboard 为明文 HTTP，远程管理请走 iLink/DDNSTO）；
  - 定时订阅同步在服务端严格校验五段 Cron 字段，杜绝 crontab 命令注入；
  - 订阅、上传配置与内核更新均带互斥锁、HTTPS-only 重定向（`--proto '=https' --proto-redir '=https'`）、候选校验与备份回滚；内核更新执行同源 SHA256 Fail-Closed 校验、`-v` 预检及当前配置 `-t` 兼容检查（镜像前缀下校验文件与内核同源，不构成独立第三方签名）；
  - 局域网访问控制同时支持 IPv4/IPv6，空白名单自动 fail-closed，QUIC 拦截限定 LAN 入站并尊重 ACL；
  - OpenClash 迁移不修改或删除 `/etc/openclash`，默认仅补缺复制，不覆盖 Retuor 已有同名配置/内核/规则；支持 `--config <name>` 仅导入指定配置，并自动补缺复制 `proxy_provider/`、`rule_provider/` 及 `GeoIP.dat`、`GeoSite.dat`、`Country.mmdb`、`ASN.mmdb`；
  - 兼容 Mihomo v1.19+ `SAFE_PATHS` 校验（自动为 `procd` 运行态及 `-t` 预检传入 `SAFE_PATHS="/usr/share/retuor/ui"`），并适配 OpenWrt `nixio.fs.chmod` 八进制字符串模式。
- **极简双入口 UI**：
  - **服务 → Retuor → 概览**：运行状态、双版本提示（运行态 vs 已装）、一键切换 Rule/Global/Direct、一键打开 Zashboard、配置/订阅管理、有界尾读日志。
  - **服务 → Retuor → 设置**：单一页面入口，5 个 Tab 收纳代理与网络、DNS、面板与端口、自定义规则与覆写、内核与维护。

## 在 NanoPi R3S（iStoreOS）上安装

1. 上传 [GitHub Releases](https://github.com/LERNEN814/retuor/releases) 中的 `luci-app-retuor_1.1.0-1_all.ipk` 到 R3S 的 `/tmp/` 并安装：
   ```sh
   opkg install /tmp/luci-app-retuor_1.1.0-1_all.ipk
   ```
2. 命令行导入指定 OpenClash 配置（含 `proxy_provider` 与 Geo 数据，不会修改或删除 `/etc/openclash`），或在 LuCI **服务 → Retuor → 概览** 点击 **「从 OpenClash 补缺导入」**：
   ```sh
   /usr/share/retuor/migrate.sh --config <your-config>.yaml
   ```
3. 停用旧版 OpenClash 并启动 Retuor（建议先预检确认后再切换）：
   ```sh
   /etc/init.d/openclash stop
   uci set retuor.main.enabled='1' && uci commit retuor
   /etc/init.d/retuor enable && /etc/init.d/retuor start
   ```

> 若保留原有 `dns:` 策略或 `PROCESS-NAME` 规则，可将 `retuor.main.dns_manage` 设为 `0`，并在 `/etc/retuor/custom/override.yaml` 开启 `find-process-mode: strict`（同时将 `retuor.main.enable_override` 设为 `1`）。

## 本地自动化验证与打包

```sh
sh tests/run_tests.sh
```

## 许可证

GPL-3.0-only，详见 [LICENSE](LICENSE)。
