# iLink 网关兼容与平滑切换指引

`luci-app-retuor` 已针对 NanoPi R3S 上的 **iLink 网关** 做好默认兼容，分两个阶段：

## 阶段一：零改动 iLink，直接验证（开箱即用）

1. 在 R3S 上安装 `luci-app-retuor_1.1.0-1_all.ipk`：
   ```sh
   opkg install /tmp/luci-app-retuor_1.1.0-1_all.ipk
   ```
2. 补缺导入指定 OpenClash 配置、Mihomo 内核与 `proxy_provider` / GeoIP / GeoSite 资产（不会修改或删除 `/etc/openclash`）：
   ```sh
   /usr/share/retuor/migrate.sh --config <your-config>.yaml
   ```
   如需沿用既有 iLink 密钥，可显式对齐 `retuor.main.controller_secret` 与 `/etc/ilink/clash_secret`（`0640 root:ilink`）。
3. 停止旧版 OpenClash 并启动 Retuor：
   ```sh
   /etc/init.d/openclash stop
   uci set retuor.main.enabled='1' && uci commit retuor
   /etc/init.d/retuor enable && /etc/init.d/retuor start
   ```
   此时：
   - Mihomo 控制器继续响应 `127.0.0.1:9090`（`lan-guarded` 模式在 nftables 中阻断非 `lo`/LAN 访问，同时放行 `lo` 与 `br-lan`）。
   - `controller_secret` 与 `/etc/ilink/clash_secret` 保持同步。
   - 混合代理端口保持 `7890`，`table inet retuor` 与 `fw4` / iLink 规则零冲突。
   - **iLink 手机端以下功能无需修改即可继续工作**：代理状态、代理组展示、节点切换、延迟测速、活跃连接管理、模式切换、自动故障转移（watchdog）、出口 IP 质量体检（若保留 OpenClash 的 UCI 配置，则 `ip_check` 读取的端口仍为 `7890`）。

## 阶段二：iLink 原生双后端与双内核适配（已在 `iLink v1.4.0` / `v1.5.0` 完成）

> **`iLink v1.4.0` 起已原生支持 Retuor / OpenClash 双后端自动探测，`v1.5.0` 起配合 `retuor 1.1.0-1` 支持 `Mihomo` / `Concord` 双内核识别与一键切换**，详见 [LERNEN814/iLink](https://github.com/LERNEN814/iLink)。升级 iLink 客户端与路由器网关至 `v1.5.0` 即可开箱识别 `Retuor` 并按需切换内核。以下为阶段二适配涉及的关键改造清单（备查）：

1. **`gateway/openclash.lua`**：
   - `current_config()`：优先读 `uci -q get retuor.main.config_file`，回退 `openclash.config.config_path` 与 `/etc/ilink/clash_config`。
   - `M.configs()`：优先扫描 `/etc/retuor/config`（回退 `/etc/openclash/config`）。
   - 可选：读取 `controller_port`（默认 `9090`）。
2. **`gateway/rpcd/ilink-action`**：
   - 自动探测后端（`USE_RETUOR`）：`CONFIG_DIR`、`SERVICE`、`OC_CUSTOM_LIST`、日志路径（`/tmp/retuor.log` vs `/tmp/openclash.log`）。
   - `ip_check()` / `proxy_credentials()`：优先读 `retuor.main.mixed_port` 及 `retuor.main.proxy_auth` / `auth_user` / `auth_pass`。
   - `SERVICES_MAP.openclash` 与 `start_upgrade()`：进程检测扩展为 `{ "mihomo", "clash" }`，init 脚本按 `USE_RETUOR` 选择。
   - `subscription_url()`、`import_openclash_config()`、`delete_openclash_config()`：读写 `retuor.@subscription[i]`（字段为 `url`/`ua`/`enabled`，区别于 OpenClash 的 `address`/`sub_ua`）。
   - `set_client_policy()` / 规则写入：写入 `/etc/retuor/custom/rules.list` 并确保 `retuor.main.enable_custom_rules='1'`（而非 `openclash.config.enable_custom_clash_rules`）；同时在 `import_openclash_config()` 中优先调用 `/usr/share/retuor/updater.sh validate-yaml` 做预检。
   - `switch-config`：当使用 Retuor 时写入 `retuor.main.config_file=<name>` 并重启 `/etc/init.d/retuor`。
   - `manage_watchdog()`：若保留 cron 看门狗，可直接复用 `openclash.lua --watchdog`（通过控制器 `9090` 工作，无需改动内核路径）。
3. **`gateway/systeminfo.lua` & `gateway/install.sh`**：
   - `systeminfo.lua` 的 `openclash` 项进程探测改为 `{ "mihomo", "clash" }`。
   - `install.sh` 同步密钥与当前配置时优先读取 `retuor.main.controller_secret` / `retuor.main.config_file`。
