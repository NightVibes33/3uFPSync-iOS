# 3uFPSync-iOS 探针版

3uFPSync 手机端移植的探针 App。当前版本 1.0.0(1)，Bundle ID `com.sociart.fpsync`，最低 iOS 17.0。

## 这一版验五步（只读）

1. 配对与隧道：无线配对（iOS 27，手机和自己配对，不用电脑、不用配对文件；配对码显示在 App 和灵动岛即时活动里）或导入配对文件（远程配对/传统配对都可以）。配对记录保存在 App 里，可清除、可重新配对；远程配对直接建 RSD 隧道并握手，传统配对经 TCP provider 连 lockdown 并 StartSession
2. 设备信息：从 lockdown 读 UDID、系统版本、`FairPlayCertificate`、`FairPlayDeviceType`、`KeyTypeSupportVersion`（`com.apple.mobile.iTunes` 域）
3. 3u step2：向 `https://a2-s.3u.com?pc_vs=9.01.010` POST 0x64d2 pack（UDID），解析 0x64cb 拿 Grappa；**只验证 step2，不写授权**
4. ATC 原始流：直连 RSD `com.apple.atc.shim.remote`（不再先调 lockdown StartService），读启动消息（Capabilities/SyncAllowed，Ping→Pong），发 `RequestingSync`，收 `ReadyForSync` 和 `Params.DeviceInfo.Grappa`
5. AFC 只读：列 `/AirFair/sync`，查看 `afsync.rq` / `afsync.rq.sig` 大小；不写入任何文件

## 这一版不做的事

- 不调 3u step3，不写 `afsync.rs` / `3utools.acc`，不触发完整同步
- 不发送 `FinishedSyncingMetadata`
- 不写设备上的任何文件，不安装任何 App
- 不打包 LocalDevVPN 或其他 App 的 IPA
- 传统配对文件路径下若 `com.apple.atc` 要求 SSL，会明确跳过原始流（该 FFI 没暴露 TLS 流读写）；iOS 27 远程配对/无线配对走 RSD 原始流

## 内置回环

App 内置了一个回环隧道扩展（`FPSyncTunnel`）：在「回环链路」里打开「内置回环」，系统会创建 VPN 配置并（首次）请求允许；之后 10.7.0.1 会被反射到本机 10.7.1.1，不需要再装 LocalDevVPN / StikDebug 等外部回环 App（外部回环仍然可以继续用）。

内置回环依赖 Network Extension 权限：安装包签名需要带 `com.apple.developer.networking.networkextension`（packet-tunnel-provider）和 `com.apple.developer.networking.vpn.api`（allow-vpn）。如果签名没有这些权限，关掉内置回环、改用外部回环即可。

## 签名注意

CI 构建的是**未签名** IPA，`CODE_SIGNING_ALLOWED=NO` 不会把 entitlements 写进二进制。自行签名 / 重签名时必须注入：

- 主 App `FPSync.app`：`Support/FPSync.entitlements`
- 回环扩展 `PlugIns/FPSyncTunnel.appex`：`Support/FPSyncTunnel.entitlements`（并与主 App 同一 Team ID / 描述文件）

不带这些权限也能安装，但内置回环开关会启动失败。

## 日志导出

检测日志页支持复制全文与导出 `.txt` 文件，导出内容带 App 版本、系统版本、设备型号、配对方式、隧道地址端口和时间头信息。

## 用法

1. 打开回环隧道（LocalDevVPN、StikDebug 等同类都可以），确认隧道已连上；对端地址/端口与默认不同的话，在 App 里改成你的值
2. 打开 3uFPSync-iOS，配对（二选一）：
   - 无线配对（iOS 27）：点「无线配对」，然后去系统设置 → 隐私与安全性 → 开发者模式，点列表里的「FPSync」配对；需要输配对码时，码显示在 App 里和灵动岛上。配好后记录自动保存
   - 导入配对文件：点「导入配对文件」从文件 App 选择
3. 需要内置回环就打开「回环链路 → 内置回环」开关；也可以继续用外部回环 App
4. 点「开始检测」，看五步各自的结果
5. 需要排查时，在「检测日志」里查看、复制或导出完整 txt 日志

## 构建

GitHub Actions 工作流固定选择 Xcode 27，先跑协议单元测试（`Tests/ProtocolTests`，覆盖 CRC16、PackType 组包/解析、ATC 帧拼接、配对文件识别），再构建未签名 IPA 并上传为 artifact，不发布发行版。Xcode 工程由 XcodeGen 从 `project.yml` 生成。

底层 lockdown/RSD 通信与 ATC 原始流读写使用 [jkcoxson/idevice](https://github.com/jkcoxson/idevice) 的 FFI（MIT），以 `Vendor/IDevice.xcframework` 形式随仓库提供。

## 致谢

协议研究来自 [khanhduytran0/3uFPSync](https://github.com/khanhduytran0/3uFPSync)（MIT）：它在电脑端复用了 3uTools 的设备注册与 AirFair 同步服务。本仓库是独立实现的手机端探针，不包含上游代码。

## 许可

MIT。见 [LICENSE](LICENSE)。
