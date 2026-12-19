# 3uFPSync-iOS

## 功能

1. **配对**：支持无线自配对（iOS 27，配对码显示在 App 与灵动岛）或导入远程配对文件（RPPairing）。
2. **内置回环**：App 自带 packet tunnel 回环扩展（`FPSyncTunnel`），把 `10.7.0.1` 反射到本机 `10.7.1.1`，不依赖 LocalDevVPN / StikDebug 等外部 App；外部回环仍可继续使用。
3. **授权同步**：经 RSD 读取设备信息（UDID、FairPlay 证书、设备类型）→ 3u step2 → ATC `RequestingSync`/`ReadyForSync` → 读取 `/AirFair/sync/afsync.rq(.sig)` → 3u step3 → 写回 `afsync.rs(.sig)` → `FinishedSyncingMetadata`。
4. **安装内置 LocalDevVPN**：内置上游的 `LocalDevVPN_1.3.0.c1f2.ipa`（已针对 3u 授权重新个性化），完成授权同步后上传到 `/PublicStaging` 并通过 InstallationProxy 安装；若设备上已存在 `com.jkcoxson.LocalDevVPN` 则跳过重复安装。
5. **安装 3u/c1f2 加密的 App Store 下架 IPA**：从文件 App 选择 `.ipa`（仅限 `priv` 由 3u/c1f2 凭证加密、包含 `SC_Info/*.sinf` 的 App Store 加密包）：自动解析并重写所有 `SC_Info/*.sinf`（selector 改为 `e3cfae50`/`00000002`，buyer 改为 `Anonymous`，priv 解密校验后用 c1f2 重加密），其他条目原样复制，然后上传并通过 InstallationProxy 安装；若同 Bundle ID 已安装则改用 `Upgrade` 命令。**注意：不是从 App Store 直接下载的任意原始加密包都能装；未加密 / 已解密的 IPA 也不提供安装。**
6. **日志**：安装日志支持查看、复制与导出 txt，带版本/系统/配对方式/隧道/回环头信息。

## 支持的加密 IPA 范围

- **支持**：App Store 的**原始加密 IPA**，且其 `SC_Info/*.sinf` 中的 `priv` 由 3u/c1f2 凭证加密（3uTools 体系下载的加密包，或已经用 c1f2 重新个性化过的包）。不限定具体 App，只要属于这一类，App 都会自动改写所有 SINF（selector → `e3cfae50`/`00000002`，name → `Anonymous`）并用 c1f2 重新加密 `priv`，然后安装。
- **不支持**：**从 App Store 直接下载 / 用自己 Apple ID 购买或下载的原始加密 IPA**——它的 SINF 由该账号自己的 FairPlay credential 加密，App 内无法解开，会提示「该 IPA 的 SINF 不是 c1f2 凭证加密」；也不支持未加密 / 已解密（无 SINF）的 IPA。
- **原因**：3u 授权同步写入设备的 FairPlay keybag 条目是 c1f2 对应的 `e3cfae50`/`00000002`。只有能被 c1f2 解密并重写的 SINF 才能与它匹配；其它账号凭证加密的 `priv` 没有原始 credential 就无法重包。

## 使用

1. 打开 3uFPSync-iOS，在「设置」里完成配对（iOS 27 推荐无线配对）。
2. 在「安装」页打开内置回环（或自行启动外部回环 App）。
3. 点「安装 LocalDevVPN」或选择 IPA 文件后点「安装此 IPA」。
4. 安装过程会显示「连接设备 → 授权同步 → 处理 IPA → 上传安装包 → 安装应用 → 完成」各阶段状态；可取消，日志在「设置 → 安装日志」。

## 已知限制

- 完整授权与安装需要**远程配对记录**（RPPairing）：iOS 27 无线自配对或导入远程配对文件；传统 lockdown 配对文件仅保留读取能力，无法完成安装流程。
- 只支持 App Store 下架的加密 IPA：SINF 必须由 `c1f2` 凭证加密（3uTools 体系）；其它账号凭证加密的 IPA 会提示「该 IPA 的 SINF 不是 c1f2 凭证加密」，未加密 / 已解密（无 SINF）的 IPA 会提示「仅支持 App Store 下架的加密 IPA；未加密或已解密的 IPA 不提供安装」。
- 依赖 3u 服务端 `a2-s.3u.com` 的 step2 / step3 接口可用；设备授权写入后 keybag 条目与重打包 selector 匹配才能安装成功。
- 设备授权写入后会持久保留：普通重启、系统更新、卸载重装 App 不影响；抹掉设备 / 恢复出厂 / 恢复系统备份会清掉 keybag 授权，需要重新跑一次授权同步——可点 App「设置 → 设备授权 → 重新授权」。
- 首次打开内置回环需要在系统弹窗允许 VPN 配置；未签名 IPA 重新签名时必须带上文 entitlements。

## 签名注意

CI 构建的是**未签名** IPA（`CODE_SIGNING_ALLOWED=NO`），entitlements 不会写入二进制。自行签名 / 重签名时必须注入：

- 主 App `FPSync.app`：`Support/FPSync.entitlements`
- 回环扩展 `PlugIns/FPSyncTunnel.appex`：`Support/FPSyncTunnel.entitlements`（与主 App 同一 Team ID / 描述文件）

内置回环依赖 `com.apple.developer.networking.networkextension`（packet-tunnel-provider）与 `com.apple.developer.networking.vpn.api`（allow-vpn）。

## 目录

- `FPSync/`：安装流程与界面（`InstallEngine+Flow.swift`、`AfcIO.swift`、`InstallViewModel.swift`、`ContentView.swift`、`SettingsView.swift`）
- `FPSync/IPA/`：SINF 重新个性化与 ZIP 重写（`SINF.swift`、`ZipArchive.swift`、`IPAPersonalizer.swift`、`Crypto.swift`）
- `Shared/`：协议与共享模型（`ThreeUPack.swift`、`AtcFraming.swift`、`PairingRecord.swift`、`CancelToken.swift`、`TunnelConstants.swift`）
- `FPSyncTunnel/`：内置回环 PacketTunnelProvider 扩展
- `FPSyncWidgets/`：无线配对 PIN 的 Live Activity 扩展
- `Tests/ProtocolTests/`：CRC、PackType（step2/step3）、ATC 帧、配对识别测试
- `Tests/IPATests/`：SINF 解析/重打包与 ZIP 重写测试
- `Resources/`：内置 `LocalDevVPN_1.3.0.c1f2.ipa`

## 构建

GitHub Actions 固定选择 Xcode 27，先跑协议单元测试（CRC16、PackType 编解码/step3、ATC 帧、配对文件识别），再构建未签名 IPA 并上传 artifact，不发布发行版。Xcode 工程由固定版本的 XcodeGen 2.49.1 从 `project.yml` 生成。

本地运行 host 测试：

```sh
swiftc -O -o /tmp/protocol-tests \
  Shared/ThreeUPack.swift Shared/AtcFraming.swift Shared/PairingRecord.swift \
  Tests/ProtocolTests/main.swift && /tmp/protocol-tests

swiftc -O -o /tmp/ipa-tests \
  FPSync/IPA/Crypto.swift FPSync/IPA/SINF.swift FPSync/IPA/ZipArchive.swift \
  FPSync/IPA/IPAPersonalizer.swift Tests/IPATests/main.swift && /tmp/ipa-tests
```

底层 lockdown/RSD/AFC/InstallationProxy 与 ATC 原始流读写使用 [jkcoxson/idevice](https://github.com/jkcoxson/idevice) 的 FFI（MIT），以 `Vendor/IDevice.xcframework` 形式随仓库提供。SINF 格式与 FairPlay 参考 [fairplay-decrypt](https://github.com/EthanArbuckle/fairplay-decrypt) 与 [fairplay-scinfo](https://github.com/vnc0/fairplay-scinfo)。

## 致谢

协议研究来自 [khanhduytran0/3uFPSync](https://github.com/khanhduytran0/3uFPSync)（MIT）。内置的 LocalDevVPN IPA 来自该仓库，用于验证整条安装链路。

## 许可

MIT。见 [LICENSE](LICENSE)。
