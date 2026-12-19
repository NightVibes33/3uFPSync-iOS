# 3uFPSync-iOS

3uFPSync 的手机端安装器。Bundle ID `com.sociart.fpsync`，最低 iOS 17.0，显示名 `3uFPSync-iOS`。

## 功能

1. **配对**：支持无线自配对（iOS 27，配对码显示在 App 与灵动岛）或导入远程配对文件（RPPairing）。
2. **内置回环**：App 自带 packet tunnel 回环扩展（`FPSyncTunnel`），把 `10.7.0.1` 反射到本机 `10.7.1.1`，不依赖 LocalDevVPN / StikDebug 等外部 App；外部回环仍可继续使用。
3. **授权同步**：经 RSD 读取设备信息（UDID、FairPlay 证书、设备类型）→ 3u step2 → ATC `RequestingSync`/`ReadyForSync` → 读取 `/AirFair/sync/afsync.rq(.sig)` → 3u step3 → 写回 `afsync.rs(.sig)` → `FinishedSyncingMetadata`。
4. **安装内置 LocalDevVPN**：内置上游的 `LocalDevVPN_1.3.0.c1f2.ipa`（已针对 3u 授权重新个性化），完成授权同步后上传到 `/PublicStaging` 并通过 InstallationProxy 安装。
5. **安装任意 IPA**：从文件 App 选择 `.ipa`：
   - 由 3u/c1f2 凭证加密的 App Store 加密 IPA：自动解析并重写所有 `SC_Info/*.sinf`（selector 改为 `e3cfae50`/`00000002`，buyer 改为 `Anonymous`，priv 解密校验后用 c1f2 重加密），其他条目原样复制，然后上传安装。
   - 已解密 / 无 SINF 的 IPA：原样透传并通过 InstallationProxy 安装（需有效签名）。
6. **日志**：安装日志支持查看、复制与导出 txt，带版本/系统/配对方式/隧道/回环头信息。

## 使用

1. 打开 3uFPSync-iOS，在「设置」里完成配对（iOS 27 推荐无线配对）。
2. 在「安装」页打开内置回环（或自行启动外部回环 App）。
3. 点「安装 LocalDevVPN」或选择 IPA 文件后点「安装此 IPA」。
4. 安装过程会显示「连接设备 → 授权同步 → 处理 IPA → 上传安装包 → 安装应用 → 完成」各阶段状态；可取消，日志在「设置 → 安装日志」。

## 签名注意

CI 构建的是**未签名** IPA（`CODE_SIGNING_ALLOWED=NO`），entitlements 不会写入二进制。自行签名 / 重签名时必须注入：

- 主 App `FPSync.app`：`Support/FPSync.entitlements`
- 回环扩展 `PlugIns/FPSyncTunnel.appex`：`Support/FPSyncTunnel.entitlements`（与主 App 同一 Team ID / 描述文件）

内置回环依赖 `com.apple.developer.networking.networkextension`（packet-tunnel-provider）与 `com.apple.developer.networking.vpn.api`（allow-vpn）。

## 构建

GitHub Actions 固定选择 Xcode 27，先跑协议单元测试（CRC16、PackType 编解码/step3、ATC 帧、配对文件识别），再构建未签名 IPA 并上传 artifact，不发布发行版。Xcode 工程由固定版本的 XcodeGen 2.49.1 从 `project.yml` 生成。

底层 lockdown/RSD/AFC/InstallationProxy 与 ATC 原始流读写使用 [jkcoxson/idevice](https://github.com/jkcoxson/idevice) 的 FFI（MIT），以 `Vendor/IDevice.xcframework` 形式随仓库提供。SINF 格式与 FairPlay 参考 [fairplay-decrypt](https://github.com/EthanArbuckle/fairplay-decrypt) 与 [fairplay-scinfo](https://github.com/vnc0/fairplay-scinfo)。

## 致谢

协议研究来自 [khanhduytran0/3uFPSync](https://github.com/khanhduytran0/3uFPSync)（MIT）。内置的 LocalDevVPN IPA 来自该仓库，用于验证整条安装链路。

## 许可

MIT。见 [LICENSE](LICENSE)。
