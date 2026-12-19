# FPSync 探针版

3uFPSync 手机端移植的探针 App。当前版本 1.0.0(1)，Bundle ID `com.sociart.fpsync`，最低 iOS 17.0。

## 这一版只验一件事

ATC（`com.apple.atc`）能不能经回环隧道在本机连通。这是把电脑端 FairPlay 同步流程搬到手机上的关键前提，之前没人验证过。

探针会逐项报告：

1. 配对：无线配对（iOS 27，手机和自己配对，不用电脑、不用配对文件；配对码显示在 App 和灵动岛即时活动里）或导入配对文件（远程配对或传统配对都可以）。非 iOS 27 系统无线配对入口会提示改用导入。配对记录保存在 App 里，可清除、可重新配对
2. 回环隧道（LocalDevVPN、StikDebug 等同类本地回环方案都可以；对端地址和端口可配置，默认 10.7.0.1:62078，远程配对端口默认 49152，改完自动保存。检测只认地址端口通不通，不查隧道 App 名字）
3. 配对校验（经隧道问本机 lockdown 要系统版本）
4. 启动 ATC 服务（向 lockdown 请求 `com.apple.atc`，报告端口和 SSL 标志）
5. 连接 ATC 端口
6. 读取启动消息（能读的路径会读；底层库没暴露原始流读取的路径会明说）

## 这一版不做的事

- 不发送 `RequestingSync`，不触发任何真实同步
- 不连接 3u 服务器，不做 FairPlay 同步
- 不写设备上的任何文件，不安装任何 App
- 不打包 LocalDevVPN 或其他 App 的 IPA

## 用法

1. 打开回环隧道（LocalDevVPN、StikDebug 等同类都可以），确认隧道已连上；对端地址/端口与默认不同的话，在 App 里改成你的值
2. 打开 FPSync 探针，配对（二选一）：
   - 无线配对（iOS 27）：点「无线配对」，然后去系统设置 → 隐私与安全性 → 开发者模式，点列表里的「FPSync」配对；需要输配对码时，码显示在 App 里和灵动岛上。配好后记录自动保存
   - 导入配对文件：点「导入配对文件」从文件 App 选择
3. 点「开始检测」，看六步各自的结果
4. 需要排查时，在「检测日志」里查看和分享完整日志

## 构建

GitHub Actions 工作流只构建未签名 IPA 并上传为 artifact，不发布发行版。Xcode 工程由 XcodeGen 从 `project.yml` 生成。

底层 lockdown/RSD 通信使用 [jkcoxson/idevice](https://github.com/jkcoxson/idevice) 的 FFI（MIT），以 `Vendor/IDevice.xcframework` 形式随仓库提供。

## 致谢

协议研究来自 [khanhduytran0/3uFPSync](https://github.com/khanhduytran0/3uFPSync)（MIT）：它在电脑端复用了 3uTools 的设备注册与 AirFair 同步服务。本仓库是独立实现的手机端探针，不包含上游代码。

## 许可

MIT。见 [LICENSE](LICENSE)。
