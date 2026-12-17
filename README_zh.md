# ForbiddenItlwm（GaryOAO 分支）

[![Build & Release](https://github.com/GaryOAO/ForbiddenItlwm/actions/workflows/release.yml/badge.svg)](https://github.com/GaryOAO/ForbiddenItlwm/actions/workflows/release.yml)

[English README](README.md) | [Releases 下载](https://github.com/GaryOAO/ForbiddenItlwm/releases)

本仓库基于上游 [`retropineaple/ForbiddenItlwm`](https://github.com/retropineaple/ForbiddenItlwm)（`0.7.0-beta.4`），针对 Intel Wi-Fi 6 / 6E（如 AX200 / AX201 / AX210 / AX211）在 macOS 下的 **API-77 固件支持、无线 Sidecar（`llw0`）低延迟传输、原生 AWDL TX Block Ack 聚合与 Wi-Fi 稳定性** 做了大量增强，并配备 GitHub Actions 全自动编译与 Release 发布。

> [!WARNING]
> 本项目为实验性 macOS 内核驱动，请务必先在**备份 EFI 的 U 盘**上测试后再替换主力引导盘。

## 相对上游 `0.7.0-beta.4` 的主要改进

1. **Intel `iwx` API-77 固件升级（`-77.ucode`）与分段 PNVM / IML**：
   - 将 AX200 / AX201 / AX210 / AX211 从旧版 API-68 升级到 API-77 固件，适配 TLV 门控命令、`STA_MAC_DATA_API_S_VER_2` 及 PNVM 状态处理。
   - 默认内建 `-77` 与 `-68` 双固件，支持通过启动参数 `itlwm_iwx_api68=1` 一键回退到 `-68.ucode`。
2. **无线 Sidecar（`llw0`）与原生 AWDL TX Block Ack（A-MPDU）**：
   - 默认启用 `llw0` 低延迟 Skywalk 接口（`-itlawdlnollw` 可关闭）、RealTimeGroup 共享 PHY（`-itlawdlnortgshare` 可关闭）以及实时视频流发送调度（`-itlawdlrtgate` / `-itlawdlrtnoch6`）。
   - 在支持 TLC Offload + BAID_ML + MLD-API + SCD v3 + BA v5 的 API-77 固件（如 AX210 `-77.ucode`）上默认开启**原生 AWDL TX Block Ack 聚合**（`-itlawdlnonativebatx` 可关闭），在 AX210 + macOS Tahoe 26.7.3（`25G342`）实测可达 `VHT 80 MHz 2SS`（`MCS8`/`MCS9`）。
   - 加固 TVQM / BAID / TXQ 队列归属、站点生命周期与拆除顺序，降低会话关闭或重连时触发固件断言（`SYSASSERT`）的风险。
   - 若为无 T2 芯片的 `MacPro7,1` / `iMacPro1,1` + AMD Navi 显卡黑苹果，建议搭配 [VCPHWUnlock](https://github.com/GaryOAO/VCPHWUnlock) 解锁 Sidecar / AirPlay 本地硬件 HEVC 编码。
3. **OpenBSD `if_iwx` 稳定性移植与 Wi-Fi 共存优化**：
   - 移植 OpenBSD `if_iwx`（1.45 → 1.230）多项稳定性修复，包含四次握手 M4 / 组密钥恢复、扫描/重连恢复、蓝牙共存及可配置省电档位（`itlwm_ps=N` / `-itlwmpsoff`）。
4. **GitHub Actions 自动构建与 Release**：
   - 自动编译并校验 **Tahoe / Sequoia / Sonoma / Ventura** 四个 macOS 版本的 `ForbiddenItlwm.kext` 与 `BTLEAdvFixup.kext`，同步运行四平台 ABI 虚表审计与主机端 ASan/UBSan 协议单测，自动发布仅包含对应 `.kext` 的 `.zip` 与 `SHA256SUMS.txt`。

## 下载与安装

1. 前往 **[Releases](https://github.com/GaryOAO/ForbiddenItlwm/releases)**，按你的 macOS 版本下载对应的两个包：
   - `ForbiddenItlwm-<版本>-<macOS版本>.zip`（解压后为 `ForbiddenItlwm.kext`）
   - `BTLEAdvFixup-<版本>-<macOS版本>.zip`（解压后为 `BTLEAdvFixup.kext`）
2. 替换掉原有的 `AirportItlwm.kext`（**不要**同时加载 `AirportItlwm` 与 `ForbiddenItlwm`），放入 `EFI/OC/Kexts/` 并在 `config.plist` 中启用（`BTLEAdvFixup.kext` 需位于 `Lilu.kext` 之后）。
3. `boot-args` 中加入 `-btleadv` 即可默认启用 AirDrop 与无线 Sidecar；更多精细控制参数与诊断键值见 [docs/BOOT-FLAGS.md](docs/BOOT-FLAGS.md) 和 [docs/INSTALL.md](docs/INSTALL.md)。

> 系统更新前请按原版说明先临时移除 `-btleadv` 及相关蓝牙补丁参数。

## 常用启动参数速查

| 参数 | 作用 |
|---|---|
| `-btleadv` | 开启 `BTLEAdvFixup`（AirDrop / 隔空投送与随航必需） |
| `-itlawdloff` | 关闭 AWDL / AirDrop / Sidecar，仅保留普通 Wi-Fi |
| `-itlawdlnonativebatx` | 关闭 API-77 原生 AWDL TX Block Ack 聚合（回退单帧发送） |
| `-itlawdlnollw` | 关闭 `llw0` 低延迟接口 |
| `itlwm_iwx_api68=1` | 强制 `hal_iwx` 回退到 `-68.ucode` 固件 |
| `itlwm_ps=0..3` | 调整固件省电等级（`0` 为 CAM 关闭省电，默认 `3`） |
| `-itlwmwpa3` | 开启 WPA3-Personal（SAE/H2E + PMF，Tahoe / Sequoia） |

完整参数与故障排查请查看英文 [README.md](README.md)、[docs/BOOT-FLAGS.md](docs/BOOT-FLAGS.md) 与 [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md)。

## 反馈与致谢

- 与本分支修改相关的问题请直接提交至 [GaryOAO/ForbiddenItlwm Issues](https://github.com/GaryOAO/ForbiddenItlwm/issues)，避免向上游反馈本分支改动。
- 致谢上游 [`retropineaple/ForbiddenItlwm`](https://github.com/retropineaple/ForbiddenItlwm)、[OpenIntelWireless/itlwm](https://github.com/OpenIntelWireless/itlwm)、OpenBSD、Acidanthera 等项目作者。
