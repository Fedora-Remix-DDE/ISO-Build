# Fedora Remix DDE ISO

> Fedora Remix DDE 是社区 Fedora Remix，不是 Fedora 官方产品。它包含修改过的
> Fedora 软件和第三方软件；未修改的 Fedora 可从 <https://fedoraproject.org/> 获取。
> 本项目与 Fedora Project 或 Red Hat 无隶属或背书关系。

此仓库构建 **Fedora 45 / x86_64 的传统可写系统 Live ISO**。安装器采用
`Fedora-Remix-DDE/fedora-dde-installer`，在当前 Live 会话内完成安装、用户、
密码、时区和键盘配置，由用户决定何时重启。

**镜像版本按构建开始时的北京时间生成，格式为 `45.YYYYMMDD`。Live 环境和安装后的系统都预装 Firefox、Noto Sans CJK、Noto Color Emoji 和 Noto Sans Mono。安装器更新了分区布局、安装进度和账户配置进度。**
45.20261202.1 已通过 UEFI 16 GB LUKS2 安装、硬盘解锁启动和 DDM 登录验证。Live 和安装后的系统都核对了 Noto Sans Mono 的字体文件和 RPM。
[下载 45.20261202.1 ISO](https://github.com/Fedora-Remix-DDE/ISO-Build/actions/runs/46826120560/artifacts/15579866468) ·
[查看小盘加密安装记录](https://github.com/Fedora-Remix-DDE/ISO-Build/actions/runs/46826120560/job/143288048039)。

45.20261201.1 使用 Fedora BGRT/Spinner 开机动画。
[下载 45.20261201.1 ISO](https://github.com/Fedora-Remix-DDE/ISO-Build/actions/runs/46549434587/artifacts/15441543552) ·
[查看验证记录](VALIDATION-45.20261201.1.md)。

45.20261201 的 Live 启动后会自动显示安装欢迎页。
[下载 45.20261201 ISO](https://github.com/Fedora-Remix-DDE/ISO-Build/actions/runs/46481703464/artifacts/15409388816) ·
[查看验证记录](VALIDATION-45.20261201.md)。

上一版 45.20261130 使用维护者正式 COPR 仓库更新的 DDE 软件组。
[下载 45.20261130 ISO](https://github.com/Fedora-Remix-DDE/ISO-Build/actions/runs/46417603665/artifacts/15378154723) ·
[查看验证记录](VALIDATION-45.20261130.md)。

`.5` 已完成同一镜像的九组实际安装测试和本机 16 GB LUKS2 图形向导验收。
[下载上一版 ISO](https://github.com/Fedora-Remix-DDE/ISO-Build/actions/runs/46255752296/artifacts/15308448589)。
[查看 `.5` 的验证报告](VALIDATION-45.20261127.5.md)。

本机 KVM 复测发现 `.4` 的默认 GRUB 介质自检缺少 initrd 中的 `checkisomd5`。
`.5` 将 Fedora 的 `isomd5sum` 加入 Live 镜像，构建时校验 ISO 内嵌校验值和
initrd 可执行文件，小盘加密门禁会从原始介质自检项引导，并要求对挂载介质的
`checkisomd5` 返回码为 0。
`45.20261127.5` 固定安装器 `0.3.0-0.4` 的源码，排除 zram 安装目标，让实际单盘进入支持
LUKS2 的全盘安装页。

旧版 `45.20261127` 的真实桌面插件 SIGSEGV 和存储测试见
[原版验证报告](VALIDATION-45.20261127.md)。`45.20261127.1` 已构建 ISO，但其
首个 VM 在输入登录密码前后失败，未进入安装阶段；实际证据与控制器定位缺陷见
[上一候选报告](VALIDATION-45.20261127.1.md)。`45.20261127.2` 补齐资源后，又在
原桌面 schemas 的严格编译处发现重复 XML 元素，未生成 ISO，见
[第二候选报告](VALIDATION-45.20261127.2.md)。`.3` 加入已复现并修复的 schemas
临时重建，已通过[真实 Go/RPM 严格检查与 ISO compose](https://github.com/Fedora-Remix-DDE/ISO-Build/actions/runs/45981240945/job/140445377978)，
以及真实 Live 桌面和同 Live 账户配置，但加密安装收尾发现目标挂载泄漏到系统服务的
mount namespace，详见[第三候选记录](VALIDATION-45.20261127.3.md)。`.4` 使用
安装器 `0.3.0-0.3`，在整个安装会话开始时隔离挂载；现有和后启动服务隔离已通过
[真实内核回归](https://github.com/Fedora-Remix-DDE/fedora-dde-installer/actions/runs/46001067422)。
`.4` 的 ISO compose 和下列九个后端驱动真实安装、无 ISO 硬盘启动及 DDM 图形登录
场景现已全部通过，包括三个 LUKS2 场景的正常关闭映射和交互口令启动。原 run
`46002723335` 仍保留总体 failure：其中八个 VM 通过，XFS 根、独立 home/swap
一组在启动 VM 前的 host 回归夹具处失败。仅修正夹具观察方式后，该组使用同一
镜像在 run `46008724244` 完整通过，见[第四候选报告](VALIDATION-45.20261127.4.md)
和[九组证据汇总](validation/45.20261127.4-results.json)。这不是安装 GUI 全页
点选测试，也不改写原失败记录。

已测 ISO 的构建提交始终是 `ec9903e1addf5e487f468680c6af4e34ce6bf873`，原文件
SHA-256 为 `94009516d1751403a77bb24252ff097f3a85943d87430f11b5b2dd0dc808274a`。
补测代码 `7c80ee0f6176fdb708bd1296afba157988f12670` 和之后的证据、文档提交不是
这个 ISO 的构建来源；补测没有重建或改写镜像。

**本系列候选保持 SELinux Enforcing**：Live 和安装目标使用 Fedora 原生 PAM，
系统配置为 `SELINUX=enforcing`。Live 启动参数显式包含 `selinux=1 enforcing=1`；
安装器为目标系统生成正常磁盘引导参数，使用 Fedora 默认的 Enforcing 行为。
镜像使用维护者发布的 DDM 和 DDE SELinux 策略包，构建时验证策略注册和文件标签。
下列实际 VM 安装检查记录对应各自的 ISO SHA-256。
运行检查没有枚举编译策略中的全部 permissive 类型，因此不宣称每个域都逐一通过
该项验证。Live 日志还保留了 `kmscon_t` 对 `tmpfs_t` 的 enforcing AVC，具体采集
范围见验证报告；没有以关闭 SELinux 处理，也不声称全程零 AVC。

此版在 ISO 配置 RPM 中加入 DDM 的 `kmsconvt@tty1.service` 启动顺序和冲突声明。
Fedora 45 的新 VT 控制台使用该单元，DDM 上游 0.5.0 原单元仅处理传统
`getty@tty1.service`。缺少新声明可能让 tty1 控制台和 Treeland 同时竞争显卡控制权；
虚拟机曾实际观察到黑屏、Treeland 分配缓冲区失败和重复崩溃。
该配置由本仓库的 RPM 单独管理，采用
[Fedora 同类问题的处理方式](https://bugzilla.redhat.com/show_bug.cgi?id=2549227)，
图形登录恢复情况仍以新版 ISO 的实际测试报告为准。

## 桌面软件来源

维护者提供的桌面安装流程分成两个独立 DNF 事务：

```bash
sudo dnf copr enable mozixun/Fedora-DDE-Remix
sudo dnf install dde-desktop-comps
sudo dnf group install dde-desktop
```

DNF 5 的 `group install` 对应桌面组安装操作。comps RPM 先安装本地组元数据，
下一次 DNF 运行才能解析 `dde-desktop` 组。配方保留这个顺序，不维护第二份桌面包清单。
预检从正式 COPR 仓库刷新并安装 `dde-desktop-comps`，要求版本不低于
`6.2.1-7.fc45`。下载后校验固定项目公钥、RPM 签名和版本，记录实际 SHA-256；
镜像内先安装同一份已验证的 comps RPM，再单独安装桌面组。正式仓库缺包或
校验失败会阻止构建，不再回退到旧版 comps 或 `-devel` 分发。

产物的 `comps-input.json` 和 `build-info.json` 记录实际选择的来源、版本及校验值。
安装后直接读取该 RPM 的 comps 元数据，逐一检查 `dde-desktop` 的 mandatory 包已安装；
DNF 即使跳过缺失的组包并返回成功，也不能绕过这项检查。
维护者的新版 `dde-desktop` 组包含 Discover、Discover 的 Flatpak 和 PackageKit
插件以及 `xdg-desktop-portal-dde`。这些软件随组安装保留。文件管理器、schemas
和桌面基础包使用正式 COPR RPM。Live 和硬盘启动的验证记录会包含核心桌面 RPM
的版本与 DNF 来源。
早期独立 DFM 临时包重建的原因、固定输入和验收范围见
[桌面插件故障与临时补丁报告](DDE-HOTFIX-20261127.md)。

### 安装后默认保留 COPR

从 45.20261127.1 起，配方将 Fedora Remix DDE 的源文件与已核验公钥纳入
`fedora-dde-remix-config` RPM。标准 COPR 仓库 ID 保持为
`copr:copr.fedorainfracloud.org:mozixun:Fedora-DDE-Remix`，默认启用，并保留
`gpgcheck=1` 和 `sslverify=1`。地址使用 `$releasever`、`$basearch`；安装目标
移除 Live 安装器时不会移除配置 RPM。构建检查实际 payload 的配置和 RPM 归属，
安装后系统测试再用 DNF 检查源确实处于启用状态。

### 0.4.0 安装器与容量策略

新入口由 Live 用户运行 Qt，安装由 Anaconda 的 Live 源和 Boss 队列完成。
ISO 构建只核对安装器 RPM 的来源、版本身份和 ISO 产物结构，不解析安装器内部文件列表、
会话请求或规划实现。旧制品的安装、加密和登录记录保留在下文，不能用于验收本次迁移。

ESP 新建和复用至少 600 MiB。单独的 `/boot` 至少 2560 MiB。明文根可在 GRUB 支持时
直接容纳启动文件。当前 Fedora GRUB 需要能读取 stage2，通常加密根需要另设未加密的
`/boot`。根下限仍为 12288 MiB。仅三项下限合计已达 15448 MiB，所以十进制 16 GB
用于明文根内 boot 测试。小盘加密门禁使用 16 GiB，并另核实际可用容量及镜像需求。

自动验收先检查小盘加密场景，再检查其余八组。VM 验收把安装器当作产生磁盘产物的工具，
不在安装过程中断言预览模型、动作列表、会话内部状态或 Live 桌面流程；安装完成后移除 ISO，
只核对磁盘上的实际结果。BIOS MBR 场景预先准备已有的 2560 MiB 主分区作为 `/boot`，
安装后核对分区表。加密场景从实际挂载反查 LUKS 物理分区和内部文件系统，独立加密卷
也要通过密钥和挂载验证，不限定 mapper 名称。
验收要求下载的 ISO 匹配校验值和本次构建来源，安装后系统的构建信息与 compose 元数据保持一致。

### 默认壁纸与 Remix 标识

45.20261127.2 使用 `desktop-backgrounds-basic` 提供的 JPEG 壁纸和
`fedora-remix-logos` 的 Remix 标识。配置 RPM 管理 Treeland、appearance DConfig、
GSettings 的默认路径以及 DSysInfo 的 `distribution.info`。镜像和虚拟机的壁纸检查
仅核对系统资源文件、RPM 归属和打包的默认配置，不读取或重置用户的自选壁纸。

系统通用图形资源由 `generic-logos` 提供。正式 `deepin-desktop-base` 自
`2026.10.28-2.fc45` 起依赖虚拟包 `system-logos`，配方可在保留组内软件的情况下
定向替换系统图形资源。[早期临时依赖调整](packaging/hotfix/deepin-desktop-base/README.md)。

45.20261127.3 还临时重建 `deepin-desktop-schemas-6.0.13-1.1.remix1.fc45`：修复
mediakey `away` 键的重复元素，在真实 RPM `%check` 中严格编译全部 schema 和 Go
生成的 override，并将该包自己的背景默认值也改为现存 JPEG。当前使用维护者的
`6.0.13-2.fc45`。镜像和 VM 会读取实际编译缓存，确认
该快捷键 schema 存在并保留原默认值；详见[schemas 临时修复](packaging/hotfix/deepin-desktop-schemas/README.md)。

## Plymouth 开机动画

Live 和安装后的系统均使用 Fedora 提供的 BGRT/Spinner 主题，底部显示
`fedora-remix-logos` 提供的黑色背景 treatment（`Fedora-Remix-Black-Blue.png`）。
普通启动和介质自检都请求图形启动。构建验证 Live initrd 包含动画资源、图形插件
和水印，安装测试核对硬盘系统重建的 initrd。该标识的原始商标许可证随配置 RPM
一并安装。

## Live 登录与 PAM

Live 启动后自动进入 DDE。欢迎页的 **安装 Fedora Remix DDE** 打开图形安装器，
**暂不安装** 进入桌面。稍后仍可通过桌面或应用菜单打开安装器。

临时账户及自动登录、欢迎页和安装授权设置在带 `rd.live.image` 的启动过程中创建，
位于 Live 可写层。欢迎页和桌面入口都使用同一个安装器。安装后的系统通过 DDM
登录用户在向导中创建的账户。

维护者的 DDM `0.5.0-8` 已提供 Fedora 原生 `password-auth` / `postlogin`
配置及 SELinux 会话处理，本仓库不再提供 `/etc/pam.d/system-login` 兼容文件。
构建时核对实际 RPM 中的 PAM 配置，并用实际 PAM 库检查正确密码、错误密码、
未知账户和过期账户。虚拟机检查直接验证安装后硬盘系统的 DDM 密码登录和 PAM，
不再把 Live 桌面、欢迎页或安装过程中的界面状态作为通过条件。

## 构建与产物

推送配方到 `main` 或运行 **Actions → Build Fedora DDE Live ISO → Run workflow**。
工作流在 GitHub hosted 临时 Ubuntu VM 中启动特权 Fedora 45 容器，使用
`livemedia-creator --make-iso --no-virt` 构建 BIOS / UEFI hybrid ISO。
Anaconda 采用目录安装到新创建的临时文件系统镜像，配方不指定物理安装磁盘。

产物包含带日期版本的 ISO、SHA-256 校验文件、包清单、输入提交和构建日志。
ISO 与安装验证证据保留 90 天，构建日志及 RPM 保留 30 天。
实际产物以 Actions 状态为准，提交配方或生成 RPM 不等于 ISO 已经构建成功。

### 虚拟机安装验证

compose 成功后自动调用 **Test ISO installation**。测试下载同一份 ISO 并校验
SHA-256，使用 OVMF UEFI 或 SeaBIOS、独立 sparse qcow2、QEMU 的本地 UNIX 控制接口。
运行前探测 KVM，报告实际使用的加速方式；测试不会传入宿主物理磁盘。

1. 从 ISO 自带 GRUB 启动，只在该次启动中追加串口控制台参数。小盘加密门禁选择介质自检启动项，验证自检输出 `PASS`。
2. 登录 Live 串口并准备一次性虚拟磁盘场景；随后调用安装器生成磁盘。该步骤只负责安装，
   不对安装器内部文件、预览模型、动作列表或会话协议字段做断言。
3. 关机并移除 ISO，从同一个虚拟硬盘启动；加密场景等待 initramfs 口令提示并输入测试口令。
4. 直接检查安装后的磁盘：固件模式、分区表、`/boot` 与 ESP 大小和挂载、根/家文件系统与
   Btrfs 子卷/压缩、swap、保留 home/ESP 身份与 marker 内容。
5. 验证普通用户、wheel 权限、锁定的 root、Live 账户和 Live 会话配置清理、主机名、
   时区、locale、可写根目录、SELinux Enforcing 和安装器包已从目标移除。
6. 加密场景从已挂载的根和 `/home` 反查 LUKS2 分区，检查密钥槽、crypttab 无密钥文件、
   错误口令被拒绝、正确口令可解锁，以及配置和日志不含测试口令；不要求特定 mapper 名称。
7. 新用户经 DDM 输入密码后，要求真实 Wayland/DDE 会话建立、同一次启动内没有新增的
   目标用户 `dde-shell` 崩溃记录，并检查非黑画面持续存在至少 8 秒。保存截图供人工核验；
   仅有 Treeland / DDE Shell 进程不能证明桌面成功，非黑画面本身也不证明全部桌面功能正常。

`.4` 以下九组已完成真实安装、移除 ISO 后的磁盘启动和图形登录。每组实际使用
4 vCPU、8 GiB RAM 和 KVM；这是本轮测试资源，不是经过验证的最低内存要求。

| 场景 | 固件 | 文件系统与布局 | 虚拟磁盘 | `.4` 最终结果 |
| --- | --- | --- | --- | --- |
| `uefi-btrfs` | UEFI | 默认 Btrfs root/home 子卷、独立 `/boot`、ESP | 64 GiB | 通过 |
| `bios-ext4` | BIOS | ext4 根分区、独立 `/boot`、GPT BIOS boot 区 | 64 GiB | 通过 |
| `bios-mbr-ext4` | BIOS | MBR 分区表、ext4 根分区、独立 `/boot` | 64 GiB | 通过 |
| `uefi-xfs-home-swap` | UEFI | XFS 根分区、独立 `/home`、磁盘 swap、`/boot`、ESP | 64 GiB | 同镜像补测通过；原 host 失败保留 |
| `uefi-preserve` | UEFI | 保留已有 home、ESP 及验证文件，在剩余空间安装 | 64 GiB | 通过 |
| `uefi-small` | UEFI | 默认 Btrfs 布局的小容量完整安装 | 16,000,000,000 B | 通过 |
| `uefi-luks-btrfs-small` | UEFI | LUKS2 内 Btrfs root/home，明文 `/boot` 和 ESP | 16,000,000,000 B | 通过 |
| `bios-luks-ext4` | BIOS | GPT、LUKS2 内 ext4 根与 home，明文 `/boot` | 64 GiB | 通过 |
| `uefi-luks-xfs` | UEFI | LUKS2 内 XFS 根与 home，明文 `/boot` 和 ESP | 64 GiB | 通过 |

测试保存阶段日志、截图、ISO 校验值和 JSON 报告；失败仍上传诊断。
测试账户只在这次虚拟机安装中创建，不写入正式 ISO。自动检查的范围以实际
完成的报告为准；这九组通过安装器产生磁盘，再直接检查安装后的产物，没有宣称整个
安装 GUI 已逐页点选，也不检查安装器内部实现细节。实体硬件、Secure Boot、aarch64、4Kn、多磁盘、
已有加密分区复用、实际 rescue 启动和内核升级后启动不在这组已通过范围内。
保留 home/ESP 验证了 UUID、PARTUUID、起止扇区与 marker 文件内容，未对原有
UID/GID、mode、ACL、xattrs 作完整前后比较。

加密场景先移除 ISO 并从真实 initramfs 口令提示解锁启动，再在安装后的系统中从
实际挂载反查 LUKS2 卷，检查错误口令被拒绝、正确口令可用、crypttab 不含密钥文件、
目标配置和日志不含测试口令。没有把负例检查写成启动界面输入错误口令的测试。
两组 16 GB 成功结果也不是所有未来 payload 的容量承诺，安装前仍执行实际空间检查。

如需对同一镜像重试，在 **Test ISO installation → Run workflow** 填入构建
run ID 和完整 ISO artifact 名称；`scenario` 默认 `all`，也可选一组分区。
控制器改动不会自动触发重新 compose。
本次 `validate-iso4-20261127` 专用的临时 push 补测入口已停用；常规测试入口仅保留
带明确 ISO 输入的 workflow_call / workflow_dispatch。

诊断选项 `continue-after-desktop-failure` 默认关闭。显式开启时，桌面失败仍被
记录，并允许继续收集独立的实际安装、分区和磁盘启动结果；任何桌面失败都会
令总结果失败，不能据此认定正式验收通过。正常 compose 后的自动验收保持严格模式。

每次 ISO 构建检出安装器 `main` 当时的最新提交。工作流使用这次检出的 SHA，
并将其写入构建摘要和 `build-info.json`。每次从该提交构建 RPM，运行安装器包自身测试，
核对二进制包和源码包的身份与摘要。ISO-Build 不再解包检查安装器内部文件或预演其请求。
自动验收再比对 ISO 和安装器的两个提交。Fedora 与 COPR 软件包取自构建时的软件源，
实际版本记录在产物的 RPM manifest 中。

本地构建使用可丢弃的构建 VM。将本仓库挂载到 `/workspace:ro`，将安装器 checkout
挂载到 `/installer:ro`，提供独立 `/work` 与 `/output` 目录。构建脚本以安装器 checkout
的 `HEAD` 为准。在特权 `registry.fedoraproject.org/fedora:45` 容器中运行以下命令。

```bash
FEDORA_DDE_ISO_BUILD=1 bash /workspace/scripts/build.sh
```

本地构建最新版时先检出安装器远端 `main`。复现指定镜像的安装器版本时，检出
`build-info.json` 中的 `installer_commit`。可通过 `INSTALLER_REF` 传入该 SHA 进行校验。

## 维护范围

本仓库管理 ISO 配方、Live 会话与这一版的配置 RPM；安装器改动在安装器仓库维护。
DDE 桌面和 DDM 软件包由 `Deepin-Desktop-Environment` 的维护者负责。ISO 构建工作流
消费已发布的软件包及本文列出的固定临时重建，不自动修改维护仓库或触发 COPR。
另行提交的 SPEC 修复通过独立 PR 审阅，不由 ISO 工作流代替维护者合并与构建。

## 当前交付门槛

`.4` 的九组实际安装证据已完成并可审阅，仍作为独立候选保留。主分支合并及正式
Release 尚待相应批准；现有成功结果不代替合并、发布审阅，也不扩展为上面未测
平台、GUI 路径或维护者新增 SPEC 版本的验收。

## 参考

- [Lorax livemedia-creator](https://weldr.io/lorax/livemedia-creator.html)
- [Fedora 45 Lorax 源码](https://github.com/weldr/lorax/tree/f45-branch)
- [维护者桌面安装说明](https://github.com/Fedora-DDE-Remix/Deepin-Desktop-Environment)
- [Fedora Remix DDE 安装器](https://github.com/Fedora-Remix-DDE/fedora-dde-installer)
