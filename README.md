# 评 HachimiLoader：一个给崩溃日志上 AES-256-GCM、给核心载荷上 16 字节滚动异或、连 `system("pause")` 都要异或 `0x7A` 的 30.5 MB VMP 充气启动器

如果你在硬盘里看到一个 **30.5 MB** 的 Windows 启动器，带着 `requireAdministrator` 盾牌、套着全套 VMProtect 3.x 节区（`.py<`、`.[9o`、`._pq`、`._XD`）、界面还有暗黑/浅色自适配和圆角毛玻璃，第一反应多半是肃然起敬：这玩意里面怕不是塞了一套自研虚拟化引擎外加半个 Chromium。

直到我们把它扔进调试器，在第 1 普朗克时间里顺着 `TLS[0]` 出口扒掉这层 30 MB 的充气装甲——

然后场面瞬间就令人蒙古了：**整个启动器的用户代码实际不到几百 KB，剩下将近 29 MB 全是 VMP 自己给自己吹起来的空气包装袋**，而且作者在整套安全架构里的资源分配方式，简直像是一个给家门口快递盒配了指纹保险箱、转头把大门钥匙用透明胶带粘在门牌号下面的当代行为艺术家。

本仓库是 `HachimiLoader` 及全套内嵌/云端 Native 二进制（主启动器 + `libloader.dll` + `upd.exe` + 云端 JNI 叠加层库 `hachimi.dll`）的 **零混淆、完整可编译 C++20 / Win32 源码重建工程**。先把这台充气装甲车拆开锐评一遍，再把怎么从源码干净编译的说明放在后面。

---

## 初见端倪：30.5 MB 里有 29 MB 是空气

先报一下原版 PE32+（`x86_64`，MinGW-w64 **GCC 16.2.0** 编译，无数字签名）的出厂体检表：

| 节区 / 资产 | 体积 | 里面到底装了什么 |
|---|---:|---|
| `.text`（业务代码） | ~720 KB | 真正干活的启动器逻辑（`0x1000..0xb3fff`）+ MinGW/libstdc++ 运行库 |
| `.py<`（VMP 变异段） | ~305 KB | 变异层，但所有 `FF 15` API 调用和 `.rdata` 字符串引用全裸奔 |
| `.[9o`（VMP 虚拟化段） | **17.1 MB** | 重度虚拟化大块头，`.text` 里一共 673 处跳进来 |
| `._XD`（VMP 壳段） | **29.1 MB**（虚拟大小） | 解压器、VM Handler、Import/TLS 目录 |
| `RCDATA 101` (`libloader.dll`) | 155 KB | 注入 JVM 用的桥接 DLL（套了一层 16 字节异或壳） |
| `RCDATA 102` (`upd.exe`) | 130 KB | 自更新小工具，甚至连壳都懒得套，明文躺着 |
| `RCDATA 103 / 104` | ~1.8 MB | 两套内嵌 TTF 字体 |
| 云端 `hachimi.dll` | **21.1 MB** | 干的事是调 `SetWindowDisplayAffinity`，体积堪比小型游戏引擎 |

你没看错。真正写给人类看的业务代码，用 MinGW-w64 C++20 原样编译出来不到几百 KB，硬是被 VMP 吹成了 30.5 MB；更离谱的是云端下发的那个 `hachimi.dll`：**21.1 MB**，结果翻开一看，核心功能就是一套 Win32 分层窗口 + `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)`（在 OBS 抓屏时隐藏画面）外加 13 个 JNI 导出。我们用纯 Win32 C++20 把全部 13 个 JNI 方法一字不落地重写编译出来，成品大小 **520 KB**——瘦身率高达 **97.5%**。

至于那层威风凛凛的 `requireAdministrator` 清单和 VMP 脱壳难度：

1. 启动器 Manifest 里写了 `requireAdministrator`，在非管理员环境下加一行 `__COMPAT_LAYER=RunAsInvoker` 直接降权运行，UAC 弹窗连露脸的机会都没有；
2. VMP 的解压入口挂在 `TLS[0]`（`0x02bd1959`），在任何业务代码（甚至 `CRT` 初始化）跑起来之前就会把 `.text`、`.rdata`、`.idata`（全部 443 个 API 槽位）老老实实全解到内存里；
3. 进门把 `PEB.BeingDebugged` 和 `NtGlobalFlag` 清零，卡在 `TLS[0]` 出口一次性转储，387 个业务函数和 443 个 IAT 符号全员裸体出场。

---

## 令人蒙古的加密优先级：日志配金库，载荷配挂锁

如果说整份逆向里有什么东西让笔者对着屏幕沉默了三十秒然后笑出声，那一定是作者的加密美学。在同一个二进制文件里，居然同时住着三套画风横跨三个世纪的密码学方案：

### 1. 给本地崩溃日志（`JLG2`）配瑞士银行金库

当启动器准备往硬盘写一份 `inject-log-YYYYMMDD-HHMMSS.bin` 诊断日志时，作者掏出了极其讲究的现代密码学全家桶：

- Windows CNG `BCrypt` 的 **AES-256-GCM**（`ChainingModeGCM`），每文件 12 字节随机 IV + 16 字节 AuthTag；
- 密钥由 `SHA-256(48字符build-key + "|" + MachineGuid + "|" + 每文件随机盐)` 现场派生；
- 写入前还极其贴心地遍历目标 Minecraft 进程命令行，把 `--accessToken ` 和 `-DToken=` 后面的凭据替换成 `<redacted>`，顺手把 URL 和本地路径也做了脱敏。

写到这里笔者甚至有点肃然起敬：这代码写得工整、克制、有安全意识，甚至还考虑到了用户发日志排错时别把正版登录 Token 泄出去。

### 2. 转头给 34.8 MB 核心云端载荷（`HKC2`）和 `libloader.dll`（`RCDATA_101`）配一把玩具挂锁

然后你往下翻两百行，看看真正值钱的东西——内嵌的 `libloader.dll`（`RCDATA_101`）和云端下发的 307 条目 `HKC2` 载荷容器——是怎么加密的：

```cpp
// 位于 .rdata RVA 0x181d10 的 16 字节固定主密钥，两套容器共用同一把
constexpr uint8_t key16[16] = {
    0x9e, 0x3b, 0x71, 0xc4, 0x28, 0xe5, 0x57, 0x1a,
    0xb6, 0x42, 0xfd, 0x8c, 0x63, 0x0f, 0xd1, 0xa7
};

for (size_t i = 0; i < len; ++i) {
    plain[i] = cipher[i] ^ key16[(i + rot) & 0x0F] ^ static_cast<uint8_t>(i * 0x1F);
}
```

？

你没有看错。**没有 AES，没有 ChaCha20，没有会话密钥派生，甚至连密钥都没换。** `RCDATA_101`（`rot = 0`）和 `HKC2`（每条目一个 `rot ∈ [0..15]`）共用同一把硬编码 16 字节密钥，再异或一个 `i * 0x1F`。

更幽默的是那个 `rot` 一共只有 **16 种可能**。`.class` 文件头永远是 `CA FE BA BE`，`.dll` 永远是 `MZ`，`.png` 永远是 `89 50 4E 47`，`.ttf` 永远是 `00 01 00 00`。拿 0 到 15 穷举一遍，连 CPU 风扇都懒得转一下，不到 1 毫秒，34.8 MB 里的 307 个文件（248 个 `.class` + 1 个 21 MB `.dll` + 58 个资源）整整齐齐原地吐出来，一个字节都不差。

### 3. 给 `system("pause")` 异或 `0x7A`

还没完。在 `.rdata` 里，作者还顺手给一批「敏感字符串」上了单字节异或 `0x7A`（运行时用 SIMD `pxor` 解码）。被重点保护的机密字符串包括但不限于：`JNI_GetCreatedJavaVMs`、`NtUnmapViewOfSection`、`loader.dll`，以及——

```text
0a 1b 0f 09 ^ 0x7a = "paus"
1f          ^ 0x7a = "e"      // -> system("pause")
```

**连 `system("pause")` 的 `"pause"` 五个字母都要拿 SIMD `pxor` 异或 `0x7A` 藏起来。**

给本地日志上 AES-256-GCM，给核心载荷上 16 字节滚动异或，给 `"pause"` 上单字节 `0x7A`——这种安全预算的分配思路，大概相当于给家里的垃圾桶装了虹膜识别锁、把现金装在透明塑料袋里挂门把手上、然后往电饭煲的"煮饭"按钮上贴了张胶布防止小偷知道你会煮饭。

---

## 全身贴满防盗贴纸：`tamper` 遥测、`envgate` 与上古黑名单

启动器在认证接口里附带了一整套看起来非常有牌面的 `tamper` 遥测字段（正常环境上报 `"clean"`），清单列出来像是一篇《Windows 反调试百科全书》目录：

- `peb-debugged` / `ntglobalflag` / `hwbp-dr7` / `foreign-thread` / `timing`
- `image-crc` / `text-patched` / `dos-gone` / `nt-gone` / `header-locked`
- `hypervisor`（`cpuid` leaf 1 bit 31）/ `vm-bios`（读注册表 `SystemManufacturer` 匹配 `VMware`、`VirtualBox`、`QEMU`、`KVM`）
- 注入前 `envgate` 还会遍历自己和目标 Minecraft 进程的模块路径，专门点名查 `frida-agent`、`frida-helper`、`frida-gadget`；
- 云端 21 MB 的 `hachimi.dll` `.rdata` 里甚至明文挂着一份上古进程黑名单：`x64dbg.exe`、`ollydbg.exe`、`idaq64.exe`、`cheatengine-x86_64.exe`、`processhacker.exe`、`frida-server.exe`……

清单写得确实很勤恳，就像一个认认真真把安全博客从头背到尾的优等生。唯一的问题在于：**这些检测全都在 `wWinMain` 和注入点击之后才起床上班**，而整份未加密的 `.text` 和 `.idata` 在 `TLS[0]` 结束的那一刻就已经被从内存里端走了。大门都拆下来搬上货车了，客厅里的红外报警器还在尽职尽责地等小偷进门按"注入"按钮。

---

## 客观说两句人话：哪些地方其实写得不错

骂归骂，拆完 387 个函数之后，有几个工程细节确实是老老实实写出来的，值得单拎出来给个及格分：

1. **浏览器五级降级打开**（`src/common/browser_open.cpp`）：`ShellExecuteW` 失败就依次找 6 条 Edge / Chrome / Firefox 常见安装路径 → `rundll32 url.dll,FileProtocolHandler` → `cmd /c start` → 最后把 URL 写进剪贴板让用户手动粘贴。能把 Windows 奇葩默认浏览器环境考虑到第五层兜底，显然是被真实用户的电脑毒打过的；
2. **SMBIOS HWID 占位过滤**（`src/common/hwid.cpp`）：直接走 `GetSystemFirmwareTable('RSMB')` + `IOCTL_STORAGE_QUERY_PROPERTY`，老老实实过滤了二十多种主板厂糊弄事的 `"To Be Filled By O.E.M."` / `"Default string"` / `"123456789"`；
3. **诊断日志脱敏**（`src/common/logger_jlg2.cpp`）：抓取近 6 小时 Windows Event Log（`EvtQuery`）和命令行排错时，主动把 `--accessToken` 和 `-DToken=` 打码成 `<redacted>`，没顺手偷用户账号（经全量审计，原启动器本身无窃密/远控/持久化后门）。

---

## 重建工程结构与 6 个编译目标

本仓库将原启动器及全部关联原生模块完整重写为**零混淆、无任何加壳、标准 C++20 / Win32 + CMake 工程**，一次构建产出全部 6 个目标：

| 构建目标 | 对应原样本模块 | 职责说明 |
|---|---|---|
| `HachimiLoader.exe` | 主启动器 | Win32/GDI+/DWM 界面、本地 `127.0.0.1` OAuth 回调、DPAPI 会话存储、SMBIOS/磁盘 HWID、`envgate`、`JLG2` 脱敏日志、MC 进程扫描、注入编排、自更新；自动嵌入 `RCDATA 101/102/103/104` |
| `libloader.dll` | `RCDATA 101` | 注入目标 JVM 进程后的 `HKC2` 载荷解包与类桥接 DLL（构建期由 `pack_rcdata101.exe` 加密打包并自检后嵌入主程序） |
| `upd.exe` | `RCDATA 102` | 自更新替换辅助进程（等待主进程退出、原子覆盖、重新拉起并自删） |
| `hachimi.dll` | 云端 JNI 库 | 纯 Win32 C++20 重写，完整实现 `ClassHelper`（6 个）与 `EnvironmentHelper`（7 个 `WDA_EXCLUDEFROMCAPTURE` 叠加层）全部 13 个 JNI native 方法 |
| `pack_rcdata101.exe` | 构建期打包器 | 按原格式（16B Magic + 8B FNV-1a-64 + 滚动 XOR）将 `libloader.dll` 打包为 `rcdata_101.bin` 并做解密往返自检 |
| `test_loader_core.exe` | 自动化测试套件 | 验证 `RCDATA_101` 打包/解包/篡改拒绝、`HKC2` 多旋转偏移解析、`JLG2` 令牌脱敏与 KDF、HWID 占位过滤与本地回调服务 |

```text
.
├── CMakeLists.txt
├── build.ps1
├── include/hachimi/
│   ├── crypto.hpp                # FNV-1a-64 / RCDATA_101 / HKC2 / JLG2 常量与算法
│   └── subsystems.hpp            # 全子系统公共结构与接口声明
├── src/
│   ├── common/                   # config / hwid / envgate / http_client / callback_server
│   │                             # auth_client / browser_open / logger_jlg2 / mc_scanner
│   │                             # injector / updater
│   ├── loader/                   # ui_window.cpp / main.cpp (支持 --list CLI 扫描模式)
│   ├── updater/upd_main.cpp      # upd.exe
│   ├── libloader/libloader_main.cpp
│   ├── hachimi_native/hachimi_native.cpp
│   └── tools/pack_rcdata101.cpp
├── assets/
│   ├── app.manifest
│   ├── resources.rc.in
│   └── fonts/{font_103.ttf, font_104.ttf}
└── tests/test_loader_core.cpp
```

---

## 构建与自测

### 环境要求

- Windows x64
- **MinGW-w64 GCC**（支持 `-std=c++20`）、**CMake >= 3.24**、**Ninja**（置于 `PATH` 中，或通过 `-MinGWBin` / `$env:MINGW_BIN` 指定）
- **JDK**（配置 `JAVA_HOME`，用于定位 `jni.h` 编译 `hachimi.dll`）

### 一键编译并运行测试

```powershell
git clone https://github.com/C0rgiTech/openhachimi-loader-rebuild.git
cd openhachimi-loader-rebuild
.\build.ps1 -Clean
```

或者直接使用 CMake + Ninja：

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build -j 8
.\build\test_loader_core.exe
.\build\HachimiLoader.exe --list
```

> 默认运行完全自包含的合成样本测试（`RCDATA_101` 往返与篡改拦截、`HKC2` 多旋转偏移解析、`JLG2` 凭据脱敏与 KDF、HWID 与本地回调服务）。如需对外部提取样本做额外校验，可通过环境变量 `HACHIMI_SAMPLE_RCDATA101` / `HACHIMI_SAMPLE_HKC2` 指定文件路径。

---

## 许可

本项目按仓库内 `LICENSE`（MIT License）发布，仅用于逆向工程结构研究与二进制兼容性分析。
