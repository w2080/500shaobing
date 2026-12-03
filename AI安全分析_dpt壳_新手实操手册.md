# DEX 加固壳（dpt-shell）分析与处理手册

> **适用对象**：具备基本命令行能力、希望系统掌握 Android 加固样本静态/动态分析方法的安全研究人员。
> **分析对象**：全文以一个 dpt-shell 加固样本（v1.4.12，包名 `<包名>`，versionCode `291`，arm64-v8a，targetSdk 34）为例。
> **免责声明**：本手册仅用于安全研究、逆向工程学习、教学演示与互操作性研究。禁止用于侵犯他人版权、绕过付费授权、攻击或控制他人设备、窃取数据等违法违规用途；因使用本手册内容所产生的一切后果由使用者自行承担。

---

## 目录
1. 术语
2. 目标壳结构（dpt-shell）
3. 环境与工具
4. 与 AI 协作的提示词模板
5. 实操流程（阶段 0–7）
6. 常见问题与排错
7. 合规与免责

---

## 1. 术语

| 术语 | 说明 |
|---|---|
| DEX | 安卓应用的字节码文件（`classes.dex` 等），业务逻辑所在。 |
| 加固 / 壳 | 对 DEX 加密/隐藏、运行时再解密执行的保护层；dpt-shell 即一种。 |
| 抽取壳 | 仅抽取并加密“方法体（code）”、保留方法结构，运行时逐方法解密回填。 |
| smali | DEX 反汇编得到的类汇编文本，可由 apktool 反编译/回编译。 |
| JNI / .so | 应用内的原生库（`lib*.so`），壳的解密逻辑通常在此。 |
| Frida | 动态插桩框架，可运行时 hook、读写内存、dump DEX。 |
| jadx | 将 DEX 反编译为 Java。 |
| apktool | 将 APK 反编译为 smali+资源，并可回编译。 |
| 重签名 | 修改后的 APK 须以自有证书重新签名方可安装。 |
| adb | 主机与安卓设备通信的命令行工具。 |

---

## 2. 目标壳结构（dpt-shell）

dpt-shell 属于“DEX 加密 + 内存加载”型壳。分析前须明确每个加固环节的作用点，据此决定取数手段。

### 2.1 加固改动点（v1.4.12）
- **Application / ComponentFactory 劫持**：`AndroidManifest` 的 `android:name`、`android:appComponentFactory` 被替换为壳类（本样本 Application 指向 `JaCNWMKLwsXoVHOiEC.B0418739ac950`，ComponentFactory 指向 `C0796b407bb25`）；真实业务 Application 为 `<真实 Application 类>`。
- **加密的 DEX 容器（分两级）**：
  1. APK 内 `assets/m022b99112841a54d.dat`（约 4,131,124 字节）为**自定义加密**容器（非 zip，magic 形如 `02 00 01 00 08 00 00 00`）。
  2. 运行时解密释放为 `/data/data/<pkg>/q4a2413ae53f3/p76e23aa8904ade07.dat`（约 6,847,517 字节），该运行时 `.dat` 为**标准 ZIP**，含 `classes.dex`（6,829,536 字节 / 6502 类 / 38514 方法，业务代码）与 `classes2.dex`（17,756 字节 / 60 类，**诱饵**，方法体基本为 `System.exit`）。
  3. 业务 `classes.dex` 头合法、结构与字符串未加密，但**每个方法的 `insns` 指令字节被逐方法加密**；因此 jadx 仅能看到类结构、字段、字符串与方法签名，方法体不可读。
- **native 解密库**：`assets/l7d6b4da9fe23/arm64/libn8f1ba81e169364c9.so`（约 685,768 字节），含 `JNI_OnLoad` 与 `RegisterNatives` 注册的 11 个函数（`craoc/esi/ia/gap/gdp/rcf/rapn/cbde/rde/ra/clinit`）。
- **InMemoryDexClassLoader**：解密后的 DEX 直接在内存加载执行，不落地。
- **反调试 / 反插桩**：检测 `clock()`、`/proc/self/maps`、`ro.build.version.sdk`；内嵌 ByteHook 对抗 Frida。
- **签名校验**：native 侧按 `app_sign_sha256` 校验，重打包/重签会被拒（表现为 `ra()` 返回 null → 崩溃）。

### 2.2 判定是否为 dpt 加固
```bash
unzip -l <APK> | grep -Ei "assets/|/lib/|\.dat|\.so"
strings -n 8 <APK> | grep -Ei "dpt|InMemoryDex|n8f1ba81e|bitcode"
```
输出中的壳 so、加密 `.dat` 及异常命名的 Application 类名即为 dpt 特征。

### 2.3 难度与产出预期
| 目标 | 可获取内容 | 难度 |
|---|---|---|
| 类结构 / 字符串 / 部分方法体 | jadx 可打开，见字段、签名、常量 | 低（内存 dump） |
| 完整方法体 | 需强制加载全类 dump，或逆 `.so` 的逐方法解密 | 中~高 |
| 去壳后可安装运行的改造包 | 补 stub + 打自毁补丁 + 重签名 | 中 |

---

## 3. 环境与工具

### 3.1 设备方案
| 方案 | 可达到的阶段 | 说明 |
|---|---|---|
| 真机 arm64 + root | 全流程 | 首选。 |
| 高版本 x86 模拟器（如 MuMu，Android 12） | 跑壳 + dump | 经 ARM 翻译运行 dpt，实测可行。 |
| houdini 翻译的部分模拟器 | 常失败 | 多出现 `Frida: Unable to locate the libc` / `SIGABRT`，arm64 注入失败；且 x86_64 宿主中运行 >API27 的 arm64 guest 会 panic。 |
| 旧 arm64 映像（Android 8.1 / API27） | 可 dump | 用于 `.so` 逆向阶段即可，业务 App 可能因 targetSdk34 不完整。 |

### 3.2 工具清单
| 工具 | 用途 | 获取 |
|---|---|---|
| adb | 设备通信 | Android SDK platform-tools |
| frida-server | 设备端插桩服务 | 版本须与主机端 frida 一致 |
| frida / frida-dexdump | dump 内存 DEX | `pip install frida==<与 server 同版> frida-tools frida-dexdump` |
| jadx | DEX → Java | github skylot/jadx |
| apktool | 反编译/回编译 APK | apktool 官方 |
| build-tools（d8 / zipalign / apksigner） | 编译 dex / 对齐 / 签名 | Android SDK build-tools |
| keytool | 生成签名证书 | 随 JDK |
| Ghidra（可选） | 反编译 `.so` | 需 JDK21 |
| dex2jar + CFR（可选） | jadx 失败时补全反编译 | 官方发布 |

### 3.3 版本匹配注意事项
- frida-server 与主机端 frida 版本必须一致（例：均为 `17.2.0`），否则出现协议/连接错误。
- 安装 `frida-dexdump` 可能连带升级 frida，需再次 `pip install frida==17.2.0` 对齐。
- jadx 解析抽取壳未填方法会报大量 `newPosition > limit`，属预期（见阶段 3）。

### 3.4 配套下载清单（arm64 + root 环境）
| 用途 | 下载链接 | 说明 |
|---|---|---|
| Android CLI / cmdline-tools | https://dl.google.com/android/repository/commandlinetools-win-16111833_latest.zip | 提供 `android` / `sdkmanager` / `avdmanager`；解压后须形成 `<SDK>\cmdline-tools\latest\bin\sdkmanager.bat` 层级。 |
| Emulator 34.2.16 | https://dl.google.com/android/repository/emulator-windows_x64-12038310.zip | build_id `12038310`；SHA-256 `fbc546728e5c08924b2b0a7f1922df0696fde440f44ceaf5da908942774dd1b3`；置于 `<SDK>\emulator`，启动须带 `-qemu -machine virt`。 |
| API 27 arm64-v8a 系统镜像 | https://dl.google.com/android/repository/sys-img/google_apis/arm64-v8a-27_r03.zip | 解压至 `<SDK>\system-images\android-27\google_apis\arm64-v8a\`，`source.properties` 须直接位于该目录。 |
| frida-server 17.2.0 arm64 | https://github.com/frida/frida/releases/download/17.2.0/frida-server-17.2.0-android-arm64.xz | 解压后 52,010,736 字节（ELF AArch64）；push 至 `/data/local/tmp/frida-server`，`chmod 755` 后 `-D` 启动；须与主机端 frida 17.2.0 匹配。 |

> 上述四件为配套版本（Emulator 34.2.16 / build_id 12038310 / API27 arm64 镜像 / frida-server 17.2.0），替换任一版本易导致不兼容。

---

## 4. 与 AI 协作的提示词模板

采用“先设角色、再逐步投喂日志”的方式可提升诊断质量。以下为可复用模板。

### 4.1 角色与约束
```
你是一名 Android 逆向工程师。请以可操作的方式逐步说明：
①每步目的；②完整可复制的命令；③可能的报错与解决。不要跳步，术语需可查证。
目标：安全分析一个 dpt-shell 加固样本、理解其保护机制并还原方法体。设备为 <设备描述>。
```

### 4.2 报错诊断
```
第 X 步执行 `<命令>` 报错：
<完整报错/日志>
请判断根因，给出 1~3 个修复方案并注明各自副作用。
```

### 4.3 脱敏约束
```
涉及真实 IP / 设备号 / 服务器地址 / 密钥时，一律用 <SERVER_IP>/<DEVICE_ID>/<KEY> 占位，不写入命令或代码。
```

---

## 5. 实操流程（阶段 0–7）

> 命令约定：`<APK>` = `app_v1.4.12_original.apk`，`<PKG>` = `<包名>`，`<设备>` = 模拟器/真机连接（如 `192.168.x.x:5555`）。

### 阶段 0：样本准备与侦察
确认加固类型、包名、版本、ABI。
```bash
adb -s <设备> install -r <APK>
adb -s <设备> shell dumpsys package <PKG> | findstr /i "versionName versionCode"
unzip -o <APK> -d apk_unzip
```
```
提示词：解压 APK 后出现 assets/l7d6b4da9fe23/arm64/libn8f1ba81e169364c9.so、一个加密 .dat 及异常命名的 Application 类。
请判断是否为 dpt-shell 加固，并说明其 DEX 保护原理。
```

### 阶段 1：root 与 Frida 部署
使设备可被 Frida 注入并 dump 内存。
```bash
adb -s <设备> root
adb -s <设备> push frida-server-17.2.0-android-<abi> /data/local/tmp/fs
adb -s <设备> shell "chmod 755 /data/local/tmp/fs"
adb -s <设备> shell "/data/local/tmp/fs &"        # 或 Start-Process 常驻
adb forward tcp:27042 tcp:27042
frida-ps -H 127.0.0.1:27042                        # 可列出进程即成功
```
常见问题：`Frida: Unable to locate the libc`（houdini 设备）→ 改真机/高版本模拟器；`version mismatch` → 对齐版本。

### 阶段 2：脱壳 dump（三种手段）

**方法 A：frida-dexdump**
```bash
adb -s <设备> shell monkey -p <PKG> -c android.intent.category.LAUNCHER 1
python -m frida_dexdump -H 127.0.0.1:27042 -p <pid>   # pid 由 frida-ps 获取
```
导出多个 dex。本样本中 `classes.dex`（6829536 字节）通常为加密原样（jadx 报错）；可读的一份是经 quickening 处理后的副本，两者不可混淆。

**方法 B：强制加载全类（取最全方法体）**
令 Application 对全部类执行 `loadClass`，触发壳逐类解密，再 dump 对应内存。这是获取本样本 30986 个方法中约 30931 个明文的可行方式；不做此步时 App 约 4 秒即因 `WorkManager is already initialized` 崩溃，仅解出约一半。
```
提示词：写一个 Frida 脚本：附加到 <PKG>，取得 Application 的 ClassLoader，遍历 DEX 内全部类名并 loadClass(resolve=false) 触发 dpt 逐类解密；
同时给出从 /proc/self/maps 定位该 .dat 的 rw 映射并 dump 的方法。
```

**方法 C：运行时内存 dump（COW 明文）**
壳将解密后的方法体写入 `.dat` 的私有可写映射（`rw-p`），直接读取进程内存即可，无需逆 native、不触发 hook 检测。
```bash
adb -s <设备> shell "cat /proc/<pid>/maps | grep p76e23aa8904ade07.dat"    # 取 rw-p 段 start-end
# 按 bs=4096、skip=start/4096、count=(end-start)/4096 dump /proc/<pid>/mem
```

> 反插桩提示：直接 hook `cbde/rde/ia` 会触发壳检测（`cbde` 一挂即 `SIGILL(ILL_ILLOPC, base+0x9ba10)`）；in-process frida-gadget（LD_PRELOAD）亦被拒。优先使用内存 dump / forceload，而非硬 hook。

### 阶段 3：修复 DEX 头并反编译
dump 出的 dex 头校验常已损坏，需先修复。
顺序固定：`file_size(0x20)` 改为实际长度 → 重算 **SHA1 写入 0x0C..0x20**（覆盖 `[32, filesize)`）→ 再重算 **Adler32 写入 0x08..0x0C**（覆盖 `[12, filesize)`）。顺序颠倒校验仍错。
```
提示词：jadx 报 "Bad dex file checksum: got 0x... expected 0x..."。用 python 写修复脚本：改偏移 0x20 的 file_size 为实际长度，重算 SHA1 写 12..32，再重算 Adler32 写 8..12（顺序须先 SHA1 后 Adler）。
```
- 若 jadx 卡死或漏方法，用 `dex2jar` 转 jar 后以 `CFR 0.152` 补全反编译。
- `newPosition > limit` 说明方法体属抽取/加密，修头无法解决，须借助阶段 2 的 dump 或阶段 6。

### 阶段 4：去壳重建可安装包
将壳剥离，生成可正常运行安装的包（本样本实测可行）。按序：
1. `apktool d -s <APK>`（`-s` 保留原始 dex）。
2. 将 `classes.dex` 替换为 dump 的明文 dex（6829536 那份）；保留 helper `classes2.dex`（364 类，avm/mcu/root 桥接）。注意：原 `classes.dex` 实为「6 类壳 Dex + 内嵌 zip（`i11111i111.zip`）+ 真实 Dex」的拼接，zip 内除真实 dex 外另有 17756 字节诱饵 `classes2.dex`（方法体全为 `System.exit`），须丢弃。
3. 修改 Manifest：`android:name` 改为真实 Application `<真实 Application 类>`，删除 `android:appComponentFactory`。
4. 补 packer stub：业务类 `<clinit>` 中被壳注入 `Class.forName("<壳包>.Ad36a89650086")...invoke("clinit")`（`UghB()` 以 XOR(0x68) 解码类名/方法名，涉及多个类），删壳后会 `ClassNotFoundException`。需补一个同名空类（作为额外 `classes3.dex`）。壳包名可由原 `classes.dex` 正则 `L([A-Za-z0-9_/$]+)/Ad36a89650086;` 提取（勿用 `rfind("L")`）。
5. 打自毁补丁：壳在启动时自毁。主路径 `lp4.invoke()` = `killProcess(Process.myPid()); System.exit(17)`；另有 `qf0.uncaughtException → exit(10)`、`gf/jh0 → killProcess` 等路径。将 `lp4.invoke()` 方法体改为 `const/4 v0,0x0; return-object v0`。
6. `apktool b` 回编译并用自有证书重签名（若安全软件/EDR 按扩展名拦截 `.keystore/.p12`，改建为无扩展名 PKCS12，如 `mykey`）：
```bash
keytool -genkeypair -v -keystore mykey -storetype PKCS12 -alias sign -storepass android -keypass android -dname "CN=test"
zipalign -p -f 4 app_unsigned.apk app_aligned.apk
apksigner sign --ks mykey --ks-key-alias sign --ks-pass pass:android --key-pass pass:android --out app_signed.apk app_aligned.apk
adb -s <设备> install -r app_signed.apk
```
```
提示词：apktool 解包去壳后可安装包启动崩溃：FATAL ClassNotFoundException: <壳包>.Ad36a89650086，栈在某 Provider.<clinit>。
请说明系业务类静态初始化注入了对壳类的调用，并给出补同名空 stub 类的做法。
```

### 阶段 5：安装验证
```bash
adb -s <设备> install -r app_signed.apk
adb -s <设备> logcat -c; adb -s <设备> shell monkey -p <PKG> -c android.intent.category.LAUNCHER 1
adb -s <设备> logcat -d | findstr /i "FATAL AndroidRuntime"
```
若出现崩溃，按第 6 节排错。

### 阶段 6（进阶）：静态逆向 `.so`
目标：理解或离线复现逐方法解密，或提取 `.bitcode` / 注册函数。可得到最全、最干净的明文方法体。
背景（v1.4.12）：`assets/l7d6b4da9fe23/arm64/libn8f1ba81e169364c9.so`（约 685,768B，ELF64 AArch64，stripped，仅导出 `JNI_OnLoad@0x9c9e0`、`JNI_OnUnload`）。其中 **`.bitcode`（VA `0x9b6a8`，size `0x4910`，ALLOC|EXEC）** 文件内为高熵密文，而 `JNI_OnLoad` 地址落于该段 ⇒ 加载时自解密。

**步骤 0 · 提取 so**
```bash
unzip -o app_v1.4.12_original.apk 'assets/l7d6b4da9fe23/arm64/*' -d out/
```

**步骤 1 · 确认 `.bitcode` 为密文并运行期回填**
- capstone/objdump 反汇编 `.bitcode` ≈ 0 条合法指令（高熵）→ 确认为密文。
- Frida 在进程启动后读取该段内存（此时为合法 arm64），按 `文件偏移 = 段VA − 加载基址` 回填 ELF，得 `lib_decrypted.so`。
- 回填后 capstone 可正常反汇编、地址处为合理函数 → 供 Ghidra 使用。未回填时 Ghidra 中该段不可反编译。

**步骤 2 · Ghidra 导入**
1. `File → Import File` 选 `lib_decrypted.so`；Language `AARCH64:LE:64:v8A`，`Options → Base Address` 填 `0x100000`。
2. `Analysis → Auto Analyze`（默认）。
3. 于 `Decompiler` 或 `.dynsym` 定位 `JNI_OnLoad`（地址 `0x9c9e0`）。

**步骤 3 · 经 `RegisterNatives` 取得 11 个 native**
- 在 `JNI_OnLoad` 反编译中定位 `RegisterNatives`，第三参数为 `JNINativeMethod[]`（`{name, signature, fnPtr}`）。
- 读出“方法名 → 函数指针”，本样本共 11 个：`craoc / esi / ia / gap / gdp / rcf / rapn / cbde / rde / ra / clinit`。
- 逐个 fnPtr `Go To` 进入并按名 `Rename Function`。

**步骤 4 · 梳理“读 asset → 解密 → 写 .dat”链路**
- `ia`（≈`FUN_19c5d4`）：读 asset，调 `FUN_19e370`（minizip 取 `classes.dex`）、`FUN_1482ac`（inflate）、`FUN_19c820`（建表）、`FUN_19de54`（写 `/data/data/<pkg>/q4a2413ae53f3/p76e23aa8904ade07.dat`）。
- `cbde` / `rde`：构造/注入 `DexPathList`、`makeDexElements/makePathElements`、`DexPathList$Element`、`BaseDexClassLoader`（内嵌 ByteHook）。
- `esi` / `ra` / `craoc`：修改 `ActivityThread` 的 `AppBindData`。
- `clinit`：返回/校验类杂项。

**步骤 5 · 定位逐方法 insns 解密函数**
- `FUN_19b834` 使用 vtable 调用（`*p+0x558/0x560/0x568/0x570`），邻近 `clock()`×2（反调试）。
- 特征：每方法密钥随方法/偏移变化、无明显周期；常见为 `key = PRNG(seed ^ method_index)` 的流密码或 RC4/AES。
- Ghidra 定位：
  - `Search → For Scalars`：256 项常量表→RC4（256 字节 S 盒）；AES S-box→AES。
  - `Search → Program Text`：`EOR` 指令簇（逐字节异或点）。
  - Xref（`Ctrl+Shift+F`）`clock` 调用点，圈定反调试区，解密逻辑通常在其附近。

**步骤 6 · 收尾（二选一）**
- A. 已逆清算法：写脚本对 `.dat` 中 `classes.dex` 每个 `code_item.insns` 离线解密，得全量明文 dex。
- B. 混淆过重：改用阶段 2 的内存 dump + forceload 取明文，`.so` 逆向仅用于理解机制。

```
提示词（Ghidra）：libn8f1...so（ELF AArch64，base 0x100000），JNI_OnLoad 经 RegisterNatives 注册 11 个 native。
①如何顺 JNINativeMethod[] 读出函数指针并改名；②某函数用 vtable(*p+0x558..0x570) 且邻近 clock() 反调试，如何定位其逐方法解密逻辑；③如何用 Search→Scalars 找 256 项表判断 RC4/AES、Search Text 找 EOR 簇。
```

### 阶段 7（可选）：功能门控分析 / 服务器地址替换
> 前提：在阶段 4 完成「去壳+补桩+自毁补丁」的解包工程上进行；否则重签会被 native 签名校验拒绝（`ra()`=null 崩溃）。仅用于自有或已授权样本的安全分析 / 互操作性研究。

**7-A. features 功能门控**
1. 门控点（v1.4.12）：
   - `k01`：静态特征集合 `k01.c`（volatile `Set`）+ `k01.d()`（认证标志，`i!=3`）。
   - `SettingsFragment.s(Set,String,boolean)`：决定设置区域显隐；调用点如 `SettingsFragment.java:4457`（advancedSettings / paidSettings）、`:4737`（rtmpSettings）；`DashcamFragment.java:295` 控制 RTMP 控件。
   - feature 码：`advancedSettings / paidSettings / rtmpSettings / mirror / fullFrame / motionMonitor / externalStorage / logUpload / testUpdate`。
2. 判定逻辑分析：`k01` 的 `<clinit>`/`b()`（`Set.contains` 决定门控走向）、`k01.d()`、`SettingsFragment.s(...)`、`on0.g()`（认证有效期时间戳）、`res/values/strings.xml`（界面授权状态/有效期展示文案）。
3. 授权缓存构成与自校验（`device_auth` / JWT）：
   - `device_auth` key：`jwt, device_id, features_json, jwt_exp_seconds, advanced_active(+_known), advanced_expire_*, server_time_*`。
   - `on0.o()` 校验：`jwt` 可解析、`device_id==payload.sub`、`features_json(JSON 数组)==payload.features`、`jwt_exp_seconds==payload.exp>0`；一致方有效，否则 `on0.k` 清空全部 key。
   - 信任模型弱点：客户端取 JWT 通常仅 `Base64` 解码 payload、不校验签名（`n03.H` 仅 `Base64.getUrlDecoder().decode(parts[1])`）；payload 结构为 `{sub, features, exp, iat}`。理解该结构即可解释其自校验约束。

**7-B. 服务器地址替换**
1. 在唯一 URL 入口统一替换（避免逐处改动）：解析入口 `rp1.c(String)->HttpUrl`、请求构建 `mb1.B(String)`、及 `wq4.l1(...)`。于两处入口注入 `rewrite(String)`：业务域名→自建 `BASE`；其余厂商域（telemetry/更新/LUT 等）→ 死地址（如 `127.0.0.1:1`）；上传类端点（`/device/log/upload`、`/device/voltage/report`、`/device/blindspot`）→ no-op 死地址。`Application.onCreate` 注入 `init(Context)`（从 SharedPreferences 读 BASE）。
2. 必须用 `String.replace`，禁用 `substring`：以 `indexOf("/app/view-luts/")` 等取子串，命中不到会抛 `StringIndexOutOfBoundsException（length=..; index=-1）` 并中断请求协程。
3. 自建服务端需实现的端点：`/device/auth`（回 `{deviceId, features, token/jwt, exp}`）、`/device/announcement`、`/device/rtmp/live`（下发 `rtmpUrl/streamKey/playPath/rtmpPort`）、`/device/redeem`、`/device/log/upload`（可空）、局域网 `/v1/*`；并配套 RTMP 转发（nginx-rtmp / node-media-server）。
4. 设备 ID 与推流名对齐（多机必需）：`device_auth.sub`/`deviceId` 为设备标识；`/device/auth` 请求携带 `deviceId`，服务端取 `deviceId = body.deviceId || Bearer 反查 || 随机`；`/device/rtmp/live` 按 token/deviceId 精确匹配并下发同一 `streamName`；播放端按同一 key 拉流。
5. 证书：BASE 使用 `https` 且自签时，设备须信任对应 CA（root 安装系统 CA，或 App 内 `network_security_config` 信任 user CA）；使用 `http` 无证书问题，但需 App 允许明文（`usesCleartextTraffic`）。

```
提示词：features 门控 + 写死云端的 App，已去壳得可编译工程。请：①定位“特征集合/Settings 显隐/认证有效期”门控点并分析判定逻辑；②说明其 JWT 信任模型（仅 Base64 解码不验签的弱点）及 payload 与 features_json 的一致性约束；③如何在唯一 URL 解析入口用 String.replace 统一 rewrite。
```

---

## 6. 常见问题与排错

| 现象 | 根因 | 处理 |
|---|---|---|
| dump 的 dex jadx 打不开 / `Bad dex checksum` | dex 头校验坏 | 修 file_size(0x20) + SHA1(0x0C..0x20) + Adler32(0x08..0x0C)，顺序先 SHA1 后 Adler |
| jadx 大量 `newPosition > limit` | 抽取壳方法体未填 | forceload 全类后 dump，或逆 `.so` |
| frida 注入即 `SIGABRT` / `Unable to locate the libc` | houdini / 反插桩 | 改真机或高版本模拟器；`cbde` 挂载即 `SIGILL(base+0x9ba10)`，优先内存 dump，不做 hook |
| 重签包启动崩 / `ra()` 返回 null / NPE 于 installProvider | 壳签名校验 | 补 stub + 自毁补丁；仍不行改用真机去壳 |
| `ClassNotFoundException ... 壳类` | 删壳后 `<clinit>` 缺类 | 补 packer stub 空类 |
| 启动瞬间 `SIGKILL` / `exit(17)` | 壳自毁 | patch `lp4.invoke()`（另含 `qf0` exit(10)、`gf/jh0` killProcess 等路径） |
| `WorkManager is already initialized` | 业务/壳双初始化 | 删 `WorkManagerInitializer` meta-data 或单次初始化 |
| Compose `VerifyError: register vXX has type ... expected Integer` | 直接改混淆 Compose 寄存器冲突 | 不改内部方法，改最外层 `setContent` 叠加原生 UI |
| apktool 改 smali 不生效 | 复用 build 缓存 | 先删 `build/` 再 `apktool b` |
| apksigner `header mismatch` | 追加了额外 dex | 良性告警，可忽略 |
| 安全软件/EDR 拦截 `.keystore/.p12` | 扩展名策略 | 改用无扩展名 PKCS12 |
| 纯 x86_64 宿主中 arm64 guest 启动 panic | 交叉架构 | 用真 arm64 设备或高版本 arm64 镜像 + root |


