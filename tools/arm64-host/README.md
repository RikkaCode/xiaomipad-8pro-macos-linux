<!-- SPDX-License-Identifier: BSD-2-Clause-Patent -->
# `tools/arm64-host` — Ubuntu ARM64 主机构建原型归档

本目录是个人 fork 分支 `port/arm64-host`（基于上游 `v2.4.2` / `52775f7`）中归档的 **Ubuntu ARM64 非特权主机构建实验原型**（对应上游设计提案：[counhopig/xiaomipad-8pro-macos-linux#240](https://github.com/counhopig/xiaomipad-8pro-macos-linux/issues/240)）。

> **定位与边界**
> - 本目录保存已验收的 ARM64 原型脚本、库与离线回归测试，**不承诺一键完成整机制作**。
> - 既往端到端收口采用了官方 `tools/installer-pack --native`。
> - 本原型**未做过全新安装（clean install）验证**。
> - 所有写入目录（`--output-dir`、`--work-dir`、`--log-dir` 等）**必须位于当前 Git 仓库根目录之外**，代码与测试会在写入前强制拦截任何落入仓内的路径。

---

## 1. 可执行入口清单（8 个 CLI + 测试入口）

各入口内部默认按脚本位置自动解析当前 checkout 仓库根作为只读 `--release-dir`（支持显式 `--release-dir <path>` 覆盖），无需外部 `PYTHONPATH`，`stdout` 输出纯净 JSON：

| 入口脚本 | 职责 |
| --- | --- |
| `scripts/build-arm64-native-tools.py` | 按 `pins/image-tools.lock.toml` 原生编译 ARM64 工具（`macho-inventory`、`blkstream-host`、`mkapfs`、`apfsck`，以及可选隔离用 `apfs.ko` 产物，绝不加载到宿主机）；支持 `--reproduce-tarball` 经 `git archive \| gzip -n -9` 离线复现并校验锁定源码包 SHA-256。 |
| `scripts/apfs-backend-cli.py` | 非特权纯用户态 APFS 后端：`verify-manifest`、`format`、`format-isc --verify-slot-bounds`（无 `unshare -r`）、`inspect`、`check`、`inventory`、`verify-ko`（显式拒收发行版 `apfs 0.3.18` 与 `/lib/modules`）。 |
| `scripts/apfs-qemu-experiment.py` | TCG 双一次性来宾单卷 APFS 读写闭环（来宾 1 写入、来宾 2 块层 `readonly=on` 只读复核、宿主机 `apfsck` 与镜像 SHA-256 不变校验）；提供 `extract-raw-image`、`lock-guest`、`run` 子命令。 |
| `scripts/apfs-multivolume-experiment.py` | TCG 双一次性来宾多卷闭环（主容器 `System 0` 占位 / `Data 1` / `Preboot 2` + 独立 `Project 0`，严格对齐 `board.toml` UUID），含全维度元数据校验、5 路径前置校验与发布中途回滚。 |
| `scripts/arm64-system-disk.py` | 系统盘布局组装与复核：`--mode synthetic` 合成全链路 + 官方 `PersistOverlay`（`StoreImage.pages()` / RAW bitmap 回读）；`--mode release-26c62 --os-apfs-image ...` 以严格只读源容器组装 GPT/iSC/四卷组布局并保留原 `System` 卷与快照（未填充阶段显式标 `installable: false`）。 |
| `scripts/arm64-collection-link.py` | 内核集合离线链接与 `MH_FILESET` 深度回读（对齐 `builder/out/k27/kernel.macho`、`/build/builder`、`liblzfse.so.1`、`PROJECT_REVISION=52775f7a4c3f`、`BOARD=piano` 与 `collection.py --persistent-data`），支持 `existing-stage`（零嵌套 `bwrap`）、`bwrap`、`sandbox-rewrite` 与 `--verify-existing`。 |
| `scripts/arm64-populate-volumes.py` | 隔离来宾卷内容填充与独立只读重启验证：对 `--base-disk` 全程只读并做保稀疏拷贝（`SEEK_DATA`/`SEEK_HOLE`），强制逐卷串行挂载；`--mode synthetic` 打包离线 `setfattr`/`getfattr` 与 ARM64 `PT_INTERP` 动态库验证 xattr；`--mode release-26c62` 零合成混入，使用只读 `SystemOS`/`AppOS` Cryptex、`Data`/`Project` overlay TAR、官方 `system-cryptex.sh`/`data-template.sh` 与离线 GNU `tar` 1.35。 |
| `scripts/arm64-usb-bundle.py` | 版本 2 Trust Cache、`PersistOverlay` 与 `tools/installer-pack` 格式 2 USB 升级包预检/封装/只读复核（`--verify-bundle`）；默认 `--require-firmware` 强制要求全部 17 项锁定 ESP 固件齐全，缺项即 fail-closed 拒发并列出缺失路径。 |
| `tests/run_all.py` | 统一离线测试入口（默认完全无痕，临时日志写入自动清理的仓外临时目录；可选 `--log-dir <仓外目录>` 持久保存）。 |

---

## 2. 依赖与示例命令（均假定在仓库根目录执行）

### 2.1 运行依赖
- **离线测试与基础原生编译**：`python3`（>= 3.12）、C 编译器、`git`、`patch`、`gzip`（Ubuntu ARM64 完整编译另需 `build-essential`、`libc6-dev`、`linux-libc-dev`；可选编译隔离来宾 `apfs.ko` 产物需匹配内核头文件，绝不加载）。
- **Ubuntu ARM64 隔离 TCG 来宾（无 `/dev/kvm`、无 Docker、无 root）**：离线 raw ARM64 内核 `Image`、静态 `busybox`、匹配来宾版本的补丁 `apfs.ko`、本地 `qemu-system-aarch64`（可选 `--qemu-lib-dir` 经子进程 `LD_LIBRARY_PATH` 传入）。
- **卷填充与封装可选工具**：合成 xattr 验证需离线 aarch64 `setfattr`/`getfattr` 及 `ld-linux-aarch64.so.1`/`libc.so.6`；真实 `26C62` 填充需离线 GNU `tar` 1.35 及共享库；内核集合解压需本地 `liblzfse.so.1`；`esp.fat` 封装需 `mtools`（`mformat`/`mmd`/`mcopy`）。

### 2.2 非特权示例命令（请在仓库根目录执行）

以下示例中的相对路径均以**仓库根目录为当前工作目录**（若从其他 `cwd` 调用，请使用脚本的绝对路径，工具内部仍会自动解析所属仓库根作为默认 `--release-dir`）：

```bash
# 1. 无 PYTHONPATH、无字节码运行全部离线测试（仓内零写入）
unset PYTHONPATH
PYTHONDONTWRITEBYTECODE=1 python3 -B tools/arm64-host/tests/run_all.py

# 2. 创建仓外临时工作根
OUT_BASE="$(mktemp -d)"

# 3a. macOS arm64：编译本机支持的原生辅助工具（macho-inventory + blkstream-host）
python3 -B tools/arm64-host/scripts/build-arm64-native-tools.py \
  --output-dir "$OUT_BASE/toolchain" \
  --components auto

# 3b. Ubuntu ARM64：--components auto 包含 mkapfs/apfsck，需先备好 --source-cache（含以下两个锁定源码包）
#     或经明确授权后改传 --allow-network：
#       - apfsprogs-1bd1c1c2.tar.gz     (SHA-256: 6055716b3c3f8a6db71b899a7b9340ecf801c24f06ba86e30c0a6129beb3e546)
#       - linux-apfs-rw-03187127.tar.gz (SHA-256: 8e320bddadcab2153cf4ab577953a35470384659d23a24719c0873b9894357c0)
#     离线复现命令（需本地上游 git 镜像）：
#       python3 -B tools/arm64-host/scripts/build-arm64-native-tools.py \
#         --output-dir "$SRC_CACHE" --reproduce-tarball apfsprogs --git-repo /path/to/apfsprogs.git
#       python3 -B tools/arm64-host/scripts/build-arm64-native-tools.py \
#         --output-dir "$SRC_CACHE" --reproduce-tarball linux-apfs-rw --git-repo /path/to/linux-apfs-rw.git
#     （等价手工命令：git -C <repo> archive --format=tar --prefix=<name>-<short>/ <commit> | gzip -n -9 > <tar.gz>）
python3 -B tools/arm64-host/scripts/build-arm64-native-tools.py \
  --output-dir "$OUT_BASE/toolchain" \
  --components auto \
  --source-cache "$SRC_CACHE"

# 4. 校验工具链清单与二进制摘要
python3 -B tools/arm64-host/scripts/apfs-backend-cli.py \
  --toolchain-dir "$OUT_BASE/toolchain" \
  --work-dir "$OUT_BASE/apfs-work" \
  verify-manifest

# 5. 内核集合链接预检与格式 2 USB 升级包预检（缺项 fail-closed，仓内零写入）
python3 -B tools/arm64-host/scripts/arm64-collection-link.py \
  --work-dir "$OUT_BASE/kc-work" \
  --persistent-data \
  --isolation-mode sandbox-rewrite \
  --preview-only

python3 -B tools/arm64-host/scripts/arm64-usb-bundle.py \
  --toolchain-dir "$OUT_BASE/toolchain" \
  --work-dir "$OUT_BASE/usb-work" \
  --layout android-macos \
  --disk-gib 512 \
  --preview-only
```

---

## 3. 阶段边界与关键手工前置要求

1. **第一至第二阶段**：原生工具构建、无 `unshare -r` 的 `format-isc` 与单/多卷 TCG 双来宾验证已独立闭环；来宾内核 `Image`（可用 `apfs-qemu-experiment.py extract-raw-image` 离线解包）、静态 `busybox`、匹配来宾的补丁 `apfs.ko` 与本地 QEMU 需手工准备并传参校验。
2. **第三阶段（系统盘布局与内核集合链接）**：
   - **磁盘容量边界**：`120740 MiB` 仅为既往特定设备与布局的样例值，其他机器或布局**不可照搬**，必须以本机实测及官方 `tools/installer-pack --print-disk-size-mib --layout <layout> --disk-gib <gib>` 计算结果为准。
   - **`prebuilt.py hydrate` 基线要求**：运行官方 `prebuilt.py hydrate` 时，必须提供**单独检出**且与官方 release 一致的 `52775f7`（`52775f7a4c3f0c127ec12dedc84f08e591142858`）树作为只读参照，**严禁将本实验分支 `port/arm64-host` 的 HEAD 冒充为 `52775f7`**。
3. **第四阶段（卷填充与升级包封装）**：真实 Apple 镜像解包、`desktop_recipe` 输入准备、17 项机主 ESP 固件收集及最终刷机流程仍需手工配合官方工具完成（既往实际收口使用了官方 `tools/installer-pack --native`，且尚未经过全新安装验证）。

---

## 4. 私有材料与安全红线

- **仓外只读与禁止入仓**：个人经授权使用的本地只读输入（Apple 输入、预编译件、已核验固件等）与私有构建输出均**必须放在仓外**，严禁提交、入仓或上传。
- **永久禁入/禁读材料**：身份文件（`IDENTITY.BIN`）、个人备份、凭据、密钥与 MiPPS 材料**始终禁止接入或读取**。
- **宿主零特权红线**：本工具集严格禁止在宿主机执行 `sudo`、`mount`、`losetup`、`insmod`/`modprobe`，并显式拒绝发行版未打官方补丁的 `apfs 0.3.18` 模块。
