# Kitsune (PCHM00 Kit)

面向 OPPO A11n（PCHM00 / OP4A54 / SM6125 trinket / Android 9 / kernel 4.14.98-perf+）的本机实验工具。
锁 BL、无 fastboot、无 AVB 写入通道，只走纯用户态路径验证内核提权可行性。

## 下载（每个版本都单独发一个 Release，APK 在资产里）

最新版：**v2.3.0**

- Release 页面：https://github.com/PoorMaid/pchm00-kit/releases/tag/v2.3.0
- 直接下 APK：https://github.com/PoorMaid/pchm00-kit/releases/download/v2.2.0/pchm00-kit-2.3.0-arm64-v8a.apk
- 直接下 zip：https://github.com/PoorMaid/pchm00-kit/releases/download/v2.2.0/pchm00-kit-2.3.0-arm64-v8a.zip
- 全部版本：https://github.com/PoorMaid/pchm00-kit/releases

## 版本表

| 版本 | 内容 |
|---|---|
| v0.1.0 | 环境探测 + 第一版触发（pump 逻辑有误，作废） |
| v0.1.1 | inflight 泵 + GC close 风暴，真机 inflight_sent=206880 |
| v0.1.2 | versionCode 单调递增；补 CapEff / kallsyms / 设备权限 / errno 分类 |
| v0.2.0 | connect 竞态线程、/proc/net/unix 采样、异常终止记忆 |
| v0.3.0 | 分面诊断台：环境 / /dev / 路径矩阵 / binder / kgsl / 触发 / 一键全跑 |
| v0.3.1 | 复制全部、清空；binder 推进到真发 BC 命令 |
| v0.4.0 | 深色界面 + 自适应图标；修正 BC 命令码；利用测试第一阶段 |
| v0.5.0 | 纯写/纯读拆分；第二阶段：真监听端 + connect 风暴 + 自引用环 |
| v0.6.0 | 改名 Kitsune；流式输出 + 停止；监听端唯一命名；binder 堆读缓冲 |
| v0.7.0 | 第三阶段：垃圾环 close 触发 unix_gc；fork 隔离 + 管道推流 + 崩溃信号判定 |
| v0.8.0 | 第四阶段：MSG_PEEK 取 fd 后触发 gc，getsockname 判 stale；touch_ok/touch_bad 计数 |
| v1.0.1 | 全向诊断七面 + 全向尝试 T1~T7；修掉 CI 源列表漏 audit.c 导致的废包 |
| v1.1.0 | 二次元人形角色图标（圆角 + 圆形两套）；尝试扩到十三条链 |
| v1.2.0 | 首次启动自动跑诊断 + 十三条链并自动导出 |
| v1.3.0 | 所有原生流程 fork 进隔离子进程，内核级崩溃不再带走界面；全局忙锁；标题显示版本 |
| v1.4.0 | 每条 syscall 单独 fork 探测，seccomp 的 KILL 不再腰斩整轮诊断；Release 附独立 APK |
| v1.5.0 | 修正 binder write_size（按命令 4/8/16 字节）；修正 ashmem ioctl 编号；kgsl 版本号多写法 |
| v1.6.0 | 诊断扩到十面：并入 kgsl 192 组 ioctl 盲扫、内核地址泄漏面、设备节点与 sysctl 全扫；隐藏旧按钮；启动自动全跑 |
| v1.7.0 | 修死锁：停止按钮真正杀掉原生子进程并释放忙锁；忙锁错误释放他锁的 bug 修掉；Java 侧状态与按钮联动；提示文案改为“当前任务还在跑”；取消启动自动全跑，改为一键全跑；构建时自动写入版本名与 versionCode |
| v1.8.0 | 修诊断静默：方向 7/8/9 在隔离子进程里走 rep 写空管道，全部无输出；rep 改为无管道时回落 out_printf；kgsl 盲扫改单轮 192 组并逐条打印 HIT/EINVAL/EPERM/EFAULT 与总计 |
| v1.9.0 | 修输出截断（长输出被 2048 字节上限吃掉，导致方向 9 整段与标题丢失、尾部串码）；加 kgsl 每条命令按 4..256 字节扫尺寸，逐段打印 ENOTTY/EINVAL/OK 变点，直接给出真实结构体大小 |
| v2.0.0 | 修链间停止标志串味：每条链结束后 g_stop 保持 1，导致 T9~T13 全部空转（perf/binder 开合/ashmem 宽尺寸/泄漏面/节点扫描在十三条链里从未真正跑过）；每条链前强制清零；新增方向 7c 按 AOSP 结构体真调用 kgsl（建/切/销上下文、waittimestamp、issueibcmds） |
| v2.1.0 | 诊断按钮提到首行直接可见（原先藏在横向滑动条目最右端，720 宽屏外，等于看不见）；删掉「开始利用测试」这条早已失效的文案；kgsl 与 perf 两面据 v2.0.0 数据正式判定为死路；新增方向 11 binder 事务面真发（空事务、大 code、FDA 伪 fd 数、内核区指针、offset 越界、零长带偏移、1MB 空载荷、3 秒敌对事务风暴） |
| v2.2.0 | 状态栏改实时计时（去掉「约 70 秒」这类拍出来的时长，按机器实际秒数走）；方向 11 重做：加上控制组，先合法取 servicemanager 服务句柄，再看敌对载荷的 reply 词序有没有分化，并解码整段 BR_ 回执、抓 BR_REPLY 里的 handle |

## 结构

```
native/include/kit.h     公共接口与输出收口声明
native/src/out.c         输出收口 + 隔离子进程运行
native/src/probe.c       只读环境探测
native/src/trigger.c     CVE-2021-0920 方向触发实验
native/src/exploit.c     利用测试阶段实现
native/src/audit.c       全向诊断与十三条链
native/src/jni.c         JNI 桥
native/src/main.c        命令行入口
app/                     Android 壳工程
ci/build.sh              CI 与本地共用构建脚本
```

## 构建

CI 由 GitHub Actions 完成，打 tag 即构建并发 Release（zip + apk 两个资产）。
本地构建需要 Android SDK build-tools、platform、NDK 与 JDK 11+。

## 研究报告

- [PCHM00 临时 Root 攻关研究报告](研究报告.md)：完整记录已封死路线、AVB 结论、实验台建设、探针判据四代演进、竞态时间线与后续规划。
