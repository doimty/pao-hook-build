# 天天酷跑 (BreezeGame) 逆向记录

样本：`com.tencent.pao` 1.0.141，主二进制 `BreezeGame`，arm64，cocos2d-x + Lua 5.1。
分析方式：离线静态（Capstone/llvm-nm）+ Frida 只读打点。所有地址均为 **VA**（image base `0x100000000`）。

## 文档索引

| 文件 | 内容 |
|---|---|
| [01-镜像布局.md](01-镜像布局.md) | Mach-O 段布局、基址换算、工具坑 |
| [02-全局对象.md](02-全局对象.md) | GameMgr / GameData / GUIManager / NetworkOpManager 的单例地址与结构 |
| [03-DebugGUI容器.md](03-DebugGUI容器.md) | `DebugGUI<T>` 旋转 key 容器 + 全局表解码公式（核心） |
| [04-网络协议.md](04-网络协议.md) | 发包函数、cmd 目录、请求体差异 |
| [05-结算链路.md](05-结算链路.md) | 结局码、`cmd 400`、`+0xac4` 星级、结果界面 |
| [06-失败记录.md](06-失败记录.md) | 试过但失败的路径和原因 |
| [07-脚本说明.md](07-脚本说明.md) | `scripts/` 下各 Frida 脚本的用法 |

## 脚本

| 文件 | 作用 |
|---|---|
| `scripts/pao_net_watch2.py` | 发包嗅探（cmd / len / payload，大包落盘） |
| `scripts/pao_trace2.py` | DebugGUI 全量读写追踪 |
| `scripts/pao_res_ui.py` | 结果界面观测 |
| `scripts/pao_auto.py` | 守候 BreezeGame 启动后自动挂载观测 |

## 注入 dylib：PaoLuaBridge

仓库根目录 `PaoLuaBridge.m`，推 main 由 Actions 编出 `PaoLuaBridge.dylib`，用 TrollFools 注入。只适配 1.0.141，版本或指令特征不符时不 hook。

| App Documents 下的文件 | 作用 |
|---|---|
| `pao_cmd.lua` | 主线程每 0.5s 检查，存在就对最近 10 秒内仍在用的 CCLuaStack 执行 `dofile`，然后删除 |
| `pao_nat.txt` | 原生内存命令（`regions` / `read <hex> <len>` / `write <hex> <hexbytes>` / `find <type> <value> [lo] [hi]` / `findstr <text>`），后台线程执行，结果写 `pao_nat_out.txt` |
| `paolua.log` | 日志 |

## 样本

`samples/` 下是实测抓到的 `cmd 400` 请求体（12,623 字节），说明见 [samples/README.md](../samples/README.md)。

## 关键结论（先看这个）

1. **星数、任务进度、关卡解锁全部由服务端回包写入**，客户端本地改只能改显示，下一次同步还原。
2. `cmd 400` **不是成绩上报**，是资源清单校验包（12 KB 全是 `Level/*.bin` + 摘要）。
3. 客户端任何改动上报数值的行为都会被服务端判「结算异常」并中断会话。
4. 结局码（25/26/27）只由**关卡类型**决定，与任务完成度无关 —— 改它不会让失败局变通关。