# 03 DebugGUI&lt;T&gt; 容器

`DebugGUI<T>` 是这套引擎里所有“会被反外挂轮询修改”的字段容器。**它不是加密层**，只是一个带校验索引的间接存储。

## 结构（0x10 字节）

```
+0x00  key      (u32)   全局表索引
+0x04  idx[0]   (u16)
+0x06  idx[1]   (u16)
+0x08  idx[2]   (u16)
+0x0A  idx[3]   (u16)
+0x0C  verify   (i32)   校验索引
```

## 取表

```asm
0x1024c7e80:  ; 返回一个全局表描述对象
    ...
    ldr x0, [x0, #0x38]   ; 表指针（tbl）
```

运行时表基址（实测）：`tbl = 0x124c00000`

## 读（getter）

**`0x1024c9590`** — `DebugGUI<u32>::operator u32()`

```asm
ldrsw x8, [x19]        ; key = *(u32*)self
ldr   x9, [x0, #0x38]  ; tbl
add   x8, x9, x8, LSL#3 ; entry = tbl + key*8
ldp   w8, w9, [x8]     ; w8 = entry.w0, w9 = entry.w1
ldr   w10, [0x1039d9f90] ; mask
and   w8, w8, w10
eor   w0, w8, w9       ; value = (w0 & mask) ^ w1
```

## 写

| 函数 | 语义 |
|---|---|
| `0x24c8328` | `operator=(unsigned)` |
| `0x24c83e0` | `operator+=(unsigned)` |
| `0x24c8534` | `operator-=(unsigned)` |
| `0x24c8260` | `operator=(const DebugGUI&)`（拷贝）|
| `0x24c7f60` | ctor(unsigned) |
| `0x24c7c44` | ctor(copy) |
| `0x24c8194` | dtor C1 |
| `0x24c825c` | dtor D1 |

写路径：

```asm
; operator=(unsigned) 0x24c8328
ldrsw x8, [x19]        ; key
ldr   x9, [x0, #0x38]  ; tbl
add   x8, x9, x8, LSL#3
eor   w9, w9, w19      ; 反解
str   w9, [x8, #4]     ; 写回 entry.w1
```

## 跳板（GOT 槽 → 实际实现）

| GOT 槽 | 目标 | 语义 |
|---|---|---|
| `0x1033350f8` | `0x102e0bf08` | `operator=` |
| `0x103335108` | `0x102e0bf20` | `operator+=` |
| `0x103335100` | `0x102e0bf14` | `operator-=` |
| `0x1033350d8` | `0x102e0bed8` | ctor |
| `0x1033350c8` | `0x102e0bec0` | ctor |
| `0x1033350d0` | `0x102e0becc` | ctor(copy) |
| `0x1033350f0` | `0x102e0befc` | `operator=(copy)` |
| `0x102e1195c` | `0x1024c7eb4` | **getter 跳板** |

## 重要实测结论

**容器里的 key 会每帧刷新**，直接改 `self` 处的 u32 会被刷回去：

```
0x287031678: 49 87 01 00   ← key 0x18749
0x28703167c: 4a 87 01 00
0x287031680: e7 03 00 00   ← 写入 999
0x287031684: 8f d1 01 00
```

写入后立刻读回仍是旧值（`before: 16, after: 16`）——因为游戏每帧重写 key，并且真实值在全局表里。

**要改值只有两条路**：

1. 直接用 `operator=`（`0x24c8328`）改表项 —— 但会被下一次累加/回填覆盖
2. 改 `operator+=` 的**增量** —— 会实际改变发给服务器的数（见 06 的警告）

## key → 槽位映射（任务/进度容器）

**`0x1025382d8(container, key) → &slot`**

```asm
; 通用路径
add  x0, x0, #0x160
add  x0, x0, w1, UXTW #2      ; slot = container + 0x160 + key*4
```

特例重定向：

| key | 条件 | 实际槽 |
|---|---|---|
| `0x47a` | `[GameMgr+0x2d4] == 0xC` | `+0x14fc` |
| `0x47a` | 否则 | `+0x478` |

**槽位数组**：`[GameMgr+0x1d0] + 0x160`，每个槽 4 字节（存的是 DebugGUI 的 key，不是值）。

实测扫描 `0x3000` 字节 → 3021 个非零槽，全部可用 getter 解码。