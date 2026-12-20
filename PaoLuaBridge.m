// PaoLuaBridge.m — 天天酷跑(com.tencent.pao) Lua 通道
// 原理：
//   1) hook CCLuaStack::getLuaState，记录见到的 CCLuaStack* 实例
//   2) 主线程每 0.5s 看 Documents/pao_cmd.lua，有就用
//      LuaHelper::__call<const char*>(stack, "dofile", path) 执行后删掉
//   3) Documents/pao_nat.txt：原生内存命令，后台线程执行，结果写 pao_nat_out.txt
//   只适配 1.0.141：版本或指令特征不符时不 hook，只写日志。
//
// 注入方式：TrollFools（与原 PaoFreeReward/NotShake 相同）

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <unistd.h>
#include <mach/mach.h>
#include <mach/vm_region.h>
#include <stdlib.h>
#include <os/lock.h>
#include <stdatomic.h>
#include <time.h>

// CydiaSubstrate(ellekit) 提供的 hook API
// 弱链接：包内就是 ellekit 版的 CydiaSubstrate.framework
__attribute__((weak_import))
extern void MSHookFunction(void *symbol, void *replace, void **result);

// ============ 静态分析得到的偏移(相对 BreezeGame 主二进制 __TEXT) ============
#define OFF_GETLUASTATE   0x006b9f94ULL   // __ZN7pandora10CCLuaStack11getLuaStateEv
#define OFF_LUAHELPER_CALL 0x006bd4e8ULL
#define PAO_EXPECT_VERSION @"1.0.141"  // __ZN9LuaHelper6__callILb0EJPKcEEEiPN7pandora10CCLuaStackES2_DpT0_

// Lua 5.1 C API(静态链接，无符号) —— 后面用特征码定位，先留结构
// 现在走 __call 就够用，不需要

// ============ 日志 ============
// 多线程都会打日志(渲染线程/主线程/后台 nat)，用锁串行化
static FILE *g_logfp = NULL;
static os_unfair_lock g_loglock = OS_UNFAIR_LOCK_INIT;
static void PLog(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSLog(@"[PaoLua] %@", s);
    const char *u = [s UTF8String];
    os_unfair_lock_lock(&g_loglock);
    if (!g_logfp) {
        NSString *doc = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
        NSString *f = [doc stringByAppendingPathComponent:@"paolua.log"];
        g_logfp = fopen([f UTF8String], "a");
    }
    if (g_logfp && u) { fprintf(g_logfp, "%s\n", u); fflush(g_logfp); }
    os_unfair_lock_unlock(&g_loglock);
}

// ============ 找主二进制基址 ============
static uintptr_t g_base = 0;
static uintptr_t find_base(void) {
    uint32_t cnt = _dyld_image_count();
    for (uint32_t i = 0; i < cnt; i++) {
        const char *n = _dyld_get_image_name(i);
        if (n && strstr(n, "/BreezeGame.app/BreezeGame")) {
            return (uintptr_t)_dyld_get_image_header(i);
        }
    }
    return 0;
}

// ============ hook getLuaState ============
typedef void *(*getLuaState_t)(void *self);
static getLuaState_t g_orig_getLuaState = NULL;
static atomic_int g_bridged = 0;

static void PaoPoll(void);

// 记录所有见到的 CCLuaStack 实例（CCLuaEngine::getLuaStack 可能不止一个）
// 实例可能被销毁(切场景重建 LuaEngine)，所以记 lua_State 和最后一次被调用的时间：
// lua_State 变了说明旧实例已不可信；只对最近 PAO_STACK_FRESH 秒内还在用的实例 dofile，
// 避免对悬空指针调用 __call。
#define PAO_MAX_STACKS 8
#define PAO_STACK_FRESH 10.0
typedef struct { void *self; void *L; double last; } PaoStack;
static PaoStack g_stacks[PAO_MAX_STACKS];
static int g_nstacks = 0;
static os_unfair_lock g_stacklock = OS_UNFAIR_LOCK_INIT;

static double PaoNow(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

static void *my_getLuaState(void *self) {
    void *L = g_orig_getLuaState(self);
    if (!self) return L;
    double now = PaoNow();
    int idx = -1, isNew = 0, changed = 0;
    os_unfair_lock_lock(&g_stacklock);
    for (int i = 0; i < g_nstacks; i++) if (g_stacks[i].self == self) { idx = i; break; }
    if (idx < 0) {
        if (g_nstacks < PAO_MAX_STACKS) idx = g_nstacks++;
        else { // 满了：替换最久没用的
            idx = 0;
            for (int i = 1; i < g_nstacks; i++) if (g_stacks[i].last < g_stacks[idx].last) idx = i;
        }
        g_stacks[idx].self = self; g_stacks[idx].L = L; isNew = 1;
    } else if (g_stacks[idx].L != L) {
        g_stacks[idx].L = L; changed = 1;
    }
    g_stacks[idx].last = now;
    os_unfair_lock_unlock(&g_stacklock);
    // 日志只在状态变化时打，getLuaState 每帧都会被调
    if (isNew) PLog(@"发现 CCLuaStack slot#%d self=%p lua_State=%p", idx + 1, self, L);
    if (changed) PLog(@"CCLuaStack %p 的 lua_State 变为 %p", self, L);
    if (atomic_exchange(&g_bridged, 1) == 0) {
        // 首次拿到实例后在主线程启动轮询
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 1 * NSEC_PER_SEC),
                       dispatch_get_main_queue(), ^{ PaoPoll(); });
    }
    return L;
}

// 取出最近仍在使用的实例(主线程调用)
static int PaoFreshStacks(void **out, int max) {
    double now = PaoNow();
    int n = 0;
    os_unfair_lock_lock(&g_stacklock);
    for (int i = 0; i < g_nstacks && n < max; i++)
        if (now - g_stacks[i].last <= PAO_STACK_FRESH) out[n++] = g_stacks[i].self;
    os_unfair_lock_unlock(&g_stacklock);
    return n;
}

// ============ 调 startLuaDebug ============
// int __call<const char*>(CCLuaStack* stack, const char* name, const char* arg)
typedef int (*call_1arg_t)(void *stack, const char *name, const char *arg);
static call_1arg_t g_call = NULL;

// ============ 原生内存命令 (Documents/pao_nat.txt -> pao_nat_out.txt) ============
// 支持: regions | read <hexaddr> <len> | write <hexaddr> <hexbytes> |
//       find <i32|i64|u32|u64|f32|f64|bytes> <value> [lo] [hi] | findstr <text>
static NSMutableString *g_natout = nil;
static void NAdd(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    if (!g_natout) g_natout = [NSMutableString new];
    [g_natout appendString:s];
    [g_natout appendString:@"\n"];
}

// 解析十六进制串(允许空格以外的分隔被忽略)，奇数位/非法字符返回 -1
static long PaoParseHex(NSString *hs, uint8_t *out, size_t cap) {
    const char *c = [hs UTF8String];
    if (!c) return -1;
    size_t len = strlen(c);
    if (len % 2) return -1;
    size_t n = len / 2;
    if (n > cap) return -1;
    for (size_t i = 0; i < n; i++) {
        int v = 0;
        for (int k = 0; k < 2; k++) {
            char ch = c[i * 2 + k]; int d;
            if (ch >= '0' && ch <= '9') d = ch - '0';
            else if (ch >= 'a' && ch <= 'f') d = ch - 'a' + 10;
            else if (ch >= 'A' && ch <= 'F') d = ch - 'A' + 10;
            else return -1;
            v = v * 16 + d;
        }
        out[i] = (uint8_t)v;
    }
    return (long)n;
}

static BOOL PaoSafeRead(uint64_t addr, void *buf, size_t len) {
    vm_size_t out = 0;
    kern_return_t kr = vm_read_overwrite(mach_task_self(), (vm_address_t)addr,
                                         (vm_size_t)len, (vm_address_t)(uintptr_t)buf, &out);
    return (kr == KERN_SUCCESS && out == len);
}

static void PaoDoRegions(void) {
    vm_address_t addr = 0;
    vm_size_t size = 0;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t count;
    mach_port_t obj = MACH_PORT_NULL;
    int n = 0;
    while (n < 5000) {
        count = VM_REGION_BASIC_INFO_COUNT_64;
        kern_return_t kr = vm_region_64(mach_task_self(), &addr, &size, VM_REGION_BASIC_INFO_64,
                                          (vm_region_info_t)&info, &count, &obj);
        if (obj != MACH_PORT_NULL) { mach_port_deallocate(mach_task_self(), obj); obj = MACH_PORT_NULL; }
        if (kr != KERN_SUCCESS) break;
        NAdd(@"%016llx %016llx %c%c%c", (unsigned long long)addr, (unsigned long long)size,
             (info.protection & VM_PROT_READ) ? 'r' : '-',
             (info.protection & VM_PROT_WRITE) ? 'w' : '-',
             (info.protection & VM_PROT_EXECUTE) ? 'x' : '-');
        addr += size; n++;
    }
    NAdd(@"REGIONS %d", n);
}

static void PaoDoRead(uint64_t addr, uint64_t len) {
    if (len > 8192) len = 8192;
    uint8_t *buf = malloc(len ? (size_t)len : 1);
    if (buf && PaoSafeRead(addr, buf, (size_t)len)) {
        for (uint64_t i = 0; i < len; i += 16) {
            NSMutableString *hex = [NSMutableString stringWithString:@""];
            for (uint64_t j = 0; j < 16 && i + j < len; j++) [hex appendFormat:@"%02x ", buf[i + j]];
            NAdd(@"%016llx %@", (unsigned long long)(addr + i), hex);
        }
    } else {
        NAdd(@"READ FAILED %016llx", (unsigned long long)addr);
    }
    free(buf);
}

static void PaoDoWrite(uint64_t addr, NSString *hexstr) {
    uint8_t buf[4096];
    long sn = PaoParseHex(hexstr, buf, sizeof(buf));
    if (sn <= 0 || addr == 0) { NAdd(@"WRITE bad args %016llx %@", (unsigned long long)addr, hexstr); return; }
    size_t n = (size_t)sn;
    kern_return_t kr = vm_write(mach_task_self(), (vm_address_t)addr,
                                (vm_offset_t)(uintptr_t)buf, (mach_msg_type_number_t)n);
    BOOL ok = (kr == KERN_SUCCESS);
    if (ok) {
        uint8_t chk[4096];
        ok = PaoSafeRead(addr, chk, n) && memcmp(chk, buf, n) == 0;
    }
    NAdd(@"WRITE %016llx len=%lu kr=%d verify=%d", (unsigned long long)addr, (unsigned long)n, kr, ok);
}

static void PaoDoFind(const uint8_t *pat, size_t plen, NSString *desc, uint64_t lo, uint64_t hi) {
    if (plen == 0 || plen > 32) { NAdd(@"FIND bad pattern"); return; }
    const size_t CHUNK = 4 * 1024 * 1024;
    uint8_t *buf = malloc(CHUNK + 32);
    vm_address_t addr = 0;
    vm_size_t size = 0;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t count;
    mach_port_t obj = MACH_PORT_NULL;
    long long total = 0;
    int shown = 0;
    while (buf) {
        count = VM_REGION_BASIC_INFO_COUNT_64;
        kern_return_t kr = vm_region_64(mach_task_self(), &addr, &size, VM_REGION_BASIC_INFO_64,
                                          (vm_region_info_t)&info, &count, &obj);
        if (obj != MACH_PORT_NULL) { mach_port_deallocate(mach_task_self(), obj); obj = MACH_PORT_NULL; }
        if (kr != KERN_SUCCESS) break;
        if (info.protection & VM_PROT_READ) {
            uint64_t end = addr + size;
            if (hi == 0 || (addr < hi && end > lo)) {
                uint64_t start = addr;
                if (start < lo) start = lo;
                if (hi && end > hi) end = hi;
                // 每块多读 plen-1 字节，跨块边界的命中不会漏
                for (uint64_t p = start; p < end; p += CHUNK) {
                    uint64_t want = CHUNK + plen - 1;
                    size_t n = (size_t)((end - p) < want ? (end - p) : want);
                    if (n >= plen && PaoSafeRead(p, buf, n)) {
                        const uint8_t *q = buf, *bend = buf + n;
                        while ((size_t)(bend - q) >= plen) {
                            const uint8_t *m = memmem(q, (size_t)(bend - q), pat, plen);
                            if (!m) break;
                            size_t i = (size_t)(m - buf);
                            q = m + 1;
                            if (i >= CHUNK) break; // 属于下一块，留给下一轮
                            {
                                total++;
                                if (shown < 300) {
                                    NAdd(@"%016llx", (unsigned long long)(p + i));
                                    if (shown < 12) {
                                        uint8_t ctx[64];
                                        uint64_t ca = (p + i >= 32) ? (p + i - 32) : 0;
                                        if (PaoSafeRead(ca, ctx, 64)) {
                                            NSMutableString *h = [NSMutableString string];
                                            NSMutableString *a = [NSMutableString string];
                                            for (int k = 0; k < 64; k++) {
                                                [h appendFormat:@"%02x ", ctx[k]];
                                                char ch = (char)ctx[k];
                                                [a appendFormat:@"%c", (ch >= 32 && ch < 127) ? ch : '.'];
                                            }
                                            NAdd(@"  @%016llx %@|%@|", (unsigned long long)ca, h, a);
                                        }
                                    }
                                    shown++;
                                }
                            }
                        }
                    }
                }
            }
        }
        addr += size;
    }
    free(buf);
    NAdd(@"FIND %@ total=%lld shown=%d", desc, total, shown);
}

static void PaoNatExec(NSString *content) {
    NSArray *lines = [content componentsSeparatedByString:@"\n"];
    for (NSString *line in lines) {
        NSString *ln = [line stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if (ln.length == 0) continue;
        NSArray *raw = [ln componentsSeparatedByCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        NSMutableArray *t = [NSMutableArray array];
        for (NSString *x in raw) if (x.length) [t addObject:x];
        if (t.count == 0) continue;
        NSString *op = t[0];
        if ([op isEqualToString:@"regions"]) {
            PaoDoRegions();
        } else if ([op isEqualToString:@"read"] && t.count >= 3) {
            uint64_t a = strtoull([t[1] UTF8String], NULL, 16);
            uint64_t l = strtoull([t[2] UTF8String], NULL, 0);
            PaoDoRead(a, l);
            NAdd(@"READ %016llx len=%llu", (unsigned long long)a, (unsigned long long)l);
        } else if ([op isEqualToString:@"write"] && t.count >= 3) {
            uint64_t a = strtoull([t[1] UTF8String], NULL, 16);
            PaoDoWrite(a, t[2]);
        } else if ([op isEqualToString:@"find"] && t.count >= 3) {
            NSString *ty = t[1], *vs = t[2];
            uint64_t lo = t.count >= 4 ? strtoull([t[3] UTF8String], NULL, 16) : 0;
            uint64_t hi = t.count >= 5 ? strtoull([t[4] UTF8String], NULL, 16) : 0;
            uint8_t pat[32]; size_t plen = 0;
            if ([ty isEqualToString:@"i32"] || [ty isEqualToString:@"u32"]) {
                uint32_t v = (uint32_t)strtoll([vs UTF8String], NULL, 0);
                memcpy(pat, &v, 4); plen = 4;
            } else if ([ty isEqualToString:@"i64"] || [ty isEqualToString:@"u64"]) {
                uint64_t v = strtoull([vs UTF8String], NULL, 0);
                memcpy(pat, &v, 8); plen = 8;
            } else if ([ty isEqualToString:@"f32"]) {
                float f = strtof([vs UTF8String], NULL);
                memcpy(pat, &f, 4); plen = 4;
            } else if ([ty isEqualToString:@"f64"]) {
                double d = strtod([vs UTF8String], NULL);
                memcpy(pat, &d, 8); plen = 8;
            } else if ([ty isEqualToString:@"bytes"]) {
                long n = PaoParseHex(vs, pat, sizeof(pat));
                plen = n > 0 ? (size_t)n : 0;
            } else {
                NAdd(@"FIND unknown type %@", ty);
                continue;
            }
            PaoDoFind(pat, plen, [NSString stringWithFormat:@"%@ %@", ty, vs], lo, hi);
        } else if ([op isEqualToString:@"findstr"] && t.count >= 2) {
            // 取 findstr 后整行(允许空格)
            NSString *txt = [[ln substringFromIndex:7] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
            NSData *d = [txt dataUsingEncoding:NSUTF8StringEncoding];
            PaoDoFind((const uint8_t *)d.bytes, d.length, [NSString stringWithFormat:@"str %@", txt], 0, 0);
        } else {
            NAdd(@"UNKNOWN %@", ln);
        }
    }
}

static atomic_int g_natbusy = 0;

static void PaoNatPoll(NSString *doc, NSFileManager *fm) {
    NSString *p = [doc stringByAppendingPathComponent:@"pao_nat.txt"];
    if (![fm fileExistsAtPath:p]) return;
    if (atomic_exchange(&g_natbusy, 1)) return; // 上一条还在跑，下轮再取
    NSString *content = [NSString stringWithContentsOfFile:p encoding:NSUTF8StringEncoding error:nil];
    [fm removeItemAtPath:p error:nil];
    if (!content) { PLog(@"pao_nat.txt 读取失败"); g_natbusy = 0; return; }
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
      @autoreleasepool {
        g_natout = [NSMutableString new];
        NAdd(@"t=%@", [NSDate date]);
        PaoNatExec(content);
        NSString *outp = [doc stringByAppendingPathComponent:@"pao_nat_out.txt"];
        [g_natout writeToFile:outp atomically:YES encoding:NSUTF8StringEncoding error:nil];
        PLog(@"nat cmd done (%lu chars)", (unsigned long)g_natout.length);
        g_natout = nil;
        g_natbusy = 0;
      }
    });
}

// ============ 常驻命令轮询 ============
// 实测 __call 返回: 1=成功, -1=失败
// 每 0.5s 看 App Documents/pao_cmd.lua 是否存在; 有就 dofile 执行, 然后删掉。
static void PaoPoll(void) {
    NSString *doc = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    NSString *cmd = [doc stringByAppendingPathComponent:@"pao_cmd.lua"];
    NSFileManager *fm = [NSFileManager defaultManager];

    void *stacks[PAO_MAX_STACKS];
    int ns = g_call ? PaoFreshStacks(stacks, PAO_MAX_STACKS) : 0;
    if (ns > 0 && [fm fileExistsAtPath:cmd]) {
        NSString *run = [doc stringByAppendingPathComponent:@"pao_cmd_running.lua"];
        [fm removeItemAtPath:run error:nil];
        NSError *e = nil;
        if ([fm moveItemAtPath:cmd toPath:run error:&e]) {
            for (int i = 0; i < ns; i++) {
                int r = g_call(stacks[i], "dofile", [run fileSystemRepresentation]);
                PLog(@"dofile(pao_cmd.lua) stack %p -> %d", stacks[i], r);
            }
            [fm removeItemAtPath:run error:nil];
        } else {
            PLog(@"move pao_cmd.lua 失败: %@", e);
        }
    }

    PaoNatPoll(doc, fm);

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ PaoPoll(); });
}

// ============ 入口 ============
__attribute__((constructor))
static void PaoLuaInit(void) {
    NSString *ver = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleShortVersionString"];
    PLog(@"=== PaoLuaBridge loaded uid=%d ver=%@ ===", getuid(), ver);
    if (![ver isEqualToString:PAO_EXPECT_VERSION]) {
        PLog(@"版本不是 %@，偏移不适用，不 hook", PAO_EXPECT_VERSION);
        return;
    }
    g_base = find_base();
    PLog(@"BreezeGame base = %p", (void *)g_base);
    if (!g_base) { PLog(@"找不到主二进制，退出"); return; }

    void *pGet = (void *)(g_base + OFF_GETLUASTATE);
    g_call = (call_1arg_t)(g_base + OFF_LUAHELPER_CALL);

    // 校验目标指令符合预期: sub sp,sp,#0x10 / str x0,[sp,#8] / ldr x8,[sp,#8] / ldr x0,[x8,#0x38] / add sp / ret
    uint32_t *p = (uint32_t *)pGet;
    PLog(@"getLuaState 首 6 指令: %#010x %#010x %#010x %#010x %#010x %#010x",
         p[0], p[1], p[2], p[3], p[4], p[5]);
    // 特征不符就不 hook：hook 错地址必崩
    if (p[3] != 0xf9401d00) {
        PLog(@"第4条不是 ldr x0,[x8,#0x38] (实际 %#010x)，不 hook", p[3]);
        return;
    }

    if (!MSHookFunction) {
        PLog(@"MSHookFunction 不可用(ellekit substrate 未加载)");
        return;
    }
    MSHookFunction(pGet, (void *)my_getLuaState, (void **)&g_orig_getLuaState);
    PLog(@"已 hook getLuaState，orig=%p", g_orig_getLuaState);
}