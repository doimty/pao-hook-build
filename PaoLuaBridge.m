// PaoLuaBridge.m — 天天酷跑(com.tencent.pao) Lua 通道
// 原理：
//   1) hook CCLuaStack::getLuaState，第一次调用时保存 CCLuaStack* 实例
//   2) 从 stack+0x38 取 lua_State*
//   3) 调 LuaHelper::__call<const char*>(stack, "startLuaDebug", "127.0.0.1")
//      → PandoraIsDebug() 恒返回 1 → mobdebug.start("127.0.0.1") :8172
//   4) iSH 侧跑 pao_dbg.lua 接收，即可执行任意 Lua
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

// CydiaSubstrate(ellekit) 提供的 hook API
// 弱链接：包内就是 ellekit 版的 CydiaSubstrate.framework
__attribute__((weak_import))
extern void MSHookFunction(void *symbol, void *replace, void **result);

// ============ 静态分析得到的偏移(相对 BreezeGame 主二进制 __TEXT) ============
#define OFF_GETLUASTATE   0x006b9f94ULL   // __ZN7pandora10CCLuaStack11getLuaStateEv
#define OFF_LUAHELPER_CALL 0x006bd4e8ULL  // __ZN9LuaHelper6__callILb0EJPKcEEEiPN7pandora10CCLuaStackES2_DpT0_

// Lua 5.1 C API(静态链接，无符号) —— 后面用特征码定位，先留结构
// 现在走 __call 就够用，不需要

// ============ 日志 ============
static FILE *g_logfp = NULL;
static void PLog(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSLog(@"[PaoLua] %@", s);
    if (!g_logfp) {
        NSString *doc = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
        NSString *f = [doc stringByAppendingPathComponent:@"paolua.log"];
        g_logfp = fopen([f UTF8String], "a");
    }
    if (g_logfp) { fprintf(g_logfp, "%s\n", [s UTF8String]); fflush(g_logfp); }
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
static void *g_stack = NULL;      // CCLuaStack* 实例
static void *g_L = NULL;          // lua_State*
static BOOL g_bridged = NO;

static void PaoPoll(void);

// 记录所有见到的 CCLuaStack 实例（CCLuaEngine::getLuaStack 可能不止一个）
#define PAO_MAX_STACKS 8
static void *g_stacks[PAO_MAX_STACKS];
static int g_nstacks = 0;

static void *my_getLuaState(void *self) {
    void *L = g_orig_getLuaState(self);
    if (self) {
        BOOL seen = NO;
        for (int i = 0; i < g_nstacks; i++) if (g_stacks[i] == self) { seen = YES; break; }
        if (!seen && g_nstacks < PAO_MAX_STACKS) {
            g_stacks[g_nstacks++] = self;
            PLog(@"发现 CCLuaStack #%d self=%p lua_State=%p", g_nstacks, self, L);
        }
    }
    if (!g_stack && self) {
        g_stack = self;
        g_L = L;
        PLog(@"拿到 CCLuaStack=%p  lua_State=%p", self, L);
        // 首次拿到就尝试建立通道(延迟到主线程，避免在渲染线程里做网络)
        if (!g_bridged) {
            g_bridged = YES;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 1 * NSEC_PER_SEC),
                           dispatch_get_main_queue(), ^{
                PaoPoll();
            });
        }
    }
    return L;
}

// ============ 调 startLuaDebug ============
// int __call<const char*>(CCLuaStack* stack, const char* name, const char* arg)
typedef int (*call_1arg_t)(void *stack, const char *name, const char *arg);
static call_1arg_t g_call = NULL;

// ============ 常驻命令轮询 ============
// 实测 __call 返回: 1=成功, -1=失败
// 每 0.5s 看 App Documents/pao_cmd.lua 是否存在; 有就 dofile 执行, 然后删掉。
static void PaoPoll(void) {
    NSString *doc = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    NSString *cmd = [doc stringByAppendingPathComponent:@"pao_cmd.lua"];
    NSFileManager *fm = [NSFileManager defaultManager];

    if (g_call && g_nstacks > 0 && [fm fileExistsAtPath:cmd]) {
        NSString *run = [doc stringByAppendingPathComponent:@"pao_cmd_running.lua"];
        [fm removeItemAtPath:run error:nil];
        NSError *e = nil;
        if ([fm moveItemAtPath:cmd toPath:run error:&e]) {
            for (int i = 0; i < g_nstacks; i++) {
                int r = g_call(g_stacks[i], "dofile", [run UTF8String]);
                PLog(@"dofile(pao_cmd.lua) stack#%d %p -> %d", i + 1, g_stacks[i], r);
            }
            [fm removeItemAtPath:run error:nil];
        } else {
            PLog(@"move pao_cmd.lua 失败: %@", e);
        }
    }

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ PaoPoll(); });
}

// ============ 入口 ============
__attribute__((constructor))
static void PaoLuaInit(void) {
    PLog(@"=== PaoLuaBridge loaded uid=%d ===", getuid());
    g_base = find_base();
    PLog(@"BreezeGame base = %p", (void *)g_base);
    if (!g_base) { PLog(@"找不到主二进制，退出"); return; }

    void *pGet = (void *)(g_base + OFF_GETLUASTATE);
    g_call = (call_1arg_t)(g_base + OFF_LUAHELPER_CALL);

    // 校验目标指令符合预期: sub sp,sp,#0x10 / str x0,[sp,#8] / ldr x8,[sp,#8] / ldr x0,[x8,#0x38] / add sp / ret
    uint32_t *p = (uint32_t *)pGet;
    PLog(@"getLuaState 首 6 指令: %#010x %#010x %#010x %#010x %#010x %#010x",
         p[0], p[1], p[2], p[3], p[4], p[5]);
    if (p[3] != 0xf9401d00) {
        PLog(@"⚠ 第4条不是 ldr x0,[x8,#0x38] (实际 %#010x)，不是预期的 ldr x0,[x8,#0x38]", p[3]);
    }

    if (!MSHookFunction) {
        PLog(@"MSHookFunction 不可用(ellekit substrate 未加载)");
        return;
    }
    MSHookFunction(pGet, (void *)my_getLuaState, (void **)&g_orig_getLuaState);
    PLog(@"已 hook getLuaState，orig=%p", g_orig_getLuaState);
}