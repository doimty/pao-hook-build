ARCH = arm64
SDK  = $(shell xcrun --sdk iphoneos --show-sdk-path)
CC   = xcrun --sdk iphoneos clang -arch $(ARCH) -isysroot $(SDK) -mios-version-min=15.0

all: PaoLuaBridge.dylib

# MSHookFunction 来自包内 CydiaSubstrate.framework(ellekit 版)
# 用 -undefined,dynamic_lookup 让链接时不需要它，运行时从已加载的镜像里找
PaoLuaBridge.dylib: PaoLuaBridge.m
	$(CC) -dynamiclib -fobjc-arc -O2 \
	  -framework Foundation -framework UIKit \
	  -Wl,-install_name,/Library/MobileSubstrate/DynamicLibraries/PaoLuaBridge.dylib \
	  -Wl,-undefined,dynamic_lookup \
	  -o $@ $<
	@echo "--- LC_ID_DYLIB ---"; otool -D $@
	@echo "--- 依赖 ---"; otool -L $@ | tail -n +2
	@echo "--- 大小 ---"; ls -la $@

clean:
	rm -f PaoLuaBridge.dylib
