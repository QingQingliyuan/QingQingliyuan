LOCAL_PATH := $(call my-dir)

include $(CLEAR_VARS)
LOCAL_MODULE := lib_git_freetype
LOCAL_SRC_FILES := src/ImGui/misc/git_freetype/$(TARGET_ARCH_ABI)/libfreetype.a
include $(PREBUILT_STATIC_LIBRARY)

include $(CLEAR_VARS)
LOCAL_MODULE := dfm_embree4
LOCAL_SRC_FILES := libs/$(TARGET_ARCH_ABI)/libembree4.a
include $(PREBUILT_STATIC_LIBRARY)
include $(CLEAR_VARS)
LOCAL_MODULE := dfm_image
LOCAL_SRC_FILES := libs/$(TARGET_ARCH_ABI)/libimage.a
include $(PREBUILT_STATIC_LIBRARY)
include $(CLEAR_VARS)
LOCAL_MODULE := dfm_lexers
LOCAL_SRC_FILES := libs/$(TARGET_ARCH_ABI)/liblexers.a
include $(PREBUILT_STATIC_LIBRARY)
include $(CLEAR_VARS)
LOCAL_MODULE := dfm_math
LOCAL_SRC_FILES := libs/$(TARGET_ARCH_ABI)/libmath.a
include $(PREBUILT_STATIC_LIBRARY)
include $(CLEAR_VARS)
LOCAL_MODULE := dfm_simd
LOCAL_SRC_FILES := libs/$(TARGET_ARCH_ABI)/libsimd.a
include $(PREBUILT_STATIC_LIBRARY)
include $(CLEAR_VARS)
LOCAL_MODULE := dfm_sys
LOCAL_SRC_FILES := libs/$(TARGET_ARCH_ABI)/libsys.a
include $(PREBUILT_STATIC_LIBRARY)
include $(CLEAR_VARS)
LOCAL_MODULE := dfm_tasking
LOCAL_SRC_FILES := libs/$(TARGET_ARCH_ABI)/libtasking.a
include $(PREBUILT_STATIC_LIBRARY)

# External-emulation decrypt: capstone (analysis) + unicorn (ARM64 emulator)
include $(CLEAR_VARS)
LOCAL_MODULE := dfm_capstone
LOCAL_SRC_FILES := \
    src/emu/third_party/capstone/cs.c \
    src/emu/third_party/capstone/Mapping.c \
    src/emu/third_party/capstone/MCInst.c \
    src/emu/third_party/capstone/MCInstrDesc.c \
    src/emu/third_party/capstone/MCRegisterInfo.c \
    src/emu/third_party/capstone/SStream.c \
    src/emu/third_party/capstone/utils.c \
    src/emu/third_party/capstone/arch/AArch64/AArch64BaseInfo.c \
    src/emu/third_party/capstone/arch/AArch64/AArch64Disassembler.c \
    src/emu/third_party/capstone/arch/AArch64/AArch64InstPrinter.c \
    src/emu/third_party/capstone/arch/AArch64/AArch64Mapping.c \
    src/emu/third_party/capstone/arch/AArch64/AArch64Module.c
LOCAL_C_INCLUDES := $(LOCAL_PATH)/src/emu/third_party/capstone \
    $(LOCAL_PATH)/src/emu/third_party/capstone/include
# v14: capstone 的 ARM64 后端默认不参与编译（cs.c / arch/AArch64 全部被
# CAPSTONE_HAS_ARM64 包住）。缺这个宏时 cs_open(CS_ARCH_ARM64) 返回
# CS_ERR_ARCH，FindDec.set 直接失败 —— 外部模拟解密 12 个候选全被拒的根因。
# v15: CAPSTONE_USE_SYS_DYN_MEM 也是必须的：缺它时 cs_mem_malloc/calloc/...
# 全是 NULL，cs_open 返回 CS_ERR_MEMSETUP，日志表现同样是
# "Failed to open capstone / FindDec.set FAIL"，但根因完全不同。
LOCAL_CFLAGS := -O2 -fPIC -Wno-unused-function -Wno-unused-variable \
    -DCAPSTONE_HAS_ARM64 -DCAPSTONE_USE_SYS_DYN_MEM
include $(BUILD_STATIC_LIBRARY)

include $(CLEAR_VARS)
LOCAL_MODULE := dfm_unicorn
LOCAL_SRC_FILES := libs/$(TARGET_ARCH_ABI)/libunicorn.a
include $(PREBUILT_STATIC_LIBRARY)

include $(CLEAR_VARS)
LOCAL_MODULE := QingQingliyuan
LOCAL_STL := c++_static
LOCAL_CPPFLAGS := -DVK_USE_PLATFORM_ANDROID_KHR -DIMGUI_IMPL_VULKAN_NO_PROTOTYPES -DIMGUI_DISABLE_DEBUG_TOOLS -DIMGUI_ENABLE_FREETYPE -std=c++17 -fexceptions -frtti -fno-emulated-tls -pthread -O2 -fvisibility=hidden -ffunction-sections -fdata-sections
LOCAL_C_INCLUDES := $(LOCAL_PATH)/include $(LOCAL_PATH)/include/driver $(LOCAL_PATH)/include/Android_draw $(LOCAL_PATH)/include/Android_Graphics $(LOCAL_PATH)/include/Android_my_imgui $(LOCAL_PATH)/include/Android_touch $(LOCAL_PATH)/include/My_Utils $(LOCAL_PATH)/include/ImGui $(LOCAL_PATH)/include/ImGui/backends $(LOCAL_PATH)/include/ImGui/misc/freetype $(LOCAL_PATH)/include/ImGui/misc/git_freetype $(LOCAL_PATH)/src $(LOCAL_PATH)/src/Android_draw $(LOCAL_PATH)/src/emu $(LOCAL_PATH)/src/emu/Assistinclude/Dec $(LOCAL_PATH)/src/emu/third_party $(LOCAL_PATH)/src/emu/third_party/capstone/include
# Native GNU Make recursion: no dependency on host find/sed (Windows compatible).
qqly_cpp_files = $(wildcard $(1)/*.cpp) $(foreach d,$(wildcard $(1)/*/),$(call qqly_cpp_files,$(d)))
LOCAL_SRC_FILES := $(patsubst $(LOCAL_PATH)/%,%,$(call qqly_cpp_files,$(LOCAL_PATH)/src))
# Bionic API-21 compatibility shims required by prebuilt libunicorn.a
# (stderr / __fread_chk are only exported from API 23/24).
LOCAL_SRC_FILES += src/emu/unicorn_bionic_compat.c
# Recover the supplied table data before building; the prebuilt implementation
# has a different ActorRecord ABI and must not replace the current source.
ifeq ($(wildcard $(LOCAL_PATH)/src/Android_draw/dfm_loot_items.inc),)
$(error QingQingliyuan: missing dfm_loot_items.inc; run scripts/recover_loot_table.py)
endif
LOCAL_LDLIBS := -llog -landroid -ldl -lEGL -lGLESv3 -lz
LOCAL_LDFLAGS := -Wl,--gc-sections -Wl,-O2
LOCAL_STATIC_LIBRARIES := lib_git_freetype dfm_embree4 dfm_image dfm_lexers dfm_math dfm_simd dfm_sys dfm_tasking dfm_capstone dfm_unicorn
include $(BUILD_EXECUTABLE)
