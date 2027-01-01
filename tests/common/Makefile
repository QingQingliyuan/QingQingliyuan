# Standalone C++17 checks. No device or Android runtime required.
ROOT := ../..
JNI := $(ROOT)/jni
OUT := $(ROOT)/obj/common-tests
CPPFLAGS := -Iinclude -I$(JNI)/include -I$(JNI)/include/ImGui \
            -I$(JNI)/include/Android_my_imgui -I$(JNI)/include/My_Utils \
            -I$(JNI)/src/Android_draw
CXXFLAGS := -std=c++17 -g -MMD -MP
ifeq ($(SANITIZE),1)
    OUT := $(OUT)-san
    CXXFLAGS += -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
    LDFLAGS += -fsanitize=address,undefined
endif

vpath %.cpp $(JNI)/src/ImGui $(JNI)/src/My_Utils $(JNI)/src/Android_my_imgui $(JNI)/src/Android_draw
LIBS := imgui imgui_draw imgui_tables imgui_widgets stb_image
SOURCES := utilities graphics ui_theme AndroidImgui
OBJECTS := $(addprefix $(OUT)/,$(addsuffix .o,$(LIBS) $(SOURCES)))

.PHONY: check
check: $(OUT)/utilities $(OUT)/graphics
	$(OUT)/utilities
	$(OUT)/graphics

$(OUT)/utilities: $(OUT)/utilities.o
	$(CXX) $(LDFLAGS) $^ -o $@

$(OUT)/graphics: $(filter-out $(OUT)/utilities.o,$(OBJECTS))
	$(CXX) $(LDFLAGS) $^ -o $@

$(addprefix $(OUT)/,$(addsuffix .o,$(SOURCES))): CXXFLAGS += -Wall -Wextra -Wpedantic -Werror

$(OUT)/%.o: %.cpp | $(OUT)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -c $< -o $@

$(OUT):
	mkdir -p $@

-include $(OBJECTS:.o=.d)
