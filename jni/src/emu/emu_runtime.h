#pragma once

#include <cstdint>
#include <sys/types.h>

namespace emu
{
// v107: 旧「外部模拟解密」（BridgeLocator / FindDec / Unicorn 参数探测）已整体删除。
// 本单元只剩驱动桥：把驱动读取 / GameThread TLS / PACGA 预言机注册到 CoordDriverBridge，
// 供外部模拟解密（动态取钥，dynkey_decrypt.cpp）的 Unicorn 工作线程复用。
// 不安装任何断点，不写目标进程内存。
bool ConfigureDriverBridge(pid_t pid);
pid_t FindGameThreadTid(pid_t pid);
}
