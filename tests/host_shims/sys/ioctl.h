#pragma once

// Minimal host-only <sys/ioctl.h> shim for Windows mingw64 test builds.
#ifndef _IO
#define _IOC(dir, type, nr, size) \
    (((unsigned long)(dir) << 30) | ((unsigned long)(size) << 16) | \
     ((unsigned long)(type) << 8) | ((unsigned long)(nr)))
#define _IO(type, nr)        _IOC(0U, (type), (nr), 0U)
#define _IOR(type, nr, sz)   _IOC(2U, (type), (nr), sizeof(sz))
#define _IOW(type, nr, sz)   _IOC(1U, (type), (nr), sizeof(sz))
#define _IOWR(type, nr, sz)  _IOC(3U, (type), (nr), sizeof(sz))
#endif
