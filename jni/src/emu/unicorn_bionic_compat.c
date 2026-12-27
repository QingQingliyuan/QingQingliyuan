/*
 * unicorn_bionic_compat.c
 *
 * libunicorn.a (prebuilt with NDK r28, minSdk >= 23) references two bionic
 * symbols that do not exist in the android-21 sysroot QingQingliyuan builds against:
 *
 *   - `stderr`      : exported as a real symbol only from API 23. Older bionic
 *                     exposes stdio through the legacy `__sF[]` FILE array.
 *   - `__fread_chk` : FORTIFY wrapper, only present from API 24.
 *
 * Provide local definitions so the archive links with APP_PLATFORM=android-21.
 * On newer devices bionic's own stderr points at the same `__sF[2]` slot, so
 * behaviour is identical whichever copy the dynamic linker picks.
 */
#include <stdio.h>
#include <stdlib.h>

#if defined(__ANDROID_API__) && (__ANDROID_API__ < 23)
/* <stdio.h> defines stderr as a macro (&__sF[2]) below API 23. */
#undef stderr
extern FILE __sF[];
FILE* stderr = &__sF[2];
#endif

size_t __fread_chk(void* dest, size_t dest_size, size_t size, size_t count,
                   FILE* stream) {
    if (size != 0 && count > dest_size / size) {
        abort();
    }
    return fread(dest, size, count, stream);
}

