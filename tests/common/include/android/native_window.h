#pragma once

struct ANativeWindow {
    int references = 0;
};

inline void ANativeWindow_acquire(ANativeWindow *window) { ++window->references; }
inline void ANativeWindow_release(ANativeWindow *window) { --window->references; }
