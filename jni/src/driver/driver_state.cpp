#include "driver/driver.h"

// 保留原有驱动接口的全局句柄，但不在 overlay 启动时强制连接驱动。
// 需要使用驱动读写的调用方可按原工程方式创建：
//     driver = new paradise_driver();
paradise_driver *driver = nullptr;
