#ifndef ANDROIDIMGUI_ANDROIDIMGUI_H
#define ANDROIDIMGUI_ANDROIDIMGUI_H

#include <vector>

struct ANativeWindow;
struct ImDrawData;

struct BaseTexData {
    void *DS = nullptr;
    int Width = 0;
    int Height = 0;
    int Channels = 0;
};

struct TextureInfo {
    unsigned long long DS = 0;
    int w = 0;
    int h = 0;
};

struct TextureInfo_gif {
    unsigned long long *DS = nullptr;
    int *delays = nullptr;
    int frames = 0;
    int w = 0;
    int h = 0;
};

class AndroidImgui {
protected:
    ANativeWindow *m_Window = nullptr;
    float m_Width = 0.0f;
    float m_Height = 0.0f;
    bool m_Initialized = false;

    std::vector<BaseTexData *> m_Textures;

public:
    char RenderName[16]{};

    AndroidImgui() = default;
    AndroidImgui(const AndroidImgui &) = delete;
    AndroidImgui &operator=(const AndroidImgui &) = delete;

    virtual ~AndroidImgui() = default;

    bool Init_Render(ANativeWindow *window, float width, float height);

    void NewFrame(bool resize = false);

    void EndFrame();

    void Shutdown();

    TextureInfo LoadTextureFromFile(const char *filepath);

    TextureInfo LoadTextureFromMemory(void *data, int len);

    // Free the returned metadata once with FreeGifMetadata. Do not free copies.
    // Textures remain owned by the renderer until deletion or Shutdown().
    TextureInfo_gif LoadTextureFromMemory_gif(void *data, int len);

    static void FreeGifMetadata(TextureInfo_gif &gif);

    void DeleteTexture(BaseTexData *tex_data);

    void DeleteTextureByID(unsigned long long texture_id);

private:
    void ReleaseWindow();
    TextureInfo UploadTexture(BaseTexData info, unsigned char *pixels);
    void EraseTexture(std::vector<BaseTexData *>::iterator it);

    virtual bool Create() = 0;

    virtual void Setup() = 0;

    virtual void PrepareFrame(bool resize) = 0;

    virtual void Render(ImDrawData *drawData) = 0;

    virtual void PrepareShutdown() = 0;

    virtual void Cleanup() = 0;

    virtual BaseTexData *LoadTexture(BaseTexData *tex_data, void *pixel_data) = 0;

    virtual void RemoveTexture(BaseTexData *tex_data) = 0;
};


#endif //ANDROIDIMGUI_ANDROIDIMGUI_H
