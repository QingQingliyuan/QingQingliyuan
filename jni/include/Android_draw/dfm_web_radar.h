#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace DFMWebRadar
{

struct RadarPlayerEntry
{
    std::uint64_t actor = 0;
    int team = 0;
    bool isBot = false;
    bool isBoss = false;
    float x = 0.0f;
    float y = 0.0f;
    float z = 0.0f;
    float health = 0.0f;
    float maxHealth = 100.0f;
    float distance = 0.0f;
    std::string name;
    std::string weapon;
};

struct RadarLootEntry
{
    float x = 0.0f;
    float y = 0.0f;
    float z = 0.0f;
    float distance = 0.0f;
    std::uint32_t color = 0xFFFFFFFFu;
    std::string text;
};

struct FrameSnapshot
{
    bool ready = false;
    std::uint64_t frameIndex = 0;
    std::string region = "dfm-auto";
    float selfX = 0.0f;
    float selfY = 0.0f;
    float selfZ = 0.0f;
    float selfYaw = 0.0f;
    float viewPitch = 0.0f;
    float elevation = 0.0f;
    std::vector<RadarPlayerEntry> players;
    std::vector<RadarLootEntry> loot;
};

struct Status
{
    bool enabled = false;
    bool running = false;
    bool bound = false;
    int lastErrno = 0;
    std::string host = "0.0.0.0";
    int port = 8080;
    std::uint64_t requests = 0;
    std::uint64_t frameSeq = 0;
    int playerCount = 0;
    int lootCount = 0;
    float viewPitch = 0.0f;
    float elevation = 0.0f;
    char errorText[96] = {};
};

void Tick(bool enabled, const std::string &host, int port, bool telemetryEnabled);
void PublishFrame(const FrameSnapshot &snapshot);
void Shutdown();
Status GetStatus();

} // namespace DFMWebRadar
