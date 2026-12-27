#include "dfm_web_radar.h"

#include "emu/emu_log.h"

#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <netinet/in.h>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

namespace DFMWebRadar
{
namespace
{

constexpr const char *kRadarHtmlPage = R"HTML(<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>QingQingliyuan · DFM 战术网页雷达</title>
<style>
:root{--bg:#101218;--card:#191d26;--surf:#1f2430;--text:#e6e9f0;--dim:#8a93a6;--accent:#4cc2ff;--ok:#48d597;--warn:#ffc15e;--danger:#ff6b6b;}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,"Microsoft YaHei",sans-serif}
header{display:flex;align-items:center;justify-content:space-between;padding:12px 18px;background:var(--card);border-bottom:1px solid rgba(255,255,255,.08)}
.brand{font-weight:700;color:var(--accent);letter-spacing:.3px}.meta{display:flex;gap:12px;font-size:12px;color:var(--dim)}
.badge{padding:3px 9px;border-radius:999px;background:rgba(76,194,255,.14);color:var(--accent);border:1px solid rgba(76,194,255,.35)}
main{display:grid;grid-template-columns:1fr 290px;gap:14px;padding:14px;height:calc(100dvh - 54px)}
.stage{position:relative;background:var(--card);border:1px solid rgba(255,255,255,.08);border-radius:12px;overflow:hidden}
canvas{width:100%;height:100%;display:block}
.panel{display:flex;flex-direction:column;gap:10px;background:var(--card);border:1px solid rgba(255,255,255,.08);border-radius:12px;padding:14px;overflow:auto}
.row{display:flex;justify-content:space-between;align-items:center;font-size:13px;padding:6px 0;border-bottom:1px solid rgba(255,255,255,.05)}
.kpi{font-family:Consolas,monospace;color:var(--accent)}
label{display:flex;justify-content:space-between;align-items:center;font-size:13px;padding:4px 0}
input[type=range]{width:100%}
@media(max-width:780px){main{grid-template-columns:1fr;grid-template-rows:1fr auto;height:auto}.stage{min-height:60dvh}}
</style>
</head>
<body>
<header>
  <div class="brand">QingQingliyuan · DFM 局域网战术雷达</div>
  <div class="meta">
    <span class="badge" id="region">dfm-auto</span>
    <span id="conn">连接中…</span>
  </div>
</header>
<main>
  <section class="stage"><canvas id="c"></canvas></section>
  <aside class="panel">
    <div class="row"><span>真人 / 人机</span><span class="kpi" id="cnt">0 / 0</span></div>
    <div class="row"><span>物资数量</span><span class="kpi" id="lootCnt">0</span></div>
    <div class="row"><span>View Pitch</span><span class="kpi" id="pitch">0.0°</span></div>
    <div class="row"><span>Elevation</span><span class="kpi" id="elev">0.0 cm</span></div>
    <label><span>显示人机</span><input type="checkbox" id="showBots" checked></label>
    <label><span>显示物资</span><input type="checkbox" id="showLoot" checked></label>
    <label><span>显示名称与距离</span><input type="checkbox" id="showText" checked></label>
    <label><span>探测半径 (m)</span><span class="kpi" id="rangeVal">250m</span></label>
    <input type="range" id="range" min="80" max="600" value="250">
  </aside>
</main>
<script>
const c=document.getElementById('c'),ctx=c.getContext('2d');
let data=null;
function resize(){const r=c.getBoundingClientRect();c.width=Math.max(1,r.width*devicePixelRatio);c.height=Math.max(1,r.height*devicePixelRatio);ctx.setTransform(devicePixelRatio,0,0,devicePixelRatio,0,0);}
addEventListener('resize',resize);resize();
document.getElementById('range').oninput=e=>document.getElementById('rangeVal').textContent=e.target.value+'m';
async function poll(){
  try{
    const r=await fetch('/dfm/api/frame',{cache:'no-store'});
    if(!r.ok)throw new Error(r.status);
    data=await r.json();
    document.getElementById('region').textContent=data.region||'dfm-auto';
    document.getElementById('conn').textContent=data.ready?('帧 #'+data.frame):'等待对局';
    document.getElementById('pitch').textContent=(data.telemetry?.viewPitch??0).toFixed(1)+'°';
    document.getElementById('elev').textContent=(data.telemetry?.elevation??0).toFixed(0)+' cm';
    const humans=(data.players||[]).filter(p=>!p.bot).length;
    const bots=(data.players||[]).filter(p=>p.bot).length;
    document.getElementById('cnt').textContent=humans+' / '+bots;
    document.getElementById('lootCnt').textContent=String((data.loot||[]).length);
  }catch{document.getElementById('conn').textContent='连接中断';}
  setTimeout(poll,120);
}
function draw(){
  const w=c.clientWidth,h=c.clientHeight,cx=w/2,cy=h/2,rad=Math.min(w,h)*0.44;
  ctx.clearRect(0,0,w,h);
  ctx.strokeStyle='rgba(255,255,255,0.12)';ctx.lineWidth=1;
  for(let i=1;i<=4;i++){ctx.beginPath();ctx.arc(cx,cy,rad*i/4,0,Math.PI*2);ctx.stroke();}
  ctx.beginPath();ctx.moveTo(cx-rad,cy);ctx.lineTo(cx+rad,cy);ctx.moveTo(cx,cy-rad);ctx.lineTo(cx,cy+rad);ctx.stroke();
  ctx.fillStyle='#4cc2ff';ctx.beginPath();ctx.arc(cx,cy,5,0,Math.PI*2);ctx.fill();
  if(data&&data.ready){
    const maxM=Number(document.getElementById('range').value)||250;
    const scale=rad/(maxM*100);
    const yaw=(data.self.yaw-90)*Math.PI/180,s=Math.sin(yaw),co=Math.cos(yaw);
    const toPt=(x,y)=>{const dx=(data.self.x-x)*scale,dy=(data.self.y-y)*scale;return [cx+dy*s+dx*co,cy+dy*co-dx*s];};
    const showText=document.getElementById('showText').checked;
    if(document.getElementById('showLoot').checked){
      ctx.fillStyle='#ffc15e';ctx.font='11px sans-serif';
      for(const l of (data.loot||[])){
        const [px,py]=toPt(l.x,l.y);if(Math.hypot(px-cx,py-cy)>rad)continue;
        ctx.fillRect(px-2,py-2,4,4);if(showText)ctx.fillText(l.text,px+5,py+3);
      }
    }
    const showBots=document.getElementById('showBots').checked;
    ctx.font='12px sans-serif';
    for(const p of (data.players||[])){
      if(p.bot&&!showBots)continue;
      const [px,py]=toPt(p.x,p.y);if(Math.hypot(px-cx,py-cy)>rad)continue;
      ctx.fillStyle=p.boss?'#ffa500':(p.bot?'#ffffff':'#ff6b6b');
      ctx.beginPath();ctx.arc(px,py,p.bot?4:5.5,0,Math.PI*2);ctx.fill();
      if(showText){ctx.fillText((p.name||'')+' '+Math.round(p.distance)+'m',px+7,py+4);}
    }
  }
  requestAnimationFrame(draw);
}
poll();requestAnimationFrame(draw);
</script>
</body>
</html>)HTML";

std::mutex g_mutex;
FrameSnapshot g_snapshot;
std::string g_host = "0.0.0.0";
int g_port = 8080;
bool g_enabled = false;
bool g_telemetry = true;
std::atomic<bool> g_threadRunning{false};
std::atomic<bool> g_stopRequested{false};
std::thread g_serverThread;
int g_listenFd = -1;

Status g_status{};

void AppendJsonEscaped(std::string &out, const std::string &in)
{
    out.push_back('"');
    for (unsigned char ch : in)
    {
        switch (ch)
        {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b"; break;
        case '\f': out += "\\f"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (ch < 0x20)
            {
                char buf[8]{};
                std::snprintf(buf, sizeof(buf), "\\u%04x", ch);
                out += buf;
            }
            else
            {
                out.push_back(static_cast<char>(ch));
            }
            break;
        }
    }
    out.push_back('"');
}

std::string BuildFrameJson(const FrameSnapshot &snap)
{
    std::string out;
    out.reserve(4096);
    char head[320]{};
    std::snprintf(
        head, sizeof(head),
        "{\"ready\":%s,\"frame\":%llu,\"region\":",
        snap.ready ? "true" : "false",
        static_cast<unsigned long long>(snap.frameIndex));
    out += head;
    AppendJsonEscaped(out, snap.region);
    std::snprintf(
        head, sizeof(head),
        ",\"self\":{\"x\":%.2f,\"y\":%.2f,\"z\":%.2f,\"yaw\":%.2f},"
        "\"telemetry\":{\"viewPitch\":%.2f,\"elevation\":%.2f},\"players\":[",
        snap.selfX, snap.selfY, snap.selfZ, snap.selfYaw,
        snap.viewPitch, snap.elevation);
    out += head;

    for (std::size_t i = 0; i < snap.players.size(); ++i)
    {
        const auto &p = snap.players[i];
        if (i != 0)
            out.push_back(',');
        char buf[256]{};
        std::snprintf(
            buf, sizeof(buf),
            "{\"id\":%llu,\"team\":%d,\"bot\":%s,\"boss\":%s,"
            "\"x\":%.1f,\"y\":%.1f,\"z\":%.1f,"
            "\"health\":%.1f,\"maxHealth\":%.1f,\"distance\":%.1f,\"name\":",
            static_cast<unsigned long long>(p.actor),
            p.team,
            p.isBot ? "true" : "false",
            p.isBoss ? "true" : "false",
            p.x, p.y, p.z,
            p.health, p.maxHealth, p.distance);
        out += buf;
        AppendJsonEscaped(out, p.name);
        out += ",\"weapon\":";
        AppendJsonEscaped(out, p.weapon);
        out.push_back('}');
    }
    out += "],\"loot\":[";
    for (std::size_t i = 0; i < snap.loot.size(); ++i)
    {
        const auto &l = snap.loot[i];
        if (i != 0)
            out.push_back(',');
        char buf[160]{};
        std::snprintf(
            buf, sizeof(buf),
            "{\"x\":%.1f,\"y\":%.1f,\"z\":%.1f,\"distance\":%.1f,\"text\":",
            l.x, l.y, l.z, l.distance);
        out += buf;
        AppendJsonEscaped(out, l.text);
        out.push_back('}');
    }
    out += "]}";
    return out;
}

void SendHttpResponse(int clientFd,
                      const char *statusLine,
                      const char *contentType,
                      const std::string &body,
                      bool includeTelemetry,
                      float viewPitch,
                      float elevation)
{
    std::string header;
    header.reserve(512);
    header += "HTTP/1.1 ";
    header += statusLine;
    header += "\r\nContent-Type: ";
    header += contentType;
    header += "\r\nContent-Length: ";
    header += std::to_string(body.size());
    header += "\r\nCache-Control: no-store\r\nAccess-Control-Allow-Origin: *\r\n";
    if (includeTelemetry)
    {
        char tel[128]{};
        std::snprintf(
            tel, sizeof(tel),
            "X-DFM-Radar-View-Pitch: %.2f\r\nX-DFM-Radar-Elevation: %.2f\r\n",
            viewPitch, elevation);
        header += tel;
    }
    header += "Connection: close\r\n\r\n";

    (void)::send(clientFd, header.data(), header.size(), MSG_NOSIGNAL);
    if (!body.empty())
        (void)::send(clientFd, body.data(), body.size(), MSG_NOSIGNAL);
}

void HandleClient(int clientFd)
{
    timeval rcvTimeout{};
    rcvTimeout.tv_sec = 0;
    rcvTimeout.tv_usec = 500000;
    ::setsockopt(clientFd, SOL_SOCKET, SO_RCVTIMEO, &rcvTimeout, sizeof(rcvTimeout));

    char reqBuf[2048]{};
    const ssize_t n = ::recv(clientFd, reqBuf, sizeof(reqBuf) - 1, 0);
    if (n <= 0)
    {
        ::close(clientFd);
        return;
    }

    char method[16]{};
    char path[256]{};
    if (std::sscanf(reqBuf, "%15s %255s", method, path) != 2)
    {
        ::close(clientFd);
        return;
    }
    if (char *q = std::strchr(path, '?'))
        *q = '\0';

    FrameSnapshot snapCopy;
    bool telemetry = true;
    std::uint64_t reqs = 0;
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        snapCopy = g_snapshot;
        telemetry = g_telemetry;
        reqs = ++g_status.requests;
    }

    if (std::strcmp(path, "/dfm/api/frame") == 0)
    {
        SendHttpResponse(clientFd,
                         "200 OK",
                         "application/json; charset=utf-8",
                         BuildFrameJson(snapCopy),
                         telemetry,
                         snapCopy.viewPitch,
                         snapCopy.elevation);
    }
    else if (std::strcmp(path, "/dfm/api/rooms/") == 0 ||
             std::strcmp(path, "/dfm/api/rooms") == 0)
    {
        std::string roomJson = "{\"rooms\":[{\"id\":\"local\",\"region\":";
        AppendJsonEscaped(roomJson, snapCopy.region);
        char tail[128]{};
        std::snprintf(
            tail, sizeof(tail),
            ",\"ready\":%s,\"players\":%zu,\"loot\":%zu}]}",
            snapCopy.ready ? "true" : "false",
            snapCopy.players.size(),
            snapCopy.loot.size());
        roomJson += tail;
        SendHttpResponse(clientFd,
                         "200 OK",
                         "application/json; charset=utf-8",
                         roomJson,
                         telemetry,
                         snapCopy.viewPitch,
                         snapCopy.elevation);
    }
    else if (std::strcmp(path, "/api/dfm/peers") == 0)
    {
        std::string peersJson;
        char head[96]{};
        std::snprintf(
            head, sizeof(head),
            "{\"requests\":%llu,\"active\":true,\"region\":",
            static_cast<unsigned long long>(reqs));
        peersJson += head;
        AppendJsonEscaped(peersJson, snapCopy.region);
        peersJson += "}";
        SendHttpResponse(clientFd,
                         "200 OK",
                         "application/json; charset=utf-8",
                         peersJson,
                         telemetry,
                         snapCopy.viewPitch,
                         snapCopy.elevation);
    }
    else if (std::strcmp(path, "/") == 0 ||
             std::strcmp(path, "/DFM") == 0 ||
             std::strcmp(path, "/dfm") == 0 ||
             std::strcmp(path, "/dfm/") == 0)
    {
        SendHttpResponse(clientFd,
                         "200 OK",
                         "text/html; charset=utf-8",
                         kRadarHtmlPage,
                         telemetry,
                         snapCopy.viewPitch,
                         snapCopy.elevation);
    }
    else
    {
        SendHttpResponse(clientFd,
                         "404 Not Found",
                         "text/plain; charset=utf-8",
                         "Not Found",
                         false,
                         0.0f,
                         0.0f);
    }
    ::close(clientFd);
}

void ServerMain(std::string host, int port)
{
    const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
    {
        const int err = errno;
        std::lock_guard<std::mutex> lock(g_mutex);
        g_status.running = false;
        g_status.bound = false;
        g_status.lastErrno = err;
        std::snprintf(g_status.errorText, sizeof(g_status.errorText),
                      "socket failed errno=%d (%s)", err, std::strerror(err));
        g_threadRunning.store(false, std::memory_order_release);
        return;
    }

    int opt = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(port));
    if (host.empty() || host == "0.0.0.0")
    {
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
    }
    else if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1)
    {
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
    }

    if (::bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0 ||
        ::listen(fd, 8) != 0)
    {
        const int err = errno;
        ::close(fd);
        std::lock_guard<std::mutex> lock(g_mutex);
        g_status.running = false;
        g_status.bound = false;
        g_status.lastErrno = err;
        std::snprintf(g_status.errorText, sizeof(g_status.errorText),
                      "bind/listen %s:%d failed errno=%d (%s)",
                      host.c_str(), port, err, std::strerror(err));
        EMU_LOGW("WebRadar: %s", g_status.errorText);
        g_threadRunning.store(false, std::memory_order_release);
        return;
    }

    {
        std::lock_guard<std::mutex> lock(g_mutex);
        g_listenFd = fd;
        g_status.running = true;
        g_status.bound = true;
        g_status.lastErrno = 0;
        g_status.errorText[0] = '\0';
    }
    EMU_LOGI("WebRadar listening on http://%s:%d/dfm/", host.c_str(), port);

    while (!g_stopRequested.load(std::memory_order_acquire))
    {
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLIN;
        const int pr = ::poll(&pfd, 1, 150);
        if (pr <= 0)
            continue;
        sockaddr_in cli{};
        socklen_t cliLen = sizeof(cli);
        const int clientFd = ::accept(fd, reinterpret_cast<sockaddr *>(&cli), &cliLen);
        if (clientFd >= 0)
            HandleClient(clientFd);
    }

    ::close(fd);
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        g_listenFd = -1;
        g_status.running = false;
        g_status.bound = false;
    }
    g_threadRunning.store(false, std::memory_order_release);
}

void StopInternal()
{
    g_stopRequested.store(true, std::memory_order_release);
    if (g_serverThread.joinable())
        g_serverThread.join();
    g_stopRequested.store(false, std::memory_order_release);
}

} // namespace

void Tick(bool enabled, const std::string &host, int port, bool telemetryEnabled)
{
    const std::string safeHost = host.empty() ? "0.0.0.0" : host;
    const int safePort = (port >= 1024 && port <= 65535) ? port : 8080;

    bool needRestart = false;
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        g_telemetry = telemetryEnabled;
        g_status.enabled = enabled;
        g_status.host = safeHost;
        g_status.port = safePort;
        if (!enabled)
        {
            if (g_threadRunning.load(std::memory_order_acquire))
                needRestart = true;
        }
        else if (safeHost != g_host || safePort != g_port)
        {
            g_host = safeHost;
            g_port = safePort;
            needRestart = g_threadRunning.load(std::memory_order_acquire);
        }
    }

    if (needRestart)
        StopInternal();
    else if (!enabled && g_serverThread.joinable() &&
             !g_threadRunning.load(std::memory_order_acquire))
        g_serverThread.join();

    if (enabled && !g_threadRunning.load(std::memory_order_acquire))
    {
        // 避免 bind 失败后每帧重起线程：失败后 3 秒再重试
        static auto s_lastStart = std::chrono::steady_clock::time_point{};
        const auto now = std::chrono::steady_clock::now();
        if (s_lastStart.time_since_epoch().count() != 0 &&
            now - s_lastStart < std::chrono::seconds(3))
        {
            return;
        }
        s_lastStart = now;

        if (g_serverThread.joinable())
            g_serverThread.join();
        g_stopRequested.store(false, std::memory_order_release);
        g_threadRunning.store(true, std::memory_order_release);
        g_serverThread = std::thread(ServerMain, safeHost, safePort);
    }
}

void PublishFrame(const FrameSnapshot &snapshot)
{
    std::lock_guard<std::mutex> lock(g_mutex);
    g_snapshot = snapshot;
    g_status.frameSeq = snapshot.frameIndex;
    g_status.playerCount = static_cast<int>(snapshot.players.size());
    g_status.lootCount = static_cast<int>(snapshot.loot.size());
    g_status.viewPitch = snapshot.viewPitch;
    g_status.elevation = snapshot.elevation;
}

void Shutdown()
{
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        g_enabled = false;
        g_status.enabled = false;
    }
    StopInternal();
}

Status GetStatus()
{
    std::lock_guard<std::mutex> lock(g_mutex);
    return g_status;
}

} // namespace DFMWebRadar
