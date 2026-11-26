#include "Hooks_NetPacket.h"
#include "Utils/SteamMetadata/ManifestClient.h"
#include "Utils/SteamMetadata/StatsSchemaCache.h"
#include "Utils/Config/Config.h"
#include "Hooks_Misc.h"
#include "Hooks_Package.h"
#include "HookMacros.h"
#include "dllmain.h"
#include "Utils/Tickets/AppTicket.h"
#include "Utils/Tickets/LegacyCDKey.h"
#include "Utils/Support/FnvHash.h"
#include "Utils/CloudRedirect/CloudRedirectHost.h"
#include <atomic>
#include <chrono>
#include <excpt.h>
#include <cstring>
#include <ctime>
#include <deque>
#include <filesystem>
#include <format>
#include <fstream>
#include <future>
#include <mutex>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <windows.h>

#include "steam_messages.pb.h"

// ════════════════════════════════════════════════════════════════
//  Shared infrastructure
// ════════════════════════════════════════════════════════════════
namespace {

    constexpr uint32 kMaxBodySize   = 65536;
    constexpr uint32 kMaxHdrSize    = 1024;
    constexpr uint32 kMaxPacketSize = 8 + kMaxHdrSize + kMaxBodySize;
    constexpr int    kPacketPoolSize = 8;

    // ── Incoming (RecvPkt) packet pool ─────────────────────
    uint8  g_NewBody[kMaxBodySize];
    uint32 g_cbNewBody   = 0;
    uint8  g_NewHdr[kMaxHdrSize];
    uint32 g_cbNewHdr    = 0;
    bool   g_NeedReplaceBody = false;
    bool   g_NeedReplaceHdr  = false;
    bool   g_ResizedInPlace = false;
    uint32 g_NewBodySize    = 0;
    uint8  g_RecvPacketPool[kPacketPoolSize][kMaxPacketSize];
    int    g_RecvPacketPoolIdx = 0;

    // ── Outgoing (BBuildAndAsyncSendFrame) — same pattern ───────
    uint8  g_SendNewBody[kMaxBodySize];
    uint32 g_cbSendNewBody = 0;
    uint8  g_SendNewHdr[kMaxHdrSize];
    uint32 g_cbSendNewHdr = 0;
    bool   g_NeedReplaceSend = false;
    bool   g_NeedReplaceSendHdr = false;
    bool   g_SuppressSend    = false;   // drop the outbound frame entirely (cloud RPC answered locally)
    uint8  g_SendPacketPool[kPacketPoolSize][kMaxPacketSize];
    int    g_SendPacketPoolIdx = 0;

    // ── EMsg -> name lookup  ─────────────────────────
    RESOLVE_FUNC(PchMsgNameFromEMsg, char*, EMsg eMsg);
    inline const char* MsgName(EMsg eMsg) {
        if (oPchMsgNameFromEMsg) return oPchMsgNameFromEMsg(eMsg);
        return "?";
    }

    // ── CNetPacket 字段自适应 ─────────────────────────────
    // 收包路径的 pubData 不是直接参数，是从包对象里按偏移抠出来的；
    // 新构建一改包对象布局，旧偏移抠出来的就是野指针，UnpackRaw 里直接崩。
    // 所以改成运行时自适应：拿 pPacket 按候选偏移扫，
    // 找满足“指针可读 + 头 4 字节带 proto 标志 + 长度合理”的 (data,len) 对，
    // 找到就缓存本会话。找不到就直通，绝不碰。
    // legacy 偏移放第一位：已验证构建一次命中，热路径零影响。
    struct PacketFieldLayout { uint32 dataOff = 8; uint32 sizeOff = 16; };
    static PacketFieldLayout g_packetLayout;
    static std::atomic<bool> g_packetLayoutReady{false};
    static std::mutex g_packetLayoutMutex;

    // SEH 里只放 POD + memcpy，不放任何带析构的东西，吞了异常直接返回 false。
    static bool ProbePacketFields(const CNetPacket* p, uint32 dataOff, uint32 sizeOff) {
        __try {
            const uint8* base = reinterpret_cast<const uint8*>(p);
            uint8* data = nullptr;
            uint32 size = 0;
            memcpy(&data, base + dataOff, sizeof(data));
            memcpy(&size, base + sizeOff, sizeof(size));
            if (!data || size < sizeof(MsgHdr) || size > kMaxPacketSize) return false;
            uint32 eMsg = 0;
            memcpy(&eMsg, data, sizeof(eMsg));
            if (!(eMsg & kMsgHdrProtoFlag)) return false;
            return true;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return false;
        }
    }

    static bool EnsurePacketLayout(const CNetPacket* p) {
        if (g_packetLayoutReady.load(std::memory_order_acquire)) return true;
        if (!p) return false;
        std::lock_guard<std::mutex> lock(g_packetLayoutMutex);
        if (g_packetLayoutReady.load(std::memory_order_relaxed)) return true;
        // legacy 优先：已验证构建一次命中；顺移后的新布局由候选位扫出来。
        static const uint32 kDataOffCandidates[] = {8, 16, 24, 32, 40};
        for (const uint32 dOff : kDataOffCandidates) {
            const uint32 sOff = dOff + 8;  // len 紧跟 ptr，和编码进默认值的 legacy 配对一致
            if (ProbePacketFields(p, dOff, sOff)) {
                g_packetLayout.dataOff = dOff;
                g_packetLayout.sizeOff = sOff;
                g_packetLayoutReady.store(true, std::memory_order_release);
                LOG_NETPACKET_INFO("CNetPacket layout resolved: dataOff={} sizeOff={}",
                                   dOff, sOff);
                return true;
            }
        }
        return false;
    }

    inline uint8* PktData(const CNetPacket* p) {
        uint8* d = nullptr;
        memcpy(&d, reinterpret_cast<const uint8*>(p) + g_packetLayout.dataOff, sizeof(d));
        return d;
    }
    inline uint32 PktSize(const CNetPacket* p) {
        uint32 s = 0;
        memcpy(&s, reinterpret_cast<const uint8*>(p) + g_packetLayout.sizeOff, sizeof(s));
        return s;
    }
    inline void SetPktData(CNetPacket* p, uint8* d) {
        memcpy(reinterpret_cast<uint8*>(p) + g_packetLayout.dataOff, &d, sizeof(d));
    }
    inline void SetPktSize(CNetPacket* p, uint32 s) {
        memcpy(reinterpret_cast<uint8*>(p) + g_packetLayout.sizeOff, &s, sizeof(s));
    }


    // ── Packet layout ──────────────────────────────────────────
    inline bool UnpackRaw(const uint8* data, uint32 size,
                          EMsg& eMsg, const uint8*& pHdr, uint32& cbHdr,
                          const uint8*& pBody, uint32& cbBody)
    {
        // 上限对齐包池假设（收发两条替换路径都按 kMaxPacketSize 开池）：
        // 野 size 直接拒，绝不往下算偏移读内存。
        if (!data || size < sizeof(MsgHdr) || size > kMaxPacketSize) {
        fail:
            eMsg = static_cast<EMsg>(0);
            cbHdr = 0;
            pHdr = nullptr;
            pBody = nullptr;
            cbBody = 0;
            return false;
        }
        const MsgHdr* hdr = reinterpret_cast<const MsgHdr*>(data);
        if (!(hdr->eMsg & kMsgHdrProtoFlag)) goto fail;

        eMsg  = static_cast<EMsg>(hdr->eMsg & ~kMsgHdrProtoFlag);
        cbHdr = hdr->headerLength;
        uint32 off = sizeof(MsgHdr) + cbHdr;
        if (off > size) goto fail;
        pHdr   = data + sizeof(MsgHdr);
        pBody  = data + off;
        cbBody = size - off;
        return true;
    }

    // ── Incoming: replace header and/or body (ring-buffer pool) ──
    inline void ReplaceRecvPacket(CNetPacket* p,
                                  const uint8* pNewHdr, uint32 cbNewHdr,
                                  const uint8* pNewBody, uint32 cbNewBody)
    {
        uint32 newSize = sizeof(MsgHdr) + cbNewHdr + cbNewBody;
        if (newSize > sizeof(g_RecvPacketPool[0])) return;

        uint8* buf = g_RecvPacketPool[g_RecvPacketPoolIdx];
        const MsgHdr* orig = reinterpret_cast<const MsgHdr*>(PktData(p));
        MsgHdr* out = reinterpret_cast<MsgHdr*>(buf);
        out->eMsg         = orig->eMsg;
        out->headerLength = cbNewHdr;
        memcpy(buf + sizeof(MsgHdr), pNewHdr, cbNewHdr);
        if (cbNewBody)
            memcpy(buf + sizeof(MsgHdr) + cbNewHdr, pNewBody, cbNewBody);
        SetPktData(p, buf);
        SetPktSize(p, newSize);

        g_RecvPacketPoolIdx = (g_RecvPacketPoolIdx + 1) % kPacketPoolSize;
    }

    // ── Outgoing: assemble modified packet (ring-buffer pool) ────
    inline uint8* ReplaceSendPacket(const uint8* pubData,
                                    uint32 cbHdr, const uint8* pHdr,
                                    const uint8* pNewBody, uint32 cbNewBody,
                                    uint32* pNewSize)
    {
        *pNewSize = sizeof(MsgHdr) + cbHdr + cbNewBody;
        if (*pNewSize > sizeof(g_SendPacketPool[0])) return nullptr;

        uint8* buf = g_SendPacketPool[g_SendPacketPoolIdx];
        const MsgHdr* orig = reinterpret_cast<const MsgHdr*>(pubData);
        MsgHdr* out = reinterpret_cast<MsgHdr*>(buf);
        out->eMsg         = orig->eMsg;
        out->headerLength = cbHdr;
        memcpy(buf + sizeof(MsgHdr), pHdr, cbHdr);
        memcpy(buf + sizeof(MsgHdr) + cbHdr, pNewBody, cbNewBody);
        g_SendPacketPoolIdx = (g_SendPacketPoolIdx + 1) % kPacketPoolSize;
        return buf;
    }

    // ── Hash constants for target_job_name dispatch ─────────────
    constexpr uint32 HASH_JOB_NotifyRunningApps = Fnv1aHash("FamilyGroupsClient.NotifyRunningApps#1");
    constexpr uint32 HASH_JOB_GetUserStats = Fnv1aHash("Player.GetUserStats#1");
    constexpr uint32 HASH_JOB_GetAchievementsProgress = Fnv1aHash("Player.GetAchievementsProgress#1");
    constexpr uint32 HASH_JOB_GetGameAchievements = Fnv1aHash("Player.GetGameAchievements#1");
    constexpr uint32 HASH_JOB_GetUserAchievements = Fnv1aHash("Player.GetUserAchievements#1");
    constexpr uint32 HASH_JOB_GetManifestRequestCode = Fnv1aHash("ContentServerDirectory.GetManifestRequestCode#1");

} // anonymous namespace


// ════════════════════════════════════════════════════════════════
//  Hooks_NetPacket_AccessToken
//
//  Outgoing: CMsgClientPICSProductInfoRequest (eMsg 8903)
// ════════════════════════════════════════════════════════════════
namespace Hooks_NetPacket_AccessToken {

    bool HandleSend(const uint8* pBody, uint32 cbBody)
    {
        CMsgClientPICSProductInfoRequest req;
        if (!req.ParseFromArray(pBody, cbBody)) {
            LOG_PICS_WARN("Failed to ParseFromArray CMsgClientPICSProductInfoRequest");
            return false;
        }
        LOG_PICS_DEBUG("CMsgClientPICSProductInfoRequest original body:\n{}", req.DebugString());

        bool needsPatch = false;
        for (const auto& app : req.apps()) {
            if (LuaConfig::HasDepot(app.appid()) && LuaConfig::GetAccessToken(app.appid())) {
                needsPatch = true;
                LOG_PICS_DEBUG("CMsgClientPICSProductInfoRequest: found appid {} with access_token, need patching", app.appid());
                break;
            }
        }
        if (!needsPatch) {
            LOG_PICS_TRACE("CMsgClientPICSProductInfoRequest: no apps need token injection, skip");
            return false;
        }

        int injected = 0, noToken = 0, notAddAppId = 0;
        for (auto& app : *req.mutable_apps()) {
            if (LuaConfig::HasDepot(app.appid())) {
                uint64_t token = LuaConfig::GetAccessToken(app.appid());
                if (token) {
                    LOG_PICS_DEBUG("CMsgClientPICSProductInfoRequest: inject appid={}: {} -> {}", app.appid(),
                               app.has_access_token() ? std::to_string(app.access_token()) : "absent",
                               token);
                    app.set_access_token(token);
                    ++injected;
                } else {
                    LOG_PICS_WARN("CMsgClientPICSProductInfoRequest: skip appid={}: in depot, no token configured", app.appid());
                    ++noToken;
                }
            } else {
                ++notAddAppId;
            }
        }
        LOG_PICS_DEBUG("CMsgClientPICSProductInfoRequest: injected={} no_token={} not_in_add_appid={} total={}",
                   injected, noToken, notAddAppId, req.apps_size());

        g_cbSendNewBody = static_cast<uint32>(req.ByteSizeLong());
        if (g_cbSendNewBody > kMaxBodySize) {
            LOG_PICS_WARN("CMsgClientPICSProductInfoRequest: encoded size {} exceeds buffer", g_cbSendNewBody);
            return false;
        }
        if (!req.SerializeToArray(g_SendNewBody, kMaxBodySize)) {
            LOG_PICS_WARN("CMsgClientPICSProductInfoRequest: Failed to encode modified request");
            return false;
        }

        LOG_PICS_DEBUG("CMsgClientPICSProductInfoRequest: modified body: {}", req.DebugString());
        return true;
    }

} // namespace Hooks_NetPacket_AccessToken


// ════════════════════════════════════════════════════════════════
//  Hooks_NetPacket_UserStats
//
//  Outgoing: CPlayer_GetUserStats_Request  (eMsg 151 -> target: Player.GetUserStats#1)
//            CMsgClientGetUserStats        (eMsg 818)
//  Incoming: CPlayer_GetUserStats_Response (eMsg 147 ← target: Player.GetUserStats#1)
//            CMsgClientGetUserStatsResponse(eMsg 819)
// ════════════════════════════════════════════════════════════════
namespace Hooks_NetPacket_UserStats {

    // jobid_source -> appid mapping (eMsg 151 request -> eMsg 147 response)
    std::unordered_map<uint64, AppId_t> g_JobIdToAppId;

    // ── Send: CPlayer_GetUserStats_Request (eMsg 151) ──────────
    bool HandleSend_GetUserStats(const uint8* pBody, uint32 cbBody,
                                 const uint8* pHdr, uint32 cbHdr)
    {

        CPlayer_GetUserStats_Request req;
        if (!req.ParseFromArray(pBody, cbBody)) {
            LOG_ACHIEVEMENT_WARN("Player::GetUserStats request: failed to ParseFromArray");
            return false;
        }
        if (!req.has_appid()) {
            LOG_ACHIEVEMENT_WARN("Player::GetUserStats request: missing appid");
            return false;
        }

        LOG_ACHIEVEMENT_DEBUG("Player::GetUserStats request: original body:\n{}", req.DebugString());
        
        AppId_t appId = req.appid();
        bool hasShaSchema = req.has_sha_schema() && !req.sha_schema().empty();

        if (hasShaSchema) {
            LOG_ACHIEVEMENT_WARN("Player::GetUserStats request: sha_schema is present, do not spoof");
            return false;
        }
        if (!LuaConfig::HasDepot(appId)) {
            LOG_ACHIEVEMENT_WARN("Player::GetUserStats request: appid={} is not in addappid", appId);
            return false;
        }

        // Save jobid_source -> appid for the response handler
        CMsgProtoBufHeader hdr;
        if (hdr.ParseFromArray(pHdr, cbHdr) && hdr.has_jobid_source()) {
            uint64 jobId = hdr.jobid_source();
            g_JobIdToAppId[jobId] = appId;
            LOG_ACHIEVEMENT_DEBUG("Player::GetUserStats request: stored jobid={} -> appid={}", jobId, appId);
        }

        uint64_t newSteamId = LuaConfig::GetStatSteamId(appId);
        req.set_steamid(newSteamId);

        g_cbSendNewBody = static_cast<uint32>(req.ByteSizeLong());
        if (!req.SerializeToArray(g_SendNewBody, kMaxBodySize)) {
            LOG_ACHIEVEMENT_WARN("Player::GetUserStats request: failed to encode");
            return false;
        }

        LOG_ACHIEVEMENT_DEBUG("Player::GetUserStats request: modified body:\n{}", req.DebugString());
        return true;
    }

    // ── Recv: CPlayer_GetUserStats_Response (eMsg 147) ─────────
    //     Header: set eresult=OK.  Body: strip stats (field 4).
    void HandleRecv_GetUserStatsResponse(const uint8* pHdr, uint32 cbHdr,
                                    const uint8* pBody, uint32 cbBody)
    {
        // Header: set eresult=OK
        CMsgProtoBufHeader hdrMsg;
        if (!hdrMsg.ParseFromArray(pHdr, cbHdr)){
            LOG_ACHIEVEMENT_WARN("Player::GetUserStats response: failed to ParseFromArray original header");
            return;
        }
        LOG_ACHIEVEMENT_DEBUG("Player::GetUserStats response: original header:\n{}", hdrMsg.DebugString());

        // Look up appid via jobid_target -> jobid_source match
        AppId_t appId = 0;
        bool hasAppId = false;
        if (hdrMsg.has_jobid_target()) {
            uint64 jobId = hdrMsg.jobid_target();
            auto it = g_JobIdToAppId.find(jobId);
            if (it != g_JobIdToAppId.end()) {
                appId = it->second;
                hasAppId = true;
                LOG_ACHIEVEMENT_DEBUG("Player::GetUserStats response: matched jobid={} -> appid={}", jobId, appId);
                g_JobIdToAppId.erase(it);
            }
        }

        hdrMsg.set_eresult(static_cast<int32_t>(k_EResultOK));
        g_cbNewHdr = static_cast<uint32>(hdrMsg.ByteSizeLong());
        if (g_cbNewHdr > kMaxHdrSize || !hdrMsg.SerializeToArray(g_NewHdr, kMaxHdrSize))
            return;
        LOG_ACHIEVEMENT_DEBUG("Player::GetUserStats response: modified header:\n{}", hdrMsg.DebugString());
        g_NeedReplaceHdr = true;

        // Body: strip stats (only if appid was matched and is in our config)
        CPlayer_GetUserStats_Response resp;
        if (!resp.ParseFromArray(pBody, cbBody)){
            LOG_ACHIEVEMENT_WARN("Player::GetUserStats response: failed to ParseFromArray original response");
            return;
        }
        LOG_ACHIEVEMENT_DEBUG("Player::GetUserStats response: original body:\n{}", resp.DebugString());

        if (!hasAppId || !LuaConfig::HasDepot(appId)) {
            LOG_ACHIEVEMENT_DEBUG("Player::GetUserStats response: no appid match, skip body strip");
            return;
        }

        resp.clear_stats();
        g_NewBodySize = static_cast<uint32>(resp.ByteSizeLong());
        if (!resp.SerializeToArray(const_cast<uint8*>(pBody), cbBody)){
            LOG_ACHIEVEMENT_WARN("Player::GetUserStats response: failed to SerializeToArray modified response");
            return;
        }
        g_ResizedInPlace = true;

        LOG_ACHIEVEMENT_DEBUG("Player::GetUserStats response: modified body:\n{}", resp.DebugString());
    }

    // ── Send: CMsgClientGetUserStats (eMsg 818) ────────────────
    bool HandleSend_ClientGetUserStats(const uint8* pBody, uint32 cbBody)
    {
        CMsgClientGetUserStats req;
        if (!req.ParseFromArray(pBody, cbBody)) {
            LOG_ACHIEVEMENT_WARN("ClientGetUserStats request: failed to ParseFromArray");
            return false;
        }
        LOG_ACHIEVEMENT_DEBUG("ClientGetUserStats request: original body:\n{}", req.DebugString());

        if (!req.has_game_id()) {
            LOG_ACHIEVEMENT_WARN("ClientGetUserStats request: missing game_id");
            return false;
        }
        AppId_t appId = static_cast<AppId_t>(req.game_id());
        if (!LuaConfig::HasDepot(appId)) {
            LOG_ACHIEVEMENT_WARN("ClientGetUserStats request: appid={} is not in addappid", appId);
            return false;
        }
        if (req.schema_local_version() != -1) {
            req.set_schema_local_version(-1);
            LOG_ACHIEVEMENT_DEBUG("ClientGetUserStats request: forced schema_local_version to -1");
        }

        uint64_t newSteamId = LuaConfig::GetStatSteamId(appId);
        req.set_steam_id_for_user(newSteamId);

        g_cbSendNewBody = static_cast<uint32>(req.ByteSizeLong());
        if (!req.SerializeToArray(g_SendNewBody, kMaxBodySize)) {
            LOG_ACHIEVEMENT_WARN("ClientGetUserStats request: failed to SerializeToArray");
            return false;
        }

        LOG_ACHIEVEMENT_DEBUG("ClientGetUserStats request: modified body:\n{}", req.DebugString());
        return true;
    }

    // ── Recv: CMsgClientGetUserStatsResponse (eMsg 819) ────────
    //     Clear donor stats, overlay CR achievements, patch eresult->OK.
    bool HandleRecv_ClientGetUserStatsResponse(const uint8* pBody, uint32 cbBody)
    {
        CMsgClientGetUserStatsResponse resp;
        if (!resp.ParseFromArray(pBody, cbBody))
            return false;
        LOG_ACHIEVEMENT_DEBUG("ClientGetUserStats response: original body:\n{}", resp.DebugString());
        if(!resp.has_game_id() || !LuaConfig::HasDepot(static_cast<AppId_t>(resp.game_id()))) {
            LOG_ACHIEVEMENT_DEBUG("ClientGetUserStats response: no modification needed");
            return false;
        }
        resp.clear_stats();
        resp.clear_achievement_blocks();
        resp.set_eresult(1);  // k_EResultOK

        // Overlay CR's cloud-synced achievement state
        const auto appId = static_cast<uint32_t>(resp.game_id());
        CloudRedirectHost::AchievementBlock blocks[64];
        uint32_t n = CloudRedirectHost::GetAchievements(appId, blocks, 64);
        if (n > 0) {
            uint32_t crc = 0;
            for (uint32_t i = 0; i < n; i++) {
                auto* s = resp.add_stats();
                s->set_stat_id(blocks[i].statId);
                s->set_stat_value(blocks[i].bits);
                auto* ab = resp.add_achievement_blocks();
                ab->set_achievement_id(blocks[i].statId);
                for (uint32_t bit = 0; bit < 32; bit++)
                    ab->add_unlock_time(blocks[i].unlockTimes[bit]);
                crc ^= blocks[i].bits ^ blocks[i].statId;
            }
            resp.set_crc_stats(crc);
            LOG_ACHIEVEMENT_DEBUG("ClientGetUserStats response: injected {} CR achievement blocks for app {}", n, appId);
        } else {
            LOG_ACHIEVEMENT_DEBUG("ClientGetUserStats response: cleared stats/achievements (no CR data for app {})", appId);
        }

        auto newSize = resp.ByteSizeLong();
        if (newSize > sizeof(g_NewBody)) {
            LOG_ACHIEVEMENT_WARN("ClientGetUserStats response: modified message too large ({} bytes)", newSize);
            return false;
        }
        if (!resp.SerializeToArray(g_NewBody, sizeof(g_NewBody)))
            return false;

        g_cbNewBody = static_cast<uint32>(newSize);
        g_NeedReplaceBody = true;
        LOG_ACHIEVEMENT_DEBUG("ClientGetUserStats response: modified body:\n{}", resp.DebugString());
        return true;
    }

} // namespace Hooks_NetPacket_UserStats


// ════════════════════════════════════════════════════════════════
//  Hooks_NetPacket_AchievementsProgress
//
//  2026-11 Steam 客户端"成就合集"改版后，库界面游戏页的成就进度展示
//  （游戏时间旁边那块）改走 Player.GetAchievementsProgress#1 批量查询，
//  服务器对未拥有的 app 不返回数据，假入库游戏的成就面板因此消失。
//
//  Send: eMsg 151 (Player.GetAchievementsProgress#1)
//        只记录 jobid_source -> 请求里的假入库 appid，不改请求本体，
//        保证同一批请求里正版游戏的进度数据不受影响。
//  Recv: eMsg 147 (Player.GetAchievementsProgress#1)
//        匹配 jobid 后，为假入库 app 补写/覆盖 AchievementProgress 条目：
//          total   ← 本地 schema 缓存（appcache/stats/UserGameStatsSchema_<appid>.bin）
//          unlocked ← CloudRedirect 启用时用其同步的成就状态；
//                     未启用时按旧版"捐赠者满进度"语义置为 total。
//        头部 eresult 补成 OK。
//  818/819（游戏内解锁）与 5466（存储上报）路径一概不动。
// ════════════════════════════════════════════════════════════════
namespace Hooks_NetPacket_AchievementsProgress {

    // jobid_source -> 待注入的假入库 appid（响应到达即消费）
    std::unordered_map<uint64, std::vector<AppId_t>> g_JobIdToLuaAppIds;
    constexpr size_t kMaxJobEntries = 1024;

    bool HandleSend(const uint8* pBody, uint32 cbBody,
                    const uint8* pHdr, uint32 cbHdr)
    {
        CPlayer_GetAchievementsProgress_Request req;
        if (!req.ParseFromArray(pBody, cbBody)) {
            LOG_ACHIEVEMENT_WARN("AchievementsProgress request: failed to ParseFromArray");
            return false;
        }
        LOG_ACHIEVEMENT_DEBUG("AchievementsProgress request: appids={}", req.appids().size());

        // 收集请求里处于假入库名单且未真实拥有的 appid
        std::vector<AppId_t> luaApps;
        for (uint32 raw : req.appids()) {
            const AppId_t appId = static_cast<AppId_t>(raw);
            if (LuaConfig::HasDepot(appId))
                luaApps.push_back(appId);
        }
        if (luaApps.empty())
            return false;

        CMsgProtoBufHeader hdr;
        if (!hdr.ParseFromArray(pHdr, cbHdr) || !hdr.has_jobid_source()) {
            LOG_ACHIEVEMENT_WARN("AchievementsProgress request: no jobid_source, skip");
            return false;
        }

        if (g_JobIdToLuaAppIds.size() >= kMaxJobEntries)
            g_JobIdToLuaAppIds.clear();
        g_JobIdToLuaAppIds[hdr.jobid_source()] = std::move(luaApps);
        LOG_ACHIEVEMENT_DEBUG("AchievementsProgress request: stored jobid={} ({} lua app(s))",
                              hdr.jobid_source(), g_JobIdToLuaAppIds[hdr.jobid_source()].size());
        return false;   // 请求本体不改
    }

    void HandleRecv(const uint8* pHdr, uint32 cbHdr,
                    const uint8* pBody, uint32 cbBody)
    {
        CMsgProtoBufHeader hdrMsg;
        if (!hdrMsg.ParseFromArray(pHdr, cbHdr)) {
            LOG_ACHIEVEMENT_WARN("AchievementsProgress response: failed to ParseFromArray header");
            return;
        }

        std::vector<AppId_t> luaApps;
        if (hdrMsg.has_jobid_target()) {
            const uint64 jobId = hdrMsg.jobid_target();
            const auto it = g_JobIdToLuaAppIds.find(jobId);
            if (it == g_JobIdToLuaAppIds.end())
                return;   // 不是我们记录过的请求，原样放行
            luaApps = std::move(it->second);
            g_JobIdToLuaAppIds.erase(it);
        } else {
            return;
        }

        CPlayer_GetAchievementsProgress_Response resp;
        if (!resp.ParseFromArray(pBody, cbBody)) {
            LOG_ACHIEVEMENT_WARN("AchievementsProgress response: failed to ParseFromArray body");
            return;
        }

        const uint32_t now = static_cast<uint32_t>(time(nullptr));
        bool changed = false;

        for (AppId_t appId : luaApps) {
            uint32_t total = 0;
            if (!StatsSchemaCache::GetAchievementTotal(appId, total) || total == 0) {
                // 本地没有 schema 就不知道总数，注入反而会显示 0/0，
                // 不如维持现状（无面板）。schema 在游戏跑过一次后就会出现。
                LOG_ACHIEVEMENT_DEBUG("AchievementsProgress response: appId={} has no local schema, skip",
                                      appId);
                continue;
            }

            uint32_t unlocked = total;
            if (CloudRedirectHost::IsActive()) {
                CloudRedirectHost::AchievementBlock blocks[64];
                const uint32_t n = CloudRedirectHost::GetAchievements(appId, blocks, 64);
                uint32_t crUnlocked = 0;
                for (uint32_t i = 0; i < n; i++) {
                    uint32_t bits = blocks[i].bits;
                    while (bits) { crUnlocked += bits & 1u; bits >>= 1; }
                }
                if (n > 0) {
                    unlocked = (crUnlocked < total) ? crUnlocked : total;
                    LOG_ACHIEVEMENT_DEBUG("AchievementsProgress response: appId={} CR unlocked={}/{}",
                                          appId, crUnlocked, total);
                }
            }

            // 覆盖已有条目，否则追加
            CPlayer_GetAchievementsProgress_Response_AchievementProgress* entry = nullptr;
            for (auto& p : *resp.mutable_achievement_progress()) {
                if (p.appid() == appId) { entry = &p; break; }
            }
            if (!entry)
                entry = resp.add_achievement_progress();

            entry->set_appid(appId);
            entry->set_unlocked(unlocked);
            entry->set_total(total);
            entry->set_percentage(static_cast<float>(unlocked) * 100.0f / static_cast<float>(total));
            entry->set_all_unlocked(unlocked >= total);
            entry->set_cache_time(now);
            changed = true;
            LOG_ACHIEVEMENT_DEBUG("AchievementsProgress response: injected appId={} {}/{}",
                                  appId, unlocked, total);
        }

        if (!changed)
            return;

        // 头部 eresult 补成 OK（批请求含正版 app 时服务器通常已回 OK，此处兜底）
        hdrMsg.set_eresult(static_cast<int32_t>(k_EResultOK));
        g_cbNewHdr = static_cast<uint32>(hdrMsg.ByteSizeLong());
        if (g_cbNewHdr > kMaxHdrSize || !hdrMsg.SerializeToArray(g_NewHdr, kMaxHdrSize))
            return;
        g_NeedReplaceHdr = true;

        const auto newSize = resp.ByteSizeLong();
        if (newSize > sizeof(g_NewBody)) {
            LOG_ACHIEVEMENT_WARN("AchievementsProgress response: modified message too large ({} bytes)", newSize);
            g_NeedReplaceHdr = false;
            return;
        }
        if (!resp.SerializeToArray(g_NewBody, sizeof(g_NewBody))) {
            g_NeedReplaceHdr = false;
            return;
        }
        g_cbNewBody = static_cast<uint32>(newSize);
        g_NeedReplaceBody = true;
        LOG_ACHIEVEMENT_DEBUG("AchievementsProgress response: patched ({} entries)", resp.achievement_progress().size());
    }

} // namespace Hooks_NetPacket_AchievementsProgress

// ════════════════════════════════════════════════════════════════
// Hooks_NetPacket_UserAchievements — 2026-11 成就改版后假入库游戏的
// 库界面成就面板修复（实测版）。
//
// netpacket.log 实测（打开假入库游戏页 22:14:41）：
//   Player.GetGameAchievements#1               → 成就定义，服务器不校验
//                                                所有权，6843 字节成功返回
//   Player.GetGlobalAchievementPercentages#1   → 全服百分比，成功
//   Player.GetUserAchievements#1               → 玩家解锁状态，未拥有 app
//                                                返回空 body，面板因此消失
// （Player.GetAchievementsProgress#1 在当前客户端流程中不会被发出，
//   见上方旧命名空间，保留作为前瞻防御，不参与本次修复。）
//
// 注入方案：
//  1. GetGameAchievements 发送侧记录 jobid→假入库 appid；接收侧解析
//     成就定义，缓存 internal_key/进度上限/分组/schema_hash。
//  2. GetUserAchievements 接收侧按缓存合成"满进度"响应（unlocked=true、
//     unlock_time=now、进度=max、分组全部完成），头部 eresult 补 OK。
//     缓存缺失（定义未到过）时维持现状不注入。
//  818/819（游戏内解锁）与 5466（存储上报）路径一概不动。
// ════════════════════════════════════════════════════════════════
namespace Hooks_NetPacket_UserAchievements {

    struct AchDef {
        uint32_t internal_key = 0;
        std::string internal_name;      // schema internal_name，连接本地解锁存档的键
        uint32_t groupid = 0;
        int32_t  max_progress_int = 0;
        float    max_progress_float = 0.0f;
    };

    struct GroupDef {
        uint32_t groupid = 0;
        uint32_t total_achievements = 0;
    };

    struct GameAchCache {
        std::vector<AchDef> achievements;
        std::vector<GroupDef> groups;
        int32_t  schema_version = 0;
        uint32_t schema_hash = 0;
    };

    // 发送/接收都在 CM 网络线程上串行执行（实测 tid 一致），无需加锁。
    std::unordered_map<AppId_t, GameAchCache> g_GameAchCache;   // appid → 成就定义
    std::unordered_map<uint64, AppId_t> g_GameAchJobIds;        // GetGameAchievements jobid → appid
    std::unordered_map<uint64, AppId_t> g_UserAchJobIds;        // GetUserAchievements jobid → appid
    constexpr size_t kMaxJobEntries = 256;

    void TrimJobMap(std::unordered_map<uint64, AppId_t>& m) {
        if (m.size() >= kMaxJobEntries)
            m.clear();
    }

    // ── Send: Player.GetGameAchievements#1（只记录，不改请求）────
    bool HandleSend_GameAchievements(const uint8* pBody, uint32 cbBody,
                                     const uint8* pHdr, uint32 cbHdr)
    {
        CPlayer_GetGameAchievements_Request req;
        if (!req.ParseFromArray(pBody, cbBody)) {
            LOG_ACHIEVEMENT_WARN("GetGameAchievements request: failed to ParseFromArray");
            return false;
        }
        if (!req.has_appid())
            return false;
        const AppId_t appId = req.appid();
        if (!LuaConfig::HasDepot(appId))
            return false;                    // 只关心假入库游戏
        if (req.hash_only())
            return false;                    // 只要 hash 的响应没有定义可缓存

        CMsgProtoBufHeader hdr;
        if (!hdr.ParseFromArray(pHdr, cbHdr) || !hdr.has_jobid_source())
            return false;

        TrimJobMap(g_GameAchJobIds);
        g_GameAchJobIds[hdr.jobid_source()] = appId;
        LOG_ACHIEVEMENT_DEBUG("GetGameAchievements request: stored jobid={} -> appid={}",
                              hdr.jobid_source(), appId);
        return false;                        // 请求本体不改
    }

    // ── Send: Player.GetUserAchievements#1（只记录，不改请求）────
    bool HandleSend_GetUserAchievements(const uint8* pBody, uint32 cbBody,
                                        const uint8* pHdr, uint32 cbHdr)
    {
        CPlayer_GetUserAchievements_Request req;
        if (!req.ParseFromArray(pBody, cbBody)) {
            LOG_ACHIEVEMENT_WARN("GetUserAchievements request: failed to ParseFromArray");
            return false;
        }
        if (!req.has_appid())
            return false;
        const AppId_t appId = req.appid();
        if (!LuaConfig::HasDepot(appId))
            return false;

        CMsgProtoBufHeader hdr;
        if (!hdr.ParseFromArray(pHdr, cbHdr) || !hdr.has_jobid_source())
            return false;

        TrimJobMap(g_UserAchJobIds);
        g_UserAchJobIds[hdr.jobid_source()] = appId;
        LOG_ACHIEVEMENT_DEBUG("GetUserAchievements request: stored jobid={} -> appid={}",
                              hdr.jobid_source(), appId);
        return false;                        // 请求本体不改
    }

    // ── Recv: Player.GetGameAchievements#1（缓存成就定义）────────
    void HandleRecv_GameAchievements(const uint8* pHdr, uint32 cbHdr,
                                     const uint8* pBody, uint32 cbBody)
    {
        CMsgProtoBufHeader hdrMsg;
        if (!hdrMsg.ParseFromArray(pHdr, cbHdr))
            return;
        AppId_t appId = 0;
        if (hdrMsg.has_jobid_target()) {
            const auto it = g_GameAchJobIds.find(hdrMsg.jobid_target());
            if (it == g_GameAchJobIds.end())
                return;                      // 不是我们记录过的请求
            appId = it->second;
            g_GameAchJobIds.erase(it);
        } else {
            return;
        }

        CPlayer_GetGameAchievements_Response resp;
        if (!resp.ParseFromArray(pBody, cbBody)) {
            LOG_ACHIEVEMENT_WARN("GetGameAchievements response: failed to ParseFromArray");
            return;
        }

        GameAchCache cache;
        cache.schema_version = resp.has_schema_version() ? resp.schema_version() : 0;
        cache.schema_hash = resp.has_schema_hash() ? resp.schema_hash() : 0;
        cache.achievements.reserve(resp.achievements().size());
        for (const auto& a : resp.achievements()) {
            AchDef def;
            def.internal_key = a.internal_key();
            def.internal_name = a.internal_name();
            def.groupid = a.groupid();
            def.max_progress_int = a.max_progress_int();
            def.max_progress_float = a.max_progress_float();
            cache.achievements.push_back(def);
        }
        for (const auto& g : resp.groups()) {
            GroupDef gd;
            gd.groupid = g.groupid();
            gd.total_achievements = g.total_achievements();
            cache.groups.push_back(gd);
        }

        g_GameAchCache[appId] = std::move(cache);
        LOG_ACHIEVEMENT_DEBUG("GetGameAchievements response: cached appId={} ach={} groups={} schemaHash={:#x}",
                              appId, g_GameAchCache[appId].achievements.size(),
                              g_GameAchCache[appId].groups.size(),
                              g_GameAchCache[appId].schema_hash);
    }

    // ── Recv: Player.GetUserAchievements#1（合成满进度响应）──────
    void HandleRecv_GetUserAchievements(const uint8* pHdr, uint32 cbHdr,
                                        const uint8* pBody, uint32 cbBody)
    {
        CMsgProtoBufHeader hdrMsg;
        if (!hdrMsg.ParseFromArray(pHdr, cbHdr))
            return;
        AppId_t appId = 0;
        if (hdrMsg.has_jobid_target()) {
            const auto it = g_UserAchJobIds.find(hdrMsg.jobid_target());
            if (it == g_UserAchJobIds.end())
                return;
            appId = it->second;
            g_UserAchJobIds.erase(it);
        } else {
            return;
        }
        if (!LuaConfig::HasDepot(appId))
            return;                          // 正版游戏原样放行

        const auto cacheIt = g_GameAchCache.find(appId);
        if (cacheIt == g_GameAchCache.end() || cacheIt->second.achievements.empty()) {
            LOG_ACHIEVEMENT_DEBUG("GetUserAchievements response: appId={} no cached definitions, skip",
                                  appId);
            return;                          // 没有定义就不注入，维持现状
        }
        const GameAchCache& cache = cacheIt->second;

        // ── v1.6.4: 优先用本地真实解锁状态 ─────────────────────────
        // 数据源 UserGameStats_<id3>_<appid>.bin（游戏内 818/819 解锁的落盘
        // 记录，按 mtime 缓存，解锁新成就后下一次查询立刻生效）。
        // 拿不到时退回 v1.6.3 的满进度语义（捐赠者旧版行为）。
        std::unordered_map<std::string, StatsSchemaCache::RealUnlock> realState;
        const bool haveRealState = StatsSchemaCache::GetRealUnlockState(
            appId,
            hdrMsg.has_steamid()
                ? static_cast<uint32_t>(hdrMsg.steamid() & 0xFFFFFFFFu)
                : 0,
            realState);
        LOG_ACHIEVEMENT_DEBUG("GetUserAchievements response: appId={} realState={} ({} entries)",
                              appId, haveRealState ? "yes" : "no", realState.size());

        CPlayer_GetUserAchievements_Response resp;
        const uint32_t now = static_cast<uint32_t>(time(nullptr));
        // 每个分组的完成数/完成时间（分组 id → {完成数, 最近解锁时间}）
        std::unordered_map<uint32_t, std::pair<uint32_t, uint32_t>> groupDone;
        for (const auto& def : cache.achievements) {
            auto* entry = resp.add_achievements();
            entry->set_internal_key(def.internal_key);

            bool unlocked = true;                       // 兜底：满进度语义
            uint32_t unlockTime = now;
            if (haveRealState) {
                const auto it = realState.find(def.internal_name);
                if (it != realState.end()) {            // schema 映射成功 → 用真实值
                    unlocked = it->second.unlocked;
                    unlockTime = it->second.unlock_time;
                }                                       // 映射失败的单项维持满进度
            }
            entry->set_unlocked(unlocked);
            entry->set_unlock_time(unlockTime);
            if (unlocked) {
                if (def.max_progress_int > 0)
                    entry->set_progress_int(def.max_progress_int);
                if (def.max_progress_float > 0.0f)
                    entry->set_progress_float(def.max_progress_float);
                auto& done = groupDone[def.groupid];
                done.first += 1;
                if (unlockTime > done.second)
                    done.second = unlockTime;
            } else {
                entry->set_progress_int(0);
                entry->set_progress_float(0.0f);
            }
        }
        resp.set_schema_version(cache.schema_version);
        resp.set_schema_hash(cache.schema_hash);
        for (const auto& gd : cache.groups) {
            auto* g = resp.add_groups();
            g->set_groupid(gd.groupid);
            g->set_is_achievable(true);
            const auto done = groupDone.find(gd.groupid);
            const uint32_t completed = (done != groupDone.end()) ? done->second.first : 0;
            const uint32_t lastTime = (done != groupDone.end()) ? done->second.second : 0;
            g->set_completed_achievements(completed);
            g->set_is_completed(gd.total_achievements > 0 && completed >= gd.total_achievements);
            g->set_time_completed(g->is_completed() ? lastTime : 0);
        }

        hdrMsg.set_eresult(static_cast<int32_t>(k_EResultOK));
        g_cbNewHdr = static_cast<uint32>(hdrMsg.ByteSizeLong());
        if (g_cbNewHdr > kMaxHdrSize || !hdrMsg.SerializeToArray(g_NewHdr, kMaxHdrSize))
            return;
        g_NeedReplaceHdr = true;

        const auto newSize = resp.ByteSizeLong();
        if (newSize > sizeof(g_NewBody)) {
            LOG_ACHIEVEMENT_WARN("GetUserAchievements response: synthesized message too large ({} bytes)",
                                 newSize);
            g_NeedReplaceHdr = false;
            return;
        }
        if (!resp.SerializeToArray(g_NewBody, sizeof(g_NewBody))) {
            g_NeedReplaceHdr = false;
            return;
        }
        g_cbNewBody = static_cast<uint32>(newSize);
        g_NeedReplaceBody = true;
        LOG_ACHIEVEMENT_DEBUG("GetUserAchievements response: injected appId={} achievements={} groups={}",
                              appId, resp.achievements().size(), resp.groups().size());
    }

} // namespace Hooks_NetPacket_UserAchievements


// ════════════════════════════════════════════════════════════════
//  Hooks_NetPacket_ETicket
//
//  Incoming: CMsgClientRequestEncryptedAppTicketResponse (eMsg 5527)
// ════════════════════════════════════════════════════════════════
namespace Hooks_NetPacket_ETicket {

    void HandleEncryptedAppTicketResponse(const uint8* pBody, uint32 cbBody)
    {
        CMsgClientRequestEncryptedAppTicketResponse resp;
        if (!resp.ParseFromArray(pBody, cbBody)) {
            LOG_NETPACKET_WARN("ClientRequestEncryptedAppTicketResponse: failed to ParseFromArray");
            return;
        }
        LOG_NETPACKET_DEBUG("ClientRequestEncryptedAppTicketResponse: original body:\n{}", resp.DebugString());

        if (resp.eresult() == k_EResultOK) return;
        if (!LuaConfig::HasDepot(resp.app_id())) return;

        auto ticket = AppTicket::GetEncryptedTicketFromCredentialStore(resp.app_id());
        if (ticket.empty()) return;

        if (!resp.mutable_encrypted_app_ticket()->ParseFromArray(
                ticket.data(), static_cast<int>(ticket.size()))) {
            LOG_NETPACKET_WARN("ClientRequestEncryptedAppTicketResponse: failed to ParseFromArray EncryptedAppTicket");
            return;
        }

        resp.set_eresult(k_EResultOK);

        auto encSize = resp.ByteSizeLong();
        if (encSize > sizeof(g_NewBody)) {
            LOG_NETPACKET_WARN("ClientRequestEncryptedAppTicketResponse: modified message too large");
            return;
        }
        if (!resp.SerializeToArray(g_NewBody, sizeof(g_NewBody))) {
            LOG_NETPACKET_WARN("ClientRequestEncryptedAppTicketResponse: failed to SerializeToArray modified response");
            return;
        }
        
        LOG_NETPACKET_DEBUG("ClientRequestEncryptedAppTicketResponse: modified body:\n{}", resp.DebugString());

        g_cbNewBody = static_cast<uint32>(encSize);
        g_NeedReplaceBody = true;
    }

} // namespace Hooks_NetPacket_ETicket


// ════════════════════════════════════════════════════════════════
//  Hooks_NetPacket_FamilySharing
// ════════════════════════════════════════════════════════════════
namespace Hooks_NetPacket_RichPresence {
    extern uint64 g_LocalSteamId;
    void OnLobbyUpdated(AppId_t appId);
    void TrackLobbyAppId(uint64 lobbyId, AppId_t appId);
}

namespace Hooks_NetPacket_Matchmaking {

    static uint32_t g_ActiveLobbyAppId = 0;
    static uint64_t g_ActiveLobbyId = 0;
    static uint32_t g_ActiveLobbyServerAppId = 0;

    static void ClearLobby()
    {
        g_ActiveLobbyAppId = 0;
        g_ActiveLobbyId = 0;
        g_ActiveLobbyServerAppId = 0;
    }

    struct SharedLobbyData {
        uint32_t sequence;
        char link[512];
    };

    static HANDLE g_hLobbyMap = NULL;
    static SharedLobbyData* g_pLobbyData = nullptr;
    static HANDLE g_hLobbyEvent = NULL;
    static std::string g_LastLobbyLink;

    static void InitSharedMemory()
    {
        if (g_pLobbyData) return;
        g_hLobbyMap = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(SharedLobbyData), "Local\\OpenSteamToolLobbyMap");
        if (g_hLobbyMap) {
            g_pLobbyData = static_cast<SharedLobbyData*>(MapViewOfFile(g_hLobbyMap, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(SharedLobbyData)));
            if (g_pLobbyData && GetLastError() != ERROR_ALREADY_EXISTS) {
                memset(g_pLobbyData, 0, sizeof(SharedLobbyData));
            }
        }
        if (!g_hLobbyEvent) {
            g_hLobbyEvent = CreateEventA(NULL, FALSE, FALSE, "Local\\OpenSteamToolLobbyEvent");
        }
    }

    static void PublishLobbyLink(uint32_t appId, uint64_t lobbyId)
    {
        if (appId == 0 || lobbyId == 0) return;
        g_ActiveLobbyAppId = appId;
        g_ActiveLobbyId = lobbyId;
        Hooks_NetPacket_RichPresence::OnLobbyUpdated(appId);
        uint64_t localId = Hooks_NetPacket_RichPresence::g_LocalSteamId;
        std::string link = std::format("steam://joinlobby/{}/{}/{}", appId, lobbyId, localId);
        if (link == g_LastLobbyLink) return;
        g_LastLobbyLink = link;

        InitSharedMemory();
        if (g_pLobbyData) {
            strncpy_s(g_pLobbyData->link, sizeof(g_pLobbyData->link), link.c_str(), _TRUNCATE);
            g_pLobbyData->sequence++;
            if (g_hLobbyEvent) {
                SetEvent(g_hLobbyEvent);
            }
        }

        if (SteamInstallPath[0] != '\0') {
            std::filesystem::path txtPath = std::filesystem::path(SteamInstallPath) / "steam_lobby_link.txt";
            std::ofstream out(txtPath, std::ios::trunc);
            if (out.is_open()) {
                out << link << "\n";
            }
        }
    }

    void HandleCreateLobbyResponse(const uint8* pBody, uint32 cbBody, AppId_t rawServerAppId)
    {
        CMsgClientMMSCreateLobbyResponse resp;
        if (resp.ParseFromArray(pBody, cbBody)) {
            if (resp.has_eresult() && resp.eresult() == 1 && resp.has_app_id() && resp.has_steam_id_lobby()) {
                g_ActiveLobbyServerAppId = rawServerAppId != 0 ? rawServerAppId : resp.app_id();
                Hooks_NetPacket_RichPresence::TrackLobbyAppId(resp.steam_id_lobby(), g_ActiveLobbyServerAppId);
                PublishLobbyLink(resp.app_id(), resp.steam_id_lobby());
            }
        }
    }

    void HandleJoinLobbyResponse(const uint8* pBody, uint32 cbBody, AppId_t rawServerAppId)
    {
        CMsgClientMMSJoinLobbyResponse resp;
        if (resp.ParseFromArray(pBody, cbBody)) {
            if (resp.has_chat_room_enter_response() && resp.chat_room_enter_response() == 1 && resp.has_app_id() && resp.has_steam_id_lobby()) {
                g_ActiveLobbyServerAppId = rawServerAppId != 0 ? rawServerAppId : resp.app_id();
                Hooks_NetPacket_RichPresence::TrackLobbyAppId(resp.steam_id_lobby(), g_ActiveLobbyServerAppId);
                PublishLobbyLink(resp.app_id(), resp.steam_id_lobby());
            }
        }
    }

    void HandleUserJoinedLobby(const uint8* pBody, uint32 cbBody, AppId_t rawServerAppId)
    {
        CMsgClientMMSUserJoinedLobby resp;
        if (resp.ParseFromArray(pBody, cbBody)) {
            if (resp.has_app_id() && resp.has_steam_id_lobby()) {
                if (rawServerAppId != 0) {
                    Hooks_NetPacket_RichPresence::TrackLobbyAppId(resp.steam_id_lobby(), rawServerAppId);
                }
                PublishLobbyLink(resp.app_id(), resp.steam_id_lobby());
            }
        }
    }

}

namespace Hooks_NetPacket_FamilySharing {

    template <typename FormatItem>
    std::string FormatBoundedList(int totalSize, FormatItem&& formatItem)
    {
        constexpr int maxLogged = 8;
        std::string detail;
        for (int i = 0; i < totalSize && i < maxLogged; ++i) {
            if (!detail.empty()) detail += ", ";
            detail += formatItem(i);
        }
        if (totalSize > maxLogged) {
            detail += std::format(", ...(+{})", totalSize - maxLogged);
        }
        return detail;
    }

    template <typename Msg>
    void ApplyClearedBody(const Msg& msg)
    {
        const auto encSize = msg.ByteSizeLong();
        if (encSize <= sizeof(g_NewBody) && msg.SerializeToArray(g_NewBody, static_cast<int>(sizeof(g_NewBody)))) {
            g_cbNewBody = static_cast<uint32>(encSize);
            g_NeedReplaceBody = true;
            return;
        }
        g_cbNewBody = 0;
        g_NeedReplaceBody = true;
    }

    void HandleLockStatus(const uint8* pBody, uint32 cbBody)
    {
        CMsgClientSharedLibraryLockStatus msg;
        if (msg.ParseFromArray(pBody, cbBody)) {
            const std::string detail = FormatBoundedList(msg.locked_library_size(), [&](int i) {
                const auto& lib = msg.locked_library(i);
                return std::format("owner_id={} locked_by={}",
                                   lib.has_owner_id() ? lib.owner_id() : 0,
                                   lib.has_locked_by() ? lib.locked_by() : 0);
            });
            LOG_NETPACKET_INFO("FamilySharing: Clearing LockStatus own_library_locked_by={} locked_library=[{}]",
                               msg.has_own_library_locked_by() ? msg.own_library_locked_by() : 0, detail);

            msg.Clear();
            ApplyClearedBody(msg);
            return;
        }

        g_cbNewBody = 0;
        g_NeedReplaceBody = true;
    }

    void HandleStopPlaying(const uint8* pBody, uint32 cbBody)
    {
        CMsgClientSharedLibraryStopPlaying msg;
        if (msg.ParseFromArray(pBody, cbBody)) {
            const std::string detail = FormatBoundedList(msg.stop_apps_size(), [&](int i) {
                const auto& app = msg.stop_apps(i);
                return std::format("app_id={} owner_id={}",
                                   app.has_app_id() ? app.app_id() : 0,
                                   app.has_owner_id() ? app.owner_id() : 0);
            });
            LOG_NETPACKET_INFO("FamilySharing: Swallowing StopPlaying seconds_left={} stop_apps=[{}]",
                               msg.has_seconds_left() ? msg.seconds_left() : -1, detail);

            msg.Clear();
            ApplyClearedBody(msg);
            return;
        }

        g_cbNewBody = 0;
        g_NeedReplaceBody = true;
    }

    void HandleRecv_NotifyRunningApps(const uint8* pBody, uint32 cbBody)
    {
        CFamilyGroupsClient_NotifyRunningApps_Notification notify;
        if (notify.ParseFromArray(pBody, cbBody)) {
            const int runningCount = notify.running_apps_size();
            notify.clear_running_apps();

            const auto encSize = notify.ByteSizeLong();
            if (encSize <= sizeof(g_NewBody) && notify.SerializeToArray(g_NewBody, static_cast<int>(sizeof(g_NewBody)))) {
                g_cbNewBody = static_cast<uint32>(encSize);
                g_NeedReplaceBody = true;
                LOG_NETPACKET_INFO("FamilySharing: Sanitized NotifyRunningApps (family_groupid {}, cleared {} running apps)",
                                   notify.family_groupid(), runningCount);
                return;
            }
        }

        g_cbNewBody = 0;
        g_NeedReplaceBody = true;
    }

    bool IsIdentChar(char c)
    {
        return (c >= '0' && c <= '9') ||
               (c >= 'a' && c <= 'z') ||
               (c >= 'A' && c <= 'Z') ||
               c == '_';
    }

    bool LineHasAddAppId(const std::string& line, const std::string& appIdStr)
    {
        size_t pos = 0;
        while ((pos = line.find("addappid", pos)) != std::string::npos) {
            const bool validStart = (pos == 0) || !IsIdentChar(line[pos - 1]);
            pos += 8;
            if (!validStart) continue;

            while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t')) {
                ++pos;
            }
            if (pos >= line.size() || line[pos] != '(') continue;
            ++pos;
            while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t')) {
                ++pos;
            }

            const size_t numStart = pos;
            while (pos < line.size() && line[pos] >= '0' && line[pos] <= '9') {
                ++pos;
            }
            if (pos == numStart) continue;

            const size_t numEnd = pos;
            while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t')) {
                ++pos;
            }
            if (pos < line.size() && (line[pos] == ',' || line[pos] == ')')) {
                if (line.compare(numStart, numEnd - numStart, appIdStr) == 0) {
                    return true;
                }
            }
        }
        return false;
    }

    void RecordFamilyBypass(AppId_t appId)
    {
        static std::mutex mutex;
        std::lock_guard<std::mutex> lock(mutex);
        static std::unordered_set<AppId_t> recorded;

        std::filesystem::path dir;
        if (LuaDir[0] != '\0') {
            dir = LuaDir;
        } else if (SteamInstallPath[0] != '\0') {
            dir = std::filesystem::path(SteamInstallPath) / "config" / "lua";
        } else {
            dir = std::filesystem::path("config") / "lua";
        }

        std::error_code ec;
        std::filesystem::path filePath = dir / "family_bypass.lua";
        const bool fileExists = std::filesystem::exists(filePath, ec);
        if (recorded.count(appId) && fileExists) return;

        std::filesystem::create_directories(dir, ec);

        bool existsInFile = false;
        bool needsNewline = false;
        if (fileExists) {
            std::ifstream in(filePath, std::ios::binary);
            if (in.is_open()) {
                in.seekg(0, std::ios::end);
                const auto fileSize = in.tellg();
                if (fileSize > 0) {
                    in.seekg(-1, std::ios::end);
                    char lastByte = '\n';
                    if (in.get(lastByte) && lastByte != '\n') {
                        needsNewline = true;
                    }
                }
                in.clear();
                in.seekg(0, std::ios::beg);

                std::string line;
                const std::string appIdStr = std::to_string(appId);
                while (std::getline(in, line)) {
                    if (LineHasAddAppId(line, appIdStr)) {
                        existsInFile = true;
                        break;
                    }
                }
            }
        }

        if (existsInFile) {
            recorded.insert(appId);
            return;
        }

        std::ofstream out(filePath, std::ios::app);
        if (out.is_open()) {
            if (needsNewline) {
                out << '\n';
            }
            const std::string name = Hooks_Misc::GetGameNameByAppID(appId);
            if (!name.empty()) {
                out << std::format("-- addappid({}) -- {}\n", appId, name);
            } else {
                out << std::format("-- addappid({})\n", appId);
            }
            if (out.good()) {
                recorded.insert(appId);
            }
        }
    }

} // namespace Hooks_NetPacket_FamilySharing


// ════════════════════════════════════════════════════════════════
//  Hooks_NetPacket_Manifest
//
//  Outgoing: ContentServerDirectory.GetManifestRequestCode#1  (eMsg 151)
//  Incoming: ContentServerDirectory.GetManifestRequestCode#1  (eMsg 147)
//
//  Launches an async HTTP fetch on send; the recv handler waits past
//  the fetch budget (budget + 1 s) for the result and patches both
//  header (eresult=OK) and body (manifest_request_code).  On timeout
//  or failure the original response passes through unmodified.
// ════════════════════════════════════════════════════════════════
namespace Hooks_NetPacket_Manifest {

    std::unordered_map<uint64, std::shared_future<uint64>> g_CodeFutures;
    std::mutex g_CodeMutex;
    // 等待时长为取码预算加 1 秒，带回退的慢应答仍能生效。
    constexpr uint32 kMaxWaitMs = ManifestClient::kFetchBudgetMs + 1000;

    bool HandleSend(const uint8* pBody, uint32 cbBody,
                    const uint8* pHdr, uint32 cbHdr)
    {
        CContentServerDirectory_GetManifestRequestCode_Request req;
        if (!req.ParseFromArray(pBody, cbBody)) {
            LOG_MANIFEST_WARN("GetManifestRequestCode: failed to parse request");
            return false;
        }
        if (!req.has_depot_id() || !req.has_manifest_id()) return false;
        if (!LuaConfig::HasDepot(req.depot_id())) return false;

        CMsgProtoBufHeader hdr;
        if (!hdr.ParseFromArray(pHdr, cbHdr) || !hdr.has_jobid_source()) {
            LOG_MANIFEST_WARN("GetManifestRequestCode: missing jobid_source in header");
            return false;
        }

        uint64 jobId       = hdr.jobid_source();
        uint64 manifestGid = req.manifest_id();
        uint32 depotId     = req.depot_id();
        uint32 appId       = req.has_app_id() ? req.app_id() : 0;

        LOG_MANIFEST_DEBUG("GetManifestRequestCode send: depot={} gid={} jobid={} app_id={}",
                            depotId, manifestGid, jobId, appId);

        auto task = std::async(std::launch::async,
            [manifestGid, depotId, appId]() -> uint64 {
                uint64 code = 0;
                ManifestClient::FetchManifestRequestCode(manifestGid, &code, appId, depotId);
                return code;
            });

        {
            std::lock_guard<std::mutex> lock(g_CodeMutex);
            g_CodeFutures[jobId] = task.share();
        }

        return false; // Don't modify the outgoing request body
    }

    void HandleRecv(const uint8* pBody, uint32 cbBody,
                    const uint8* pHdr, uint32 cbHdr)
    {
        CMsgProtoBufHeader hdr;
        if (!hdr.ParseFromArray(pHdr, cbHdr)){
            LOG_MANIFEST_WARN("GetManifestRequestCode recv: failed to ParseFromArray original header");
            return;
        }

        uint64 jobId = hdr.jobid_target();
        std::shared_future<uint64> future;

        {
            std::lock_guard<std::mutex> lock(g_CodeMutex);
            auto it = g_CodeFutures.find(jobId);
            if (it == g_CodeFutures.end()) return;
            future = it->second;
            g_CodeFutures.erase(it); // Always clean up immediately
        }
        // 等待上限覆盖取码预算，带回退的慢应答仍能生效
        auto status = future.wait_for(std::chrono::milliseconds(kMaxWaitMs));
        if (status != std::future_status::ready) {
            LOG_MANIFEST_WARN("GetManifestRequestCode recv: HTTP timed out for jobid={}", jobId);
            return;
        }

        uint64 code = future.get();
        if (!code) {
            LOG_MANIFEST_WARN("GetManifestRequestCode recv: HTTP returned 0 for jobid={}", jobId);
            return;
        }

        LOG_MANIFEST_DEBUG("GetManifestRequestCode recv: injecting code={} for jobid={}",
                            code, jobId);

        // Header: set eresult=OK
        hdr.set_eresult(static_cast<int32_t>(k_EResultOK));
        g_cbNewHdr = static_cast<uint32>(hdr.ByteSizeLong());
        if (g_cbNewHdr > kMaxHdrSize || !hdr.SerializeToArray(g_NewHdr, kMaxHdrSize)){
            LOG_MANIFEST_WARN("GetManifestRequestCode recv: failed to SerializeToArray modified header,"
                    "g_cbNewHdr: {}, kMaxHdrSize: {}", g_cbNewHdr, kMaxHdrSize);
            return;
        }
        g_NeedReplaceHdr = true;

        // Body: set manifest_request_code
        CContentServerDirectory_GetManifestRequestCode_Response resp;
        resp.set_manifest_request_code(code);

        g_cbNewBody = static_cast<uint32>(resp.ByteSizeLong());
        if (g_cbNewBody > kMaxBodySize || !resp.SerializeToArray(g_NewBody, kMaxBodySize)){
            LOG_MANIFEST_WARN("GetManifestRequestCode recv: failed to SerializeToArray modified body,"
                "g_cbNewBody:{}, kMaxBodySize:{}", g_cbNewBody, kMaxBodySize);
            return;
        }
        g_NeedReplaceBody = true;
    }

} // namespace Hooks_NetPacket_Manifest


// ════════════════════════════════════════════════════════════════
//  Hooks_NetPacket_RichPresence
//
//  Outgoing: CMsgClientGamesPlayed   (eMsg 742 / 5410)
//  Incoming: CMsgClientPersonaState  (eMsg 766)
//
//  The server drops friend-side broadcasts for unowned AppIds, so the
//  banner stays on the last cached state.  Cache real self-pushes and
//  re-deliver a patched copy through oRecvPkt by borrowing the next
//  carrier packet's data pointer.
// ════════════════════════════════════════════════════════════════
namespace Hooks_NetPacket_RichPresence {

    AppId_t g_PlayingAppId = 0;
    AppId_t g_CurrentTopmostAppId = 0;
    AppId_t g_CloudRunningAppId = 0;
    uint64  g_LocalSteamId = 0;

    uint8   g_SelfHdr [kMaxHdrSize];
    uint32  g_cbSelfHdr      = 0;
    uint8   g_SelfBody[kMaxBodySize];
    uint32  g_cbSelfBody     = 0;
    bool    g_HaveSelfCached = false;
    uint8   g_AnyPersonaHdr[kMaxHdrSize];
    uint32  g_cbAnyPersonaHdr = 0;
    bool    g_HaveAnyPersonaHdr = false;

    uint8   g_InjectPkt[kMaxPacketSize];
    uint32  g_cbInjectPkt   = 0;
    bool    g_InjectPending = false;

    std::unordered_map<AppId_t, std::vector<std::pair<std::string, std::string>>> g_RPKvsByAppId;
    std::unordered_map<uint64, AppId_t> g_FriendAppBySteamId;
    std::unordered_set<uint64> g_FriendOstActiveBySteamId;
    std::unordered_map<uint64, std::string> g_FriendGameNameBySteamId;
    std::unordered_map<uint64, uint32> g_FriendPersonaStateBySteamId;
    std::unordered_map<uint64, CMsgClientPersonaState::Friend> g_FriendPersonaBySteamId;
    std::deque<std::vector<uint8>> g_FriendInjectQueue;
    std::mutex g_FriendInjectMutex;
    std::unordered_map<uint64, AppId_t> g_LobbyAppIdByLobbyId;
    std::mutex g_LobbyMapMutex;
    AppId_t g_LastFriendAppId = 0;
    AppId_t g_LastPlayingAppId = 0;

    void TrackLobbyAppId(uint64 lobbyId, AppId_t appId)
    {
        if (lobbyId == 0 || appId == 0) return;
        std::lock_guard<std::mutex> lock(g_LobbyMapMutex);
        if (g_LobbyAppIdByLobbyId.size() >= 1024) {
            g_LobbyAppIdByLobbyId.clear();
        }
        g_LobbyAppIdByLobbyId[lobbyId] = appId;
    }

    AppId_t GetTrackedLobbyAppId(uint64 lobbyId)
    {
        if (lobbyId == 0) return 0;
        std::lock_guard<std::mutex> lock(g_LobbyMapMutex);
        auto it = g_LobbyAppIdByLobbyId.find(lobbyId);
        return it != g_LobbyAppIdByLobbyId.end() ? it->second : 0;
    }

    static bool ExtractQuotedAcfValue(const std::string& line, std::string& outKey, std::string& outVal)
    {
        size_t q1 = line.find('"');
        if (q1 == std::string::npos) return false;
        size_t q2 = line.find('"', q1 + 1);
        if (q2 == std::string::npos) return false;
        size_t q3 = line.find('"', q2 + 1);
        if (q3 == std::string::npos) return false;
        size_t q4 = line.find('"', q3 + 1);
        if (q4 == std::string::npos) return false;
        outKey = line.substr(q1 + 1, q2 - q1 - 1);
        outVal = line.substr(q3 + 1, q4 - q3 - 1);
        return true;
    }

    static std::string UnescapeVdfPath(const std::string& raw)
    {
        std::string out;
        out.reserve(raw.size());
        for (size_t i = 0; i < raw.size(); ++i) {
            if (raw[i] == '\\' && i + 1 < raw.size() && raw[i + 1] == '\\') {
                out.push_back('\\');
                ++i;
            } else {
                out.push_back(raw[i]);
            }
        }
        return out;
    }

    static AppId_t FindInstalledAppIdByName(const std::string& gameName)
    {
        static std::unordered_map<std::string, AppId_t> s_manifestCache;
        static ULONGLONG s_lastScanMs = 0;
        auto cached = s_manifestCache.find(gameName);
        if (cached != s_manifestCache.end()) return cached->second;

        const ULONGLONG nowMs = GetTickCount64();
        if (s_lastScanMs != 0 && (nowMs - s_lastScanMs) < 15000ULL) return 0;
        s_lastScanMs = nowMs;

        std::vector<std::filesystem::path> libraryRoots;
        if (SteamInstallPath[0] != '\0') {
            std::filesystem::path steamRoot(SteamInstallPath);
            libraryRoots.push_back(steamRoot);
            std::ifstream libFile(steamRoot / "config" / "libraryfolders.vdf");
            std::string line, k, v;
            while (std::getline(libFile, line)) {
                if (ExtractQuotedAcfValue(line, k, v) && k == "path" && !v.empty()) {
                    libraryRoots.emplace_back(UnescapeVdfPath(v));
                }
            }
        }

        std::error_code ec;
        for (const auto& root : libraryRoots) {
            std::filesystem::path steamapps = root / "steamapps";
            if (!std::filesystem::is_directory(steamapps, ec)) continue;
            for (const auto& entry : std::filesystem::directory_iterator(steamapps, ec)) {
                if (ec) break;
                if (!entry.is_regular_file()) continue;
                const std::string fname = entry.path().filename().string();
                if (fname.rfind("appmanifest_", 0) != 0 || entry.path().extension() != ".acf") continue;
                std::ifstream acf(entry.path());
                std::string line, k, v;
                AppId_t parsedAppId = 0;
                std::string parsedName;
                while (std::getline(acf, line)) {
                    if (!ExtractQuotedAcfValue(line, k, v)) continue;
                    if (k == "appid" && parsedAppId == 0) {
                        parsedAppId = static_cast<AppId_t>(std::strtoul(v.c_str(), nullptr, 10));
                    } else if (k == "name" && parsedName.empty()) {
                        parsedName = v;
                    }
                    if (parsedAppId != 0 && !parsedName.empty()) break;
                }
                if (parsedAppId != 0 && !parsedName.empty() && parsedAppId != kOnlineFixAppId) {
                    s_manifestCache[parsedName] = parsedAppId;
                }
            }
        }

        auto after = s_manifestCache.find(gameName);
        return after != s_manifestCache.end() ? after->second : 0;
    }

    static AppId_t ResolveLuaAppIdByGameName(const std::string& gameName)
    {
        if (gameName.empty()) return 0;
        static std::unordered_map<std::string, AppId_t> s_cache;
        auto it = s_cache.find(gameName);
        if (it != s_cache.end()) return it->second;

        for (AppId_t id : LuaConfig::GetAllDepotIds()) {
            if (id == 0 || id == kOnlineFixAppId || Hooks_Misc::IsOnlineFixFakeAppId(id)) continue;
            if (Hooks_Misc::GetGameNameByAppID(id) == gameName) {
                s_cache[gameName] = id;
                return id;
            }
        }
        if (g_CurrentTopmostAppId != 0 &&
            g_CurrentTopmostAppId != kOnlineFixAppId &&
            !Hooks_Misc::IsOnlineFixFakeAppId(g_CurrentTopmostAppId) &&
            Hooks_Misc::GetGameNameByAppID(g_CurrentTopmostAppId) == gameName) {
            s_cache[gameName] = g_CurrentTopmostAppId;
            return g_CurrentTopmostAppId;
        }
        for (AppId_t id : Hooks_Package::GetKnownAppIds()) {
            if (id == 0 || id == kOnlineFixAppId || Hooks_Misc::IsOnlineFixFakeAppId(id)) continue;
            if (Hooks_Misc::GetGameNameByAppID(id) == gameName) {
                s_cache[gameName] = id;
                return id;
            }
        }
        const AppId_t installedId = FindInstalledAppIdByName(gameName);
        if (installedId != 0) {
            s_cache[gameName] = installedId;
            return installedId;
        }
        return 0;
    }

    bool IsRecipientUsingOstLuaForApp(uint64 friendSteamId, AppId_t appId)
    {
        if (friendSteamId == 0 || appId == 0 || !LuaConfig::HasDepot(appId)) return false;
        if (g_FriendOstActiveBySteamId.find(friendSteamId) == g_FriendOstActiveBySteamId.end()) {
            return false;
        }
        auto appIt = g_FriendAppBySteamId.find(friendSteamId);
        if (appIt != g_FriendAppBySteamId.end() && appIt->second != 0) {
            return appIt->second == appId;
        }
        auto nameIt = g_FriendGameNameBySteamId.find(friendSteamId);
        if (nameIt != g_FriendGameNameBySteamId.end() && !nameIt->second.empty()) {
            const AppId_t resolved = ResolveLuaAppIdByGameName(nameIt->second);
            if (resolved != 0) {
                g_FriendAppBySteamId[friendSteamId] = resolved;
                return resolved == appId;
            }
            const std::string targetName = Hooks_Misc::GetGameNameByAppID(appId);
            if (!targetName.empty()) {
                if (nameIt->second == targetName) {
                    g_FriendAppBySteamId[friendSteamId] = appId;
                    return true;
                }
                return false;
            }
        }
        return true;
    }

    // With [presence] display = "none" I skip all friend-broadcast patches
    // and let the server broadcast the unmodified state; any other value
    // keeps the current behavior.
    static bool BroadcastEnabled() {
        return Config::GetPresenceBroadcastEnabled();
    }

    // Walk Steam's binary KV1 stream (a top-level "RP" struct around
    // string KVs) and collect every string KV at any depth.  Type 0x00
    // starts a struct, 0x01 a string KV, 0x08 ends a struct.  String KVs
    // are null-terminated key + null-terminated value.
    static void ExtractStringKVs(const uint8* data, uint32 size,
                                 std::vector<std::pair<std::string, std::string>>& out)
    {
        uint32 pos = 0;
        int depth = 0;
        auto readCStr = [&](std::string& s) -> bool {
            uint32 start = pos;
            while (pos < size && data[pos] != 0) ++pos;
            if (pos >= size) return false;
            s.assign(reinterpret_cast<const char*>(data + start), pos - start);
            ++pos;
            return true;
        };
        while (pos < size) {
            uint8 type = data[pos++];
            if (type == 0x08) {
                if (depth > 0) { --depth; continue; }
                break;
            }
            if (type == 0x00) {
                std::string name;
                if (!readCStr(name)) return;
                ++depth;
            } else if (type == 0x01) {
                std::string key, value;
                if (!readCStr(key) || !readCStr(value)) return;
                out.emplace_back(std::move(key), std::move(value));
            } else {
                return;
            }
        }
    }

    // Patch the self Friend entry with the appid (0 = stopped) and per-app
    // KVs.  Mask status_flags's RichPresence bit (0x1000) on appid + empty
    // KVs so a freshly launched game's first inject does not wipe the UI's
    // m_mapRichPresence, which is rebuilt from rich_presence() whenever
    // that bit is set.
    static void ApplyGameFields(CMsgClientPersonaState& msg,
                                CMsgClientPersonaState::Friend* entry,
                                AppId_t appid)
    {
        constexpr uint32 kStatusFlagStatus = 0x0001;
        constexpr uint32 kStatusFlagGameExtraInfo = 0x0100;
        constexpr uint32 kStatusFlagRichPresence = 0x1000;

        if (appid) {
            entry->set_game_played_app_id(appid);
            entry->set_gameid(static_cast<uint64>(appid));
            std::string name = Hooks_Misc::GetGameNameByAppID(appid);
            if (!name.empty()) entry->set_game_name(name);
            if (Hooks_NetPacket_Matchmaking::g_ActiveLobbyAppId == appid &&
                Hooks_NetPacket_Matchmaking::g_ActiveLobbyId != 0) {
                entry->set_game_lobby_id(Hooks_NetPacket_Matchmaking::g_ActiveLobbyId);
            } else if (!entry->has_game_lobby_id() || Hooks_NetPacket_Matchmaking::g_ActiveLobbyId == 0) {
                entry->clear_game_lobby_id();
            }
            entry->clear_rich_presence();
            auto it = g_RPKvsByAppId.find(appid);
            const bool hasKvs = (it != g_RPKvsByAppId.end()) && !it->second.empty();
            if (hasKvs) {
                for (const auto& [k, v] : it->second) {
                    auto* kv = entry->add_rich_presence();
                    kv->set_key(k);
                    kv->set_value(v);
                }
                msg.set_status_flags(msg.status_flags() | kStatusFlagStatus | kStatusFlagGameExtraInfo | kStatusFlagRichPresence);
            } else {
                msg.set_status_flags((msg.status_flags() | kStatusFlagStatus | kStatusFlagGameExtraInfo) & ~kStatusFlagRichPresence);
            }
        } else {
            entry->clear_game_played_app_id();
            entry->clear_gameid();
            entry->clear_game_name();
            entry->clear_game_lobby_id();
            entry->clear_rich_presence();
            msg.set_status_flags(msg.status_flags() | kStatusFlagStatus | kStatusFlagGameExtraInfo | kStatusFlagRichPresence);
        }
    }

    static bool BuildInject(AppId_t appid)
    {
        if (!g_HaveSelfCached) return false;

        CMsgClientPersonaState msg;
        if (!msg.ParseFromArray(g_SelfBody, g_cbSelfBody)) return false;

        // Find our entry (a self-push always contains it).
        CMsgClientPersonaState::Friend* entry = nullptr;
        for (int i = 0; i < msg.friends_size(); ++i) {
            auto* f = msg.mutable_friends(i);
            if (f->has_friendid() && f->friendid() == g_LocalSteamId) {
                entry = f;
                break;
            }
        }
        if (!entry) return false;

        ApplyGameFields(msg, entry, appid);

        uint32 hdrSize  = g_cbSelfHdr;
        uint32 bodySize = static_cast<uint32>(msg.ByteSizeLong());
        uint32 total    = sizeof(MsgHdr) + hdrSize + bodySize;
        if (total > sizeof(g_InjectPkt) || bodySize > kMaxBodySize) {
            LOG_RICHPRESENCE_WARN("Inject packet too large ({} bytes)", total);
            return false;
        }

        auto* mhdr = reinterpret_cast<MsgHdr*>(g_InjectPkt);
        mhdr->eMsg = static_cast<EMsg>(
            static_cast<uint32>(k_EMsgClientPersonaState) | kMsgHdrProtoFlag);
        mhdr->headerLength = hdrSize;
        memcpy(g_InjectPkt + sizeof(MsgHdr), g_SelfHdr, hdrSize);
        if (!msg.SerializeToArray(g_InjectPkt + sizeof(MsgHdr) + hdrSize, bodySize))
            return false;

        g_cbInjectPkt = total;
        LOG_RICHPRESENCE_INFO("Built inject for appid {} ({} bytes)", appid, total);
        return true;
    }

    // Decode outbound CMsgClientRichPresenceUpload into per-AppId KVs
    // and stage a fresh PersonaState inject.
    void OnLobbyUpdated(AppId_t appId)
    {
        if (appId == 0 || g_LocalSteamId == 0) return;
        if (!BroadcastEnabled()) return;
        if (g_PlayingAppId == 0 && !Hooks_Misc::IsOnlineFixActive() && LuaConfig::HasDepot(appId)) {
            g_PlayingAppId = appId;
        }
        if (g_PlayingAppId != appId) return;
        if (BuildInject(g_PlayingAppId)) g_InjectPending = true;
    }

    void TrackRPSend(const uint8* pBody, uint32 cbBody, const uint8* pHdr, uint32 cbHdr)
    {
        if (g_LocalSteamId == 0) return;
        if (g_PlayingAppId == 0 && !Hooks_Misc::IsOnlineFixActive() && pHdr && cbHdr > 0) {
            CMsgProtoBufHeader hdr;
            if (hdr.ParseFromArray(pHdr, cbHdr) && hdr.has_routing_appid()) {
                const AppId_t candidate = hdr.routing_appid();
                if (candidate != 0 && candidate != kOnlineFixAppId && !Hooks_Misc::IsOnlineFixFakeAppId(candidate) && LuaConfig::HasDepot(candidate)) {
                    g_PlayingAppId = candidate;
                }
            }
        }
        if (g_PlayingAppId == 0) return;

        CMsgClientRichPresenceUpload up;
        if (!up.ParseFromArray(pBody, cbBody)) return;
        if (!up.has_rich_presence_kv()) return;

        const std::string& kv = up.rich_presence_kv();
        auto& kvs = g_RPKvsByAppId[g_PlayingAppId];
        kvs.clear();
        ExtractStringKVs(reinterpret_cast<const uint8*>(kv.data()),
                         static_cast<uint32>(kv.size()), kvs);
        LOG_RICHPRESENCE_DEBUG("RP upload appid={}: kv_bytes={} extracted={} pairs",
            g_PlayingAppId, kv.size(), kvs.size());

        if (BroadcastEnabled() && BuildInject(g_PlayingAppId)) g_InjectPending = true;
    }

    void TrackSend(const CMsgClientGamesPlayed& msg, const uint8* pHdr, uint32 cbHdr)
    {
        if (pHdr && cbHdr > 0) {
            CMsgProtoBufHeader hdr;
            if (hdr.ParseFromArray(pHdr, cbHdr) && hdr.has_steamid() && (hdr.steamid() & 0xFFFFFFFFull) != 0) {
                if (g_LocalSteamId != hdr.steamid()) {
                    g_LocalSteamId = hdr.steamid();
                    LOG_RICHPRESENCE_DEBUG("Captured local SteamID 0x{:X}", g_LocalSteamId);
                    CloudRedirectHost::SetAccountId(
                        static_cast<uint32_t>(g_LocalSteamId & 0xFFFFFFFFull));
                }
            }
        }

        // Steam stacks running games in games_played; the banner follows
        AppId_t topmost = 0;
        if (msg.games_played_size() > 0) {
            topmost = static_cast<AppId_t>(
                msg.games_played(msg.games_played_size() - 1).game_id() & UINT32_MAX);
        }
        g_CurrentTopmostAppId = topmost;

        AppId_t newCloudTracked = 0;
        if (topmost != 0) {
            if (Hooks_Misc::IsOnlineFixActive() && Hooks_Misc::IsOnlineFixFakeAppId(topmost)) {
                AppId_t resolved = Hooks_Misc::ResolveAppId();
                if (resolved != 0 && (LuaConfig::HasDepot(resolved) || CloudRedirectHost::IsApp(resolved)))
                    newCloudTracked = resolved;
            } else if (LuaConfig::HasDepot(topmost) || CloudRedirectHost::IsApp(topmost)) {
                newCloudTracked = topmost;
            }
        }
        if (g_CloudRunningAppId != newCloudTracked) {
            AppId_t oldCloudTracked = g_CloudRunningAppId;
            g_CloudRunningAppId = newCloudTracked;
            if (oldCloudTracked != 0)
                CloudRedirectHost::NotifyAppRunning(oldCloudTracked, false);
            if (newCloudTracked != 0)
                CloudRedirectHost::NotifyAppRunning(newCloudTracked, true);
        }

        // Only track when the topmost is an unlocked AppId we can inject for.
        // Owned games on top let the server's natural broadcast paint the
        // cache; -onlinefix games are already handled by the OnlineFix path.
        AppId_t newTracked = 0;
        if (topmost != 0 && topmost != kOnlineFixAppId && !Hooks_Misc::IsOnlineFixFakeAppId(topmost) && !(Hooks_Misc::IsOnlineFixActive() && topmost == Hooks_Misc::ResolveAppId()) && LuaConfig::HasDepot(topmost))
            newTracked = topmost;

        if (topmost == 0) {
            Hooks_NetPacket_Matchmaking::ClearLobby();
        }

        if (g_PlayingAppId == newTracked) return;
        g_PlayingAppId = newTracked;
        if (newTracked != 0) {
            g_LastPlayingAppId = newTracked;
        }

        // With display = "none" I skip scheduling broadcast injects here;
        // the running-state tracking above stays intact.
        if (!BroadcastEnabled()) return;

        if (newTracked != 0) {
            LOG_RICHPRESENCE_INFO("Tracking topmost appid {}", newTracked);
            if (BuildInject(newTracked)) g_InjectPending = true;
        } else if (topmost == 0) {
            // Stack went empty — inject a clear so the cache reverts.
            LOG_RICHPRESENCE_DEBUG("GamesPlayed empty, scheduling cache clear");
            if (BuildInject(0)) g_InjectPending = true;
        } else {
            // Topmost is owned (or -onlinefix); let the server's broadcast
            // paint it.  Skipping the clear-inject here avoids a brief
            // "Online" flicker between our drop and the server's push.
            LOG_RICHPRESENCE_DEBUG("Topmost is appid {} (owned or onlinefix); deferring to server", topmost);
        }
    }

    // Cache real self-pushes as the inject template; if we are tracking
    // an unowned game, patch the live message in place so a periodic
    // refresh does not overwrite the injected game info.
    bool HandleRecv(const uint8* pBody, uint32 cbBody, const uint8* pHdr, uint32 cbHdr)
    {
        CMsgClientPersonaState msg;
        if (!msg.ParseFromArray(pBody, cbBody)) return false;

        if (pHdr && cbHdr > 0 && cbHdr <= sizeof(g_AnyPersonaHdr)) {
            memcpy(g_AnyPersonaHdr, pHdr, cbHdr);
            g_cbAnyPersonaHdr = cbHdr;
            g_HaveAnyPersonaHdr = true;
        }

        CMsgClientPersonaState::Friend* selfEntry = nullptr;
        for (int i = 0; i < msg.friends_size(); ++i) {
            auto* f = msg.mutable_friends(i);
            if (f->has_friendid() && f->friendid() == g_LocalSteamId) {
                selfEntry = f;
                break;
            }
        }

        if (selfEntry) {
            LOG_RICHPRESENCE_DEBUG(
                "Recv self PersonaState: status_flags=0x{:X} friends_size={}",
                msg.status_flags(), msg.friends_size());

            if (cbHdr <= sizeof(g_SelfHdr) && cbBody <= sizeof(g_SelfBody)) {
                memcpy(g_SelfHdr,  pHdr,  cbHdr);
                memcpy(g_SelfBody, pBody, cbBody);
                g_cbSelfHdr      = cbHdr;
                g_cbSelfBody     = cbBody;
                g_HaveSelfCached = true;
            }
        }

        if (!BroadcastEnabled()) return false;

        bool modified = false;
        if (selfEntry && g_PlayingAppId != 0) {
            ApplyGameFields(msg, selfEntry, g_PlayingAppId);
            modified = true;
        }

        const AppId_t currentLocalAppId = Hooks_Misc::IsOnlineFixActive()
            ? Hooks_Misc::ResolveAppId()
            : (g_PlayingAppId != 0 ? g_PlayingAppId : g_CurrentTopmostAppId);
        const std::string myGameName = currentLocalAppId != 0
            ? Hooks_Misc::GetGameNameByAppID(currentLocalAppId)
            : std::string();
        for (int i = 0; i < msg.friends_size(); ++i) {
            auto* f = msg.mutable_friends(i);
            if (!f->has_friendid() || f->friendid() == g_LocalSteamId) continue;
            if (f->has_persona_state() && f->persona_state() != 0) {
                g_FriendPersonaStateBySteamId[f->friendid()] = f->persona_state();
            }
            {
                auto& cached = g_FriendPersonaBySteamId[f->friendid()];
                cached.MergeFrom(*f);
                if ((!cached.has_persona_state() || cached.persona_state() == 0)) {
                    auto stIt = g_FriendPersonaStateBySteamId.find(f->friendid());
                    if (stIt != g_FriendPersonaStateBySteamId.end() && stIt->second != 0) {
                        cached.set_persona_state(stIt->second);
                    }
                }
            }
            const bool hasGameIdField = f->has_game_played_app_id() || f->has_gameid();
            const AppId_t fAppId = f->has_game_played_app_id()
                ? f->game_played_app_id()
                : static_cast<AppId_t>(f->gameid() & UINT32_MAX);
            if (f->has_game_lobby_id() && f->game_lobby_id() != 0 && fAppId != 0) {
                TrackLobbyAppId(f->game_lobby_id(), fAppId);
            }
            if (fAppId != kOnlineFixAppId && !Hooks_Misc::IsOnlineFixFakeAppId(fAppId)) {
                if (hasGameIdField) {
                    g_FriendAppBySteamId.erase(f->friendid());
                    g_FriendOstActiveBySteamId.erase(f->friendid());
                    g_FriendGameNameBySteamId.erase(f->friendid());
                }
                continue;
            }

            g_FriendOstActiveBySteamId.insert(f->friendid());
            if (f->has_game_name() && !f->game_name().empty()) {
                g_FriendGameNameBySteamId[f->friendid()] = f->game_name();
            }

            AppId_t targetAppId = 0;
            if (f->has_game_name() && !f->game_name().empty()) {
                targetAppId = ResolveLuaAppIdByGameName(f->game_name());
                if (targetAppId == 0 && currentLocalAppId != 0 &&
                    (myGameName.empty() || f->game_name() == myGameName)) {
                    targetAppId = currentLocalAppId;
                }
            } else if (currentLocalAppId != 0) {
                auto nameIt = g_FriendGameNameBySteamId.find(f->friendid());
                if (nameIt == g_FriendGameNameBySteamId.end() || nameIt->second.empty() ||
                    myGameName.empty() || nameIt->second == myGameName) {
                    targetAppId = currentLocalAppId;
                }
            }
            if (targetAppId == 0) {
                auto it = g_FriendAppBySteamId.find(f->friendid());
                if (it != g_FriendAppBySteamId.end()) {
                    targetAppId = it->second;
                }
            }
            if (targetAppId == 0) continue;

            g_FriendAppBySteamId[f->friendid()] = targetAppId;
            g_LastFriendAppId = targetAppId;
            if (!Hooks_Misc::IsOnlineFixActive()) {
                f->set_game_played_app_id(targetAppId);
                f->set_gameid(static_cast<uint64>(targetAppId));
                g_FriendPersonaBySteamId[f->friendid()] = *f;
                modified = true;
            }
        }

        if (!modified) return false;

        g_cbNewBody = static_cast<uint32>(msg.ByteSizeLong());
        if (g_cbNewBody > kMaxBodySize) {
            LOG_RICHPRESENCE_WARN("In-place patch too large ({} bytes)", g_cbNewBody);
            return false;
        }
        if (!msg.SerializeToArray(g_NewBody, kMaxBodySize)) {
            LOG_RICHPRESENCE_WARN("In-place patch SerializeToArray failed");
            return false;
        }
        LOG_RICHPRESENCE_INFO("Patched live PersonaState push with appid {}", g_PlayingAppId);
        return true;
    }

    void InjectFriendPersonaAppId(uint64 friendSteamId, AppId_t appId, uint64 lobbyId = 0)
    {
        if (friendSteamId == 0 || appId == 0 || appId == kOnlineFixAppId || Hooks_Misc::IsOnlineFixActive()) return;
        if (!BroadcastEnabled()) return;
        const uint8* hdrPtr = nullptr;
        uint32 hdrSize = 0;
        if (g_HaveSelfCached && g_cbSelfHdr > 0) {
            hdrPtr = g_SelfHdr;
            hdrSize = g_cbSelfHdr;
        } else if (g_HaveAnyPersonaHdr && g_cbAnyPersonaHdr > 0) {
            hdrPtr = g_AnyPersonaHdr;
            hdrSize = g_cbAnyPersonaHdr;
        } else {
            return;
        }

        g_FriendAppBySteamId[friendSteamId] = appId;
        g_LastFriendAppId = appId;

        CMsgClientPersonaState msg;
        constexpr uint32 kStatusFlagStatus = 0x0001;
        constexpr uint32 kStatusFlagGameExtraInfo = 0x0100;
        msg.set_status_flags(kStatusFlagStatus | kStatusFlagGameExtraInfo);

        auto* entry = msg.add_friends();
        auto cachedIt = g_FriendPersonaBySteamId.find(friendSteamId);
        if (cachedIt != g_FriendPersonaBySteamId.end()) {
            *entry = cachedIt->second;
        } else {
            entry->set_friendid(friendSteamId);
        }
        uint32 personaState = 1;
        auto stIt = g_FriendPersonaStateBySteamId.find(friendSteamId);
        if (stIt != g_FriendPersonaStateBySteamId.end() && stIt->second != 0) {
            personaState = stIt->second;
        } else if (entry->has_persona_state() && entry->persona_state() != 0) {
            personaState = entry->persona_state();
        }
        entry->set_friendid(friendSteamId);
        entry->set_persona_state(personaState);
        entry->set_game_played_app_id(appId);
        entry->set_gameid(static_cast<uint64>(appId));
        std::string name = Hooks_Misc::GetGameNameByAppID(appId);
        if (!name.empty()) {
            entry->set_game_name(name);
        }
        if (lobbyId != 0) {
            entry->set_game_lobby_id(lobbyId);
        }
        g_FriendPersonaBySteamId[friendSteamId] = *entry;

        const uint32 bodySize = static_cast<uint32>(msg.ByteSizeLong());
        const uint32 total = sizeof(MsgHdr) + hdrSize + bodySize;
        if (total > kMaxPacketSize || bodySize > kMaxBodySize) return;

        std::vector<uint8> pkt(total);
        auto* mhdr = reinterpret_cast<MsgHdr*>(pkt.data());
        mhdr->eMsg = static_cast<EMsg>(
            static_cast<uint32>(k_EMsgClientPersonaState) | kMsgHdrProtoFlag);
        mhdr->headerLength = hdrSize;
        memcpy(pkt.data() + sizeof(MsgHdr), hdrPtr, hdrSize);
        if (!msg.SerializeToArray(pkt.data() + sizeof(MsgHdr) + hdrSize, bodySize)) return;

        std::lock_guard<std::mutex> lock(g_FriendInjectMutex);
        if (g_FriendInjectQueue.size() < 32) {
            g_FriendInjectQueue.push_back(std::move(pkt));
        }
    }

    void DrainFriendInjects(void* pThis, CNetPacket* pCarrier,
                            bool (*invokeOriginal)(void*, CNetPacket*))
    {
        for (;;) {
            std::vector<uint8> pkt;
            {
                std::lock_guard<std::mutex> lock(g_FriendInjectMutex);
                if (g_FriendInjectQueue.empty()) break;
                pkt = std::move(g_FriendInjectQueue.front());
                g_FriendInjectQueue.pop_front();
            }
            if (pkt.empty()) continue;
            uint8* origData = PktData(pCarrier);
            uint32 origSize = PktSize(pCarrier);
            SetPktData(pCarrier, pkt.data());
            SetPktSize(pCarrier, static_cast<uint32>(pkt.size()));
            invokeOriginal(pThis, pCarrier);
            SetPktData(pCarrier, origData);
            SetPktSize(pCarrier, origSize);
        }
    }

    void TryInject(void* pThis, CNetPacket* pCarrier,
                   bool (*invokeOriginal)(void*, CNetPacket*))
    {
        if (g_InjectPending && g_cbInjectPkt != 0) {
            g_InjectPending = false;

            uint8* origData = PktData(pCarrier);
            uint32 origSize = PktSize(pCarrier);
            SetPktData(pCarrier, g_InjectPkt);
            SetPktSize(pCarrier, g_cbInjectPkt);
            invokeOriginal(pThis, pCarrier);
            SetPktData(pCarrier, origData);
            SetPktSize(pCarrier, origSize);
            LOG_RICHPRESENCE_INFO("Delivered manufactured self-PersonaState ({} bytes)", g_cbInjectPkt);
        }

        DrainFriendInjects(pThis, pCarrier, invokeOriginal);
    }

} // namespace Hooks_NetPacket_RichPresence


// ════════════════════════════════════════════════════════════════
//  Hooks_NetPacket_OnlineFix
//
//  Outgoing: CMsgClientGamesPlayed (eMsg 742 / 5410)
//
//  When a game launched with -onlinefix reports appid 480, replace
//  game_extra_info with the real game's localized name so friends
//  see the correct title.
// ════════════════════════════════════════════════════════════════
namespace Hooks_NetPacket_OnlineFix {

    // Scan all userdata shortcuts.vdf for the first shortcut appid.
    // Returns its CGameID (type=shortcut, modid=appid) or 0 if none found.
    static uint64 FindShortcutGameId()
    {
        static uint64 s_cached = 0;
        static bool   s_tried  = false;
        if (s_tried) return s_cached;
        s_tried = true;

        std::error_code ec;
        for (const auto& entry : std::filesystem::directory_iterator(
                 std::string(SteamInstallPath) + "\\userdata", ec)) {
            if (!entry.is_directory()) continue;
            std::ifstream f(entry.path().string() + "\\config\\shortcuts.vdf",
                            std::ios::binary);
            if (!f) continue;
            std::vector<uint8> data((std::istreambuf_iterator<char>(f)),
                                     std::istreambuf_iterator<char>());
            const uint8 kMarker[] = {0x02, 'a','p','p','i','d', 0x00};
            for (size_t i = 0; i + sizeof(kMarker) + 4 <= data.size(); ++i) {
                if (memcmp(&data[i], kMarker, sizeof(kMarker)) == 0) {
                    uint32 appId;
                    memcpy(&appId, &data[i + sizeof(kMarker)], 4);
                    s_cached = (static_cast<uint64>(appId) << 32) | (2ULL << 24);
                    LOG_ONLINEFIX_INFO("Shortcut game_id=0x{:016X}", s_cached);
                    return s_cached;
                }
            }
        }
        return 0;
    }

    bool HandleSend(const uint8* pBody, uint32 cbBody,
                    const uint8* pHdr, uint32 cbHdr)
    {
        CMsgClientGamesPlayed msg;
        if (!msg.ParseFromArray(pBody, cbBody)) {
            LOG_ONLINEFIX_WARN("OnlineFix: failed to parse CMsgClientGamesPlayed");
            return false;
        }
        LOG_ONLINEFIX_DEBUG("OnlineFix: original body:\n{}", msg.DebugString());

        Hooks_NetPacket_RichPresence::TrackSend(msg, pHdr, cbHdr);

        // With display = "none" I skip the name-broadcast cosmetics below
        // and pass the packet through; -onlinefix games then show as
        // Spacewar server-side.
        const bool broadcast = Hooks_NetPacket_RichPresence::BroadcastEnabled();

        bool patched = false;
        // 采用独立标记跟踪广播重写状态：480 那条已经改写过名称之后，
        // 就不再走下面按 RichPresence 重写游戏名的分支。
        bool didBroadcastRewrite = false;
        bool hasOnlineFixApp = false;
        for (int i = 0; i < msg.games_played_size(); ++i) {
            auto* game = msg.mutable_games_played(i);
            AppId_t appid = static_cast<AppId_t>(game->game_id() & UINT32_MAX);

            if (Hooks_Misc::IsOnlineFixActive()) {
                AppId_t realAppId = Hooks_Misc::ResolveAppId();
                AppId_t fakeAppId = Hooks_Misc::GetOnlineFixFakeAppId();
                if (realAppId != 0 && fakeAppId != 0 && appid == realAppId && realAppId != fakeAppId) {
                    game->set_game_id(fakeAppId);
                    if (game->has_owner_id()) game->clear_owner_id();
                    appid = fakeAppId;
                    patched = true;
                }
            }

            if (Hooks_Misc::IsOnlineFixFakeAppId(appid)) {
                hasOnlineFixApp = true;
            }

            // SpawnProcess rewrites pGameID to 480, so game_id is already 480.
            // Fill game_extra_info with the real game name.
            if (broadcast && (appid == kOnlineFixAppId || Hooks_Misc::IsOnlineFixFakeAppId(appid))) {
                AppId_t realAppId = Hooks_Misc::ResolveAppId();
                // 只排除占位值，不再要求 appid 在 Lua 名单里：正版拥有的游戏
                // 加 -onlinefix 联机时同样要显示游戏名，否则好友侧只看到 480。
                if (realAppId && realAppId != appid) {
                    std::string name = Hooks_Misc::GetGameNameByAppID(realAppId);
                    if (!name.empty()) {
                        game->set_game_extra_info(name);
                        patched = true;
                        didBroadcastRewrite = true;
                        LOG_ONLINEFIX_INFO("OnlineFix: {} -> name '{}' (real appid {})",
                            appid, name, realAppId);
                    }
                }
            }
        }
        Hooks_Misc::OnGamesPlayedUpdated(hasOnlineFixApp);

        if (broadcast && !didBroadcastRewrite) {
            AppId_t trackedId = Hooks_NetPacket_RichPresence::g_PlayingAppId;
            if (trackedId != 0 && trackedId != kOnlineFixAppId && !Hooks_Misc::IsOnlineFixFakeAppId(trackedId) && msg.games_played_size() > 0) {
                std::string name = Hooks_Misc::GetGameNameByAppID(trackedId);
                auto* topGame = msg.mutable_games_played(msg.games_played_size() - 1);
                topGame->set_game_id(kOnlineFixAppId);
                if (!name.empty()) {
                    topGame->set_game_extra_info(name);
                }
                topGame->clear_owner_id();
                patched = true;
                didBroadcastRewrite = true;
                LOG_ONLINEFIX_INFO("RichPresence: appid {} -> name '{}'", trackedId, name);
            }
        }

        for (int i = 0; i < msg.games_played_size(); ++i) {
            auto* game = msg.mutable_games_played(i);
            const AppId_t playedAppId = static_cast<AppId_t>(game->game_id() & UINT32_MAX);
            const AccountID_t reported = game->has_owner_id() ? game->owner_id() : 0;
            const AccountID_t lender = Hooks_Package::GetFamilySharedOwner(playedAppId);
            bool inLua = LuaConfig::HasDepot(playedAppId, true);

            if (lender > 1 && !inLua) {
                Hooks_NetPacket_FamilySharing::RecordFamilyBypass(playedAppId);
            }

            LOG_NETPACKET_DEBUG("FamilySharing: appid {} reported_owner={} lender_lookup={} inLua={}",
                                playedAppId, reported, lender, inLua);

            if (lender > 1 && inLua) {
                game->set_game_id(kFamilySharedMaskAppId);
                if (!broadcast) {
                    game->clear_game_extra_info();
                }
                game->clear_owner_id();
                patched = true;
                LOG_NETPACKET_INFO("FamilySharing: appid {} -> {} (shared+lua, lender {})",
                                   playedAppId, kFamilySharedMaskAppId, lender);
                continue;
            }

            if (inLua) {
                if (reported != 0) {
                    game->clear_owner_id();
                    patched = true;
                }
                continue;
            }

            if (lender <= 1 || reported == lender) continue;

            game->set_owner_id(lender);
            patched = true;
            LOG_NETPACKET_INFO("FamilySharing: Restoring owner_id {} -> {} for game_id {}",
                               reported, lender, playedAppId);
        }
        if (!patched) return false;

        g_cbSendNewBody = static_cast<uint32>(msg.ByteSizeLong());
        if (g_cbSendNewBody > kMaxBodySize) {
            LOG_ONLINEFIX_WARN("OnlineFix: encoded size {} exceeds buffer", g_cbSendNewBody);
            return false;
        }
        if (!msg.SerializeToArray(g_SendNewBody, kMaxBodySize)) {
            LOG_ONLINEFIX_WARN("OnlineFix: failed to SerializeToArray");
            return false;
        }

        LOG_ONLINEFIX_DEBUG("OnlineFix: modified body:\n{}", msg.DebugString());
        return true;
    }

} // namespace Hooks_NetPacket_OnlineFix


// ════════════════════════════════════════════════════════════════
//  Hooks_NetPacket_Cloud
//
//  Steam Cloud save redirection via CloudRedirect (cloud_redirect.dll).
//
//  Outgoing: ServiceMethodCallFromClient (eMsg 151) with target_job_name
//            "Cloud.*" for an addappid()-unlocked game.
//  Incoming: a synthesized ServiceMethodResponse (eMsg 147) carrying the
//            answer produced by CloudRedirect, correlated by jobid.
//
//  CloudRedirect answers the RPC locally (reading/writing the real save
//  bytes to the user's cloud provider). We therefore SUPPRESS the outbound
//  request (it must not reach Valve) and DELIVER the response the same way
//  the RichPresence path injects packets: by borrowing the next inbound
//  "carrier" packet for one oRecvPkt call (CloudRedirect's "Approach D").
// ════════════════════════════════════════════════════════════════
namespace Hooks_NetPacket_Cloud {

    std::mutex                     g_queueMutex;
    std::deque<std::vector<uint8>> g_pending;        // ready-to-inject 147 packets
    uint64                         g_localSteamId = 0;

    // ── minimal top-level protobuf varint field reader ──────────
    // Avoids pulling the Cloud.* request message definitions into the
    // proto set just to read one appid field.
    static bool ReadVarint(const uint8* d, uint32 size, uint32& pos, uint64& out) {
        out = 0;
        int shift = 0;
        while (pos < size) {
            uint8 b = d[pos++];
            out |= static_cast<uint64>(b & 0x7F) << shift;
            if (!(b & 0x80)) return true;
            shift += 7;
            if (shift >= 64) return false;
        }
        return false;
    }

    static bool FindTopLevelField(const uint8* d, uint32 size, uint32 target, uint32 targetWireType, uint64& out) {
        uint32 pos = 0;
        while (pos < size) {
            uint64 tag;
            if (!ReadVarint(d, size, pos, tag)) return false;
            const uint32 field = static_cast<uint32>(tag >> 3);
            const uint32 wireType = static_cast<uint32>(tag & 7);
            if (field == target && wireType == targetWireType) {
                if (targetWireType == 0) return ReadVarint(d, size, pos, out);
                if (targetWireType == 1) {
                    if (pos + 8 > size) return false;
                    memcpy(&out, d + pos, sizeof(out));
                    return true;
                }
            }
            switch (wireType) {
            case 0: { uint64 tmp; if (!ReadVarint(d, size, pos, tmp)) return false; break; }
            case 1: if (pos + 8 > size) return false; pos += 8; break;
            case 5: if (pos + 4 > size) return false; pos += 4; break;
            case 2: {
                uint64 len;
                if (!ReadVarint(d, size, pos, len)) return false;
                if (pos + len > size) return false;
                pos += static_cast<uint32>(len);
                break;
            }
            default: return false;
            }
        }
        return false;
    }

    static bool FindVarintField(const uint8* d, uint32 size, uint32 target, uint64& out) {
        return FindTopLevelField(d, size, target, 0, out);
    }

    static bool FindFixed64Field(const uint8* d, uint32 size, uint32 target, uint64& out) {
        return FindTopLevelField(d, size, target, 1, out);
    }

    static uint32 GetAppIdFieldNum(const char* jobName) {
        if (std::strcmp(jobName, "Cloud.ClientCommitFileUpload#1") == 0)
            return 2;
        return 1;
    }

    static bool RewriteVarintField(const uint8* d, uint32 size, uint32 target, uint64 newValue, std::vector<uint8>& out, bool requireMatch = false, uint64 expectedVal = 0) {
        uint32 pos = 0;
        while (pos < size) {
            uint64 tag;
            if (!ReadVarint(d, size, pos, tag)) return false;
            const uint32 field = static_cast<uint32>(tag >> 3);
            const uint32 wireType = static_cast<uint32>(tag & 7);
            if (field == target && wireType == 0) {
                uint32 valStart = pos;
                uint64 oldVal = 0;
                if (!ReadVarint(d, size, pos, oldVal)) return false;
                if (requireMatch && oldVal != expectedVal) return false;
                uint32 valEnd = pos;
                out.clear();
                out.reserve(size + 10);
                out.insert(out.end(), d, d + valStart);
                uint64 v = newValue;
                do {
                    uint8 byte = static_cast<uint8>(v & 0x7F);
                    v >>= 7;
                    if (v != 0) byte |= 0x80;
                    out.push_back(byte);
                } while (v != 0);
                out.insert(out.end(), d + valEnd, d + size);
                return true;
            }
            switch (wireType) {
            case 0: { uint64 tmp; if (!ReadVarint(d, size, pos, tmp)) return false; break; }
            case 1: if (pos + 8 > size) return false; pos += 8; break;
            case 5: if (pos + 4 > size) return false; pos += 4; break;
            case 2: {
                uint64 len;
                if (!ReadVarint(d, size, pos, len)) return false;
                if (pos + len > size) return false;
                pos += static_cast<uint32>(len);
                break;
            }
            default: return false;
            }
        }
        return false;
    }

    // appid lives in field 1 of every Cloud.* request except
    // ClientCommitFileUpload, where it is field 2 (mirrors CloudRedirect's
    // CloudRpcUtils::ExtractAppId).
    static uint32 ExtractAppId(const char* jobName, const uint8* body, uint32 cbBody) {
        uint32 fieldNum = GetAppIdFieldNum(jobName);
        uint64 v = 0;
        if (FindVarintField(body, cbBody, fieldNum, v))
            return static_cast<uint32>(v);
        return 0;
    }

    // Returns true when CloudRedirect handled the request — the caller must
    // then suppress the outbound frame.
    bool HandleSend(const char* jobName,
                    const uint8* pBody, uint32 cbBody,
                    const uint8* pHdr, uint32 cbHdr)
    {
        if (!CloudRedirectHost::IsActive()) return false;

        CMsgProtoBufHeader reqHdr;
        if (!reqHdr.ParseFromArray(pHdr, cbHdr)) return false;
        if (reqHdr.has_steamid() && (reqHdr.steamid() & 0xFFFFFFFFull) != 0)
            g_localSteamId = reqHdr.steamid();
        else if (g_localSteamId == 0 && (Hooks_NetPacket_RichPresence::g_LocalSteamId & 0xFFFFFFFFull) != 0)
            g_localSteamId = Hooks_NetPacket_RichPresence::g_LocalSteamId;

        const uint32 rawAppId = ExtractAppId(jobName, pBody, cbBody);
        if (rawAppId == 0) return false;

        uint32 targetAppId = rawAppId;
        std::vector<uint8> rewrittenBody;
        const uint8* reqBodyPtr = pBody;
        uint32 reqBodyLen = cbBody;

        if (Hooks_Misc::IsOnlineFixActive() && Hooks_Misc::IsOnlineFixFakeAppId(rawAppId)) {
            uint32 resolved = Hooks_Misc::ResolveAppId();
            if (resolved != 0 && CloudRedirectHost::IsApp(resolved)) {
                if (RewriteVarintField(pBody, cbBody, GetAppIdFieldNum(jobName), resolved, rewrittenBody)) {
                    targetAppId = resolved;
                    reqBodyPtr = rewrittenBody.data();
                    reqBodyLen = static_cast<uint32>(rewrittenBody.size());
                }
            }
        }

        if (!CloudRedirectHost::IsApp(targetAppId)) return false;

        const uint32 accountId = static_cast<uint32>(g_localSteamId & 0xFFFFFFFFull);

        static thread_local uint8 respBuf[kMaxBodySize];
        uint32  respLen  = 0;
        int32_t eresult  = 2;   // EResult::Fail
        if (!CloudRedirectHost::HandleCloudRpc(jobName, targetAppId, accountId,
                                               reqBodyPtr, reqBodyLen,
                                               respBuf, static_cast<uint32_t>(sizeof(respBuf)),
                                               &respLen, &eresult)) {
            return false;   // not a namespace app / unrecognised — let it pass through
        }

        // Build the 147 ServiceMethodResponse correlated to the request job.
        CMsgProtoBufHeader respHdr;
        if (reqHdr.has_jobid_source()) respHdr.set_jobid_target(reqHdr.jobid_source());
        respHdr.set_eresult(eresult);
        respHdr.set_target_job_name(jobName);

        const uint32 cbRespHdr = static_cast<uint32>(respHdr.ByteSizeLong());
        const uint32 total     = sizeof(MsgHdr) + cbRespHdr + respLen;
        if (cbRespHdr > kMaxHdrSize || respLen > kMaxBodySize || total > kMaxPacketSize) {
            // Can't deliver a response this big — fall through so Steam errors
            // normally instead of leaving the job hung.
            LOG_NETPACKET_WARN("Cloud: {} response too large ({} bytes), passing through",
                               jobName, total);
            return false;
        }

        std::vector<uint8> pkt(total);
        auto* mhdr = reinterpret_cast<MsgHdr*>(pkt.data());
        mhdr->eMsg = static_cast<EMsg>(
            static_cast<uint32>(k_EMsgServiceMethodResponse) | kMsgHdrProtoFlag);
        mhdr->headerLength = cbRespHdr;
        if (!respHdr.SerializeToArray(pkt.data() + sizeof(MsgHdr), cbRespHdr))
            return false;
        if (respLen)
            memcpy(pkt.data() + sizeof(MsgHdr) + cbRespHdr, respBuf, respLen);

        {
            std::lock_guard lk(g_queueMutex);
            if (g_pending.size() < 64)
                g_pending.push_back(std::move(pkt));
        }
        LOG_NETPACKET_DEBUG("Cloud: handled {} app={} -> queued {}-byte response (eresult={})",
                            jobName, targetAppId, total, eresult);
        return true;
    }

    // Deliver any queued cloud responses by borrowing the carrier packet for
    // one oRecvPkt call each (same trick as RichPresence::TryInject). Runs on
    // the network thread from inside the RecvPkt hook.
    void Drain(void* pThis, CNetPacket* pCarrier,
               bool (*invokeOriginal)(void*, CNetPacket*))
    {
        for (;;) {
            std::vector<uint8> pkt;
            {
                std::lock_guard lk(g_queueMutex);
                if (g_pending.empty()) return;
                pkt = std::move(g_pending.front());
                g_pending.pop_front();
            }

            uint8* origData = PktData(pCarrier);
            uint32 origSize = PktSize(pCarrier);
            SetPktData(pCarrier, pkt.data());
            SetPktSize(pCarrier, static_cast<uint32>(pkt.size()));
            invokeOriginal(pThis, pCarrier);
            SetPktData(pCarrier, origData);
            SetPktSize(pCarrier, origSize);
            LOG_NETPACKET_DEBUG("Cloud: delivered {}-byte response", pkt.size());
        }
    }

} // namespace Hooks_NetPacket_Cloud


// ════════════════════════════════════════════════════════════════
//  Legacy third-party CD key ("Updating product key")
//
//  k_EMsgClientGetLegacyGameKey (730) is a non-proto STRUCT message, so it
//  never reaches the proto SendJob/RecvJob path (UnpackRaw bails on the missing
//  proto flag). We catch the outbound request straight off the send hook,
//  answer it locally with a resolved key, suppress the real send, and deliver
//  the synthesized 785 response from the RecvPkt hook — the exact "answered
//  locally" trick Hooks_NetPacket_Cloud uses.
// ════════════════════════════════════════════════════════════════
namespace Hooks_NetPacket_LegacyKey {

    std::mutex                     g_queueMutex;
    std::deque<std::vector<uint8>> g_pending;   // ready-to-inject 785 struct frames

    // Returns true when we answered the request locally — the caller must then
    // suppress the outbound frame.
    bool HandleSend(const uint8* pubData, uint32 cubData) {
        if (cubData < sizeof(ExtendedMsgHdr) + sizeof(MsgClientGetLegacyGameKey))
            return false;

        const auto* reqHdr  = reinterpret_cast<const ExtendedMsgHdr*>(pubData);
        const auto* reqBody = reinterpret_cast<const MsgClientGetLegacyGameKey*>(
                                  pubData + sizeof(ExtendedMsgHdr));
        const AppId_t appId     = reqBody->m_unAppId;
        const uint32  accountId = static_cast<uint32>(reqHdr->m_ulSteamID & 0xFFFFFFFFull);

        std::optional<std::string> key = LegacyCDKey::Resolve(appId, accountId);
        if (!key) return false;   // not a managed app — let Steam's real flow run

        // Steam stores the legacy key as a NUL-terminated string; length counts
        // the terminator. (One runtime-verify point — see plan.)
        const uint32 cchKey = static_cast<uint32>(key->size()) + 1;
        const uint32 total  = sizeof(ExtendedMsgHdr)
                            + sizeof(MsgClientGetLegacyGameKeyResponse) + cchKey;
        if (total > kMaxPacketSize) {
            LOG_NETPACKET_WARN("LegacyKey: app={} response too large ({} bytes), passing through",
                               appId, total);
            return false;
        }

        std::vector<uint8> pkt(total);
        auto* rh = reinterpret_cast<ExtendedMsgHdr*>(pkt.data());
        *rh = *reqHdr;                                            // keep version/canary/steamid/session
        rh->eMsg          = k_EMsgClientGetLegacyGameKeyResponse; // non-proto (flag stays clear)
        rh->m_JobIDTarget = reqHdr->m_JobIDSource;               // correlate response to request
        rh->m_JobIDSource = k_GIDNil;

        auto* rb = reinterpret_cast<MsgClientGetLegacyGameKeyResponse*>(
                       pkt.data() + sizeof(ExtendedMsgHdr));
        rb->m_unAppId = appId;
        rb->m_eResult = k_EResultOK;
        rb->m_cchKey  = cchKey;
        memcpy(pkt.data() + sizeof(ExtendedMsgHdr) + sizeof(MsgClientGetLegacyGameKeyResponse),
               key->c_str(), cchKey);                             // includes the NUL

        {
            std::lock_guard lk(g_queueMutex);
            if (g_pending.size() < 64)
                g_pending.push_back(std::move(pkt));
        }
        LOG_NETPACKET_DEBUG("LegacyKey: app={} answered locally ({} bytes, key '{}')",
                            appId, total, *key);
        return true;
    }

    // Deliver queued responses by borrowing the carrier packet for one oRecvPkt
    // call each — identical to Hooks_NetPacket_Cloud::Drain. Runs on the network
    // thread from inside the RecvPkt hook.
    void Drain(void* pThis, CNetPacket* pCarrier,
               bool (*invokeOriginal)(void*, CNetPacket*))
    {
        for (;;) {
            std::vector<uint8> pkt;
            {
                std::lock_guard lk(g_queueMutex);
                if (g_pending.empty()) return;
                pkt = std::move(g_pending.front());
                g_pending.pop_front();
            }

            uint8* origData = PktData(pCarrier);
            uint32 origSize = PktSize(pCarrier);
            SetPktData(pCarrier, pkt.data());
            SetPktSize(pCarrier, static_cast<uint32>(pkt.size()));
            invokeOriginal(pThis, pCarrier);
            SetPktData(pCarrier, origData);
            SetPktSize(pCarrier, origSize);
            LOG_NETPACKET_DEBUG("LegacyKey: delivered {}-byte response", pkt.size());
        }
    }

} // namespace Hooks_NetPacket_LegacyKey


// ════════════════════════════════════════════════════════════════
//  Dispatch
// ════════════════════════════════════════════════════════════════
namespace {

    std::unordered_map<uint64, AppId_t> g_PendingFriendMsgJobs;
    using BBuildAndAsyncSendFrameFn = bool(__fastcall*)(void*, EWebSocketOpCode, uint8*, uint32);
    BBuildAndAsyncSendFrameFn g_SendFrameFn = nullptr;
    void* g_LastSendObject = nullptr;
    bool g_SuppressRecv = false;

    struct PendingMmsRequest {
        uint64 lobbyId = 0;
        AppId_t realAppId = 0;
        AppId_t sentAppId = 0;
        std::vector<uint8> hdr;
        std::vector<uint8> body;
        bool retried = false;
    };
    PendingMmsRequest g_LastCreateLobbyReq;
    PendingMmsRequest g_LastJoinLobbyReq;

    void WriteVarint(std::vector<uint8>& out, uint64 v)
    {
        while (v >= 0x80) {
            out.push_back(static_cast<uint8>((v & 0x7F) | 0x80));
            v >>= 7;
        }
        out.push_back(static_cast<uint8>(v));
    }

    char ToLowerAscii(char c)
    {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
    }

    bool IsDigitAscii(char c)
    {
        return c >= '0' && c <= '9';
    }

    bool IsIdentCharAscii(char c)
    {
        const char lc = ToLowerAscii(c);
        return (lc >= 'a' && lc <= 'z') || IsDigitAscii(c) || c == '_';
    }

    bool StartsWithCaseInsensitive(std::string_view s, size_t pos, const char* prefix, size_t prefixLen)
    {
        if (pos + prefixLen > s.size()) return false;
        for (size_t i = 0; i < prefixLen; ++i) {
            if (ToLowerAscii(s[pos + i]) != prefix[i]) return false;
        }
        return true;
    }

    bool FindInviteAppIdSpan(std::string_view text, size_t searchFrom, size_t& digitStart, size_t& digitLen)
    {
        static constexpr std::string_view kUriPrefixes[] = {
            "steam://joinlobby/",
            "steam://rungameid/"
        };
        static constexpr std::string_view kKeyPrefixes[] = {
            "\\\"appid\\\":",
            "\\\"app_id\\\":",
            "\"appid\":",
            "\"app_id\":",
            "appid=",
            "app_id=",
            "appid:",
            "app_id:"
        };

        for (size_t i = searchFrom; i < text.size(); ++i) {
            size_t p = std::string_view::npos;
            for (const auto& k : kUriPrefixes) {
                if (StartsWithCaseInsensitive(text, i, k.data(), k.size())) {
                    p = i + k.size();
                    break;
                }
            }
            if (p == std::string_view::npos) {
                for (size_t ki = 0; ki < std::size(kKeyPrefixes); ++ki) {
                    const auto& k = kKeyPrefixes[ki];
                    if (ki >= 4 && i > 0 && IsIdentCharAscii(text[i - 1])) continue;
                    if (StartsWithCaseInsensitive(text, i, k.data(), k.size())) {
                        p = i + k.size();
                        while (p < text.size() && (text[p] == ' ' || text[p] == '\t')) ++p;
                        if (p + 1 < text.size() && text[p] == '\\' && text[p + 1] == '"') {
                            p += 2;
                        } else if (p < text.size() && (text[p] == '"' || text[p] == '\'')) {
                            ++p;
                        }
                        break;
                    }
                }
            }
            if (p == std::string_view::npos) continue;

            size_t q = p;
            while (q < text.size() && IsDigitAscii(text[q])) ++q;
            if (q > p) {
                digitStart = p;
                digitLen = q - p;
                return true;
            }
        }
        return false;
    }

    bool RewriteInviteAppIdInText(std::string_view text,
                                  const std::string& fromStr,
                                  const std::string& toStr,
                                  std::string& out)
    {
        if (fromStr.empty() || toStr.empty() || fromStr == toStr) return false;
        size_t pos = 0;
        size_t copied = 0;
        bool changed = false;
        size_t dStart = 0;
        size_t dLen = 0;
        while (FindInviteAppIdSpan(text, pos, dStart, dLen)) {
            if (text.substr(dStart, dLen) == fromStr) {
                if (!changed) {
                    out.clear();
                    out.reserve(text.size() + 16);
                    changed = true;
                }
                out.append(text.substr(copied, dStart - copied));
                out.append(toStr);
                copied = dStart + dLen;
            }
            pos = dStart + dLen;
        }
        if (changed) {
            out.append(text.substr(copied));
        }
        return changed;
    }

    AppId_t TryTrackLuaAppId(AppId_t candidate)
    {
        if (candidate != 0 && candidate != kOnlineFixAppId && !Hooks_Misc::IsOnlineFixFakeAppId(candidate) && LuaConfig::HasDepot(candidate)) {
            Hooks_NetPacket_RichPresence::g_PlayingAppId = candidate;
            Hooks_NetPacket_RichPresence::g_LastPlayingAppId = candidate;
            return candidate;
        }
        return 0;
    }

    AppId_t ExtractLuaAppIdFromProto(const uint8* d, uint32 size, int depth = 0)
    {
        if (!d || size == 0 || depth > 4) return 0;
        uint32 pos = 0;
        while (pos < size) {
            uint64 tag = 0;
            if (!Hooks_NetPacket_Cloud::ReadVarint(d, size, pos, tag) || tag == 0) return 0;
            const uint32 wire = static_cast<uint32>(tag & 7u);
            const uint64 field = tag >> 3;
            if (field == 0 || field > 10000 || wire == 3 || wire == 4 || wire > 5) return 0;
            if (wire == 0) {
                uint64 v = 0;
                if (!Hooks_NetPacket_Cloud::ReadVarint(d, size, pos, v)) return 0;
            } else if (wire == 1) {
                if (pos + 8 > size) return 0;
                pos += 8;
            } else if (wire == 5) {
                if (pos + 4 > size) return 0;
                pos += 4;
            } else {
                uint64 len = 0;
                if (!Hooks_NetPacket_Cloud::ReadVarint(d, size, pos, len) || len > size - pos) return 0;
                const uint32 subLen = static_cast<uint32>(len);
                const uint8* subPtr = d + pos;
                pos += subLen;
                if (subLen == 0) continue;
                AppId_t nested = ExtractLuaAppIdFromProto(subPtr, subLen, depth + 1);
                if (nested != 0) return nested;
                std::string_view sv(reinterpret_cast<const char*>(subPtr), subLen);
                size_t sp = 0;
                size_t dStart = 0;
                size_t dLen = 0;
                while (FindInviteAppIdSpan(sv, sp, dStart, dLen)) {
                    if (dLen <= 10) {
                        uint64 val = 0;
                        for (size_t k = 0; k < dLen; ++k) {
                            val = val * 10 + static_cast<uint64>(sv[dStart + k] - '0');
                        }
                        if (val <= UINT32_MAX) {
                            AppId_t tracked = TryTrackLuaAppId(static_cast<AppId_t>(val));
                            if (tracked != 0) return tracked;
                        }
                    }
                    sp = dStart + dLen;
                }
            }
        }
        return 0;
    }

    bool RewriteProtoInviteStrings(const uint8* d, uint32 size,
                                   const std::string& fromStr,
                                   const std::string& toStr,
                                   std::vector<uint8>& out,
                                   bool& changed,
                                   int depth = 0)
    {
        changed = false;
        if (!d || size == 0 || depth > 5) return false;
        out.clear();
        out.reserve(size + 32);
        uint32 pos = 0;
        while (pos < size) {
            const uint32 fieldStart = pos;
            uint64 tag = 0;
            if (!Hooks_NetPacket_Cloud::ReadVarint(d, size, pos, tag) || tag == 0) return false;
            const uint32 wire = static_cast<uint32>(tag & 7u);
            const uint64 field = tag >> 3;
            if (field == 0 || field > 10000 || wire == 3 || wire == 4 || wire > 5) return false;
            if (wire == 0) {
                uint64 v = 0;
                if (!Hooks_NetPacket_Cloud::ReadVarint(d, size, pos, v)) return false;
                out.insert(out.end(), d + fieldStart, d + pos);
            } else if (wire == 1) {
                if (pos + 8 > size) return false;
                pos += 8;
                out.insert(out.end(), d + fieldStart, d + pos);
            } else if (wire == 5) {
                if (pos + 4 > size) return false;
                pos += 4;
                out.insert(out.end(), d + fieldStart, d + pos);
            } else {
                const uint32 hdrEnd = pos;
                uint64 len = 0;
                if (!Hooks_NetPacket_Cloud::ReadVarint(d, size, pos, len) || len > size - pos) return false;
                const uint32 subLen = static_cast<uint32>(len);
                const uint8* subPtr = d + pos;
                pos += subLen;

                std::vector<uint8> subOut;
                bool subChanged = false;
                if (subLen > 0 &&
                    RewriteProtoInviteStrings(subPtr, subLen, fromStr, toStr, subOut, subChanged, depth + 1) &&
                    subChanged) {
                    out.insert(out.end(), d + fieldStart, d + hdrEnd);
                    WriteVarint(out, subOut.size());
                    out.insert(out.end(), subOut.begin(), subOut.end());
                    changed = true;
                } else {
                    std::string replacedStr;
                    if (subLen > 0 &&
                        RewriteInviteAppIdInText(
                            std::string_view(reinterpret_cast<const char*>(subPtr), subLen),
                            fromStr, toStr, replacedStr)) {
                        out.insert(out.end(), d + fieldStart, d + hdrEnd);
                        WriteVarint(out, replacedStr.size());
                        out.insert(out.end(), replacedStr.begin(), replacedStr.end());
                        changed = true;
                    } else {
                        out.insert(out.end(), d + fieldStart, d + pos);
                    }
                }
            }
        }
        return pos == size;
    }

    void RewriteRoutingAppId(const uint8* pHdr, uint32 cbHdr,
                             AppId_t fromAppId, AppId_t toAppId,
                             uint8* dstHdr, uint32& cbDstHdr, bool& needReplace)
    {
        if (!pHdr || cbHdr == 0 || fromAppId == 0 || toAppId == 0 || fromAppId == toAppId) return;
        CMsgProtoBufHeader hdr;
        if (!hdr.ParseFromArray(pHdr, cbHdr)) return;
        if (!hdr.has_routing_appid() || hdr.routing_appid() != fromAppId) return;
        hdr.set_routing_appid(toAppId);
        const uint32 newHdrSize = static_cast<uint32>(hdr.ByteSizeLong());
        if (newHdrSize <= kMaxHdrSize && hdr.SerializeToArray(dstHdr, kMaxHdrSize)) {
            cbDstHdr = newHdrSize;
            needReplace = true;
        }
    }

    void ApplySendBodyRewrite(const std::vector<uint8>& rewritten)
    {
        if (rewritten.size() <= kMaxBodySize) {
            memcpy(g_SendNewBody, rewritten.data(), rewritten.size());
            g_cbSendNewBody = static_cast<uint32>(rewritten.size());
            g_NeedReplaceSend = true;
        }
    }

    void ApplyRecvBodyRewrite(const std::vector<uint8>& rewritten)
    {
        if (rewritten.size() <= kMaxBodySize) {
            memcpy(g_NewBody, rewritten.data(), rewritten.size());
            g_cbNewBody = static_cast<uint32>(rewritten.size());
            g_NeedReplaceBody = true;
        }
    }

    bool IsIndividualSteamId(uint64 steamId)
    {
        return (steamId & 0xFFF0000000000000ULL) == 0x0110000000000000ULL &&
               (steamId & 0xFFFFFFFFULL) != 0;
    }

    bool FindSteamIdField(const uint8* pBody, uint32 cbBody, uint32 fieldNum, uint64& out)
    {
        if (!pBody || cbBody == 0 || fieldNum == 0) return false;
        uint64 candidate = 0;
        if (Hooks_NetPacket_Cloud::FindFixed64Field(pBody, cbBody, fieldNum, candidate) &&
            IsIndividualSteamId(candidate)) {
            out = candidate;
            return true;
        }
        if (Hooks_NetPacket_Cloud::FindVarintField(pBody, cbBody, fieldNum, candidate) &&
            IsIndividualSteamId(candidate)) {
            out = candidate;
            return true;
        }
        return false;
    }

    uint64 ExtractRecipientSteamId(const uint8* pBody, uint32 cbBody,
                                   uint32 primaryField, uint32 fallbackField = 0)
    {
        uint64 targetId = 0;
        if (FindSteamIdField(pBody, cbBody, primaryField, targetId)) {
            if (targetId != Hooks_NetPacket_RichPresence::g_LocalSteamId || fallbackField == 0) {
                return targetId;
            }
        }
        if (fallbackField != 0 && FindSteamIdField(pBody, cbBody, fallbackField, targetId)) {
            return targetId;
        }
        return targetId;
    }

    void TrackJoinLobbyLinksInText(std::string_view text, AppId_t defaultAppId,
                                   AppId_t* outInviteAppId = nullptr,
                                   uint64* outInviteLobbyId = nullptr,
                                   bool* outHasInviteTag = nullptr)
    {
        static constexpr std::string_view kJoinPrefix = "steam://joinlobby/";
        static constexpr std::string_view kConnectPrefix = "+connect_lobby";
        static constexpr std::string_view kLobbyIdAttr = "lobbyid=";
        static constexpr std::string_view kLobbyAttr = "lobby=";
        static constexpr std::string_view kLobbyInviteTag = "lobbyinvite";
        static constexpr std::string_view kGameInviteTag = "gameinvite";

        size_t spanPos = 0;
        size_t dStart = 0;
        size_t dLen = 0;
        while (FindInviteAppIdSpan(text, spanPos, dStart, dLen)) {
            if (dLen <= 10) {
                uint64 val = 0;
                for (size_t k = 0; k < dLen; ++k) {
                    val = val * 10 + static_cast<uint64>(text[dStart + k] - '0');
                }
                if (val > 0 && val <= UINT32_MAX) {
                    if (outInviteAppId && *outInviteAppId == 0) {
                        *outInviteAppId = static_cast<AppId_t>(val);
                    }
                    if (outHasInviteTag) {
                        *outHasInviteTag = true;
                    }
                }
            }
            spanPos = dStart + dLen;
        }

        const AppId_t effectiveDefaultAppId = (defaultAppId != 0)
            ? defaultAppId
            : (outInviteAppId ? *outInviteAppId : 0);

        for (size_t i = 0; i < text.size(); ++i) {
            if (outHasInviteTag && !*outHasInviteTag &&
                (StartsWithCaseInsensitive(text, i, kLobbyInviteTag.data(), kLobbyInviteTag.size()) ||
                 StartsWithCaseInsensitive(text, i, kGameInviteTag.data(), kGameInviteTag.size()))) {
                *outHasInviteTag = true;
            }
            if (StartsWithCaseInsensitive(text, i, kJoinPrefix.data(), kJoinPrefix.size())) {
                size_t p = i + kJoinPrefix.size();
                uint64 parsedAppId = 0;
                size_t pStart = p;
                while (p < text.size() && IsDigitAscii(text[p])) {
                    parsedAppId = parsedAppId * 10 + static_cast<uint64>(text[p] - '0');
                    ++p;
                }
                if (p > pStart && p < text.size() && text[p] == '/' && parsedAppId > 0 && parsedAppId <= UINT32_MAX) {
                    ++p;
                    uint64 parsedLobbyId = 0;
                    size_t lStart = p;
                    while (p < text.size() && IsDigitAscii(text[p])) {
                        parsedLobbyId = parsedLobbyId * 10 + static_cast<uint64>(text[p] - '0');
                        ++p;
                    }
                    if (p > lStart && parsedLobbyId != 0) {
                        Hooks_NetPacket_RichPresence::TrackLobbyAppId(parsedLobbyId, static_cast<AppId_t>(parsedAppId));
                        if (outInviteAppId && *outInviteAppId == 0) *outInviteAppId = static_cast<AppId_t>(parsedAppId);
                        if (outInviteLobbyId && *outInviteLobbyId == 0) *outInviteLobbyId = parsedLobbyId;
                    }
                }
            } else if (StartsWithCaseInsensitive(text, i, kConnectPrefix.data(), kConnectPrefix.size())) {
                size_t p = i + kConnectPrefix.size();
                while (p < text.size() && (text[p] == ' ' || text[p] == '\t' || text[p] == '"' || text[p] == '\'')) ++p;
                uint64 parsedLobbyId = 0;
                size_t lStart = p;
                while (p < text.size() && IsDigitAscii(text[p])) {
                    parsedLobbyId = parsedLobbyId * 10 + static_cast<uint64>(text[p] - '0');
                    ++p;
                }
                if (p > lStart && parsedLobbyId != 0) {
                    if (effectiveDefaultAppId != 0) {
                        Hooks_NetPacket_RichPresence::TrackLobbyAppId(parsedLobbyId, effectiveDefaultAppId);
                    }
                    if (outInviteLobbyId && *outInviteLobbyId == 0) *outInviteLobbyId = parsedLobbyId;
                }
            } else if (StartsWithCaseInsensitive(text, i, kLobbyIdAttr.data(), kLobbyIdAttr.size()) ||
                       StartsWithCaseInsensitive(text, i, kLobbyAttr.data(), kLobbyAttr.size())) {
                const size_t keyLen = StartsWithCaseInsensitive(text, i, kLobbyIdAttr.data(), kLobbyIdAttr.size())
                    ? kLobbyIdAttr.size()
                    : kLobbyAttr.size();
                size_t p = i + keyLen;
                while (p < text.size() && (text[p] == ' ' || text[p] == '\t' || text[p] == '\\' || text[p] == '"' || text[p] == '\'')) ++p;
                uint64 parsedLobbyId = 0;
                size_t lStart = p;
                while (p < text.size() && IsDigitAscii(text[p])) {
                    parsedLobbyId = parsedLobbyId * 10 + static_cast<uint64>(text[p] - '0');
                    ++p;
                }
                if (p > lStart && parsedLobbyId != 0) {
                    if (effectiveDefaultAppId != 0) {
                        Hooks_NetPacket_RichPresence::TrackLobbyAppId(parsedLobbyId, effectiveDefaultAppId);
                    }
                    if (outInviteLobbyId && *outInviteLobbyId == 0) *outInviteLobbyId = parsedLobbyId;
                }
            }
        }
    }

    void TrackJoinLobbyLinksInProto(const uint8* d, uint32 size, AppId_t defaultAppId, int depth = 0,
                                    AppId_t* outInviteAppId = nullptr,
                                    uint64* outInviteLobbyId = nullptr,
                                    bool* outHasInviteTag = nullptr)
    {
        if (!d || size == 0 || depth > 5) return;
        uint32 pos = 0;
        while (pos < size) {
            uint64 tag = 0;
            if (!Hooks_NetPacket_Cloud::ReadVarint(d, size, pos, tag) || tag == 0) return;
            const uint32 wire = static_cast<uint32>(tag & 7u);
            const uint64 field = tag >> 3;
            if (field == 0 || field > 10000 || wire == 3 || wire == 4 || wire > 5) return;
            if (wire == 0) {
                uint64 v = 0;
                if (!Hooks_NetPacket_Cloud::ReadVarint(d, size, pos, v)) return;
            } else if (wire == 1) {
                if (pos + 8 > size) return;
                pos += 8;
            } else if (wire == 5) {
                if (pos + 4 > size) return;
                pos += 4;
            } else {
                uint64 len = 0;
                if (!Hooks_NetPacket_Cloud::ReadVarint(d, size, pos, len) || len > size - pos) return;
                const uint32 subLen = static_cast<uint32>(len);
                const uint8* subPtr = d + pos;
                pos += subLen;
                if (subLen == 0) continue;
                TrackJoinLobbyLinksInProto(subPtr, subLen, defaultAppId, depth + 1, outInviteAppId, outInviteLobbyId, outHasInviteTag);
                TrackJoinLobbyLinksInText(
                    std::string_view(reinterpret_cast<const char*>(subPtr), subLen),
                    defaultAppId, outInviteAppId, outInviteLobbyId, outHasInviteTag);
            }
        }
    }

    bool ShouldUseOpenSteamToolInvite(const uint8* pBody, uint32 cbBody,
                                      AppId_t realAppId,
                                      uint32 primaryField, uint32 fallbackField = 0)
    {
        if (primaryField == 0) return true;
        const uint64 recipientSteamId = ExtractRecipientSteamId(pBody, cbBody, primaryField, fallbackField);
        if (recipientSteamId == 0) return false;
        return Hooks_NetPacket_RichPresence::IsRecipientUsingOstLuaForApp(recipientSteamId, realAppId);
    }

    AppId_t ResolveRecvLuaAppId(const uint8* pBody, uint32 cbBody,
                                  uint32 senderSteamIdField = 0, AppId_t hintAppId = 0)
    {
        AppId_t realAppId = Hooks_NetPacket_RichPresence::g_PlayingAppId;
        if (realAppId == 0 && hintAppId != 0) {
            realAppId = hintAppId;
        }
        if (realAppId == 0 && senderSteamIdField != 0 && pBody && cbBody > 0) {
            uint64 senderSteamId = 0;
            if (FindSteamIdField(pBody, cbBody, senderSteamIdField, senderSteamId)) {
                auto it = Hooks_NetPacket_RichPresence::g_FriendAppBySteamId.find(senderSteamId);
                if (it != Hooks_NetPacket_RichPresence::g_FriendAppBySteamId.end()) {
                    realAppId = it->second;
                }
            }
        }
        if (realAppId == 0) {
            realAppId = Hooks_NetPacket_RichPresence::g_LastFriendAppId;
        }
        if (realAppId == 0) {
            realAppId = Hooks_NetPacket_RichPresence::g_LastPlayingAppId;
        }
        return realAppId;
    }

    bool RewriteFriendMessagesSend(const uint8* pBody, uint32 cbBody,
                                     const uint8* pHdr, uint32 cbHdr)
    {
        if (Hooks_Misc::IsOnlineFixActive()) return false;
        if (!Hooks_NetPacket_RichPresence::BroadcastEnabled()) return false;

        AppId_t realAppId = Hooks_NetPacket_RichPresence::g_PlayingAppId;
        CMsgProtoBufHeader hdr;
        const bool hasHdr = pHdr && cbHdr > 0 && hdr.ParseFromArray(pHdr, cbHdr);
        if (realAppId == 0 && hasHdr && hdr.has_routing_appid()) {
            realAppId = TryTrackLuaAppId(hdr.routing_appid());
        }
        if (realAppId == 0 && pBody && cbBody > 0) {
            realAppId = ExtractLuaAppIdFromProto(pBody, cbBody);
        }
        if (realAppId == 0) {
            realAppId = Hooks_NetPacket_RichPresence::g_LastPlayingAppId;
        }
        AppId_t jobAppId = realAppId != 0 ? realAppId : Hooks_NetPacket_RichPresence::g_LastFriendAppId;
        if (jobAppId == 0 && pBody && cbBody > 0) {
            const uint64 peerSteamId = ExtractRecipientSteamId(pBody, cbBody, 1, 2);
            if (peerSteamId != 0) {
                auto it = Hooks_NetPacket_RichPresence::g_FriendAppBySteamId.find(peerSteamId);
                if (it != Hooks_NetPacket_RichPresence::g_FriendAppBySteamId.end()) {
                    jobAppId = it->second;
                }
            }
        }
        if (hasHdr && hdr.has_jobid_source() && hdr.jobid_source() != 0 && jobAppId != 0) {
            if (g_PendingFriendMsgJobs.size() >= 256) {
                g_PendingFriendMsgJobs.clear();
            }
            g_PendingFriendMsgJobs[hdr.jobid_source()] = jobAppId;
        }

        if (realAppId == 0 || realAppId == kOnlineFixAppId) return false;
        if (!ShouldUseOpenSteamToolInvite(pBody, cbBody, realAppId, 1, 2)) return false;

        RewriteRoutingAppId(pHdr, cbHdr, realAppId, kOnlineFixAppId,
                            g_SendNewHdr, g_cbSendNewHdr, g_NeedReplaceSendHdr);

        if (pBody && cbBody > 0) {
            std::vector<uint8> rewritten;
            bool changed = false;
            if (RewriteProtoInviteStrings(
                    pBody, cbBody, std::to_string(realAppId), std::to_string(kOnlineFixAppId),
                    rewritten, changed) &&
                changed && rewritten.size() <= kMaxBodySize) {
                memcpy(g_SendNewBody, rewritten.data(), rewritten.size());
                g_cbSendNewBody = static_cast<uint32>(rewritten.size());
                return true;
            }
        }
        return false;
    }

    void RewriteFriendMessagesRecv(const uint8* pBody, uint32 cbBody,
                                     const uint8* pHdr, uint32 cbHdr,
                                     AppId_t hintAppId = 0)
    {
        if (Hooks_Misc::IsOnlineFixActive()) return;
        if (!Hooks_NetPacket_RichPresence::BroadcastEnabled()) return;

        AppId_t realAppId = ResolveRecvLuaAppId(pBody, cbBody, 1, hintAppId);
        if (pBody && cbBody > 0) {
            uint64 senderSteamId = 0;
            FindSteamIdField(pBody, cbBody, 1, senderSteamId);
            AppId_t senderServerAppId = realAppId;
            const bool senderUsingOst = senderSteamId != 0 &&
                Hooks_NetPacket_RichPresence::g_FriendOstActiveBySteamId.find(senderSteamId) !=
                    Hooks_NetPacket_RichPresence::g_FriendOstActiveBySteamId.end();
            if (senderUsingOst) {
                senderServerAppId = kOnlineFixAppId;
            }
            AppId_t parsedInviteAppId = 0;
            uint64 parsedInviteLobbyId = 0;
            bool hasInviteTag = false;
            TrackJoinLobbyLinksInProto(pBody, cbBody, senderServerAppId, 0, &parsedInviteAppId, &parsedInviteLobbyId, &hasInviteTag);
            if (parsedInviteLobbyId != 0 &&
                parsedInviteAppId != 0) {
                Hooks_NetPacket_RichPresence::TrackLobbyAppId(parsedInviteLobbyId, parsedInviteAppId);
            } else if (senderUsingOst && parsedInviteLobbyId != 0) {
                Hooks_NetPacket_RichPresence::TrackLobbyAppId(parsedInviteLobbyId, kOnlineFixAppId);
            }
            if (realAppId == 0 && parsedInviteAppId != 0 && parsedInviteAppId != kOnlineFixAppId) {
                realAppId = parsedInviteAppId;
            }
            const AppId_t targetPersonaAppId = (parsedInviteAppId != 0 && parsedInviteAppId != kOnlineFixAppId)
                ? parsedInviteAppId
                : realAppId;
            if (senderSteamId != 0 && targetPersonaAppId != 0 && targetPersonaAppId != kOnlineFixAppId &&
                (senderUsingOst || hasInviteTag || parsedInviteLobbyId != 0)) {
                Hooks_NetPacket_RichPresence::InjectFriendPersonaAppId(senderSteamId, targetPersonaAppId, parsedInviteLobbyId);
            }
        }
        if (realAppId == 0 || realAppId == kOnlineFixAppId) return;

        RewriteRoutingAppId(pHdr, cbHdr, kOnlineFixAppId, realAppId,
                            g_NewHdr, g_cbNewHdr, g_NeedReplaceHdr);

        if (pBody && cbBody > 0) {
            std::vector<uint8> rewritten;
            bool changed = false;
            if (RewriteProtoInviteStrings(
                    pBody, cbBody, std::to_string(kOnlineFixAppId), std::to_string(realAppId),
                    rewritten, changed) &&
                changed) {
                ApplyRecvBodyRewrite(rewritten);
            }
        }
    }

    bool SendServiceJob(const char* targetJobName,
                        const uint8* pBody, uint32 cbBody,
                        const uint8* pHdr, uint32 cbHdr)
    {
        LOG_NETPACKET_DEBUG("Send target_job_name: {}", targetJobName);

        // Steam Cloud save redirection: hand every "Cloud.*" request to
        // CloudRedirect. If it answers, suppress the outbound frame (the
        // synthesized response is delivered from the RecvPkt hook).
        // ExitSyncDone/ConflictResolution are notifications that must reach
        // Steam's internal cloud state machine untouched.
        if (std::strncmp(targetJobName, "Cloud.", 6) == 0) {
            if (std::strcmp(targetJobName, "Cloud.SignalAppExitSyncDone#1") == 0 ||
                std::strcmp(targetJobName, "Cloud.ClientConflictResolution#1") == 0)
                return false;
            if (Hooks_NetPacket_Cloud::HandleSend(targetJobName, pBody, cbBody, pHdr, cbHdr))
                g_SuppressSend = true;
            return false;   // never body-replace a cloud frame
        }

        if (std::strncmp(targetJobName, "FriendMessages", 14) == 0) {
            return RewriteFriendMessagesSend(pBody, cbBody, pHdr, cbHdr);
        }

        switch (Fnv1aHash(targetJobName)) {

        case HASH_JOB_GetUserStats:
            return Hooks_NetPacket_UserStats::HandleSend_GetUserStats(pBody, cbBody, pHdr, cbHdr);

        case HASH_JOB_GetAchievementsProgress:
            return Hooks_NetPacket_AchievementsProgress::HandleSend(pBody, cbBody, pHdr, cbHdr);

        case HASH_JOB_GetGameAchievements:
            return Hooks_NetPacket_UserAchievements::HandleSend_GameAchievements(pBody, cbBody, pHdr, cbHdr);

        case HASH_JOB_GetUserAchievements:
            return Hooks_NetPacket_UserAchievements::HandleSend_GetUserAchievements(pBody, cbBody, pHdr, cbHdr);

        case HASH_JOB_GetManifestRequestCode:
            return Hooks_NetPacket_Manifest::HandleSend(pBody, cbBody, pHdr, cbHdr);

        // ---- add new 151 service methods here ----
        }
        // job 名版本号升位（#2 等）时按子串兜底，保证记录点不漏
        if (std::string_view(targetJobName).find("GetAchievementsProgress") != std::string_view::npos)
            return Hooks_NetPacket_AchievementsProgress::HandleSend(pBody, cbBody, pHdr, cbHdr);
        if (std::string_view(targetJobName).find("GetGameAchievements") != std::string_view::npos)
            return Hooks_NetPacket_UserAchievements::HandleSend_GameAchievements(pBody, cbBody, pHdr, cbHdr);
        if (std::string_view(targetJobName).find("GetUserAchievements") != std::string_view::npos)
            return Hooks_NetPacket_UserAchievements::HandleSend_GetUserAchievements(pBody, cbBody, pHdr, cbHdr);
        return false;
    }

    AppId_t ExtractRawMmsAppId(const uint8* pBody, uint32 cbBody, const uint8* pHdr, uint32 cbHdr)
    {
        if (pBody && cbBody > 0) {
            uint64 rawApp64 = 0;
            if (Hooks_NetPacket_Cloud::FindVarintField(pBody, cbBody, 1, rawApp64) && rawApp64 > 0 && rawApp64 <= UINT32_MAX) {
                return static_cast<AppId_t>(rawApp64);
            }
        }
        if (pHdr && cbHdr > 0) {
            CMsgProtoBufHeader hdr;
            if (hdr.ParseFromArray(pHdr, cbHdr) && hdr.has_routing_appid() && hdr.routing_appid() != 0) {
                return hdr.routing_appid();
            }
        }
        return 0;
    }

    bool RetryMmsWithAppId(EMsg eMsg, PendingMmsRequest& req, AppId_t targetAppId)
    {
        if (!g_LastSendObject || !g_SendFrameFn || targetAppId == 0) return false;
        if (req.body.empty()) return false;

        std::vector<uint8> newHdrBytes = req.hdr;
        if (!newHdrBytes.empty()) {
            CMsgProtoBufHeader hdr;
            if (hdr.ParseFromArray(newHdrBytes.data(), static_cast<int>(newHdrBytes.size()))) {
                hdr.set_routing_appid(targetAppId);
                const size_t encHdrSize = hdr.ByteSizeLong();
                if (encHdrSize <= kMaxHdrSize) {
                    newHdrBytes.resize(encHdrSize);
                    hdr.SerializeToArray(newHdrBytes.data(), static_cast<int>(encHdrSize));
                }
            }
        }

        std::vector<uint8> newBodyBytes;
        if (!Hooks_NetPacket_Cloud::RewriteVarintField(
                req.body.data(),
                static_cast<uint32>(req.body.size()),
                1, targetAppId, newBodyBytes)) {
            newBodyBytes = req.body;
        }

        const uint32 totalSize = static_cast<uint32>(sizeof(MsgHdr) + newHdrBytes.size() + newBodyBytes.size());
        if (totalSize > sizeof(g_SendPacketPool[0])) return false;

        uint8* buf = g_SendPacketPool[g_SendPacketPoolIdx];
        g_SendPacketPoolIdx = (g_SendPacketPoolIdx + 1) % kPacketPoolSize;
        MsgHdr* out = reinterpret_cast<MsgHdr*>(buf);
        out->eMsg = static_cast<EMsg>(static_cast<uint32>(eMsg) | kMsgHdrProtoFlag);
        out->headerLength = static_cast<uint32>(newHdrBytes.size());
        if (!newHdrBytes.empty()) {
            memcpy(buf + sizeof(MsgHdr), newHdrBytes.data(), newHdrBytes.size());
        }
        if (!newBodyBytes.empty()) {
            memcpy(buf + sizeof(MsgHdr) + newHdrBytes.size(), newBodyBytes.data(), newBodyBytes.size());
        }

        req.sentAppId = targetAppId;
        req.retried = true;
        if (req.lobbyId != 0) {
            Hooks_NetPacket_RichPresence::TrackLobbyAppId(req.lobbyId, targetAppId);
        }
        return g_SendFrameFn(g_LastSendObject, k_eWebSocketOpCode_Binary, buf, totalSize);
    }

    void RewriteOnlineFixMmsOrInviteSend(const uint8* pBody, uint32 cbBody,
                                         const uint8* pHdr, uint32 cbHdr,
                                         bool rewriteField1AppId,
                                         bool rewriteInviteStrings = false,
                                         uint32 targetSteamIdField = 0,
                                         uint32 fallbackSteamIdField = 0,
                                         bool checkLobbyField2 = false,
                                         bool isJoinLobby = false,
                                         bool keepNativeMms = false,
                                         bool isCreateLobby = false)
    {
        AppId_t realAppId = 0;
        AppId_t fakeAppId = 0;
        if (Hooks_Misc::IsOnlineFixActive()) {
            realAppId = Hooks_Misc::ResolveAppId();
            fakeAppId = Hooks_Misc::GetOnlineFixFakeAppId();
        } else if (Hooks_NetPacket_RichPresence::BroadcastEnabled()) {
            realAppId = Hooks_NetPacket_RichPresence::g_PlayingAppId;
            fakeAppId = kOnlineFixAppId;
            if (realAppId == 0 && pHdr && cbHdr > 0) {
                CMsgProtoBufHeader hdr;
                if (hdr.ParseFromArray(pHdr, cbHdr) && hdr.has_routing_appid()) {
                    realAppId = TryTrackLuaAppId(hdr.routing_appid());
                }
            }
            if (realAppId == 0 && rewriteField1AppId && pBody && cbBody > 0) {
                uint64 candidate64 = 0;
                if (Hooks_NetPacket_Cloud::FindVarintField(pBody, cbBody, 1, candidate64)) {
                    realAppId = TryTrackLuaAppId(static_cast<AppId_t>(candidate64));
                }
            }
        }
        if (realAppId == 0 || fakeAppId == 0 || realAppId == fakeAppId) return;

        uint64 lobbyId = 0;
        if (checkLobbyField2 && pBody && cbBody > 0) {
            Hooks_NetPacket_Cloud::FindFixed64Field(pBody, cbBody, 2, lobbyId);
        }

        bool shouldRewriteToFake = true;
        if (!Hooks_Misc::IsOnlineFixActive()) {
            if (keepNativeMms) {
                shouldRewriteToFake = false;
            } else if (targetSteamIdField != 0) {
                shouldRewriteToFake = ShouldUseOpenSteamToolInvite(pBody, cbBody, realAppId, targetSteamIdField, fallbackSteamIdField);
            } else if (checkLobbyField2 && lobbyId != 0) {
                AppId_t trackedLobbyAppId = Hooks_NetPacket_RichPresence::GetTrackedLobbyAppId(lobbyId);
                if (trackedLobbyAppId == 0 &&
                    Hooks_NetPacket_Matchmaking::g_ActiveLobbyId == lobbyId &&
                    Hooks_NetPacket_Matchmaking::g_ActiveLobbyServerAppId != 0) {
                    trackedLobbyAppId = Hooks_NetPacket_Matchmaking::g_ActiveLobbyServerAppId;
                }
                if (trackedLobbyAppId != 0) {
                    shouldRewriteToFake = (trackedLobbyAppId == fakeAppId || Hooks_Misc::IsOnlineFixFakeAppId(trackedLobbyAppId));
                } else {
                    shouldRewriteToFake = false;
                }
            }
        }

        if (isCreateLobby && pBody && cbBody > 0) {
            g_LastCreateLobbyReq.lobbyId = 0;
            g_LastCreateLobbyReq.realAppId = realAppId;
            g_LastCreateLobbyReq.sentAppId = shouldRewriteToFake ? fakeAppId : realAppId;
            g_LastCreateLobbyReq.hdr.assign(pHdr ? pHdr : reinterpret_cast<const uint8*>(""), pHdr ? pHdr + cbHdr : reinterpret_cast<const uint8*>(""));
            g_LastCreateLobbyReq.body.assign(pBody, pBody + cbBody);
            g_LastCreateLobbyReq.retried = false;
        }

        if (isJoinLobby && lobbyId != 0 && pBody && cbBody > 0) {
            g_LastJoinLobbyReq.lobbyId = lobbyId;
            g_LastJoinLobbyReq.realAppId = realAppId;
            g_LastJoinLobbyReq.sentAppId = shouldRewriteToFake ? fakeAppId : realAppId;
            g_LastJoinLobbyReq.hdr.assign(pHdr ? pHdr : reinterpret_cast<const uint8*>(""), pHdr ? pHdr + cbHdr : reinterpret_cast<const uint8*>(""));
            g_LastJoinLobbyReq.body.assign(pBody, pBody + cbBody);
            g_LastJoinLobbyReq.retried = false;
        }

        if (!shouldRewriteToFake) return;

        RewriteRoutingAppId(pHdr, cbHdr, realAppId, fakeAppId,
                            g_SendNewHdr, g_cbSendNewHdr, g_NeedReplaceSendHdr);

        if (rewriteField1AppId && pBody && cbBody > 0) {
            std::vector<uint8> rewritten;
            if (Hooks_NetPacket_Cloud::RewriteVarintField(pBody, cbBody, 1, fakeAppId, rewritten, true, realAppId)) {
                ApplySendBodyRewrite(rewritten);
            }
        } else if (rewriteInviteStrings && !Hooks_Misc::IsOnlineFixActive() && pBody && cbBody > 0) {
            std::vector<uint8> rewritten;
            bool changed = false;
            if (RewriteProtoInviteStrings(
                    pBody, cbBody, std::to_string(realAppId), std::to_string(fakeAppId),
                    rewritten, changed) &&
                changed) {
                ApplySendBodyRewrite(rewritten);
            }
        }
    }

    void RewriteOnlineFixMmsOrInviteRecv(const uint8* pBody, uint32 cbBody,
                                         const uint8* pHdr, uint32 cbHdr,
                                         bool rewriteField1AppId,
                                         uint32 senderSteamIdField = 0,
                                         bool rewriteInviteStrings = false,
                                         bool trackLobbyField2 = false)
    {
        if (Hooks_Misc::IsOnlineFixActive()) return;
        if (!Hooks_NetPacket_RichPresence::BroadcastEnabled()) return;

        const AppId_t rawMmsAppId = ExtractRawMmsAppId(pBody, cbBody, pHdr, cbHdr);
        uint64 lobbyId = 0;
        if (trackLobbyField2 && pBody && cbBody > 0) {
            Hooks_NetPacket_Cloud::FindFixed64Field(pBody, cbBody, 2, lobbyId);
            if (lobbyId != 0 && rawMmsAppId != 0) {
                Hooks_NetPacket_RichPresence::TrackLobbyAppId(lobbyId, rawMmsAppId);
            }
        }

        AppId_t realAppId = ResolveRecvLuaAppId(pBody, cbBody, senderSteamIdField);
        if (realAppId == 0 && rawMmsAppId != 0 && rawMmsAppId != kOnlineFixAppId) {
            realAppId = rawMmsAppId;
        }
        uint64 senderSteamId = 0;
        if (senderSteamIdField != 0 && pBody && cbBody > 0) {
            FindSteamIdField(pBody, cbBody, senderSteamIdField, senderSteamId);
        }
        if (rewriteInviteStrings && pBody && cbBody > 0) {
            AppId_t senderServerAppId = rawMmsAppId != 0 ? rawMmsAppId : realAppId;
            const bool senderUsingOst = senderSteamId != 0 &&
                Hooks_NetPacket_RichPresence::g_FriendOstActiveBySteamId.find(senderSteamId) !=
                    Hooks_NetPacket_RichPresence::g_FriendOstActiveBySteamId.end();
            if (senderUsingOst) {
                senderServerAppId = kOnlineFixAppId;
            }
            AppId_t parsedInviteAppId = 0;
            uint64 parsedInviteLobbyId = 0;
            bool hasInviteTag = false;
            TrackJoinLobbyLinksInProto(pBody, cbBody, senderServerAppId, 0, &parsedInviteAppId, &parsedInviteLobbyId, &hasInviteTag);
            if (parsedInviteLobbyId != 0 &&
                parsedInviteAppId != 0) {
                Hooks_NetPacket_RichPresence::TrackLobbyAppId(parsedInviteLobbyId, parsedInviteAppId);
            } else if (senderUsingOst && parsedInviteLobbyId != 0) {
                Hooks_NetPacket_RichPresence::TrackLobbyAppId(parsedInviteLobbyId, kOnlineFixAppId);
            }
            if (realAppId == 0 && parsedInviteAppId != 0 && parsedInviteAppId != kOnlineFixAppId) {
                realAppId = parsedInviteAppId;
            }
            if (lobbyId == 0 && parsedInviteLobbyId != 0) {
                lobbyId = parsedInviteLobbyId;
            }
        }
        if (senderSteamId != 0 && realAppId != 0 && realAppId != kOnlineFixAppId) {
            Hooks_NetPacket_RichPresence::InjectFriendPersonaAppId(senderSteamId, realAppId, lobbyId);
        }

        const AppId_t fakeAppId = kOnlineFixAppId;
        if (realAppId == 0 || fakeAppId == 0 || realAppId == fakeAppId) return;

        RewriteRoutingAppId(pHdr, cbHdr, fakeAppId, realAppId,
                            g_NewHdr, g_cbNewHdr, g_NeedReplaceHdr);

        if (rewriteField1AppId && pBody && cbBody > 0) {
            std::vector<uint8> rewritten;
            if (Hooks_NetPacket_Cloud::RewriteVarintField(pBody, cbBody, 1, realAppId, rewritten, true, fakeAppId)) {
                ApplyRecvBodyRewrite(rewritten);
            }
        } else if (rewriteInviteStrings && pBody && cbBody > 0) {
            std::vector<uint8> rewritten;
            bool changed = false;
            if (RewriteProtoInviteStrings(
                    pBody, cbBody, std::to_string(fakeAppId), std::to_string(realAppId),
                    rewritten, changed) &&
                changed) {
                ApplyRecvBodyRewrite(rewritten);
            }
        }
    }

    void SendJob(EMsg eMsg, const uint8* pBody, uint32 cbBody,
                 const uint8* pHdr, uint32 cbHdr)
    {
        g_NeedReplaceSend    = false;
        g_NeedReplaceSendHdr = false;
        g_cbSendNewHdr       = 0;
        g_SuppressSend       = false;

        if (Hooks_NetPacket_RichPresence::g_LocalSteamId == 0 && pHdr && cbHdr > 0) {
            CMsgProtoBufHeader hdr;
            if (hdr.ParseFromArray(pHdr, cbHdr) && hdr.has_steamid() && (hdr.steamid() & 0xFFFFFFFFull) != 0) {
                Hooks_NetPacket_RichPresence::g_LocalSteamId = hdr.steamid();
                CloudRedirectHost::SetAccountId(
                    static_cast<uint32_t>(hdr.steamid() & 0xFFFFFFFFull));
            }
        }

        LOG_NETPACKET_DEBUG("Send eMsg {}({}) (cbBody={}, cbHdr={})",
                        MsgName(eMsg), static_cast<uint32>(eMsg), cbBody, cbHdr);

        switch (eMsg) {

        case k_EMsgServiceMethodCallFromClient: {   // 151
            CMsgProtoBufHeader hdr;
            if (hdr.ParseFromArray(pHdr, cbHdr) && hdr.has_target_job_name()) {
                g_NeedReplaceSend = SendServiceJob(hdr.target_job_name().c_str(), pBody, cbBody, pHdr, cbHdr);
            }
            return;
        }

        case k_EMsgClientPICSProductInfoRequest:     // 8903
            g_NeedReplaceSend = Hooks_NetPacket_AccessToken::HandleSend(pBody, cbBody);
            return;

        case k_EMsgClientGamesPlayed:                 // 742
        case k_EMsgClientGamesPlayedWithDataBlob:     // 5410
            g_NeedReplaceSend = Hooks_NetPacket_OnlineFix::HandleSend(pBody, cbBody, pHdr, cbHdr);
            return;

        case k_EMsgClientRichPresenceUpload:           // 7501
            Hooks_NetPacket_RichPresence::TrackRPSend(pBody, cbBody, pHdr, cbHdr);
            RewriteOnlineFixMmsOrInviteSend(pBody, cbBody, pHdr, cbHdr, false);
            return;

        case k_EMsgClientRichPresenceRequest:          // 7502
            RewriteOnlineFixMmsOrInviteSend(pBody, cbBody, pHdr, cbHdr, false);
            return;

        case k_EMsgClientInviteToGame:                 // 7005
            RewriteOnlineFixMmsOrInviteSend(pBody, cbBody, pHdr, cbHdr, false, true, 1);
            return;

        case k_EMsgClientMMSInviteToLobby:
            RewriteOnlineFixMmsOrInviteSend(pBody, cbBody, pHdr, cbHdr, true, false, 3, 0, true, false);
            return;

        case k_EMsgClientMMSLeaveLobby:                // 6605
            Hooks_NetPacket_Matchmaking::ClearLobby();
            if (Hooks_NetPacket_RichPresence::BroadcastEnabled() &&
                Hooks_NetPacket_RichPresence::g_PlayingAppId != 0) {
                Hooks_NetPacket_RichPresence::OnLobbyUpdated(Hooks_NetPacket_RichPresence::g_PlayingAppId);
            }
            RewriteOnlineFixMmsOrInviteSend(pBody, cbBody, pHdr, cbHdr, true, false, 0, 0, true, false);
            return;

        case k_EMsgClientMMSJoinLobby:                 // 6603
            RewriteOnlineFixMmsOrInviteSend(pBody, cbBody, pHdr, cbHdr, true, false, 0, 0, true, true);
            return;

        case k_EMsgClientMMSSetLobbyData:              // 6609
        case k_EMsgClientMMSGetLobbyData:              // 6611
        case k_EMsgClientMMSSendLobbyChatMsg:          // 6613
        case k_EMsgClientMMSSetLobbyOwner:             // 6615
        case k_EMsgClientMMSSetLobbyGameServer:        // 6617
        case k_EMsgClientMMSSetLobbyLinked:             // 6624
        case k_EMsgClientMMSGetLobbyStatus:            // 6626
            RewriteOnlineFixMmsOrInviteSend(pBody, cbBody, pHdr, cbHdr, true, false, 0, 0, true, false);
            return;

        case k_EMsgClientMMSCreateLobby:               // 6601
            RewriteOnlineFixMmsOrInviteSend(pBody, cbBody, pHdr, cbHdr, true, false, 0, 0, false, false, true, true);
            return;

        case k_EMsgClientMMSGetLobbyList:              // 6607
        case k_EMsgMMSGetLobbyList:                    // 6628
            RewriteOnlineFixMmsOrInviteSend(pBody, cbBody, pHdr, cbHdr, true, false, 0, 0, false, false, true, false);
            return;

        case k_EMsgClientGetUserStats:               // 818
            g_NeedReplaceSend = Hooks_NetPacket_UserStats::HandleSend_ClientGetUserStats(pBody, cbBody);
            return;

        case k_EMsgClientStoreUserStats2: {         // 5466
            AppId_t appId = Hooks_NetPacket_RichPresence::g_CloudRunningAppId;
            if (appId == 0)
                appId = Hooks_NetPacket_RichPresence::g_PlayingAppId;
            if (appId != 0)
                CloudRedirectHost::NotifyStatsStored(appId);
            return;
        }

        default:
            return;
        }
    }

    void RecvServiceJob(const char* targetJobName,
                        const uint8* pBody, uint32 cbBody,
                        const uint8* pHdr, uint32 cbHdr,
                        AppId_t hintAppId = 0)
    {
        LOG_NETPACKET_DEBUG("Recv target_job_name: {}", targetJobName);
        g_NeedReplaceBody = false;
        g_NeedReplaceHdr  = false;

        if (std::strncmp(targetJobName, "FriendMessages", 14) == 0) {
            RewriteFriendMessagesRecv(pBody, cbBody, pHdr, cbHdr, hintAppId);
            return;
        }

        switch (Fnv1aHash(targetJobName)) {

        case HASH_JOB_NotifyRunningApps:
            Hooks_NetPacket_FamilySharing::HandleRecv_NotifyRunningApps(pBody, cbBody);
            return;

        case HASH_JOB_GetUserStats:
            Hooks_NetPacket_UserStats::HandleRecv_GetUserStatsResponse(pHdr, cbHdr, pBody, cbBody);
            return;

        case HASH_JOB_GetAchievementsProgress:
            Hooks_NetPacket_AchievementsProgress::HandleRecv(pHdr, cbHdr, pBody, cbBody);
            return;

        case HASH_JOB_GetGameAchievements:
            Hooks_NetPacket_UserAchievements::HandleRecv_GameAchievements(pHdr, cbHdr, pBody, cbBody);
            return;

        case HASH_JOB_GetUserAchievements:
            Hooks_NetPacket_UserAchievements::HandleRecv_GetUserAchievements(pHdr, cbHdr, pBody, cbBody);
            return;

        case HASH_JOB_GetManifestRequestCode:
            Hooks_NetPacket_Manifest::HandleRecv(pBody, cbBody, pHdr, cbHdr);
            return;

        default:
            if (std::string_view(targetJobName).find("NotifyRunningApps") != std::string_view::npos) {
                Hooks_NetPacket_FamilySharing::HandleRecv_NotifyRunningApps(pBody, cbBody);
                return;
            }
            if (std::string_view(targetJobName).find("GetAchievementsProgress") != std::string_view::npos) {
                Hooks_NetPacket_AchievementsProgress::HandleRecv(pHdr, cbHdr, pBody, cbBody);
                return;
            }
            if (std::string_view(targetJobName).find("GetGameAchievements") != std::string_view::npos) {
                Hooks_NetPacket_UserAchievements::HandleRecv_GameAchievements(pHdr, cbHdr, pBody, cbBody);
                return;
            }
            if (std::string_view(targetJobName).find("GetUserAchievements") != std::string_view::npos) {
                Hooks_NetPacket_UserAchievements::HandleRecv_GetUserAchievements(pHdr, cbHdr, pBody, cbBody);
                return;
            }
            break;
        }
    }

    void RecvJob(EMsg eMsg, const uint8* pBody, uint32 cbBody,
                 const uint8* pHdr, uint32 cbHdr)
    {
        g_NeedReplaceBody = false;
        g_NeedReplaceHdr  = false;
        g_SuppressRecv    = false;

        if (Hooks_NetPacket_RichPresence::g_LocalSteamId == 0 && pHdr && cbHdr > 0) {
            CMsgProtoBufHeader hdr;
            if (hdr.ParseFromArray(pHdr, cbHdr) && hdr.has_steamid() && (hdr.steamid() & 0xFFFFFFFFull) != 0) {
                Hooks_NetPacket_RichPresence::g_LocalSteamId = hdr.steamid();
                CloudRedirectHost::SetAccountId(
                    static_cast<uint32_t>(hdr.steamid() & 0xFFFFFFFFull));
            }
        }

        if(eMsg == k_EMsgMulti) {
            LOG_NETPACKET_TRACE("Received k_EMsgMulti, skipping dispatch");
            return;
        }
        LOG_NETPACKET_DEBUG("Recv eMsg {}({}) (cbBody={}, cbHdr={})",
                        MsgName(eMsg), static_cast<uint32>(eMsg), cbBody, cbHdr);

        switch (eMsg) {

        // 掉线原因只在这条包里，协议是裸 varint：
        // 字段 1 = eresult。不解出来只能看到"掉线了"，看不出为什么掉。
        case k_EMsgClientLoggedOff: {                  // 757
            // 字段 1 是 eresult，varint 编码。这里按最保守的方式解：
            // 最多读 10 字节、每步先判位移再移位，任何畸形输入都只是解码失败，
            // 不能越界读也不能产生未定义行为。
            uint64 eresult = 0;
            bool decoded = false;
            if (cbBody > 0 && pBody[0] == 0x08) {
                uint32 pos = 1;
                uint32 shift = 0;
                for (int consumed = 0; consumed < 10 && pos < cbBody; ++consumed) {
                    const uint8 b = pBody[pos++];
                    if (shift < 64) {
                        eresult |= static_cast<uint64>(b & 0x7F) << shift;
                    }
                    if (!(b & 0x80)) {
                        decoded = true;
                        break;
                    }
                    shift += 7;
                }
            }
            if (decoded) {
                LOG_NETPACKET_INFO("ClientLoggedOff: eresult={} (0=无 1=OK 6=别处登录 34=会话被替换 38=远端断开)",
                                   eresult);
            } else {
                LOG_NETPACKET_INFO("ClientLoggedOff: eresult not decodable ({} bytes)", cbBody);
            }
            return;
        }

        case k_EMsgServiceMethod:                      // 146
        case k_EMsgServiceMethodResponse:              // 147
        case k_EMsgServiceMethodSendToClient: {        // 152
            CMsgProtoBufHeader hdr;
            if (hdr.ParseFromArray(pHdr, cbHdr)) {
                AppId_t hintAppId = 0;
                bool matchedPendingFriendMsg = false;
                if (eMsg == k_EMsgServiceMethodResponse && hdr.has_jobid_target()) {
                    auto it = g_PendingFriendMsgJobs.find(hdr.jobid_target());
                    if (it != g_PendingFriendMsgJobs.end()) {
                        hintAppId = it->second;
                        matchedPendingFriendMsg = true;
                        g_PendingFriendMsgJobs.erase(it);
                    }
                }
                if (hdr.has_target_job_name()) {
                    RecvServiceJob(hdr.target_job_name().c_str(), pBody, cbBody, pHdr, cbHdr, hintAppId);
                } else if (matchedPendingFriendMsg) {
                    RewriteFriendMessagesRecv(pBody, cbBody, pHdr, cbHdr, hintAppId);
                }
            }
            return;
        }

        // migrated to IPC Layer Hooks_IPC_ISteamUser::GetEncryptedAppTicketResponse
        // case k_EMsgClientRequestEncryptedAppTicketResponse:     // 5527
        //     Hooks_NetPacket_ETicket::HandleEncryptedAppTicketResponse(pBody, cbBody);
        //     return;

        case k_EMsgClientGetUserStatsResponse:     // 819
            g_NeedReplaceBody = Hooks_NetPacket_UserStats::HandleRecv_ClientGetUserStatsResponse(
                pBody, cbBody);
            return;

        case k_EMsgClientSharedLibraryLockStatus:
            Hooks_NetPacket_FamilySharing::HandleLockStatus(pBody, cbBody);
            return;

        case k_EMsgClientSharedLibraryStopPlaying:
            Hooks_NetPacket_FamilySharing::HandleStopPlaying(pBody, cbBody);
            return;

        case k_EMsgClientMMSCreateLobbyResponse: {
            const AppId_t rawMmsAppId = ExtractRawMmsAppId(pBody, cbBody, pHdr, cbHdr);
            if (!Hooks_Misc::IsOnlineFixActive()) {
                CMsgClientMMSCreateLobbyResponse resp;
                if (resp.ParseFromArray(pBody, cbBody) &&
                    resp.has_eresult() &&
                    resp.eresult() != 1 &&
                    !g_LastCreateLobbyReq.retried &&
                    g_LastCreateLobbyReq.realAppId != 0) {
                    const AppId_t altAppId = (g_LastCreateLobbyReq.sentAppId == kOnlineFixAppId)
                        ? g_LastCreateLobbyReq.realAppId
                        : kOnlineFixAppId;
                    if (altAppId != 0 && altAppId != g_LastCreateLobbyReq.sentAppId &&
                        RetryMmsWithAppId(k_EMsgClientMMSCreateLobby, g_LastCreateLobbyReq, altAppId)) {
                        g_SuppressRecv = true;
                        return;
                    }
                }
            }
            RewriteOnlineFixMmsOrInviteRecv(pBody, cbBody, pHdr, cbHdr, true, 0, false, true);
            Hooks_NetPacket_Matchmaking::HandleCreateLobbyResponse(
                g_NeedReplaceBody ? g_NewBody : pBody,
                g_NeedReplaceBody ? g_cbNewBody : cbBody,
                rawMmsAppId);
            return;
        }

        case k_EMsgClientMMSJoinLobbyResponse: {
            const AppId_t rawMmsAppId = ExtractRawMmsAppId(pBody, cbBody, pHdr, cbHdr);
            if (!Hooks_Misc::IsOnlineFixActive()) {
                CMsgClientMMSJoinLobbyResponse resp;
                if (resp.ParseFromArray(pBody, cbBody) &&
                    resp.has_chat_room_enter_response() &&
                    resp.chat_room_enter_response() != 1) {
                    const uint64 respLobbyId = resp.has_steam_id_lobby() ? resp.steam_id_lobby() : g_LastJoinLobbyReq.lobbyId;
                    if (respLobbyId != 0 &&
                        respLobbyId == g_LastJoinLobbyReq.lobbyId &&
                        !g_LastJoinLobbyReq.retried &&
                        g_LastJoinLobbyReq.realAppId != 0) {
                        const AppId_t altAppId = (g_LastJoinLobbyReq.sentAppId == kOnlineFixAppId)
                            ? g_LastJoinLobbyReq.realAppId
                            : kOnlineFixAppId;
                        if (altAppId != 0 && altAppId != g_LastJoinLobbyReq.sentAppId &&
                            RetryMmsWithAppId(k_EMsgClientMMSJoinLobby, g_LastJoinLobbyReq, altAppId)) {
                            g_SuppressRecv = true;
                            return;
                        }
                    }
                }
            }
            RewriteOnlineFixMmsOrInviteRecv(pBody, cbBody, pHdr, cbHdr, true, 0, false, true);
            Hooks_NetPacket_Matchmaking::HandleJoinLobbyResponse(
                g_NeedReplaceBody ? g_NewBody : pBody,
                g_NeedReplaceBody ? g_cbNewBody : cbBody,
                rawMmsAppId);
            return;
        }

        case k_EMsgClientMMSUserJoinedLobby: {
            const AppId_t rawMmsAppId = ExtractRawMmsAppId(pBody, cbBody, pHdr, cbHdr);
            RewriteOnlineFixMmsOrInviteRecv(pBody, cbBody, pHdr, cbHdr, true, 0, false, true);
            Hooks_NetPacket_Matchmaking::HandleUserJoinedLobby(
                g_NeedReplaceBody ? g_NewBody : pBody,
                g_NeedReplaceBody ? g_cbNewBody : cbBody,
                rawMmsAppId);
            return;
        }

        case k_EMsgClientMMSInviteToLobby:
            RewriteOnlineFixMmsOrInviteRecv(pBody, cbBody, pHdr, cbHdr, true, 3, false, true);
            return;

        case k_EMsgClientMMSLeaveLobbyResponse:
        case k_EMsgClientMMSGetLobbyListResponse:
        case k_EMsgClientMMSSetLobbyDataResponse:
        case k_EMsgClientMMSLobbyData:
        case k_EMsgClientMMSLobbyChatMsg:
        case k_EMsgClientMMSSetLobbyOwnerResponse:
        case k_EMsgClientMMSLobbyGameServerSet:
        case k_EMsgClientMMSUserLeftLobby:
        case k_EMsgClientMMSGetLobbyStatusResponse:
        case k_EMsgMMSGetLobbyListResponse:
            RewriteOnlineFixMmsOrInviteRecv(pBody, cbBody, pHdr, cbHdr, true, 0, false, true);
            return;

        case k_EMsgClientRichPresenceInfo:
            RewriteOnlineFixMmsOrInviteRecv(pBody, cbBody, pHdr, cbHdr, false);
            return;

        case k_EMsgClientInviteToGame:
            RewriteOnlineFixMmsOrInviteRecv(pBody, cbBody, pHdr, cbHdr, false, 2, true);
            return;

        case k_EMsgClientPersonaState:                 // 766
            g_NeedReplaceBody = Hooks_NetPacket_RichPresence::HandleRecv(pBody, cbBody, pHdr, cbHdr);
            return;

        default:
            return;
        }
    }

    // ════════════════════════════════════════════════════════════
    //  Hooks
    // ════════════════════════════════════════════════════════════

    HOOK_FUNC(BBuildAndAsyncSendFrame, bool,
              void* pObject, EWebSocketOpCode eWebSocketOpCode,
              uint8* pubData, uint32 cubData)
    {
        if (eWebSocketOpCode != k_eWebSocketOpCode_Binary)
            return oBBuildAndAsyncSendFrame(pObject, eWebSocketOpCode, pubData, cubData);

        if (pObject) {
            g_LastSendObject = pObject;
            g_SendFrameFn = oBBuildAndAsyncSendFrame;
        }

        // Legacy CD-key request (EMsg 730) is a non-proto struct message that
        // UnpackRaw skips. Intercept it here: if we answer it locally, suppress
        // the real send (the 785 response is delivered from the RecvPkt hook).
        if (cubData >= sizeof(ExtendedMsgHdr)) {
            const uint32 rawEMsg = *reinterpret_cast<const uint32*>(pubData);
            if (!(rawEMsg & kMsgHdrProtoFlag) &&
                static_cast<EMsg>(rawEMsg) == k_EMsgClientGetLegacyGameKey &&
                Hooks_NetPacket_LegacyKey::HandleSend(pubData, cubData)) {
                return true;   // answered locally; report success so Steam treats it as sent
            }
        }

        EMsg eMsg;
        const uint8 *pHdr, *pBody;
        uint32 cbHdr, cbBody;
        bool result;
        if (UnpackRaw(pubData, cubData, eMsg, pHdr, cbHdr, pBody, cbBody)) {
            SendJob(eMsg, pBody, cbBody, pHdr, cbHdr);

            if (g_SuppressSend) {
                // CloudRedirect answered this RPC locally; do not forward to
                // Valve. Report success so Steam treats the frame as sent.
                return true;
            }

            if (g_NeedReplaceSend || g_NeedReplaceSendHdr) {
                uint32 newSize = 0;
                uint8* buf = ReplaceSendPacket(
                    pubData,
                    g_NeedReplaceSendHdr ? g_cbSendNewHdr : cbHdr,
                    g_NeedReplaceSendHdr ? g_SendNewHdr : pHdr,
                    g_NeedReplaceSend ? g_SendNewBody : pBody,
                    g_NeedReplaceSend ? g_cbSendNewBody : cbBody,
                    &newSize);
                result = buf
                    ? oBBuildAndAsyncSendFrame(pObject, eWebSocketOpCode, buf, newSize)
                    : oBBuildAndAsyncSendFrame(pObject, eWebSocketOpCode, pubData, cubData);
            } else {
                result = oBBuildAndAsyncSendFrame(pObject, eWebSocketOpCode, pubData, cubData);
            }
        } else {
            result = oBBuildAndAsyncSendFrame(pObject, eWebSocketOpCode, pubData, cubData);
        }

        return result;
    }

    HOOK_FUNC(RecvPkt, void*, void* pThis, CNetPacket* pPacket)
    {
        // 布局没认出来之前整个收包路径都是盲的：Drain 们借 pCarrier 指针玩的
        // 也是同一对字段。认不出就直接过原函数，一个字节都不碰。
        if (!EnsurePacketLayout(pPacket))
            return oRecvPkt(pThis, pPacket);

        Hooks_NetPacket_RichPresence::TryInject(
            pThis, pPacket,
            [](void* pT, CNetPacket* pP) -> bool { return oRecvPkt(pT, pP) != nullptr; });

        Hooks_NetPacket_Cloud::Drain(
            pThis, pPacket,
            [](void* pT, CNetPacket* pP) -> bool { return oRecvPkt(pT, pP) != nullptr; });

        Hooks_NetPacket_LegacyKey::Drain(
            pThis, pPacket,
            [](void* pT, CNetPacket* pP) -> bool { return oRecvPkt(pT, pP) != nullptr; });

        EMsg eMsg;
        const uint8 *pBody, *pHdr;
        uint32 cbBody, cbHdr;
        if (UnpackRaw(PktData(pPacket), PktSize(pPacket),
                     eMsg, pHdr, cbHdr, pBody, cbBody)) {
            g_ResizedInPlace = false;
            RecvJob(eMsg, pBody, cbBody, pHdr, cbHdr);
            if (g_SuppressRecv) {
                uint8* buf = g_RecvPacketPool[g_RecvPacketPoolIdx];
                g_RecvPacketPoolIdx = (g_RecvPacketPoolIdx + 1) % kPacketPoolSize;
                MsgHdr* out = reinterpret_cast<MsgHdr*>(buf);
                out->eMsg = static_cast<EMsg>(static_cast<uint32>(k_EMsgMulti) | kMsgHdrProtoFlag);
                out->headerLength = 0;
                SetPktData(pPacket, buf);
                SetPktSize(pPacket, sizeof(MsgHdr));
                Hooks_NetPacket_RichPresence::DrainFriendInjects(
                    pThis, pPacket,
                    [](void* pT, CNetPacket* pP) -> bool { return oRecvPkt(pT, pP) != nullptr; });
                return oRecvPkt(pThis, pPacket);
            }

            if (g_ResizedInPlace && g_NeedReplaceHdr) {
                // Body shrunk in-place + header changed -> full replace via pool
                ReplaceRecvPacket(pPacket,
                    g_NewHdr, g_cbNewHdr,
                    pBody, g_NewBodySize);
            } else if (g_ResizedInPlace) {
                SetPktSize(pPacket, sizeof(MsgHdr) + cbHdr + g_NewBodySize);
            } else if (g_NeedReplaceHdr || g_NeedReplaceBody) {
                ReplaceRecvPacket(pPacket,
                    g_NeedReplaceHdr  ? g_NewHdr  : pHdr,
                    g_NeedReplaceHdr  ? g_cbNewHdr : cbHdr,
                    g_NeedReplaceBody ? g_NewBody : pBody,
                    g_NeedReplaceBody ? g_cbNewBody : cbBody);
            }
        }

        Hooks_NetPacket_RichPresence::DrainFriendInjects(
            pThis, pPacket,
            [](void* pT, CNetPacket* pP) -> bool { return oRecvPkt(pT, pP) != nullptr; });

        return oRecvPkt(pThis, pPacket);
    }

} // anonymous namespace


namespace Hooks_NetPacket {
    void Install() {
        RESOLVE_C(PchMsgNameFromEMsg);
        HOOK_BEGIN();
        INSTALL_HOOK_C(BBuildAndAsyncSendFrame);
        INSTALL_HOOK_C(RecvPkt);
        HOOK_END();
    }

    void Uninstall() {
        UNHOOK_BEGIN();
        UNINSTALL_HOOK(BBuildAndAsyncSendFrame);
        UNINSTALL_HOOK(RecvPkt);
        UNHOOK_END();
    }
}
