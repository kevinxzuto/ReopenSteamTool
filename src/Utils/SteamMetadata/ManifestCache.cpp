#include "ManifestCache.h"
#include "Utils/Config/Config.h"
#include "Utils/Logging/Log.h"
#include "dllmain.h"
#include <windows.h>
#include <winhttp.h>
#include <zlib.h>
#include <algorithm>
#include <charconv>
#include <filesystem>
#include <format>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace ManifestCache {
namespace {
    constexpr size_t kMaxSize = 256 * 1024 * 1024;
    std::mutex g_mutex;
    struct Handle { HINTERNET value = nullptr; ~Handle() { if (value) WinHttpCloseHandle(value); } };

    bool Get(const wchar_t* host, INTERNET_PORT port, bool secure, const std::wstring& path,
             const wchar_t* agent, std::vector<unsigned char>& body, size_t limit, DWORD& status) {
        auto t = Config::GetManifestTimeouts();
        Handle session{WinHttpOpen(agent, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, nullptr, nullptr, 0)};
        if (!session.value) return false;
        WinHttpSetTimeouts(session.value, t.resolve, t.connect, t.send, t.recv);
        Handle connection{WinHttpConnect(session.value, host, port, 0)};
        if (!connection.value) return false;
        Handle request{WinHttpOpenRequest(connection.value, L"GET", path.c_str(), nullptr, nullptr,
                                          WINHTTP_DEFAULT_ACCEPT_TYPES, secure ? WINHTTP_FLAG_SECURE : 0)};
        if (!request.value) return false;
        DWORD redirect = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        WinHttpSetOption(request.value, WINHTTP_OPTION_REDIRECT_POLICY, &redirect, sizeof(redirect));
        if (!WinHttpSendRequest(request.value, nullptr, 0, nullptr, 0, 0, 0) ||
            !WinHttpReceiveResponse(request.value, nullptr)) return false;
        DWORD size = sizeof(status);
        if (!WinHttpQueryHeaders(request.value, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                  nullptr, &status, &size, nullptr) || status != 200) return false;
        body.clear();
        unsigned char buffer[65536];
        for (;;) {
            DWORD count = 0;
            if (!WinHttpReadData(request.value, buffer, sizeof(buffer), &count)) return false;
            if (!count) return true;
            if (count > limit - body.size()) return false;
            body.insert(body.end(), buffer, buffer + count);
        }
    }

    bool ParseCode(const std::vector<unsigned char>& bytes, bool json, uint64_t& code) {
        if (bytes.empty()) return false;
        std::string_view s(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        if (json) {
            auto p = s.find("\"content\"");
            if (p == s.npos || (p = s.find(':', p + 9)) == s.npos) return false;
            s.remove_prefix(p + 1);
        }
        auto start = s.find_first_not_of(" \t\r\n\"");
        if (start == s.npos) return false;
        s.remove_prefix(start);
        auto end = s.find_first_not_of("0123456789");
        if (end != s.npos) {
            auto tail = s.substr(end);
            if (json) {
                if (tail.empty() || tail.front() != '"') return false;
            } else if (tail.find_first_not_of(" \t\r\n") != s.npos) return false;
            s = s.substr(0, end);
        } else if (json) return false;
        if (s.empty()) return false;
        auto result = std::from_chars(s.data(), s.data() + s.size(), code);
        return result.ec == std::errc{} && result.ptr == s.data() + s.size() && code != 0;
    }

    bool Valid(const std::vector<unsigned char>& b) {
        return b.size() >= 32 && b[0] == 0xd0 && b[1] == 0x17 && b[2] == 0xf6 && b[3] == 0x71;
    }
    uint16_t U16(const unsigned char* p) { return uint16_t(p[0]) | (uint16_t(p[1]) << 8); }
    uint32_t U32(const unsigned char* p) { return uint32_t(U16(p)) | (uint32_t(U16(p + 2)) << 16); }

    // Steam CDN ZIP: use central directory sizes (local headers may use data descriptors).
    bool Unwrap(std::vector<unsigned char>& b) {
        if (Valid(b)) return true;
        if (b.size() < 22) return false;
        size_t floor = b.size() > 65557 ? b.size() - 65557 : 0;
        size_t e = b.size() - 22;
        while (U32(&b[e]) != 0x06054b50) { if (e == floor) return false; --e; }
        if (e + 22 + U16(&b[e + 20]) != b.size() || U16(&b[e + 4]) || U16(&b[e + 6])) return false;
        auto entries = U16(&b[e + 10]);
        size_t pos = U32(&b[e + 16]);
        if (!entries || entries != U16(&b[e + 8])) return false;
        for (unsigned i = 0; i < entries; ++i) {
            if (pos > e || e - pos < 46 || U32(&b[pos]) != 0x02014b50) return false;
            auto flags = U16(&b[pos + 8]); auto method = U16(&b[pos + 10]);
            auto crc = U32(&b[pos + 16]); auto compressed = U32(&b[pos + 20]); auto plain = U32(&b[pos + 24]);
            auto name = U16(&b[pos + 28]); auto extra = U16(&b[pos + 30]); auto comment = U16(&b[pos + 32]);
            auto local = U32(&b[pos + 42]);
            size_t record = size_t(46) + name + extra + comment;
            if (record > e - pos) return false;
            bool selected = (name == 1 && b[pos + 46] == 'z') || entries == 1;
            pos += record;
            if (!selected) continue;
            if ((flags & 1) || (method != 0 && method != 8) || !plain || plain > kMaxSize ||
                local > b.size() || b.size() - local < 30 || U32(&b[local]) != 0x04034b50) return false;
            size_t offset = size_t(local) + 30 + U16(&b[local + 26]) + U16(&b[local + 28]);
            if (offset > b.size() || compressed > b.size() - offset) return false;
            std::vector<unsigned char> out(plain);
            if (method == 0) {
                if (compressed != plain) return false;
                std::copy_n(b.data() + offset, plain, out.data());
            } else {
                z_stream stream{};
                stream.next_in = b.data() + offset; stream.avail_in = compressed;
                stream.next_out = out.data(); stream.avail_out = plain;
                if (inflateInit2(&stream, -MAX_WBITS) != Z_OK) return false;
                int result = inflate(&stream, Z_FINISH);
                inflateEnd(&stream);
                if (result != Z_STREAM_END || stream.total_out != plain || stream.total_in != compressed) return false;
            }
            if (crc32(0, out.data(), static_cast<uInt>(out.size())) != crc || !Valid(out)) return false;
            b = std::move(out);
            return true;
        }
        return false;
    }
}

bool EnsureCached(uint32_t depot, uint64_t manifest) {
    if (!depot || !manifest) return false;
    std::lock_guard lock(g_mutex);
    namespace fs = std::filesystem;
    const auto name = std::format("{}_{}.manifest", depot, manifest);
    const fs::path root(SteamInstallPath), target = root / "depotcache" / name;
    std::error_code ec;
    if (fs::is_regular_file(target, ec) || fs::is_regular_file(root / "config" / "depotcache" / name, ec)) return true;
    struct Source { const wchar_t* host; INTERNET_PORT port; bool secure; int type; const char* name; };
    constexpr Source sources[] = {
        {L"20770407.xyz", 443, true, 0, "20770407"},
        {L"steamapi.993499094.xyz", 443, true, 0, "SDM"},
        {L"manifest.manifestdex.com", 443, true, 1, "manifestdex"},
        {L"gmrc.wudrm.com", 80, false, 2, "wudrm"},
        {L"manifest.steam.run", 443, true, 3, "steamrun"}
    };
    for (const auto& source : sources) {
        auto path = source.type == 0 ? std::format(L"/manifest/{}/{}", depot, manifest) :
                    source.type == 1 ? std::format(L"/{}", depot) :
                    source.type == 2 ? std::format(L"/manifest/{}", depot) : std::format(L"/api/manifest/{}", depot);
        std::vector<unsigned char> body;
        DWORD status = 0;
        uint64_t code = 0;
        if (!Get(source.host, source.port, source.secure, path,
                 source.type == 1 ? L"ManifestDeX/1.0" : L"ReopenSteamTool/1.0", body, 4096, status) ||
            !ParseCode(body, source.type == 3, code)) {
            LOG_MANIFEST_WARN("Manifest CDN: {} code unavailable for depot {} (HTTP {})", source.name, depot, status);
            continue;
        }
        auto cdnPath = std::format(L"/depot/{}/manifest/{}/5/{}", depot, manifest, code);
        status = 0;
        if (!Get(L"steampipe.akamaized.net", 443, true, cdnPath, L"ReopenSteamTool/1.0", body, kMaxSize, status) || !Unwrap(body)) {
            LOG_MANIFEST_WARN("Manifest CDN: {} download failed for depot {} (HTTP {})", source.name, depot, status);
            continue;
        }
        fs::create_directories(target.parent_path(), ec);
        if (ec) return false;
        // CREATE_NEW prevents clobbering another writer's temporary or target file.
        auto temp = target.wstring() + std::format(L".{}.{}.part", GetCurrentProcessId(), GetCurrentThreadId());
        HANDLE file = CreateFileW(temp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE) return false;
        DWORD written = 0;
        bool ok = WriteFile(file, body.data(), static_cast<DWORD>(body.size()), &written, nullptr) && written == body.size();
        CloseHandle(file);
        if (ok) ok = MoveFileW(temp.c_str(), target.c_str()) != 0;
        if (!ok) { DeleteFileW(temp.c_str()); return fs::is_regular_file(target, ec); }
        LOG_MANIFEST_INFO("Manifest CDN: cached depot {} manifest {} via {} ({} bytes)", depot, manifest, source.name, body.size());
        return true;
    }
    return false;
}
}
