#include "ManifestHub.h"
#include "Utils/Config/Config.h"
#include "Utils/Logging/Log.h"
#include "dllmain.h"

#include <windows.h>
#include <winhttp.h>
#include <filesystem>
#include <fstream>
#include <format>
#include <mutex>
#include <string>
#include <vector>

namespace ManifestHub {
namespace {
    std::mutex g_mutex;
    constexpr size_t kMaxManifestSize = 256 * 1024 * 1024;

    std::wstring EncodeKey(const std::string& key) {
        constexpr wchar_t hex[] = L"0123456789ABCDEF";
        std::wstring out;
        for (unsigned char c : key) {
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~')
                out += static_cast<wchar_t>(c);
            else { out += L'%'; out += hex[c >> 4]; out += hex[c & 15]; }
        }
        return out;
    }

    struct Handle {
        HINTERNET value = nullptr;
        ~Handle() { if (value) WinHttpCloseHandle(value); }
    };
}

bool EnsureCached(uint32_t depot, uint64_t manifest) {
    const std::string key = Config::GetManifestHubApiKey();
    if (key.empty() || !depot || !manifest) return false;
    std::lock_guard lock(g_mutex);
    namespace fs = std::filesystem;
    const auto name = std::format("{}_{}.manifest", depot, manifest);
    const fs::path root(SteamInstallPath);
    const fs::path target = root / "depotcache" / name;
    std::error_code ec;
    if (fs::is_regular_file(target, ec) || fs::is_regular_file(root / "config" / "depotcache" / name, ec))
        return true;

    const auto timeouts = Config::GetManifestTimeouts();
    Handle session{WinHttpOpen(L"ReopenSteamTool/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                               WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0)};
    if (!session.value) return false;
    WinHttpSetTimeouts(session.value, timeouts.resolve, timeouts.connect, timeouts.send, timeouts.recv);
    Handle connection{WinHttpConnect(session.value, L"api.manifesthub2.filegear-sg.me", INTERNET_DEFAULT_HTTPS_PORT, 0)};
    if (!connection.value) return false;
    const auto path = std::format(L"/manifest?apikey={}&depotid={}&manifestid={}", EncodeKey(key), depot, manifest);
    Handle request{WinHttpOpenRequest(connection.value, L"GET", path.c_str(), nullptr,
                                      WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE)};
    if (!request.value) return false;
    // Never send the key in a redirect to another host.
    DWORD redirect = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    WinHttpSetOption(request.value, WINHTTP_OPTION_REDIRECT_POLICY, &redirect, sizeof(redirect));
    if (!WinHttpSendRequest(request.value, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                            WINHTTP_NO_REQUEST_DATA, 0, 0, 0) || !WinHttpReceiveResponse(request.value, nullptr)) {
        LOG_MANIFEST_WARN("ManifestHub: request failed for depot {} manifest {} (error {})", depot, manifest, GetLastError());
        return false;
    }
    DWORD status = 0, statusSize = sizeof(status);
    if (!WinHttpQueryHeaders(request.value, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusSize, WINHTTP_NO_HEADER_INDEX) || status != 200) {
        LOG_MANIFEST_WARN("ManifestHub: HTTP {} for depot {} manifest {}", status, depot, manifest);
        return false;
    }
    std::vector<char> body;
    char buffer[65536];
    for (;;) {
        DWORD read = 0;
        if (!WinHttpReadData(request.value, buffer, sizeof(buffer), &read)) {
            LOG_MANIFEST_WARN("ManifestHub: incomplete download for depot {} manifest {}", depot, manifest);
            return false;
        }
        if (!read) break;
        if (body.size() + read > kMaxManifestSize) return false;
        body.insert(body.end(), buffer, buffer + read);
    }
    // Steam depot manifests begin with the little-endian protobuf payload magic.
    if (body.size() < 8 || static_cast<unsigned char>(body[0]) != 0xd0 ||
        static_cast<unsigned char>(body[1]) != 0x17 || static_cast<unsigned char>(body[2]) != 0xf6 ||
        static_cast<unsigned char>(body[3]) != 0x71) {
        LOG_MANIFEST_WARN("ManifestHub: invalid manifest response for depot {} manifest {}", depot, manifest);
        return false;
    }
    fs::create_directories(target.parent_path(), ec);
    if (ec) return false;
    const fs::path temp = target.wstring() + L".reopensteamtool.part";
    {
        std::ofstream out(temp, std::ios::binary | std::ios::trunc);
        out.write(body.data(), static_cast<std::streamsize>(body.size()));
        if (!out) { out.close(); fs::remove(temp, ec); return false; }
    }
    fs::rename(temp, target, ec);
    if (ec) {
        fs::remove(temp, ec);
        return fs::is_regular_file(target, ec);
    }
    LOG_MANIFEST_INFO("ManifestHub: cached depot {} manifest {} ({} bytes)", depot, manifest, body.size());
    return true;
}
}
