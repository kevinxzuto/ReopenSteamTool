# Generates a C++ translation unit that embeds every signature table found
# under <patterns>/<channel>/<component>/<sha256>.toml into the hook DLL.
#
# The tables are keyed by the SHA-256 of the Steam binary they describe, so a
# Steam update simply stops matching the embedded data and the remote mirror /
# local cache path takes over.
#
# Usage:
#   reopensteamtool_embed_patterns(<out_cpp_var> PATTERN_ROOT <dir>)
#
# Re-runs automatically at configure time when the pattern tree changes
# (CONFIGURE_DEPENDS).

function(reopensteamtool_embed_patterns out_var)
    cmake_parse_arguments(ARG "" "PATTERN_ROOT" "" ${ARGN})
    if(NOT ARG_PATTERN_ROOT)
        message(FATAL_ERROR "reopensteamtool_embed_patterns: PATTERN_ROOT is required")
    endif()

    set(root "${ARG_PATTERN_ROOT}")
    file(GLOB_RECURSE pattern_files CONFIGURE_DEPENDS "${root}/*/*/*.toml")

    set(out "${CMAKE_CURRENT_BINARY_DIR}/generated/EmbeddedPatterns.cpp")
    file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/generated")
    file(WRITE "${out}"
"// GENERATED FILE - do not edit. Produced by cmake/EmbeddedPatterns.cmake.
#include \"Utils/SteamMetadata/EmbeddedPatterns.h\"
#include <cstring>

namespace {

struct RawEntry {
    EmbeddedPatterns::Entry entry;
    const char* channel;
    const char* component;
    const char* sha256;
};

")

    set(index 0)
    set(table_entries "")
    foreach(file IN LISTS pattern_files)
        file(RELATIVE_PATH rel "${root}" "${file}")
        string(REPLACE "\\" "/" rel "${rel}")
        # rel == <channel>/<component>/<sha256>.toml
        string(REGEX MATCH "^([^/]+)/([^/]+)/([0-9a-fA-F]+)\\.toml$" _m "${rel}")
        if(NOT _m)
            message(WARNING "embed_patterns: skipping ${rel} (expected <channel>/<component>/<sha256>.toml)")
            continue()
        endif()
        set(channel "${CMAKE_MATCH_1}")
        set(component "${CMAKE_MATCH_2}")
        set(sha "${CMAKE_MATCH_3}")

        file(READ "${file}" hex HEX)
        string(REGEX REPLACE "([0-9a-f][0-9a-f])" "0x\\1," bytes "${hex}")

        file(APPEND "${out}"
"// ${rel}
static const unsigned char kData${index}[] = {${bytes}0x00};
")
        string(APPEND table_entries
"    { { reinterpret_cast<const char*>(kData${index}), sizeof(kData${index}) - 1 }, \"${channel}\", \"${component}\", \"${sha}\" },
")
        math(EXPR index "${index} + 1")
    endforeach()

    if(NOT table_entries)
        message(STATUS "embed_patterns: no tables under ${root}; embedding an empty set")
    endif()

    file(APPEND "${out}"
"
// Sentinel keeps the array non-empty when no tables are shipped yet.
static const RawEntry kEntries[] = {
${table_entries}    { { nullptr, 0 }, nullptr, nullptr, nullptr }
};

} // namespace

namespace EmbeddedPatterns {

const Entry* Find(const char* channel, const char* component, const char* sha256)
{
    if (!channel || !component || !sha256) return nullptr;
    for (const RawEntry& raw : kEntries) {
        if (raw.channel == nullptr) continue;   // sentinel
        if (std::strcmp(raw.channel, channel) != 0)     continue;
        if (std::strcmp(raw.component, component) != 0) continue;
        if (std::strcmp(raw.sha256, sha256) != 0)       continue;
        return &raw.entry;
    }
    return nullptr;
}

size_t Count()
{
    return sizeof(kEntries) / sizeof(kEntries[0]);
}

} // namespace EmbeddedPatterns
")

    set(${out_var} "${out}" PARENT_SCOPE)
endfunction()
