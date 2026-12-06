#pragma once

#include <cstddef>

// Signature/metadata tables that are compiled into the hook DLL.
//
// Every entry is keyed by (channel, component, sha256 of the Steam binary on
// disk).  Lookup order in RemoteToml is:
//   1. embedded table (this file)  - works offline, no network round-trip
//   2. upstream tracker over HTTPS
//   3. local cache under <Steam>\reopensteamtool\<channel>\<component>
namespace EmbeddedPatterns {

    struct Entry {
        const char* data;
        size_t      size;
    };

    // Returns nullptr when no embedded table matches the key.
    const Entry* Find(const char* channel,
                      const char* component,
                      const char* sha256);

    size_t Count();

} // namespace EmbeddedPatterns
