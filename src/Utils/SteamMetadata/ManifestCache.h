#pragma once
#include <cstdint>

namespace ManifestCache {
    // Fetch the selected manifest from Steam CDN unless already cached.
    bool EnsureCached(uint32_t depot, uint64_t manifest);
}
