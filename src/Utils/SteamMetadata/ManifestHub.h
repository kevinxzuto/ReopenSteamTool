#pragma once
#include <cstdint>

namespace ManifestHub {
    // Fetch a pinned manifest into Steam's depotcache, unless already present.
    bool EnsureCached(uint32_t depot, uint64_t manifest);
}
