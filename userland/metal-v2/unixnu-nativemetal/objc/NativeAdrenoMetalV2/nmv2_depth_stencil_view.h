// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <stdint.h>

static inline bool nm_v2_split_d32s8(bool view, uint64_t levels, uint64_t layers) {
    // A one-layer view can still have other depth layers before its S8 plane.
    return view || levels > 1 || layers > 1;
}

// The resource VA and plane base already include the parent view's first mip.
static inline uint64_t nm_v2_ds_plane_offset(uint64_t base, uint32_t layerBytes, uint64_t slice,
                                            uint32_t levelOffset, uint32_t firstOffset) {
    if (!layerBytes || levelOffset < firstOffset || slice > (UINT64_MAX - base) / layerBytes)
        return UINT64_MAX;
    const uint64_t start = base + slice * layerBytes;
    const uint32_t delta = levelOffset - firstOffset;
    return delta <= UINT64_MAX - start ? start + delta : UINT64_MAX;
}
