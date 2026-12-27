// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <limits.h>
#include <stddef.h>
#include <stdint.h>

struct NmBlitMipChain {
    size_t width, height, depth, levels, slices;

    bool contains(size_t level, size_t count, size_t slice, size_t length) const {
        return levels <= sizeof(size_t) * CHAR_BIT && level < levels && count && count <= levels - level &&
               slice < slices && length && length <= slices - slice;
    }

    NmBlitMipChain at(size_t level) const {
        if (!contains(level, 1, 0, 1)) return {};
        auto mip = [level](size_t n) { return (n >> level) ? (n >> level) : 1; };
        return {mip(width), mip(height), mip(depth), levels - level, slices};
    }

    bool matches(const NmBlitMipChain &other) const {
        return width && width == other.width && height == other.height && depth == other.depth;
    }

    // Metal copies matching levels starting at level zero of the smaller texture.
    bool firstMatch(const NmBlitMipChain &other, size_t &src, size_t &dst) const {
        if (!contains(0, 1, 0, 1) || !other.contains(0, 1, 0, 1)) return false;
        src = dst = 0;
        if (matches(other)) return true;
        for (src = 1; src < levels; ++src)
            if (at(src).matches(other)) return true;
        src = 0;
        for (dst = 1; dst < other.levels; ++dst)
            if (other.at(dst).matches(*this)) return true;
        return false;
    }
};

static inline size_t nm_v2_align_extent_to_block(size_t extent, uint32_t block) {
    if (block <= 1) return extent;
    const size_t extra = (block - extent % block) % block;
    return extent <= SIZE_MAX - extra ? extent + extra : 0;
}

static inline bool nm_v2_image_span_fits(uint64_t slice, uint64_t pitch, uint64_t depth, uint64_t available) {
    return depth && slice <= available &&
           (depth == 1 || (pitch && pitch >= slice && depth - 1 <= (available - slice) / pitch));
}
