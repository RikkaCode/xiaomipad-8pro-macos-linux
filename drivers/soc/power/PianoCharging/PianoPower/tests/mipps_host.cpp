// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <cassert>
#include <cstring>
#include "ChargeMipps.h"

static void checkDigest(uint32_t id, uint32_t reported = 0) {
    PianoMippsKeys keys{};
    keys.count = 1;
    auto &key = keys.k[0].key;
    for (unsigned i = 0; i < sizeof key; ++i) key[i] = uint8_t(i + 1);
    uint8_t msg[20], digest[32], answer[16];
    for (unsigned i = 0; i < 16; ++i) msg[i] = uint8_t(0x80 + i);
    for (unsigned i = 0; i < 4; ++i) msg[16 + i] = uint8_t(id >> (24 - 8 * i));
    piano_mipps_hmac_sha256(key, sizeof key, msg, sizeof msg, digest);
    for (unsigned i = 0; i < sizeof answer; ++i) answer[i] = digest[i ^ 3];

    PianoMipps m{};
    PianoMippsRequest req{};
    uint64_t now = 100;
    assert(piano_mipps_start(&m, &keys, 0, msg, now) == PIANO_MIPPS_OK);
    for (unsigned i = 0; i < 32; ++i) {
        piano_mipps_next(&m, now, 1, 1, &req);
        if (req.kind == PIANO_MIPPS_REQ_NONE) {
            assert(req.wait_until_ms > now);
            now = req.wait_until_ms;
        } else if (req.kind == PIANO_MIPPS_REQ_WRITE) {
            piano_mipps_reply(&m, now, 0, nullptr, 0);
        } else if (req.prop == PIANO_MIPPS_PROP_AUTH) {
            piano_mipps_reply(&m, now, 0, answer, sizeof answer);
        } else {
            const uint32_t value = req.prop == PIANO_MIPPS_PROP_ADAPTER_ID ? reported :
                                   req.prop == PIANO_MIPPS_PROP_VBUS ? 5000000u :
                                   req.prop == PIANO_MIPPS_PROP_VERSION ? 1u : m.last_cmd;
            uint8_t reply[4];
            for (unsigned j = 0; j < 4; ++j) reply[j] = uint8_t(value >> (8 * j));
            piano_mipps_reply(&m, now, 0, reply, sizeof reply);
            if (req.prop == PIANO_MIPPS_PROP_ADAPTER_ID) break;
        }
    }
    assert(req.prop == PIANO_MIPPS_PROP_ADAPTER_ID);
    const bool match = id < PIANO_MIPPS_ID_SEARCH || id == reported;
    uint32_t chunks = PIANO_MIPPS_ID_SEARCH / PIANO_MIPPS_ID_CHUNK;
    if (id == reported) chunks = 1;
    else if (match) chunks = id / PIANO_MIPPS_ID_CHUNK + 1;
    for (uint32_t i = 0; i < chunks; ++i) {
        assert(m.id_next == i * PIANO_MIPPS_ID_CHUNK);
        piano_mipps_next(&m, now, 1, 1, &req);
        assert(req.kind == PIANO_MIPPS_REQ_NONE && req.wait_until_ms == now);
    }
    piano_mipps_next(&m, now, 1, 1, &req);
    assert(req.kind == PIANO_MIPPS_REQ_WRITE);
    if (match) {
        assert(m.adapter_id == id && m.error == PIANO_MIPPS_OK);
        assert(req.prop == PIANO_MIPPS_PROP_VDM_BASE + 6 && req.data[0] == 1);
    } else {
        assert(m.id_next == PIANO_MIPPS_ID_SEARCH && m.error == PIANO_MIPPS_E_REJECTED);
        assert(!m.verified && !m.adapter_id && req.prop == PIANO_MIPPS_PROP_PD_VERIFIED && !req.data[0]);
    }
}

int main() {
    // At 56 bytes the length must go into a second block (FIPS 180-4).
    const uint8_t block[] = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    const uint8_t sha[] = {
        0x24,0x8d,0x6a,0x61,0xd2,0x06,0x38,0xb8,0xe5,0xc0,0x26,0x93,0x0c,0x3e,0x60,0x39,
        0xa3,0x3c,0xe4,0x59,0x64,0xff,0x21,0x67,0xf6,0xec,0xed,0xd4,0x19,0xdb,0x06,0xc1,
    };
    uint8_t digest[32];
    piano_mipps_sha256(block, sizeof block - 1, digest);
    assert(memcmp(digest, sha, sizeof digest) == 0);

    // RFC 4231 case 1 checks the one-shot HMAC independently of the engine.
    uint8_t key[20];
    memset(key, 0x0b, sizeof key);
    const uint8_t msg[] = "Hi There";
    const uint8_t expected[] = {
        0xb0,0x34,0x4c,0x61,0xd8,0xdb,0x38,0x53,0x5c,0xa8,0xaf,0xce,0xaf,0x0b,0xf1,0x2b,
        0x88,0x1d,0xc2,0x00,0xc9,0x83,0x3d,0xa7,0x26,0xe9,0x37,0x6c,0x2e,0x32,0xcf,0xf7,
    };
    piano_mipps_hmac_sha256(key, sizeof key, msg, sizeof msg - 1, digest);
    assert(memcmp(digest, expected, sizeof digest) == 0);
    checkDigest(0);
    checkDigest(0xa819);
    checkDigest(0xaa87);
    checkDigest(0xffff);
    checkDigest(0x10000); // Outside the search range.
    checkDigest(0x12345678, 0x12345678); // A reported ID retains all 32 bits.
    checkDigest(0x0100, 0x1234); // Stale nonzero ID, match at a chunk boundary.
    return 0;
}
