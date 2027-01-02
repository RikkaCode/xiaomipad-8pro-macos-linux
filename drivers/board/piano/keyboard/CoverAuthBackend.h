// SPDX-License-Identifier: BSD-2-Clause-Patent
// Pure-state production offline WN8030 authentication backend state machine,
// startup gate, 5000 ms absolute handshake budget, non-preempting SCM lock
// acquisition, 16 KiB host-page-aligned DMA reuse pool & quarantine, read-only
// RPMB listener buffer dispatcher, devauth 0x2020 wire codec, strict zero-status
// & release-verified delivery gate, and sanitized diagnostics snapshot.
//
// Freestanding C++20 header: zero heap allocation, zero OS locks, zero global
// mutable state, zero hardware simulation. Directly exercised by host ASan/UBSan
// and TSan tests as well as the EL1 kernel adapter (CoverAuthQtee.cpp).
#ifndef DRIVERS_BOARD_PIANO_KEYBOARD_COVER_AUTH_BACKEND_H
#define DRIVERS_BOARD_PIANO_KEYBOARD_COVER_AUTH_BACKEND_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "CoverAuth.h"
#include "../fingerprint/PianoFingerprintWire.h"
#include "../../../common/include/Sm8750ScmLock.h"
#include "../../../soc/ufs/UfsRpmbSession.h"

namespace cover::auth {

// ---- Protocol, timing, and memory constants (every constant with provenance & unit) ----

// Linux hid-nanosic-wn8030.c:1075 / CoverAuth.h:263 handshake timeout (ms).
inline constexpr uint64_t kHandshakeBudgetMs = cover::CoverAuth::kTimeoutMs;  // 5000 ms
// Non-preempting SCM lock wait cap (ms); strictly avoids Sm8750ScmLock.h:44 30 s takeover.
inline constexpr uint32_t kScmAcquireCapMs = 500u;
// Bounded QTEE setup (ClientEnv + Loader + ListenerReg + 0x2000 + TA load) cap (ms).
inline constexpr uint32_t kQteeSetupBudgetMs = 1500u;
// Reserved teardown window inside the 5000 ms handshake deadline (ms).
inline constexpr uint32_t kTeardownReserveMs = 500u;
// Per-stage UFS RPMB SCSI command cap inside the 5000 ms handshake deadline (ms).
inline constexpr uint32_t kUfsRpmbCmdCapMs = 1500u;
// Bounded worker drain budget during PianoKeyboard::sleepPark() (< 900 ms park limit, ms).
inline constexpr uint32_t kSleepDrainBudgetMs = 400u;
// Bounded worker drain budget during PianoKeyboard::threadMain() teardown (ms).
inline constexpr uint32_t kStopDrainBudgetMs = 3000u;
// Bounded async registerService() / NativeUfs publish wait during worker startup (ms).
inline constexpr uint32_t kBindInitWaitMs = 2000u;
inline constexpr uint32_t kBindPollSliceMs = 20u;

// Apple arm64e macOS host page size (tools/build-support/collection.py:47, bytes).
inline constexpr uint32_t kHostPageBytes = 0x4000u;  // 16 KiB
// Protocol-declared QTEE / SHM bridge mapping lengths (strictly separate from 16 KiB backing!):
//   - Invoke:   4 MiB (PianoFingerprintWire.h:12 kInvokeBytes)
//   - Callback: 4 KiB (PianoFingerprintWire.h:12 kCallbackBytes)
//   - RPMB SHM: 24 KiB (0x6000 B >= TZ_MAX_BUF_LEN 20040 B, 6 x 4 KiB TZ pages)
inline constexpr uint32_t kInvokeProtocolBytes = pianofp::wire::kInvokeBytes;      // 4 MiB
inline constexpr uint32_t kCallbackProtocolBytes = pianofp::wire::kCallbackBytes;  // 4 KiB
inline constexpr uint32_t kRpmbShmMinBytes = 20040u;  // rpmb_service.h:13-14 (20000 + 40 B)
inline constexpr uint32_t kRpmbShmProtocolBytes = 0x6000u;  // 24 KiB protocol mapping length

// Exclusive 16 KiB host-page-aligned backing capacities (prevents CPU sub-page sharing and
// bounds full-capacity secureZero() scrubbing on registration, recycle, and unpinned free):
inline constexpr uint32_t kInvokeBackingBytes = kInvokeProtocolBytes;  // 4 MiB (256 x 16 KiB)
inline constexpr uint32_t kCallbackBackingBytes = kHostPageBytes;      // 16 KiB (1 x 16 KiB)
inline constexpr uint32_t kRpmbShmBackingBytes = 2u * kHostPageBytes;  // 32 KiB (2 x 16 KiB)
static_assert((kInvokeBackingBytes % kHostPageBytes) == 0u &&
              kInvokeBackingBytes >= kInvokeProtocolBytes,
              "invoke backing must be 16 KiB aligned and >= 4 MiB protocol length");
static_assert((kCallbackBackingBytes % kHostPageBytes) == 0u &&
              kCallbackBackingBytes >= kCallbackProtocolBytes,
              "callback backing must be 16 KiB aligned and >= 4 KiB protocol length");
static_assert((kRpmbShmBackingBytes % kHostPageBytes) == 0u &&
              kRpmbShmBackingBytes >= kRpmbShmProtocolBytes &&
              kRpmbShmProtocolBytes >= kRpmbShmMinBytes,
              "RPMB SHM backing must be 16 KiB aligned >= 24 KiB protocol >= TZ_MAX_BUF_LEN");

// Non-overlapping MINK local object & CBO IDs (strictly disjoint from PianoFingerprintWire.h:
// kFsCbo=0x80003001, kGpfsCbo=0x80003002, kTimeCbo=0x80003004, map 0x80001000+, obj 0x81000000+).
inline constexpr uint32_t kRpmbCboObj = 0x80004001u;
inline constexpr uint32_t kRpmbMemObj = 0x80004002u;
inline constexpr uint32_t kRpmbMapBase = 0x80004100u;
inline constexpr uint32_t kRpmbMapEnd = 0x800041ffu;
static_assert(kRpmbCboObj != pianofp::wire::kFsCbo &&
              kRpmbCboObj != pianofp::wire::kGpfsCbo &&
              kRpmbCboObj != pianofp::wire::kTimeCbo,
              "keyboard CBO ID must not overlap PianoFingerprintWire.h CBO IDs");
static_assert(kRpmbMemObj != pianofp::wire::kFsCbo &&
              kRpmbMemObj != pianofp::wire::kGpfsCbo &&
              kRpmbMemObj != pianofp::wire::kTimeCbo,
              "keyboard mem ID must not overlap PianoFingerprintWire.h CBO IDs");
static_assert(kRpmbMapBase >= 0x80004000u && kRpmbMapEnd < 0x81000000u,
              "keyboard mapping IDs must stay disjoint from PianoFingerprint ranges");

// Qualcomm QTEE RPMB listener service ID & commands (public reference rpmb_service.h:24-27).
inline constexpr uint32_t kRpmbListenerId = 0x2000u;
inline constexpr uint32_t kRpmbCmdInit = 0x101u;
inline constexpr uint32_t kRpmbCmdRead = 0x102u;
inline constexpr uint32_t kRpmbCmdWrite = 0x103u;
inline constexpr uint32_t kRpmbCmdPartition = 0x104u;
inline constexpr uint32_t kRpmbReqHdrBytes = 24u;
inline constexpr uint32_t kRpmbRspHdrBytes = 20u;
inline constexpr uint32_t kRpmbDevTypeUfs = 9u;
inline constexpr uint32_t kRpmbDevTypeNone = 0x7fffffffu;
inline constexpr uint32_t kRpmbMaxFramesPerTzBuf =
    (kRpmbShmMinBytes - kRpmbRspHdrBytes) / ufs_rpmb::kFrameBytes;
inline constexpr uint32_t kRpmbReqScratchBytes = kRpmbMaxFramesPerTzBuf * ufs_rpmb::kFrameBytes;

// Public reference yzddmr6/xiaomipad-8pro-mainline@8eb77f92db53 device/keyboard/auth/main.c:139-168.
inline constexpr uint32_t kDevauthCmdOffline = 0x2020u;
inline constexpr uint32_t kDevauthWireBytes = 128u;
inline constexpr uint32_t kDevauthHeaderVersion = 1u;
inline constexpr char kDevauthServiceName[] = "devauth";
inline constexpr char kDevauthKeyMetaAscii[9] = "00000002";
inline constexpr uint32_t kDevauthStatusPersistFailed = 0xaa00000du;
inline constexpr uint32_t kQseeComSendRequestOp = 0u;
inline constexpr uint32_t kQseeComLoadFromBufferOp = 1u;
inline constexpr uint32_t kQseeComUnloadOp = 2u;
inline constexpr int32_t kAppLoaderNotLoaded = 23;  // ERROR_APP_NOT_LOADED (0x17)
inline constexpr int32_t kQteeBusyError = -99;
inline constexpr uint32_t kMaxCallbacksPerInvoke = 256u;

// Forbidden SMC function IDs: never forcibly deregister global listeners or probe.
inline constexpr uint32_t kForbiddenForcedDeregisterSmc = 0x72000202u;
inline constexpr uint32_t kForbiddenProbeSmc = 0x2fffu;

// SCM lock tags (disjoint from Sm8750ScmLock.h 'A830'/'POWR'/'VIDE' and PianoFingerprint 'FPID').
inline constexpr uint32_t kScmTagKeyboardAuth = 0x4b415554u;  // "KAUT"
inline constexpr uint32_t kScmTagFingerprint = 0x46504944u;   // "FPID"

// Pinned known OS4 signed devauth ELF64 image size (bytes; zero firmware bytes in tree).
inline constexpr uint32_t kPinnedDevauthTaBytes = 143448u;

inline void secureZero(void *ptr, size_t len)
{
  ufs_rpmb::secureZero(ptr, len);
}

inline bool isForbiddenSmc(uint64_t fn)
{
  const uint32_t fn32 = static_cast<uint32_t>(fn);
  return fn32 == kForbiddenForcedDeregisterSmc || fn32 == kForbiddenProbeSmc;
}

// ============================================================================
// 1. Explicit Startup Pre-Check (Zero IORegistry Queries When OFF) & Full Gate
// ============================================================================

enum class EnableReject : uint8_t {
  none = 0,
  backendSwitchOff,
  coverAuthOff,
  ufsRpmbRoOff,
  taImageMissing,
  fingerprintBootArgOn,
  fingerprintLookupFailed,
  fingerprintServiceActive,
};

struct BackendPrecheckConfig {
  uint32_t backendBootArg = 0u;   // piano-keyboard-auth-backend=1 (default 0)
  bool coverAuthEnabled = false;  // gArgs.auth == 1
  uint32_t ufsRpmbRoBootArg = 0u; // native-ufs-rpmb-ro=1 (default 0)
  bool taImageEmbedded = false;   // verified signed TA built via PIANO_KEYBOARD_EMBED_DEVAUTH_TA=1
  bool fpBootArgOn = false;       // piano-fp != 0 (never modified; disables keyboard backend only)
};

struct BackendEnableConfig {
  uint32_t backendBootArg = 0u;   // piano-keyboard-auth-backend=1 (default 0)
  bool coverAuthEnabled = false;  // gArgs.auth == 1
  uint32_t ufsRpmbRoBootArg = 0u; // native-ufs-rpmb-ro=1 (default 0)
  bool taImageEmbedded = false;   // verified signed TA built via PIANO_KEYBOARD_EMBED_DEVAUTH_TA=1
  bool fpBootArgOn = false;       // piano-fp != 0 (never modified; disables keyboard backend only)
  bool fpLookupOk = false;        // IORegistry serviceMatching("PianoFingerprint") succeeded
  bool fpServicePresent = false;  // active PianoFingerprint IOService present
};

struct EnableDecision {
  bool enabled = false;
  EnableReject reason = EnableReject::backendSwitchOff;
};

// Pure boot-arg/build pre-check evaluated BEFORE any IORegistry lookup (PianoFingerprint or
// NativeUfs), lock allocation, DMA allocation, or thread spawn. Guarantees default-OFF boots
// execute zero extra service queries and preserve exact upstream registerService() ordering.
inline EnableDecision shouldStartBackendPrecheck(const BackendPrecheckConfig &cfg)
{
  if (cfg.backendBootArg != 1u) return {false, EnableReject::backendSwitchOff};
  if (!cfg.coverAuthEnabled) return {false, EnableReject::coverAuthOff};
  if (cfg.ufsRpmbRoBootArg != 1u) return {false, EnableReject::ufsRpmbRoOff};
  if (!cfg.taImageEmbedded) return {false, EnableReject::taImageMissing};
  if (cfg.fpBootArgOn) return {false, EnableReject::fingerprintBootArgOn};
  return {true, EnableReject::none};
}

inline EnableDecision shouldEnableBackend(const BackendEnableConfig &cfg)
{
  const EnableDecision pre = shouldStartBackendPrecheck(
      {cfg.backendBootArg, cfg.coverAuthEnabled, cfg.ufsRpmbRoBootArg,
       cfg.taImageEmbedded, cfg.fpBootArgOn});
  if (!pre.enabled) return pre;
  if (!cfg.fpLookupOk) return {false, EnableReject::fingerprintLookupFailed};
  if (cfg.fpServicePresent) return {false, EnableReject::fingerprintServiceActive};
  return {true, EnableReject::none};
}

// ============================================================================
// 2. Non-Preempting Deadline-Bounded SCM Lock Acquisition
// ============================================================================

enum class ScmAcquireStatus : uint8_t {
  ok = 0,
  invalidArg,
  cancelled,
  timedOut,
  contended,
  occupiedByFingerprint,
};

struct DeadlineBudget {
  uint64_t deadlineMs = 0u;
  bool (*isCancelled)(void *ctx) = nullptr;
  void *cancelCtx = nullptr;

  bool cancelled() const { return isCancelled != nullptr && isCancelled(cancelCtx); }
  bool expired(uint64_t nowMs) const { return deadlineMs != 0u && nowMs >= deadlineMs; }
  uint32_t remainingMs(uint64_t nowMs, uint32_t capMs) const
  {
    if (deadlineMs == 0u) return capMs;
    if (nowMs >= deadlineMs) return 0u;
    const uint64_t rem = deadlineMs - nowMs;
    return rem < uint64_t(capMs) ? static_cast<uint32_t>(rem) : capMs;
  }
};

// Unified stage budget split derived strictly from CoverAuth's propagated absolute handshake
// deadline (kHandshakeBudgetMs = 5000 ms, CoverAuth.h:263 / Linux hid-nanosic-wn8030.c:1075).
//   - workDeadlineMs = handshakeDeadlineMs - kTeardownReserveMs (500 ms reserved for teardown)
//     All work steps (NativeUfs claim, QTEE setup, TA load, RPMB reads, devauth 0x2020) obey
//     workDeadlineMs and NEVER consume the teardown reserve. If nowMs >= workDeadlineMs, work
//     fails closed immediately as timed out.
//   - computeSharedTeardownDeadline() returns ONE single shared ceiling across ALL teardown steps
//     (TA unload, targeted handle releases, all 3 bridgeDeletes, releaseRpmbReadLease):
//     min(handshakeDeadlineMs, teardownStartMs + kTeardownReserveMs). NEVER restarted per sub-step!
struct HandshakeStageBudget {
  uint64_t handshakeDeadlineMs = 0u;
  uint64_t workDeadlineMs = 0u;
  bool workExpired = true;
};

inline HandshakeStageBudget computeWorkDeadline(uint64_t handshakeDeadlineMs, uint64_t nowMs,
                                                uint32_t teardownReserveMs = kTeardownReserveMs)
{
  HandshakeStageBudget b = {};
  b.handshakeDeadlineMs = handshakeDeadlineMs;
  if (handshakeDeadlineMs == 0u || handshakeDeadlineMs <= teardownReserveMs) {
    b.workDeadlineMs = 0u;
    b.workExpired = true;
    return b;
  }
  b.workDeadlineMs = handshakeDeadlineMs - teardownReserveMs;
  b.workExpired = (nowMs >= b.workDeadlineMs);
  return b;
}

inline uint64_t computeSharedTeardownDeadline(uint64_t handshakeDeadlineMs,
                                              uint64_t teardownStartMs,
                                              uint32_t teardownCapMs = kTeardownReserveMs)
{
  const uint64_t capDeadline = teardownStartMs + teardownCapMs;
  if (handshakeDeadlineMs == 0u) return capDeadline;
  return handshakeDeadlineMs < capDeadline ? handshakeDeadlineMs : capDeadline;
}

// Acquires Sm8750ScmLock strictly via non-preempting 0 -> tag CAS bounded by
// min(kScmAcquireCapMs, remaining handshake deadline). NEVER calls sm8750_scm_lock_take()
// and NEVER takes over another holder (if 'FPID' holds it, fails closed immediately).
inline ScmAcquireStatus tryAcquireScmNonPreemptive(Sm8750ScmLock *l,
                                                   const DeadlineBudget &budget,
                                                   uint64_t (*nowMsFn)(void *),
                                                   void *nowCtx,
                                                   uint32_t capMs = kScmAcquireCapMs)
{
  if (!l || !l->word || !l->tag || !l->ops || !l->ops->sleep_ms ||
      !l->ops->mutex_lock || !l->ops->mutex_unlock || !nowMsFn) {
    return ScmAcquireStatus::invalidArg;
  }
  if (budget.cancelled()) return ScmAcquireStatus::cancelled;
  const uint64_t startMs = nowMsFn(nowCtx);
  if (budget.expired(startMs)) return ScmAcquireStatus::timedOut;

  l->ops->mutex_lock(l->ops->context);
  if (l->holds != 0u) {
    ++l->holds;
    l->ops->mutex_unlock(l->ops->context);
    return ScmAcquireStatus::ok;
  }

  const uint32_t maxWaitMs = budget.remainingMs(startMs, capMs);
  uint32_t waited = 0u;
  for (;;) {
    if (budget.cancelled()) {
      l->ops->mutex_unlock(l->ops->context);
      return ScmAcquireStatus::cancelled;
    }
    const uint64_t curMs = nowMsFn(nowCtx);
    if (budget.expired(curMs)) {
      l->ops->mutex_unlock(l->ops->context);
      return ScmAcquireStatus::timedOut;
    }
    uint32_t expected = 0u;
    if (__atomic_compare_exchange_n(l->word, &expected, l->tag, false,
                                    __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
      l->holds = 1u;
      ++l->takes;
      if (waited > l->max_wait_ms) l->max_wait_ms = waited;
      if (l->ops->held) l->ops->held(l->ops->context, 1);
      l->ops->mutex_unlock(l->ops->context);
      return ScmAcquireStatus::ok;
    }
    if (expected == kScmTagFingerprint) {
      ++l->contended;
      l->ops->mutex_unlock(l->ops->context);
      return ScmAcquireStatus::occupiedByFingerprint;
    }
    if (waited == 0u) ++l->contended;
    if (waited >= maxWaitMs || (curMs - startMs) >= maxWaitMs) {
      if (waited > l->max_wait_ms) l->max_wait_ms = waited;
      l->ops->mutex_unlock(l->ops->context);
      return ScmAcquireStatus::contended;
    }
    l->ops->sleep_ms(l->ops->context, 1u);
    ++waited;
  }
}

// ============================================================================
// 3. 16 KiB Host-Page-Aligned Preallocated DMA Reuse Pool & Quarantine Linkage
// ============================================================================

enum class PoolSlotId : unsigned {
  Invoke = 0,
  Callback = 1,
  RpmbShm = 2,
  Count = 3,
};

struct DmaPoolSlot {
  uint8_t *va = nullptr;
  uint64_t pa = 0u;
  uint32_t backingBytes = 0u;   // Exclusive 16 KiB host-page-aligned allocation & wipe size
  uint32_t protocolBytes = 0u;  // Exact QTEE/bridge protocol mapping length (4 MiB / 4 KiB / 24 KiB)
  uint64_t bridgeHandle = 0u;
  bool allocated = false;
  bool checkedOut = false;
  bool bridged = false;
  bool hwOwned = false;
  bool pinned = false;
  uint32_t tzMemRefs = 0u;
  uint32_t tzMapRefs = 0u;
  uint32_t reuseCount = 0u;
  uint32_t wipeCount = 0u;

  bool alignmentValid() const
  {
    return allocated && va != nullptr && pa != 0u && backingBytes > 0u && protocolBytes > 0u &&
           (backingBytes % kHostPageBytes) == 0u &&
           (pa % kHostPageBytes) == 0u &&
           backingBytes >= protocolBytes;
  }

  bool readyForReuse() const
  {
    return alignmentValid() && !pinned && !checkedOut && !bridged && !hwOwned &&
           tzMemRefs == 0u && tzMapRefs == 0u;
  }
};

class DmaPool16K {
 public:
  static constexpr unsigned kSlotCount = static_cast<unsigned>(PoolSlotId::Count);

  static constexpr uint32_t requiredBackingBytes(PoolSlotId id)
  {
    switch (id) {
      case PoolSlotId::Invoke: return kInvokeBackingBytes;
      case PoolSlotId::Callback: return kCallbackBackingBytes;
      case PoolSlotId::RpmbShm: return kRpmbShmBackingBytes;
      default: return 0u;
    }
  }

  static constexpr uint32_t requiredProtocolBytes(PoolSlotId id)
  {
    switch (id) {
      case PoolSlotId::Invoke: return kInvokeProtocolBytes;
      case PoolSlotId::Callback: return kCallbackProtocolBytes;
      case PoolSlotId::RpmbShm: return kRpmbShmProtocolBytes;
      default: return 0u;
    }
  }

  void reset()
  {
    faulted_ = false;
    ufsQuarantined_ = false;
    for (unsigned i = 0u; i < kSlotCount; ++i) slots_[i] = {};
  }

  bool registerSlot(PoolSlotId id, uint8_t *va, uint64_t pa, uint32_t backingBytes,
                    uint32_t protocolBytes)
  {
    const unsigned idx = static_cast<unsigned>(id);
    if (idx >= kSlotCount || faulted_ || !va || pa == 0u) return false;
    if (backingBytes != requiredBackingBytes(id) || protocolBytes != requiredProtocolBytes(id) ||
        (backingBytes % kHostPageBytes) != 0u || (pa % kHostPageBytes) != 0u ||
        backingBytes < protocolBytes) {
      return false;
    }
    DmaPoolSlot &s = slots_[idx];
    if (s.allocated) return false;
    s = {};
    s.va = va;
    s.pa = pa;
    s.backingBytes = backingBytes;
    s.protocolBytes = protocolBytes;
    s.allocated = true;
    // Scrub full exclusive 16 KiB-aligned backing capacity (including [protocolBytes, backingBytes)).
    secureZero(s.va, s.backingBytes);
    ++s.wipeCount;
    return true;
  }

  bool allReady() const
  {
    if (faulted_ || ufsQuarantined_) return false;
    for (unsigned i = 0u; i < kSlotCount; ++i) {
      if (!slots_[i].readyForReuse()) return false;
    }
    return true;
  }

  bool isFaulted() const { return faulted_ || ufsQuarantined_; }
  bool isUfsQuarantined() const { return ufsQuarantined_; }

  uint32_t pinnedCount() const
  {
    uint32_t n = 0u;
    for (unsigned i = 0u; i < kSlotCount; ++i) {
      if (slots_[i].allocated && slots_[i].pinned) ++n;
    }
    return n;
  }

  const DmaPoolSlot &slot(PoolSlotId id) const { return slots_[static_cast<unsigned>(id)]; }

  DmaPoolSlot *checkout(PoolSlotId id)
  {
    const unsigned idx = static_cast<unsigned>(id);
    if (idx >= kSlotCount || faulted_ || ufsQuarantined_) return nullptr;
    DmaPoolSlot &s = slots_[idx];
    if (!s.readyForReuse()) return nullptr;
    s.checkedOut = true;
    return &s;
  }

  bool markBridged(PoolSlotId id, uint64_t handle)
  {
    const unsigned idx = static_cast<unsigned>(id);
    if (idx >= kSlotCount || faulted_ || ufsQuarantined_ || handle == 0u) return false;
    DmaPoolSlot &s = slots_[idx];
    if (!s.checkedOut || s.pinned || s.bridged) return false;
    s.bridged = true;
    s.bridgeHandle = handle;
    return true;
  }

  bool markBridgeDeleted(PoolSlotId id)
  {
    const unsigned idx = static_cast<unsigned>(id);
    if (idx >= kSlotCount) return false;
    DmaPoolSlot &s = slots_[idx];
    if (!s.bridged || s.pinned) return false;
    s.bridged = false;
    s.bridgeHandle = 0u;
    return true;
  }

  bool setHwOwned(PoolSlotId id, bool owned)
  {
    const unsigned idx = static_cast<unsigned>(id);
    if (idx >= kSlotCount) return false;
    DmaPoolSlot &s = slots_[idx];
    if (!s.checkedOut || s.pinned) return false;
    s.hwOwned = owned;
    return true;
  }

  bool setTzRefs(PoolSlotId id, uint32_t memRefs, uint32_t mapRefs)
  {
    const unsigned idx = static_cast<unsigned>(id);
    if (idx >= kSlotCount) return false;
    DmaPoolSlot &s = slots_[idx];
    if (!s.checkedOut || s.pinned) return false;
    s.tzMemRefs = memRefs;
    s.tzMapRefs = mapRefs;
    return true;
  }

  // Returns a checked-out slot to the reuse pool ONLY after hardware, bridge, and TZ
  // reference ownership have all explicitly returned; wipes full 16 KiB-aligned capacity.
  // Any lingering ownership immediately pins the slot and latches faulted_.
  bool recycle(PoolSlotId id)
  {
    const unsigned idx = static_cast<unsigned>(id);
    if (idx >= kSlotCount) return false;
    DmaPoolSlot &s = slots_[idx];
    if (!s.allocated || !s.checkedOut) return false;
    if (faulted_ || ufsQuarantined_ || s.pinned || s.hwOwned || s.bridged ||
        s.tzMemRefs != 0u || s.tzMapRefs != 0u || !s.alignmentValid()) {
      s.pinned = true;
      faulted_ = true;
      return false;
    }
    // Scrub FULL 16 KiB-aligned backingBytes (including [protocolBytes, backingBytes) tail!).
    secureZero(s.va, s.backingBytes);
    ++s.wipeCount;
    ++s.reuseCount;
    s.checkedOut = false;
    return true;
  }

  void quarantineSlot(PoolSlotId id)
  {
    const unsigned idx = static_cast<unsigned>(id);
    if (idx < kSlotCount && slots_[idx].allocated) {
      slots_[idx].pinned = true;
    }
    faulted_ = true;
  }

  void quarantineActive()
  {
    for (unsigned i = 0u; i < kSlotCount; ++i) {
      if (slots_[i].allocated && (slots_[i].checkedOut || slots_[i].bridged ||
                                  slots_[i].hwOwned || slots_[i].tzMemRefs != 0u ||
                                  slots_[i].tzMapRefs != 0u)) {
        slots_[i].pinned = true;
      }
    }
    faulted_ = true;
  }

  // Bidirectional quarantine linkage: NativeUfs SlotEscrow quarantine disables all
  // subsequent keyboard offline authentication for this boot.
  void onUfsQuarantine()
  {
    ufsQuarantined_ = true;
    faulted_ = true;
  }

  // Shared production bridgeCreate (0x42000c1e) & bridgeDelete (0x42000c1d) ownership verdicts.
  // Defined inline below after BridgeSmcOutcome; declared here so production and host tests
  // execute identical ownership transitions.
  enum class BridgeOpKind : uint8_t {
    none = 0,
    create,
    destroy,
  };

  enum class BridgeOpVerdict : uint8_t {
    ok = 0,
    notIssued,
    confirmedFailed,
    uncertainQuarantine,
  };

  struct BridgeSmcOutcome {
    bool issued = false;
    bool cancelled = false;
    bool timedOut = false;
    bool pendingInTz = false;
    int64_t smcStatus = 0;
    uint64_t smcType = 0u;
    uint64_t smcResult = 0u;
  };

  struct BridgeCreateDecision {
    BridgeOpVerdict verdict = BridgeOpVerdict::notIssued;
    uint64_t handle = 0u;
    bool mustQuarantine = false;
    bool safeToRecycle = false;
  };

  struct BridgeDeleteDecision {
    BridgeOpVerdict verdict = BridgeOpVerdict::notIssued;
    bool mustQuarantine = true;
    bool safeToReleaseAndRecycle = false;
  };

  // Matches PianoFingerprintQtee.cpp:401-407: bridgeCreate succeeds ONLY when
  // issued && !cancelled && !timedOut && !pendingInTz && smcStatus == 0 && smcType == 0
  // with handle = smcResult (NEVER smcType!). Anomalous handle==0 after TZ success or any
  // post-issue cancel/timeout/pending/status>0 permanently quarantines (never wipes/reuses).
  static BridgeCreateDecision evaluateBridgeCreate(const BridgeSmcOutcome &o)
  {
    if (!o.issued) {
      return {BridgeOpVerdict::notIssued, 0u, false, true};
    }
    if (o.pendingInTz || o.cancelled || o.timedOut || o.smcStatus > 0) {
      return {BridgeOpVerdict::uncertainQuarantine, 0u, true, false};
    }
    if (o.smcStatus == 0 && o.smcType == 0u) {
      if (o.smcResult == 0u) {
        return {BridgeOpVerdict::uncertainQuarantine, 0u, true, false};
      }
      return {BridgeOpVerdict::ok, o.smcResult, false, false};
    }
    return {BridgeOpVerdict::confirmedFailed, 0u, false, true};
  }

  // Matches PianoFingerprintQtee.cpp:427-432: bridgeDelete succeeds ONLY when
  // issued && !cancelled && !timedOut && !pendingInTz && smcStatus == 0 && smcType == 0.
  // ANY other outcome (including smcStatus == 0 && smcType != 0) MUST preserve ownership
  // and permanently quarantine the slot without wiping or recycling.
  static BridgeDeleteDecision evaluateBridgeDelete(const BridgeSmcOutcome &o)
  {
    if (!o.issued) {
      return {BridgeOpVerdict::notIssued, true, false};
    }
    if (o.pendingInTz || o.cancelled || o.timedOut || o.smcStatus > 0) {
      return {BridgeOpVerdict::uncertainQuarantine, true, false};
    }
    if (o.smcStatus == 0 && o.smcType == 0u) {
      return {BridgeOpVerdict::ok, false, true};
    }
    return {BridgeOpVerdict::confirmedFailed, true, false};
  }

  BridgeOpVerdict applyBridgeCreateOutcome(PoolSlotId id, const BridgeSmcOutcome &o)
  {
    const BridgeCreateDecision d = evaluateBridgeCreate(o);
    if (d.verdict == BridgeOpVerdict::ok) {
      if (markBridged(id, d.handle)) return BridgeOpVerdict::ok;
      // TZ confirmed bridge creation, but local state failed to record it -> NEVER wipe/reuse!
      quarantineSlot(id);
      return BridgeOpVerdict::uncertainQuarantine;
    }
    if (d.mustQuarantine) {
      quarantineSlot(id);
    } else if (d.safeToRecycle) {
      (void)recycle(id);
    }
    return d.verdict;
  }

  BridgeOpVerdict applyBridgeDeleteOutcome(PoolSlotId id, const BridgeSmcOutcome &o)
  {
    const BridgeDeleteDecision d = evaluateBridgeDelete(o);
    if (d.safeToReleaseAndRecycle) {
      if (markBridgeDeleted(id) && recycle(id)) return BridgeOpVerdict::ok;
      quarantineSlot(id);
      return BridgeOpVerdict::uncertainQuarantine;
    }
    // Bridge deletion was NOT confirmed -> keep bridged/handle intact, quarantine & pin!
    quarantineSlot(id);
    return d.verdict;
  }

 private:
  bool faulted_ = false;
  bool ufsQuarantined_ = false;
  DmaPoolSlot slots_[kSlotCount]{};
};

// ============================================================================
// 4. DevAuth 0x2020 Wire Codec, Load-Phase Gate, Teardown Gate & Delivery Gate
// ============================================================================

inline bool encodeDevauth0x2020Request(const uint8_t uid[16], const uint8_t challenge[16],
                                       uint8_t out[kDevauthWireBytes])
{
  if (!out) return false;
  secureZero(out, kDevauthWireBytes);
  if (!uid || !challenge || cover::allZero16(uid) || cover::allZero16(challenge)) return false;
  pianofp::wire::put32(out + 0u, kDevauthHeaderVersion);
  pianofp::wire::put32(out + 4u, kDevauthCmdOffline);
  pianofp::wire::put32(out + 8u, 0u);
  static constexpr char kHexUpper[17] = "0123456789ABCDEF";
  for (unsigned i = 0u; i < 16u; ++i) {
    out[12u + i * 2u] = static_cast<uint8_t>(kHexUpper[(uid[i] >> 4) & 0x0fu]);
    out[12u + i * 2u + 1u] = static_cast<uint8_t>(kHexUpper[uid[i] & 0x0fu]);
  }
  memcpy(out + 44u, kDevauthKeyMetaAscii, 8u);
  memcpy(out + 52u, challenge, 16u);
  return true;
}

enum class RpmbFailClass : uint8_t {
  none = 0,
  protoPrecheck,  // Header/command/write/partition refusal, unsupported op, or malformed frame
  boundsReject,   // Capacity/block-count/offset/alignment/>8192 B/>24 KiB protocol bound violation
  lowerUfsErr,    // Underlying NativeUfs read/lease/descriptor/short-read error
};

inline void noteFirstRpmbFailClass(RpmbFailClass &first, RpmbFailClass cls)
{
  if (first == RpmbFailClass::none && cls != RpmbFailClass::none) {
    first = cls;
  }
}

inline const char *rpmbFailClassName(RpmbFailClass c)
{
  switch (c) {
    case RpmbFailClass::none: return "none";
    case RpmbFailClass::protoPrecheck: return "proto_precheck";
    case RpmbFailClass::boundsReject: return "bounds_reject";
    case RpmbFailClass::lowerUfsErr: return "lower_ufs_err";
  }
  return "unknown";
}

struct RoundRpmbCounters {
  uint32_t inits = 0u;
  uint32_t readsRequested = 0u;
  uint32_t readsSucceeded = 0u;
  uint32_t readErrors = 0u;
  uint32_t writesRefused = 0u;
  uint32_t partitionsRefused = 0u;
  uint32_t malformedFrames = 0u;
  uint32_t unhandledCallbacks = 0u;
  RpmbFailClass firstFailClass = RpmbFailClass::none;
  uint32_t rpmbReadAttempts = 0u;
  uint32_t rpmbReadPassed = 0u;
  uint32_t rpmbReadRejected = 0u;
};

inline void accumulateRpmbCounters(RoundRpmbCounters &total, const RoundRpmbCounters &delta)
{
  total.inits += delta.inits;
  total.readsRequested += delta.readsRequested;
  total.readsSucceeded += delta.readsSucceeded;
  total.readErrors += delta.readErrors;
  total.writesRefused += delta.writesRefused;
  total.partitionsRefused += delta.partitionsRefused;
  total.malformedFrames += delta.malformedFrames;
  total.unhandledCallbacks += delta.unhandledCallbacks;
  noteFirstRpmbFailClass(total.firstFailClass, delta.firstFailClass);
  total.rpmbReadAttempts += delta.rpmbReadAttempts;
  total.rpmbReadPassed += delta.rpmbReadPassed;
  total.rpmbReadRejected += delta.rpmbReadRejected;
}

// Strict pre-auth gate evaluated right after TA loadFromBuffer and BEFORE invoking devauth 0x2020:
// ANY RPMB error, write/partition refusal, malformed frame, unhandled callback, or quarantine
// during loading MUST stop the round before devauth 0x2020 is ever issued.
inline bool loadPhaseRpmbHealthy(const RoundRpmbCounters &loadRpmb, bool faulted, bool quarantined)
{
  if (faulted || quarantined) return false;
  return loadRpmb.readErrors == 0u && loadRpmb.writesRefused == 0u &&
         loadRpmb.partitionsRefused == 0u && loadRpmb.malformedFrames == 0u &&
         loadRpmb.unhandledCallbacks == 0u &&
         loadRpmb.firstFailClass == RpmbFailClass::none &&
         loadRpmb.rpmbReadRejected == 0u;
}

struct TeardownOutcome {
  bool unloadOk = true;
  bool handlesReleasedOk = true;
  bool refsZeroOk = true;
  bool bridgesDeletedOk = true;
  bool leaseReleasedOk = true;
  bool teardownTimedOut = false;
  int32_t releaseIoReturn = 0;

  bool clean() const
  {
    return unloadOk && handlesReleasedOk && refsZeroOk && bridgesDeletedOk &&
           leaseReleasedOk && !teardownTimedOut;
  }
};

enum class DeliveryReject : uint8_t {
  none = 0,
  cancelledOrTimedOut,
  faultedOrQuarantined,
  bridgeCreateFailed,
  loadPhaseRpmbFailed,
  teardownOrReleaseFailed,
  transportOrMinkFailed,
  serviceNotInvoked,
  invalidResponseLength,
  nonZeroTaStatus,
  zeroToken,
  rpmbZeroReadsDelta,
  rpmbViolationOrError,
  unhandledCallback,
};

struct RoundOutcome {
  int32_t smcStatus = -1;
  int32_t minkResult = -1;
  uint32_t rspLen = 0u;
  uint32_t taStatus = 0xffffffffu;
  bool serviceInvoked = false;
  bool bridgeCreateFailed = false;
  bool cancelled = false;
  bool timedOut = false;
  bool faulted = false;
  bool quarantined = false;
  bool loadPhaseRpmbFailed = false;
  bool teardownClean = true;
  bool leaseReleased = true;
  RoundRpmbCounters rpmb = {};
};

struct DeliveryVerdict {
  bool deliverable = false;
  DeliveryReject reject = DeliveryReject::transportOrMinkFailed;
  int32_t completionStatus = -1;
};

// Strict PR 3 §3.5 delivery gate (evaluated AFTER teardownRound() & lease release):
//   - Rejects any cancellation, timeout, quarantine, bridge create failure, load-phase RPMB failure,
//     or teardown/release failure WITHOUT misreporting bad_rsp_len when service was never invoked.
//   - Accepts ONLY taStatus == 0 (strictly rejects 0xaa00000d and ALL non-zero statuses!).
//   - Requires positive real read-only RPMB delta in THIS round (readsSucceeded > 0).
//   - Rejects any read error, write/partition refusal, malformed frame, or unknown callback.
inline DeliveryVerdict evaluateDeliveryGate(const RoundOutcome &o,
                                            const uint8_t rsp[kDevauthWireBytes],
                                            uint8_t outToken[16])
{
  if (outToken) secureZero(outToken, 16u);
  if (o.cancelled || o.timedOut) {
    return {false, DeliveryReject::cancelledOrTimedOut, -4};
  }
  if (o.loadPhaseRpmbFailed) {
    return {false, DeliveryReject::loadPhaseRpmbFailed, -13};
  }
  if (!o.teardownClean || !o.leaseReleased) {
    return {false, DeliveryReject::teardownOrReleaseFailed, -5};
  }
  if (o.faulted || o.quarantined) {
    return {false, DeliveryReject::faultedOrQuarantined, -5};
  }
  if (o.bridgeCreateFailed) {
    return {false, DeliveryReject::bridgeCreateFailed,
            o.minkResult ? o.minkResult : (o.smcStatus ? o.smcStatus : -5)};
  }
  if (o.rpmb.unhandledCallbacks != 0u) {
    return {false, DeliveryReject::unhandledCallback, -71};
  }
  if (o.smcStatus != 0 || o.minkResult != 0) {
    return {false, DeliveryReject::transportOrMinkFailed, o.minkResult ? o.minkResult : o.smcStatus};
  }
  if (!o.serviceInvoked) {
    return {false, DeliveryReject::serviceNotInvoked, -16};
  }
  if (!rsp || o.rspLen != kDevauthWireBytes) {
    return {false, DeliveryReject::invalidResponseLength, -71};
  }
  if (o.rpmb.readErrors != 0u || o.rpmb.writesRefused != 0u ||
      o.rpmb.partitionsRefused != 0u || o.rpmb.malformedFrames != 0u ||
      o.rpmb.rpmbReadRejected != 0u || o.rpmb.firstFailClass != RpmbFailClass::none) {
    return {false, DeliveryReject::rpmbViolationOrError, -13};
  }
  if (o.rpmb.readsSucceeded == 0u) {
    return {false, DeliveryReject::rpmbZeroReadsDelta, -11};
  }
  const uint32_t taStatus = pianofp::wire::get32(rsp + 0u);
  if (taStatus != 0u) {
    return {false, DeliveryReject::nonZeroTaStatus, static_cast<int32_t>(taStatus)};
  }
  if (cover::allZero16(rsp + 8u)) {
    return {false, DeliveryReject::zeroToken, -74};
  }
  if (outToken) memcpy(outToken, rsp + 8u, 16u);
  return {true, DeliveryReject::none, 0};
}

// ============================================================================
// 5. Read-Only RPMB Listener 0x2000 Batch Planner & Buffer Dispatcher
//    (Shared Upper Pre-Validation + Exact Per-Batch Handoff <= 8192 B)
// ============================================================================

// Shared production single-batch capacity validator matching NativeUfs.cpp:1791-1795 and
// UfsRpmbSession.h (enforces BOTH lower and upper bounds — never loosened).
inline bool validateSingleRpmbBatchCap(uint16_t batchBlocks, uint32_t batchCapBytes,
                                       const ufs_rpmb::DescriptorInfo &desc)
{
  if (!desc.verified || desc.region0Sectors512 == 0u || desc.maxFramesPerTransfer == 0u ||
      desc.maxFramesPerTransfer > ufs_rpmb::kMaxReadBlocks) {
    return false;
  }
  if (batchBlocks == 0u || batchBlocks > ufs_rpmb::kMaxReadBlocks ||
      batchBlocks > desc.maxFramesPerTransfer) {
    return false;
  }
  if (batchCapBytes == 0u || (batchCapBytes % ufs_rpmb::kFrameBytes) != 0u) {
    return false;
  }
  const uint32_t exactBatchBytes = uint32_t(batchBlocks) * ufs_rpmb::kFrameBytes;
  const uint32_t descMaxBytes = uint32_t(desc.maxFramesPerTransfer) * ufs_rpmb::kFrameBytes;
  const uint32_t maxAllowedBytes =
      descMaxBytes < ufs_rpmb::kMaxTransferBytes ? descMaxBytes : ufs_rpmb::kMaxTransferBytes;
  if (batchCapBytes < exactBatchBytes || batchCapBytes > maxAllowedBytes ||
      batchCapBytes > ufs_rpmb::kMaxTransferBytes) {
    return false;
  }
  return true;
}

struct RpmbReadPlan {
  uint32_t totalBlocks = 0u;
  uint32_t maxBatchBlocks = 0u;
  uint32_t batches = 0u;
  uint32_t reqOffset = 0u;
  uint32_t reqBytes = 0u;
  uint32_t rspOffset = kRpmbRspHdrBytes;
  uint32_t rspBytes = 0u;
};

struct RpmbBatchSlice {
  uint32_t reqFrameOffset = 0u;  // Offset inside req scratch buffer (batchIndex * 512)
  uint32_t dstOffset = 0u;       // Offset inside listener SHM buffer (20 + doneBlocks * 512)
  uint16_t blocks = 0u;          // Exact block count for this batch (1..min(16, desc.maxFrames))
  uint32_t batchCapBytes = 0u;   // Exact verified byte range (blocks * 512 <= min(8192, descMax))
};

// Shared production batch planner: validates SHM protocol length, descriptor capacity,
// total block count, overflow-safe request/response offsets, and 24 KiB protocol upper bound.
inline bool planRpmbReadBatches(uint32_t bufLen, uint32_t scratchCap,
                                const ufs_rpmb::DescriptorInfo &desc,
                                uint32_t num, uint32_t reqBufLen, uint32_t off,
                                RpmbReadPlan *out, RpmbFailClass *outFailClass)
{
  if (out) *out = {};
  if (outFailClass) *outFailClass = RpmbFailClass::none;
  if (bufLen < kRpmbShmMinBytes || bufLen > kRpmbShmProtocolBytes ||
      scratchCap < kRpmbReqScratchBytes) {
    if (outFailClass) *outFailClass = RpmbFailClass::boundsReject;
    return false;
  }
  if (!desc.verified || desc.maxFramesPerTransfer == 0u ||
      desc.maxFramesPerTransfer > ufs_rpmb::kMaxReadBlocks ||
      desc.region0Sectors512 == 0u) {
    if (outFailClass) *outFailClass = RpmbFailClass::lowerUfsErr;
    return false;
  }
  if (num == 0u || num > kRpmbMaxFramesPerTzBuf || off < kRpmbReqHdrBytes || off > bufLen) {
    if (outFailClass) *outFailClass = RpmbFailClass::boundsReject;
    return false;
  }

  const uint32_t maxBatchBlocks =
      desc.maxFramesPerTransfer < ufs_rpmb::kMaxReadBlocks
          ? uint32_t(desc.maxFramesPerTransfer)
          : uint32_t(ufs_rpmb::kMaxReadBlocks);
  const uint32_t batches = (num + maxBatchBlocks - 1u) / maxBatchBlocks;
  const uint64_t reqBytes64 = uint64_t(batches) * ufs_rpmb::kFrameBytes;
  const uint64_t reqEnd = uint64_t(off) + reqBytes64;
  const uint64_t rspBytes64 = uint64_t(num) * ufs_rpmb::kFrameBytes;
  const uint64_t rspEnd = uint64_t(kRpmbRspHdrBytes) + rspBytes64;
  if (reqBytes64 == 0u || reqBytes64 > scratchCap || reqEnd < uint64_t(off) || reqEnd > bufLen ||
      rspBytes64 == 0u || rspEnd > bufLen || rspEnd > kRpmbShmMinBytes ||
      rspEnd > kRpmbShmProtocolBytes) {
    if (outFailClass) *outFailClass = RpmbFailClass::boundsReject;
    return false;
  }
  if (reqBufLen != 0u) {
    const uint64_t reqBufEnd = uint64_t(off) + uint64_t(reqBufLen);
    if ((reqBufLen % ufs_rpmb::kFrameBytes) != 0u || uint64_t(reqBufLen) != reqBytes64 ||
        reqBufEnd < uint64_t(off) || reqBufEnd > bufLen) {
      if (outFailClass) *outFailClass = RpmbFailClass::boundsReject;
      return false;
    }
  }

  if (out) {
    out->totalBlocks = num;
    out->maxBatchBlocks = maxBatchBlocks;
    out->batches = batches;
    out->reqOffset = off;
    out->reqBytes = static_cast<uint32_t>(reqBytes64);
    out->rspOffset = kRpmbRspHdrBytes;
    out->rspBytes = static_cast<uint32_t>(rspBytes64);
  }
  return true;
}

// Shared production per-batch slicer used identically by upper pre-validation,
// NativeUfs::readRpmb() execution handoff, and host counterexample tests.
// Always yields 512 <= batchCapBytes == blocks * 512 <= min(8192, desc.maxFramesPerTransfer * 512)
// and dstOffset + batchCapBytes <= min(bufLen, kRpmbShmProtocolBytes).
inline bool computeRpmbBatchSlice(const RpmbReadPlan &plan, uint32_t batchIndex,
                                  uint32_t doneBlocks, uint32_t bufLen,
                                  const ufs_rpmb::DescriptorInfo &desc,
                                  RpmbBatchSlice *out)
{
  if (out) *out = {};
  if (plan.totalBlocks == 0u || plan.batches == 0u || batchIndex >= plan.batches ||
      doneBlocks >= plan.totalBlocks || bufLen < kRpmbShmMinBytes ||
      bufLen > kRpmbShmProtocolBytes) {
    return false;
  }
  const uint32_t remaining = plan.totalBlocks - doneBlocks;
  const uint32_t n32 = remaining < plan.maxBatchBlocks ? remaining : plan.maxBatchBlocks;
  if (n32 == 0u || n32 > ufs_rpmb::kMaxReadBlocks) return false;
  const uint16_t blocks = static_cast<uint16_t>(n32);
  const uint32_t batchCapBytes = uint32_t(blocks) * ufs_rpmb::kFrameBytes;
  if (!validateSingleRpmbBatchCap(blocks, batchCapBytes, desc)) return false;

  const uint64_t reqFrameOff64 = uint64_t(batchIndex) * ufs_rpmb::kFrameBytes;
  const uint64_t dstOff64 =
      uint64_t(plan.rspOffset) + uint64_t(doneBlocks) * ufs_rpmb::kFrameBytes;
  const uint64_t dstEnd64 = dstOff64 + uint64_t(batchCapBytes);
  if (reqFrameOff64 + ufs_rpmb::kFrameBytes > plan.reqBytes ||
      dstEnd64 < dstOff64 || dstEnd64 > bufLen || dstEnd64 > kRpmbShmProtocolBytes ||
      dstEnd64 > uint64_t(plan.rspOffset) + uint64_t(plan.rspBytes)) {
    return false;
  }
  if (out) {
    out->reqFrameOffset = static_cast<uint32_t>(reqFrameOff64);
    out->dstOffset = static_cast<uint32_t>(dstOff64);
    out->blocks = blocks;
    out->batchCapBytes = batchCapBytes;
  }
  return true;
}

template <class ReadBatchFn>
inline int32_t dispatchRpmbListenerBuffer(uint8_t *buf, uint32_t bufLen,
                                          uint8_t *scratch, uint32_t scratchCap,
                                          const ufs_rpmb::DescriptorInfo &desc,
                                          bool readWindowActive,
                                          RoundRpmbCounters &counters,
                                          ReadBatchFn &&readBatchFn)
{
  if (!buf || !scratch) {
    noteFirstRpmbFailClass(counters.firstFailClass, RpmbFailClass::protoPrecheck);
    ++counters.malformedFrames;
    return -1;
  }
  if (bufLen < kRpmbShmMinBytes || bufLen > kRpmbShmProtocolBytes ||
      scratchCap < kRpmbReqScratchBytes) {
    noteFirstRpmbFailClass(counters.firstFailClass, RpmbFailClass::boundsReject);
    ++counters.malformedFrames;
    return -1;
  }
  const uint32_t cmd = pianofp::wire::get32(buf + 0u);

  if (cmd == kRpmbCmdInit) {
    ++counters.inits;
    const uint32_t version = pianofp::wire::get32(buf + 4u);
    int32_t status = 0;
    uint32_t sectors = desc.region0Sectors512;
    uint32_t rel = desc.maxFramesPerTransfer;
    if (version == 0u || !desc.verified || sectors == 0u || rel == 0u) {
      status = -1;
      sectors = 0u;
      rel = 0u;
      if (version == 0u) {
        noteFirstRpmbFailClass(counters.firstFailClass, RpmbFailClass::protoPrecheck);
        ++counters.malformedFrames;
      } else {
        noteFirstRpmbFailClass(counters.firstFailClass, RpmbFailClass::lowerUfsErr);
      }
    }
    const uint32_t outVer = version >= 2u ? 2u : 1u;
    const uint32_t outLen = version >= 2u ? 40u : 20u;
    secureZero(buf, outLen);
    pianofp::wire::put32(buf + 0u, kRpmbCmdInit);
    pianofp::wire::put32(buf + 4u, outVer);
    pianofp::wire::put32(buf + 8u, static_cast<uint32_t>(status));
    pianofp::wire::put32(buf + 12u, sectors);
    pianofp::wire::put32(buf + 16u, rel);
    if (version >= 2u) {
      pianofp::wire::put32(buf + 20u, status == 0 ? kRpmbDevTypeUfs : kRpmbDevTypeNone);
    }
    return 0;
  }

  if (cmd == kRpmbCmdWrite) {
    const uint32_t version = pianofp::wire::get32(buf + 16u);
    noteFirstRpmbFailClass(counters.firstFailClass, RpmbFailClass::protoPrecheck);
    ++counters.writesRefused;
    pianofp::wire::put32(buf + 0u, kRpmbCmdWrite);
    pianofp::wire::put32(buf + 4u, static_cast<uint32_t>(-1));
    pianofp::wire::put32(buf + 8u, 0u);
    pianofp::wire::put32(buf + 12u, kRpmbRspHdrBytes);
    pianofp::wire::put32(buf + 16u, version);
    return 0;
  }

  if (cmd == kRpmbCmdPartition) {
    noteFirstRpmbFailClass(counters.firstFailClass, RpmbFailClass::protoPrecheck);
    ++counters.partitionsRefused;
    pianofp::wire::put32(buf + 0u, kRpmbCmdPartition);
    pianofp::wire::put32(buf + 4u, static_cast<uint32_t>(-1));
    pianofp::wire::put32(buf + 8u, 0u);
    pianofp::wire::put32(buf + 12u, 16u);
    return 0;
  }

  if (cmd != kRpmbCmdRead) {
    noteFirstRpmbFailClass(counters.firstFailClass, RpmbFailClass::protoPrecheck);
    ++counters.malformedFrames;
    return -1;
  }

  ++counters.readsRequested;
  const uint32_t num = pianofp::wire::get32(buf + 4u);
  const uint32_t reqBufLen = pianofp::wire::get32(buf + 8u);
  const uint32_t off = pianofp::wire::get32(buf + 12u);
  const uint32_t version = pianofp::wire::get32(buf + 16u);

  auto writeReadReply = [&](int32_t status, uint32_t resLen) {
    pianofp::wire::put32(buf + 0u, kRpmbCmdRead);
    pianofp::wire::put32(buf + 4u, static_cast<uint32_t>(status));
    pianofp::wire::put32(buf + 8u, status == 0 ? resLen : 0u);
    pianofp::wire::put32(buf + 12u, kRpmbRspHdrBytes);
    pianofp::wire::put32(buf + 16u, version);
    if (status != 0) ++counters.readErrors;
  };

  if (!readWindowActive) {
    noteFirstRpmbFailClass(counters.firstFailClass, RpmbFailClass::lowerUfsErr);
    ++counters.rpmbReadAttempts;
    ++counters.rpmbReadRejected;
    writeReadReply(-1, 0u);
    return 0;
  }

  RpmbReadPlan plan = {};
  RpmbFailClass planFail = RpmbFailClass::none;
  if (!planRpmbReadBatches(bufLen, scratchCap, desc, num, reqBufLen, off, &plan, &planFail)) {
    noteFirstRpmbFailClass(counters.firstFailClass, planFail);
    if (planFail == RpmbFailClass::boundsReject) ++counters.malformedFrames;
    ++counters.rpmbReadAttempts;
    ++counters.rpmbReadRejected;
    writeReadReply(-1, 0u);
    return 0;
  }

  memcpy(scratch, buf + plan.reqOffset, plan.reqBytes);

  uint32_t checkedDone = 0u;
  for (uint32_t i = 0u; i < plan.batches; ++i) {
    RpmbBatchSlice slice = {};
    if (!computeRpmbBatchSlice(plan, i, checkedDone, bufLen, desc, &slice)) {
      noteFirstRpmbFailClass(counters.firstFailClass, RpmbFailClass::boundsReject);
      ++counters.malformedFrames;
      ++counters.rpmbReadAttempts;
      ++counters.rpmbReadRejected;
      secureZero(scratch, plan.reqBytes);
      writeReadReply(-1, 0u);
      return 0;
    }
    const uint8_t *frame = scratch + slice.reqFrameOffset;
    const ufs_rpmb::ReadRequest req {
        frame, ufs_rpmb::kFrameBytes, slice.blocks,
        buf + slice.dstOffset, slice.batchCapBytes,
    };
    const ufs_rpmb::Reject rj = ufs_rpmb::validateReadRequest(req, desc);
    if (rj != ufs_rpmb::Reject::none) {
      if (rj == ufs_rpmb::Reject::writeFrameForbidden) {
        ++counters.writesRefused;
        noteFirstRpmbFailClass(counters.firstFailClass, RpmbFailClass::protoPrecheck);
      } else if (rj == ufs_rpmb::Reject::unknownFrameReqType ||
                 rj == ufs_rpmb::Reject::malformedFrame) {
        ++counters.malformedFrames;
        noteFirstRpmbFailClass(counters.firstFailClass, RpmbFailClass::protoPrecheck);
      } else if (rj == ufs_rpmb::Reject::descriptorNotVerified) {
        noteFirstRpmbFailClass(counters.firstFailClass, RpmbFailClass::lowerUfsErr);
      } else {
        ++counters.malformedFrames;
        noteFirstRpmbFailClass(counters.firstFailClass, RpmbFailClass::boundsReject);
      }
      ++counters.rpmbReadAttempts;
      ++counters.rpmbReadRejected;
      secureZero(scratch, plan.reqBytes);
      writeReadReply(-1, 0u);
      return 0;
    }
    checkedDone += slice.blocks;
  }

  uint32_t done = 0u;
  bool allOk = true;
  for (uint32_t i = 0u; i < plan.batches; ++i) {
    RpmbBatchSlice slice = {};
    if (!computeRpmbBatchSlice(plan, i, done, bufLen, desc, &slice)) {
      noteFirstRpmbFailClass(counters.firstFailClass, RpmbFailClass::boundsReject);
      ++counters.malformedFrames;
      ++counters.rpmbReadAttempts;
      ++counters.rpmbReadRejected;
      allOk = false;
      break;
    }
    ++counters.rpmbReadAttempts;
    uint16_t gotBlocks = 0u;
    // Hand off ONLY this batch's exact verified output range (512 <= batchCapBytes <= 8192).
    const bool ok = readBatchFn(scratch + slice.reqFrameOffset, slice.blocks,
                                buf + slice.dstOffset, slice.batchCapBytes, &gotBlocks);
    if (!ok || gotBlocks != slice.blocks) {
      noteFirstRpmbFailClass(counters.firstFailClass, RpmbFailClass::lowerUfsErr);
      ++counters.rpmbReadRejected;
      allOk = false;
      break;
    }
    ++counters.rpmbReadPassed;
    done += gotBlocks;
  }
  secureZero(scratch, plan.reqBytes);

  if (!allOk || done != plan.totalBlocks) {
    // Scrub ONLY the verified target response range [plan.rspOffset, plan.rspOffset + plan.rspBytes).
    secureZero(buf + plan.rspOffset, plan.rspBytes);
    writeReadReply(-1, 0u);
    return 0;
  }
  ++counters.readsSucceeded;
  writeReadReply(0, plan.rspBytes);
  return 0;
}

// ============================================================================
// 6. Sanitized Diagnostics Snapshot (Zero Sensitive Payloads or Private Paths)
// ============================================================================

enum class BindState : uint8_t {
  disabled = 0,
  pending,
  bound,
  fpOccupied,
  fpLookupFailed,
  ufsUnavailable,
  bindRejected,
  unbound,
};

enum class RoundStage : uint8_t {
  idle = 0,
  bind,
  channel,
  precheck,
  claimLease,
  bridgeCreate,
  qteeSetup,
  taLoad,
  loadRpmbGate,
  devauthInvoke,
  bridgeDelete,
  teardown,
  deliveryGate,
  publish,
  complete,
};

inline void noteFirstFailureStage(RoundStage &first, RoundStage stage)
{
  if (first == RoundStage::idle && stage != RoundStage::idle && stage != RoundStage::complete) {
    first = stage;
  }
}

inline const char *roundStageName(RoundStage s)
{
  switch (s) {
    case RoundStage::idle: return "idle";
    case RoundStage::bind: return "bind";
    case RoundStage::channel: return "channel";
    case RoundStage::precheck: return "precheck";
    case RoundStage::claimLease: return "claim";
    case RoundStage::bridgeCreate: return "bridge_create";
    case RoundStage::qteeSetup: return "qtee_setup";
    case RoundStage::taLoad: return "ta_load";
    case RoundStage::loadRpmbGate: return "load_rpmb";
    case RoundStage::devauthInvoke: return "devauth";
    case RoundStage::bridgeDelete: return "bridge_delete";
    case RoundStage::teardown: return "teardown";
    case RoundStage::deliveryGate: return "delivery_gate";
    case RoundStage::publish: return "publish";
    case RoundStage::complete: return "complete";
  }
  return "unknown";
}

inline const char *poolSlotName(PoolSlotId id)
{
  switch (id) {
    case PoolSlotId::Invoke: return "invoke";
    case PoolSlotId::Callback: return "callback";
    case PoolSlotId::RpmbShm: return "rpmb";
    default: return "none";
  }
}

inline const char *bridgeOpKindName(DmaPool16K::BridgeOpKind k)
{
  switch (k) {
    case DmaPool16K::BridgeOpKind::none: return "none";
    case DmaPool16K::BridgeOpKind::create: return "create";
    case DmaPool16K::BridgeOpKind::destroy: return "delete";
  }
  return "unknown";
}

inline const char *bridgeOpVerdictName(DmaPool16K::BridgeOpVerdict v)
{
  switch (v) {
    case DmaPool16K::BridgeOpVerdict::ok: return "ok";
    case DmaPool16K::BridgeOpVerdict::notIssued: return "not_issued";
    case DmaPool16K::BridgeOpVerdict::confirmedFailed: return "failed";
    case DmaPool16K::BridgeOpVerdict::uncertainQuarantine: return "quarantine";
  }
  return "unknown";
}

// Sanitized bridge operation diagnostic record (stage/slot/issued/verdict/type ONLY;
// NEVER stores or exposes any bridge handle, physical address, or virtual address!).
struct BridgeDiagRecord {
  DmaPool16K::BridgeOpKind op = DmaPool16K::BridgeOpKind::none;
  PoolSlotId slot = PoolSlotId::Count;
  DmaPool16K::BridgeOpVerdict verdict = DmaPool16K::BridgeOpVerdict::ok;
  uint8_t issued = 0u;
  uint32_t smcType = 0u;
};

struct BackendDiagSnapshot {
  uint8_t enabled = 0u;
  uint8_t bound = 0u;
  uint8_t ready = 0u;
  uint8_t faulted = 0u;
  uint8_t quarantined = 0u;
  EnableReject enableReject = EnableReject::backendSwitchOff;
  BindState bindState = BindState::disabled;
  RoundStage lastStage = RoundStage::idle;
  RoundStage firstFailureStage = RoundStage::idle;  // Preserved first fault point; never clobbered
  DeliveryReject lastDeliveryReject = DeliveryReject::none;
  BridgeDiagRecord lastBridgeFail = {};             // Sanitized bridge fail metadata (0 handles/addrs)
  uint8_t lastUnloadOk = 0u;
  uint8_t lastHandlesReleasedOk = 0u;
  uint8_t lastBridgesDeletedOk = 0u;
  uint8_t lastLeaseReleasedOk = 0u;
  uint8_t lastTeardownTimedOut = 0u;
  uint8_t lastLoadRpmbBlocked = 0u;
  uint8_t lastReleaseFailureBlocked = 0u;
  uint8_t suspendDrainTimedOut = 0u;
  uint8_t stopDrainTimedOut = 0u;
  int32_t lastSmcStatus = 0;
  int32_t lastMinkResult = 0;
  int32_t lastClaimIoReturn = 0;
  int32_t lastReleaseIoReturn = 0;
  uint32_t lastTaStatus = 0u;
  uint32_t lastRspLen = 0u;                         // Strictly 0 when vendor service was not invoked
  uint32_t pinnedDmaSlots = 0u;
  uint32_t roundsAttempted = 0u;
  uint32_t roundsServiceInvoked = 0u;  // Rounds where devauth 0x2020 initial invoke SMC was actually issued
  uint32_t roundsGatePassed = 0u;      // Rounds where evaluateDeliveryGate() returned deliverable
  // Successful deliverable completions (status == 0 and delivery gate passed) actually published
  // into the CoverAuth mailbox (excludes rejected, failed, or cancelled completions).
  uint32_t roundsPublished = 0u;
  uint32_t roundsBusSent = 0u;         // Keyboard I2C s5t1 transmissions confirmed on bus
  uint32_t roundsRejected = 0u;
  uint32_t roundsCancelled = 0u;
  uint32_t roundsTimedOut = 0u;
  uint64_t lastSubmittedGen = 0u;
  uint64_t lastCompletedGen = 0u;
  uint64_t cancelledThroughGen = 0u;
  uint64_t cancelledThroughSeq = 0u;
  RpmbFailClass firstRpmbFailClass = RpmbFailClass::none;  // Preserved first RPMB fault class
  uint32_t rpmbReadAttempts = 0u;
  uint32_t rpmbReadPassed = 0u;
  uint32_t rpmbReadRejected = 0u;
  RoundRpmbCounters lastRoundRpmb = {};
  RoundRpmbCounters totalRpmb = {};
};

inline const char *bindStateName(BindState s)
{
  switch (s) {
    case BindState::disabled: return "disabled";
    case BindState::pending: return "pending";
    case BindState::bound: return "bound";
    case BindState::fpOccupied: return "fp_occupied";
    case BindState::fpLookupFailed: return "fp_lookup_failed";
    case BindState::ufsUnavailable: return "ufs_unavailable";
    case BindState::bindRejected: return "bind_rejected";
    case BindState::unbound: return "unbound";
  }
  return "unknown";
}

inline const char *deliveryRejectName(DeliveryReject r)
{
  switch (r) {
    case DeliveryReject::none: return "ok";
    case DeliveryReject::cancelledOrTimedOut: return "cancelled_or_timeout";
    case DeliveryReject::faultedOrQuarantined: return "faulted_or_quarantined";
    case DeliveryReject::bridgeCreateFailed: return "bridge_create_failed";
    case DeliveryReject::loadPhaseRpmbFailed: return "load_rpmb_failed";
    case DeliveryReject::teardownOrReleaseFailed: return "teardown_or_release_failed";
    case DeliveryReject::transportOrMinkFailed: return "smc_or_mink_failed";
    case DeliveryReject::serviceNotInvoked: return "service_not_invoked";
    case DeliveryReject::invalidResponseLength: return "bad_rsp_len";
    case DeliveryReject::nonZeroTaStatus: return "nonzero_ta_status";
    case DeliveryReject::zeroToken: return "zero_token";
    case DeliveryReject::rpmbZeroReadsDelta: return "rpmb_zero_reads";
    case DeliveryReject::rpmbViolationOrError: return "rpmb_error";
    case DeliveryReject::unhandledCallback: return "unhandled_cb";
  }
  return "unknown";
}

// Shared production round-accounting input & updater (called by QteeBackend::runRound() and
// exercised directly by host tests to prevent drift between production and test accounting).
struct RoundAccountingInput {
  bool initialInvokeIssued = false;  // True iff devauth 0x2020 initial invoke SMC actually issued
  bool gatePassed = false;           // True iff evaluateDeliveryGate() returned deliverable
  bool publishSucceeded = false;     // True iff CoverAuth::publishCompletion() returned true
  bool cancelled = false;
  bool timedOut = false;
  bool loadPhaseRpmbBlocked = false;
  RoundStage finalStage = RoundStage::idle;
  RoundStage firstFailureStage = RoundStage::idle;
  DeliveryReject deliveryReject = DeliveryReject::none;
  BridgeDiagRecord bridgeFail = {};
  int32_t smcStatus = 0;
  int32_t minkResult = 0;
  int32_t claimIoReturn = 0;
  uint32_t observedTaStatus = 0xffffffffu;
  uint32_t rspLen = 0u;
  uint64_t completedGen = 0u;
  TeardownOutcome teardown = {};
  RoundRpmbCounters roundRpmb = {};
};

inline void recordRoundAccounting(BackendDiagSnapshot &diag, const RoundAccountingInput &in)
{
  const bool deliverablePublished = in.gatePassed && in.publishSucceeded;
  ++diag.roundsAttempted;
  if (in.initialInvokeIssued) ++diag.roundsServiceInvoked;
  if (in.gatePassed) ++diag.roundsGatePassed;
  if (deliverablePublished) ++diag.roundsPublished;
  diag.lastStage = deliverablePublished ? RoundStage::complete : in.finalStage;
  diag.firstFailureStage = deliverablePublished ? RoundStage::idle : in.firstFailureStage;
  diag.lastDeliveryReject = in.deliveryReject;
  diag.lastBridgeFail = deliverablePublished ? BridgeDiagRecord{} : in.bridgeFail;
  diag.lastSmcStatus = in.smcStatus;
  diag.lastMinkResult = in.minkResult;
  diag.lastClaimIoReturn = in.claimIoReturn;
  diag.lastReleaseIoReturn = in.teardown.releaseIoReturn;
  // Strictly 0 response length & 0xffffffff sentinel TA status when vendor service was not invoked.
  diag.lastRspLen = in.initialInvokeIssued ? in.rspLen : 0u;
  diag.lastTaStatus = in.initialInvokeIssued ? in.observedTaStatus : 0xffffffffu;
  diag.lastUnloadOk = in.teardown.unloadOk ? 1u : 0u;
  diag.lastHandlesReleasedOk = in.teardown.handlesReleasedOk ? 1u : 0u;
  diag.lastBridgesDeletedOk = in.teardown.bridgesDeletedOk ? 1u : 0u;
  diag.lastLeaseReleasedOk = in.teardown.leaseReleasedOk ? 1u : 0u;
  diag.lastTeardownTimedOut = in.teardown.teardownTimedOut ? 1u : 0u;
  diag.lastLoadRpmbBlocked = in.loadPhaseRpmbBlocked ? 1u : 0u;
  diag.lastReleaseFailureBlocked =
      (!in.teardown.clean() || !in.teardown.leaseReleasedOk) ? 1u : 0u;
  diag.lastCompletedGen = in.completedGen;
  diag.lastRoundRpmb = in.roundRpmb;
  accumulateRpmbCounters(diag.totalRpmb, in.roundRpmb);
  noteFirstRpmbFailClass(diag.firstRpmbFailClass, in.roundRpmb.firstFailClass);
  diag.rpmbReadAttempts = diag.totalRpmb.rpmbReadAttempts;
  diag.rpmbReadPassed = diag.totalRpmb.rpmbReadPassed;
  diag.rpmbReadRejected = diag.totalRpmb.rpmbReadRejected;
  if (deliverablePublished) {
    // Successful deliverable completion published into mailbox; roundsBusSent increments on bus send.
  } else if (in.cancelled) {
    ++diag.roundsCancelled;
  } else if (in.timedOut) {
    ++diag.roundsTimedOut;
  } else {
    ++diag.roundsRejected;
  }
}

// ============================================================================
// 7. Per-ConnectionGen Budget, Monotonic Cancellation & Last-User Unbind Machine
// ============================================================================

struct ActiveJobRecord {
  cover::AuthJob job = {};
  uint64_t deadlineMs = 0u;
  uint64_t jobSeq = 0u;
};

enum class StopDrainAction : uint8_t {
  callerUnbindsNow = 0,
  timedOutWorkerOwnsUnbind = 1,
  alreadyUnbound = 2,
};

// Synchronized strictly under workerLock_ (short critical sections only).
class BackendCoordinator {
 public:
  void reset()
  {
    stopping_ = false;
    suspended_ = false;
    faulted_ = false;
    boundReady_ = false;
    hasPending_ = false;
    inFlight_ = false;
    workerExited_ = true;
    unbindClaimed_ = false;
    suspendDrainTimedOut_ = false;
    stopDrainTimedOut_ = false;
    lastSubmittedGen_ = 0u;
    nextJobSeq_ = 1u;
    activeSeq_ = 0u;
    activeId_ = {};
    cancelledThroughGen_ = 0u;
    cancelledThroughSeq_ = 0u;
    secureZero(&pending_, sizeof(pending_));
  }

  void markWorkerStarted()
  {
    workerExited_ = false;
    unbindClaimed_ = false;
  }

  void setBoundReady(bool ready) { boundReady_ = ready && !stopping_ && !faulted_; }
  bool isBoundReady() const { return boundReady_ && !stopping_ && !faulted_; }
  bool isReady() const { return boundReady_ && !stopping_ && !suspended_ && !faulted_; }
  bool isStopping() const { return stopping_; }
  bool isSuspended() const { return suspended_; }
  bool isFaulted() const { return faulted_; }
  bool hasPending() const { return hasPending_; }
  bool isInFlight() const { return inFlight_; }
  bool isWorkerExited() const { return workerExited_; }
  bool isUnbindClaimed() const { return unbindClaimed_; }
  bool suspendDrainTimedOut() const { return suspendDrainTimedOut_; }
  bool stopDrainTimedOut() const { return stopDrainTimedOut_; }
  uint64_t lastSubmittedGen() const { return lastSubmittedGen_; }
  uint64_t cancelledThroughGen() const { return cancelledThroughGen_; }
  uint64_t cancelledThroughSeq() const { return cancelledThroughSeq_; }

  void latchFaulted()
  {
    faulted_ = true;
    boundReady_ = false;
    clearPendingLocked();
    advanceCancelAllLocked();
  }

  void setSuspended(bool on)
  {
    if (on) {
      suspended_ = true;
      clearPendingLocked();
      advanceCancelAllLocked();
    } else if (!stopping_ && !faulted_) {
      // Resuming from sleep or unblank NEVER clears cancelledThroughGen_/cancelledThroughSeq_
      // and NEVER resets lastSubmittedGen_ (same generation cannot re-submit!).
      suspended_ = false;
    }
  }

  // Called when suspendAndDrain() timed out while worker was still in flight:
  // permanently quarantines the backend (forbids subsequent auth) WITHOUT unbinding UFS early.
  void onSuspendDrainTimeout()
  {
    suspendDrainTimedOut_ = true;
    latchFaulted();
  }

  // Blank cancels/blocks current round without resetting generation budget; unblank re-enables
  // future new physical generations if not stopped or quarantined.
  void onBlank() { setSuspended(true); }
  void onUnblank() { setSuspended(false); }

  void requestStop()
  {
    stopping_ = true;
    suspended_ = true;
    boundReady_ = false;
    clearPendingLocked();
    advanceCancelAllLocked();
  }

  // Last-user single-unbind arbiter (caller side of stopAndDrain, under workerLock_):
  //   - If worker already exited and unbind not yet claimed -> caller claims sole unbind.
  //   - If stopAndDrain timed out while worker is still running -> latch fault/quarantine and
  //     forbid early unbind; worker will execute sole unbind when it exits!
  StopDrainAction decideStopUnbind()
  {
    if (unbindClaimed_) return StopDrainAction::alreadyUnbound;
    if (workerExited_) {
      unbindClaimed_ = true;
      return StopDrainAction::callerUnbindsNow;
    }
    stopDrainTimedOut_ = true;
    latchFaulted();
    return StopDrainAction::timedOutWorkerOwnsUnbind;
  }

  // Last-user single-unbind arbiter (worker exit path, under workerLock_):
  // Returns true iff this exiting worker is the sole last user responsible for unbinding UFS.
  bool onWorkerExit()
  {
    workerExited_ = true;
    if (stopping_ && !unbindClaimed_) {
      unbindClaimed_ = true;
      return true;
    }
    return false;
  }

  // O(1) non-blocking submit from serve() thread (under short workerLock_).
  // Propagates CoverAuth's exact original handshake absolute deadline (job.deadlineMs) —
  // NEVER extends it via nowMs + kHandshakeBudgetMs! Rejects already-expired or zero deadlines.
  bool submit(const cover::AuthJob &job, uint64_t nowMs)
  {
    if (!isReady() || hasPending_ || inFlight_) return false;
    if (!job.id.valid() || job.stage != cover::AuthStage::offlineToken) return false;
    if (cover::allZero16(job.uid) || cover::allZero16(job.challenge)) return false;
    if (job.deadlineMs == 0u || nowMs >= job.deadlineMs) return false;
    if (job.id.connectionGen <= lastSubmittedGen_ ||
        job.id.connectionGen <= cancelledThroughGen_) {
      return false;
    }

    lastSubmittedGen_ = job.id.connectionGen;
    pending_.job = job;
    pending_.deadlineMs = job.deadlineMs;
    pending_.jobSeq = nextJobSeq_++;
    hasPending_ = true;
    return true;
  }

  // O(1) non-blocking monotonic cancel from serve() thread (under short workerLock_).
  void cancel(cover::AuthRequestId id)
  {
    if (id.valid()) {
      if (id.connectionGen > cancelledThroughGen_) cancelledThroughGen_ = id.connectionGen;
      if (hasPending_ && pending_.job.id == id) {
        if (pending_.jobSeq > cancelledThroughSeq_) cancelledThroughSeq_ = pending_.jobSeq;
        clearPendingLocked();
      }
      if (inFlight_ && activeId_ == id) {
        if (activeSeq_ > cancelledThroughSeq_) cancelledThroughSeq_ = activeSeq_;
      }
    } else {
      clearPendingLocked();
      advanceCancelAllLocked();
    }
  }

  // Worker pops next pending job (under short workerLock_).
  bool takePending(ActiveJobRecord *out)
  {
    if (!out || !hasPending_ || inFlight_ || !isReady()) return false;
    if (pending_.jobSeq <= cancelledThroughSeq_ ||
        pending_.job.id.connectionGen <= cancelledThroughGen_) {
      clearPendingLocked();
      return false;
    }
    *out = pending_;
    secureZero(&pending_, sizeof(pending_));
    hasPending_ = false;
    inFlight_ = true;
    activeSeq_ = out->jobSeq;
    activeId_ = out->job.id;
    return true;
  }

  // Monotonic per-jobSeq / per-connectionGen cancellation check (never cleared by resume!).
  bool isJobCancelled(uint64_t jobSeq, uint64_t connectionGen) const
  {
    return stopping_ || suspended_ || faulted_ || !inFlight_ || jobSeq == 0u ||
           activeSeq_ != jobSeq || jobSeq <= cancelledThroughSeq_ ||
           connectionGen <= cancelledThroughGen_;
  }

  bool finishJob(uint64_t jobSeq)
  {
    if (!inFlight_ || jobSeq == 0u || activeSeq_ != jobSeq) return false;
    inFlight_ = false;
    activeSeq_ = 0u;
    activeId_ = {};
    return true;
  }

  // Shared production completion + scrub helper (under workerLock_):
  // Always extracts the original non-zero jobSeq and completes finishJob() FIRST,
  // then scrubs the entire ActiveJobRecord to zero so inFlight_ can never stick.
  bool finishAndScrubActiveJob(ActiveJobRecord &rec)
  {
    const uint64_t seq = rec.jobSeq;
    const bool ok = finishJob(seq);
    secureZero(&rec, sizeof(rec));
    return ok;
  }

 private:
  void clearPendingLocked()
  {
    secureZero(&pending_, sizeof(pending_));
    hasPending_ = false;
  }

  void advanceCancelAllLocked()
  {
    if (lastSubmittedGen_ > cancelledThroughGen_) cancelledThroughGen_ = lastSubmittedGen_;
    if (inFlight_ && activeSeq_ > cancelledThroughSeq_) cancelledThroughSeq_ = activeSeq_;
  }

  bool stopping_ = false;
  bool suspended_ = false;
  bool faulted_ = false;
  bool boundReady_ = false;
  bool hasPending_ = false;
  bool inFlight_ = false;
  bool workerExited_ = true;
  bool unbindClaimed_ = false;
  bool suspendDrainTimedOut_ = false;
  bool stopDrainTimedOut_ = false;
  uint64_t lastSubmittedGen_ = 0u;
  uint64_t nextJobSeq_ = 1u;
  uint64_t activeSeq_ = 0u;
  cover::AuthRequestId activeId_ = {};
  uint64_t cancelledThroughGen_ = 0u;
  uint64_t cancelledThroughSeq_ = 0u;
  ActiveJobRecord pending_ = {};
};

}  // namespace cover::auth

#endif  // DRIVERS_BOARD_PIANO_KEYBOARD_COVER_AUTH_BACKEND_H
