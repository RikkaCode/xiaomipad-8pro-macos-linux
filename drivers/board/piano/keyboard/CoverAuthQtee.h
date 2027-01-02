// SPDX-License-Identifier: BSD-2-Clause-Patent
// Kernel-side offline WN8030 authentication worker and QTEE/NativeUfs adapter.
// Default OFF: performs zero IORegistry queries, allocates zero DMA, spawns zero
// worker threads, and preserves exact upstream PianoKeyboard::start() ordering.
#ifndef DRIVERS_BOARD_PIANO_KEYBOARD_COVER_AUTH_QTEE_H
#define DRIVERS_BOARD_PIANO_KEYBOARD_COVER_AUTH_QTEE_H

#include <IOKit/IOLocks.h>
#include <stdint.h>

#include "CoverAuthBackend.h"

class IOService;
class IOBufferMemoryDescriptor;

namespace cover::auth {

class QteeBackend {
 public:
  QteeBackend() = default;
  QteeBackend(const QteeBackend &) = delete;
  QteeBackend &operator=(const QteeBackend &) = delete;
  ~QteeBackend()
  {
    stopAndDrain(nullptr, kStopDrainBudgetMs);
    destroyLock();
  }

  // Pure boot-arg/build pre-check with ZERO IORegistry queries. Returns true ONLY when
  // explicit opt-in switches and verified embedded TA are all present and piano-fp is off.
  static bool precheckEnabled(uint32_t backendBootArg, bool coverAuthEnabled);

  // Starts the preallocated 16 KiB DMA pool and auth worker thread when precheck passes.
  // Never reports ready until worker completes single-use NativeUfs runtime binding after
  // registerService() publishes PianoKeyboard. Returns false with zero side effects if OFF.
  bool start(IOService *owner, cover::CoverAuth *auth,
             uint32_t backendBootArg, bool coverAuthEnabled,
             void (*wakeServeFn)(void *ctx), void *wakeServeCtx);

  bool active() const { return active_; }
  bool faulted() const { return __atomic_load_n(&faultedAtomic_, __ATOMIC_ACQUIRE) != 0u; }

  // O(1) atomic cancel signal safe to invoke from PianoKeyboard::stop().
  void cancelFromStop()
  {
    __atomic_store_n(&stopAtomic_, 1u, __ATOMIC_RELEASE);
    __atomic_store_n(&suspendedAtomic_, 1u, __ATOMIC_RELEASE);
  }

  // Called on display blank/unblank (serve() thread ONLY): blank cancels & suspends without
  // resetting generation budget; unblank re-enables subsequent new physical generations.
  void onBlank(cover::CoverAuth *auth);
  void onUnblank();

  // Called from PianoKeyboard::sleepPark() (serve() thread ONLY): blocks new submissions,
  // cancels active round, and drains within bounded budget (<= 400 ms); timeout quarantines.
  void suspendAndDrain(cover::CoverAuth *auth, uint32_t timeoutMs = kSleepDrainBudgetMs);
  void resumeFromSleep();

  // Called from PianoKeyboard::threadMain() BEFORE CoverAuth::stop(), releaseResources(),
  // and keyboard->release(): detaches provider, drains worker, and arbitrates last-user unbind.
  void stopAndDrain(cover::CoverAuth *auth, uint32_t timeoutMs = kStopDrainBudgetMs);

  // Non-blocking sanitized IORegistry diagnostic publisher (serve() thread ONLY).
  void publishDiag(IOService *owner, uint32_t busSentCount = 0u);

  // Lock-protected copy of sanitized diagnostics snapshot.
  BackendDiagSnapshot snapshotDiag();

  // Called from PianoKeyboard::free() ONLY after workerExited_ is confirmed under workerLock_.
  void destroyLock();

 private:
  static constexpr unsigned kMaxTrackedMaps = 32u;

  struct MinkDiag {
    int32_t smcStatus = 0;
    int32_t minkResult = 0;
    uint16_t callbacks = 0u;
    bool unhandledCb = false;
    bool faulted = false;
    bool cancelled = false;
    bool timedOut = false;
  };

  static void workerEntry(void *arg, wait_result_t);
  void workerMain();
  bool bindStartupBounded();
  void runRound(const ActiveJobRecord &rec);
  bool drainRoundLocked(uint32_t timeoutMs);
  bool preallocatePool();
  void freeUnpinnedPool();
  bool tryBindNativeUfsOnce(IOService *owner, BindState *outState);
  void unbindNativeUfs();
  bool checkChannelStillFree(BindState *outFailState = nullptr) const;
  bool isCurrentJobCancelled(uint64_t jobSeq, uint64_t connectionGen);
  void mirrorCancelWatermarksLocked();
  void bumpDiagLocked();

  bool bridgeSlot(PoolSlotId id, const DeadlineBudget &budget, int32_t *outSmc, int32_t *outType,
                  BridgeDiagRecord *outFail);
  bool unbridgeSlot(PoolSlotId id, const DeadlineBudget &tdBudget, BridgeDiagRecord *outFail);
  bool runMinkCall(const pianofp::wire::Call &call, const DeadlineBudget &budget,
                   MinkDiag &diag, bool allowRpmbCallbacks, bool allowBusyResubmit,
                   bool *outInitialSmcIssued = nullptr);
  int32_t dispatchCallback(const pianofp::wire::Message &msg, const DeadlineBudget &budget,
                           MinkDiag &diag, bool allowRpmbCallbacks);
  void noteLocalRelease(uint32_t id);
  int findLiveMap(uint32_t id) const;
  bool addLiveMap(uint32_t id);
  TeardownOutcome teardownRound(const ufs_rpmb::OwnerProof &proof,
                                const ufs_rpmb::LeaseToken &lease,
                                bool hasLease,
                                uint64_t handshakeDeadlineMs,
                                BridgeDiagRecord *outBridgeFail);

  // Non-blocking O(1) CoverAuth::AuthProvider thunks (serve() thread ONLY).
  static cover::AuthCapabilities capabilitiesThunk(void *ctx);
  static bool submitThunk(void *ctx, const cover::AuthJob &job);
  static void cancelThunk(void *ctx, cover::AuthRequestId id);
  static bool roundCancelThunk(void *ctx);
  static bool teardownCancelThunk(void *ctx);

  IOService *owner_ = nullptr;
  IOService *ufsService_ = nullptr;
  cover::CoverAuth *auth_ = nullptr;
  void (*wakeServeFn_)(void *ctx) = nullptr;
  void *wakeServeCtx_ = nullptr;
  IOLock *workerLock_ = nullptr;

  bool active_ = false;
  uint32_t wakeEvent_ = 0u;
  uint32_t drainEvent_ = 0u;
  volatile uint32_t readyAtomic_ = 0u;
  volatile uint32_t faultedAtomic_ = 0u;
  volatile uint32_t stopAtomic_ = 0u;
  volatile uint32_t suspendedAtomic_ = 0u;
  volatile uint64_t activeJobSeqAtomic_ = 0u;
  volatile uint64_t activeJobGenAtomic_ = 0u;
  volatile uint64_t cancelledThroughSeqAtomic_ = 0u;
  volatile uint64_t cancelledThroughGenAtomic_ = 0u;
  volatile uint32_t diagSeqAtomic_ = 0u;
  uint32_t publishedDiagSeq_ = 0u;
  uint32_t publishedBusSent_ = 0u;

  ufs_rpmb::OwnerBindOut bindCred_ = {};
  bool ufsBound_ = false;

  BackendCoordinator coord_ = {};
  BackendDiagSnapshot diag_ = {};
  DmaPool16K pool_ = {};
  IOBufferMemoryDescriptor *poolMem_[DmaPool16K::kSlotCount] = {};
  uint8_t *rpmbScratch_ = nullptr;

  // Worker-exclusive per-round QTEE/RPMB state (never touched by serve() thread).
  uint32_t clientEnv_ = 0u;
  uint32_t loaderObj_ = 0u;
  uint32_t registerObj_ = 0u;
  uint32_t taObj_ = 0u;
  bool taLoaded_ = false;
  bool rpmbArmed_ = false;
  bool rpmbAcceptingOps_ = false;
  bool rpmbReadWindow_ = false;
  uint32_t rpmbNextMap_ = kRpmbMapBase;
  uint32_t rpmbMemRefs_ = 0u;
  uint32_t rpmbCboRefs_ = 0u;
  uint32_t rpmbMapRefs_ = 0u;
  uint32_t rpmbLiveMaps_[kMaxTrackedMaps] = {};
  uint32_t rpmbLiveMapRefs_[kMaxTrackedMaps] = {};
  ufs_rpmb::DescriptorInfo roundDesc_ = {};
  ufs_rpmb::OwnerProof roundProof_ = {};
  ufs_rpmb::LeaseToken roundLease_ = {};
  uint64_t roundWorkDeadlineMs_ = 0u;
  RoundRpmbCounters roundRpmb_ = {};
  bool roundUfsQuarantined_ = false;
  uint8_t roundDistName_[256] = {};
  uint8_t roundReqBuf_[kDevauthWireBytes] = {};
  uint8_t roundRspInBuf_[kDevauthWireBytes] = {};
  uint8_t roundReqOutBuf_[kDevauthWireBytes] = {};
  uint8_t roundRspOutBuf_[kDevauthWireBytes] = {};
};

}  // namespace cover::auth

#endif  // DRIVERS_BOARD_PIANO_KEYBOARD_COVER_AUTH_QTEE_H
