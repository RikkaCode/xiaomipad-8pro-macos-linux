// SPDX-License-Identifier: BSD-2-Clause-Patent
// EL1 kernel adapter for WN8030 offline authentication (PR 3).
// Reuses in-tree PianoFingerprintWire.h, PianoFingerprintMemory.h, Sm8750ScmLock.h,
// CoverAuth.h, CoverAuthBackend.h, and NativeUfs's restricted callPlatformFunction
// runtime binding (zero public raw RPMB C ABI, zero edits outside 2 modules).
#define SM8750_SCM_LOCK_KERNEL 1
#include "CoverAuthQtee.h"

#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <kern/clock.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <pexpert/pexpert.h>

#include "../fingerprint/PianoFingerprintMemory.h"

extern "C" {
extern unsigned long gPhysBase, gPhysSize;
}

#if defined(PIANO_KEYBOARD_HAS_EMBEDDED_DEVAUTH_TA) && PIANO_KEYBOARD_HAS_EMBEDDED_DEVAUTH_TA == 1
#include "CoverDevauthImageGenerated.h"
static_assert(kEmbeddedDevauthImagePresent, "embedded devauth image must mark present");
static_assert(kEmbeddedDevauthImageSize == cover::auth::kPinnedDevauthTaBytes,
              "embedded devauth image size mismatch");
static_assert(sizeof(kEmbeddedDevauthImage) == cover::auth::kPinnedDevauthTaBytes,
              "embedded devauth image must have zero padding");
namespace {
inline constexpr bool hasEmbeddedDevauthTa() { return true; }
inline constexpr const uint8_t *embeddedDevauthTaData() { return kEmbeddedDevauthImage; }
inline constexpr uint32_t embeddedDevauthTaSize() { return kEmbeddedDevauthImageSize; }
}  // namespace
#else
namespace {
inline constexpr bool hasEmbeddedDevauthTa() { return false; }
inline constexpr const uint8_t *embeddedDevauthTaData() { return nullptr; }
inline constexpr uint32_t embeddedDevauthTaSize() { return 0u; }
}  // namespace
#endif

namespace cover::auth {
namespace {

// Kext-local SCM lock descriptor referencing Sm8750Gpu::sm8750_scm_owner ("KAUT").
// Acquired EXCLUSIVELY via tryAcquireScmNonPreemptive(); sm8750_scm_kernel_take() is NEVER called.
SM8750_SCM_KERNEL_LOCK(gKeyboardAuthScmLock, kScmTagKeyboardAuth, "PianoKeyboard");

uint64_t kernelNowMs(void *)
{
  uint64_t ns = 0u;
  absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
  return ns / 1000000ULL;
}

void kernelSleepMs(uint32_t ms)
{
  if (ms) IOSleep(ms);
}

bool isSecureObject(uint32_t id)
{
  return id > pianofp::wire::kRoot && (id & pianofp::wire::kPrimordial) == 0u;
}

void syncDmaRange(void *data, uint32_t bytes)
{
  if (!data || !bytes) return;
#if defined(__aarch64__)
  uint64_t ctr = 0u;
  __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
  const uintptr_t stride = uintptr_t(4u) << ((ctr >> 16) & 15u);
  const uintptr_t start = reinterpret_cast<uintptr_t>(data);
  for (uintptr_t p = start & ~(stride - 1u); p < start + bytes; p += stride) {
    __asm__ volatile("dc civac, %0" : : "r"(p) : "memory");
  }
  __asm__ volatile("dsb sy" : : : "memory");
#else
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
#endif
}

pianofp::wire::SmcResult kernelSmcOnce(const pianofp::wire::SmcArgs &args, uint64_t session)
{
  if (isForbiddenSmc(args.fn)) return {-1, 0u, 0u, 0u, 0u};
#if defined(__aarch64__)
  register uint64_t x0 __asm__("x0") = args.fn;
  register uint64_t x1 __asm__("x1") = args.info;
  register uint64_t x2 __asm__("x2") = args.a;
  register uint64_t x3 __asm__("x3") = args.b;
  register uint64_t x4 __asm__("x4") = args.c;
  register uint64_t x5 __asm__("x5") = args.d;
  register uint64_t x6 __asm__("x6") = session;
  register uint64_t x7 __asm__("x7") = 0u;
  __asm__ volatile("smc #0"
                   : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3), "+r"(x4), "+r"(x5), "+r"(x6), "+r"(x7)
                   :
                   : "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "memory");
  return {static_cast<int64_t>(x0), x1, x2, x3, x6};
#else
  (void)session;
  return {-1, 0u, 0u, 0u, 0u};
#endif
}

void drainWaitq()
{
  for (unsigned n = 0u; n != 16u; ++n) {
    const auto ctx = kernelSmcOnce({pianofp::wire::kWaitContextFn, 0u, 0u, 0u, 0u, 0u}, 0u);
    if (ctx.status || !static_cast<uint32_t>(ctx.x3)) break;
  }
}

pianofp::wire::SmcResult callSmcBounded(const pianofp::wire::SmcArgs &request,
                                        const DeadlineBudget &budget,
                                        bool allowBusyResubmit,
                                        bool *outCancelled,
                                        bool *outTimedOut,
                                        bool *outPendingInTz,
                                        bool *outInitialSmcIssued = nullptr)
{
  if (outCancelled) *outCancelled = false;
  if (outTimedOut) *outTimedOut = false;
  if (outPendingInTz) *outPendingInTz = false;
  if (outInitialSmcIssued) *outInitialSmcIssued = false;
  if (isForbiddenSmc(request.fn)) return {-1, 0u, 0u, 0u, 0u};
  if (budget.cancelled()) {
    if (outCancelled) *outCancelled = true;
    return {-1, 0u, 0u, 0u, 0u};
  }
  if (budget.expired(kernelNowMs(nullptr))) {
    if (outTimedOut) *outTimedOut = true;
    return {-1, 0u, 0u, 0u, 0u};
  }

  pianofp::wire::SmcArgs active = request;
  pianofp::wire::SmcResult result = {};
  bool waiting = false;
  bool issued = false;

  for (unsigned retry = 0u; retry != 1000u; ++retry) {
    if (budget.cancelled()) {
      if (outCancelled) *outCancelled = true;
      if (outPendingInTz && issued) *outPendingInTz = true;
      return result;
    }
    if (budget.expired(kernelNowMs(nullptr))) {
      if (outTimedOut) *outTimedOut = true;
      if (outPendingInTz && issued) *outPendingInTz = true;
      return result;
    }

    if (outInitialSmcIssued && !issued) *outInitialSmcIssued = true;
    issued = true;
    result = kernelSmcOnce(active, 0u);
    pianofp::wire::SmcArgs resume = active;
    resume.fn = 1u;
    for (unsigned n = 0u; result.status == 1 && n < 100000u; ++n) {
      if (budget.cancelled()) {
        if (outCancelled) *outCancelled = true;
        if (outPendingInTz) *outPendingInTz = true;
        return result;
      }
      if (budget.expired(kernelNowMs(nullptr))) {
        if (outTimedOut) *outTimedOut = true;
        if (outPendingInTz) *outPendingInTz = true;
        return result;
      }
      result = kernelSmcOnce(resume, result.session);
    }

    if (result.status != 2 && result.status != -12) break;
    if (result.status == -12 && !waiting && !allowBusyResubmit) {
      if (outPendingInTz) *outPendingInTz = true;
      return result;
    }
    kernelSleepMs(1u);
    if (result.status == 2) {
      waiting = true;
      drainWaitq();
      active = {pianofp::wire::kWaitResumeFn, 1u, result.result, 0u, 0u, 0u};
    }
  }
  if (waiting && result.status == -12) result.status = 2;
  if (outPendingInTz && (result.status > 0 || (waiting && result.status != 0))) {
    *outPendingInTz = true;
  }
  return result;
}

bool readFpBootArgOn()
{
  unsigned fpArg = 0u;
  const bool fpParsed = PE_parse_boot_argn("piano-fp", &fpArg, sizeof(fpArg));
  return fpParsed && fpArg != 0u;
}

void inspectFingerprintState(bool *outFpBootArgOn, bool *outLookupOk, bool *outServicePresent)
{
  *outFpBootArgOn = readFpBootArgOn();
  *outLookupOk = false;
  *outServicePresent = false;
  if (*outFpBootArgOn) return;
  OSDictionary *match = IOService::serviceMatching("PianoFingerprint");
  if (!match) return;
  *outLookupOk = true;
  IOService *fp = IOService::copyMatchingService(match);
  match->release();
  if (fp) {
    *outServicePresent = true;
    fp->release();
  }
}

}  // namespace

bool QteeBackend::precheckEnabled(uint32_t backendBootArg, bool coverAuthEnabled)
{
  unsigned ufsRpmbRo = 0u;
  PE_parse_boot_argn("native-ufs-rpmb-ro", &ufsRpmbRo, sizeof(ufsRpmbRo));
  const BackendPrecheckConfig cfg = {
      backendBootArg,
      coverAuthEnabled,
      ufsRpmbRo,
      hasEmbeddedDevauthTa(),
      readFpBootArgOn(),
  };
  return shouldStartBackendPrecheck(cfg).enabled;
}

void QteeBackend::mirrorCancelWatermarksLocked()
{
  __atomic_store_n(&cancelledThroughSeqAtomic_, coord_.cancelledThroughSeq(), __ATOMIC_RELEASE);
  __atomic_store_n(&cancelledThroughGenAtomic_, coord_.cancelledThroughGen(), __ATOMIC_RELEASE);
  __atomic_store_n(&suspendedAtomic_, coord_.isSuspended() ? 1u : 0u, __ATOMIC_RELEASE);
  __atomic_store_n(&faultedAtomic_, coord_.isFaulted() ? 1u : 0u, __ATOMIC_RELEASE);
  __atomic_store_n(&readyAtomic_, coord_.isBoundReady() ? 1u : 0u, __ATOMIC_RELEASE);
  diag_.cancelledThroughGen = coord_.cancelledThroughGen();
  diag_.cancelledThroughSeq = coord_.cancelledThroughSeq();
  diag_.faulted = coord_.isFaulted() ? 1u : 0u;
  diag_.ready = coord_.isReady() ? 1u : 0u;
}

void QteeBackend::bumpDiagLocked()
{
  __atomic_add_fetch(&diagSeqAtomic_, 1u, __ATOMIC_RELEASE);
}

bool QteeBackend::isCurrentJobCancelled(uint64_t jobSeq, uint64_t connectionGen)
{
  if (!workerLock_) return true;
  IOLockLock(workerLock_);
  const bool cancelled = coord_.isJobCancelled(jobSeq, connectionGen);
  IOLockUnlock(workerLock_);
  return cancelled;
}

bool QteeBackend::roundCancelThunk(void *ctx)
{
  auto *self = static_cast<QteeBackend *>(ctx);
  if (__atomic_load_n(&self->stopAtomic_, __ATOMIC_ACQUIRE) != 0u ||
      __atomic_load_n(&self->suspendedAtomic_, __ATOMIC_ACQUIRE) != 0u ||
      __atomic_load_n(&self->faultedAtomic_, __ATOMIC_ACQUIRE) != 0u) {
    return true;
  }
  const uint64_t seq = __atomic_load_n(&self->activeJobSeqAtomic_, __ATOMIC_ACQUIRE);
  const uint64_t gen = __atomic_load_n(&self->activeJobGenAtomic_, __ATOMIC_ACQUIRE);
  const uint64_t cSeq = __atomic_load_n(&self->cancelledThroughSeqAtomic_, __ATOMIC_ACQUIRE);
  const uint64_t cGen = __atomic_load_n(&self->cancelledThroughGenAtomic_, __ATOMIC_ACQUIRE);
  return seq == 0u || seq <= cSeq || gen <= cGen;
}

bool QteeBackend::teardownCancelThunk(void *ctx)
{
  auto *self = static_cast<QteeBackend *>(ctx);
  return __atomic_load_n(&self->stopAtomic_, __ATOMIC_ACQUIRE) != 0u;
}

bool QteeBackend::checkChannelStillFree(BindState *outFailState) const
{
  bool fpArg = false, lookupOk = false, fpPresent = false;
  inspectFingerprintState(&fpArg, &lookupOk, &fpPresent);
  if (fpArg || fpPresent) {
    if (outFailState) *outFailState = BindState::fpOccupied;
    return false;
  }
  if (!lookupOk) {
    if (outFailState) *outFailState = BindState::fpLookupFailed;
    return false;
  }
  return true;
}

bool QteeBackend::preallocatePool()
{
  pool_.reset();
  rpmbScratch_ = static_cast<uint8_t *>(IOMallocData(kRpmbReqScratchBytes));
  if (!rpmbScratch_) return false;
  cover::auth::secureZero(rpmbScratch_, kRpmbReqScratchBytes);

  for (unsigned i = 0u; i < DmaPool16K::kSlotCount; ++i) {
    const auto id = static_cast<PoolSlotId>(i);
    const uint32_t backingBytes = DmaPool16K::requiredBackingBytes(id);
    const uint32_t protoBytes = DmaPool16K::requiredProtocolBytes(id);
    IOBufferMemoryDescriptor *mem = IOBufferMemoryDescriptor::inTaskWithOptions(
        kernel_task,
        static_cast<IOOptionBits>(kIODirectionInOut) |
            static_cast<IOOptionBits>(kIOMemoryPhysicallyContiguous) |
            static_cast<IOOptionBits>(kIOMemoryMapperNone),
        backingBytes, kHostPageBytes);
    if (!mem) {
      freeUnpinnedPool();
      return false;
    }
    uint8_t *va = static_cast<uint8_t *>(mem->getBytesNoCopy());
    IOByteCount segLen = 0u;
    const uint64_t pa = mem->getPhysicalSegment(0u, &segLen, kIOMemoryMapperNone);
    const bool low = pa < (UINT64_C(1) << 32);
    const bool safe = va != nullptr && pa != 0u && segLen >= backingBytes &&
                      pianofp::safeRegion(pa, backingBytes, gPhysBase, gPhysSize, low);
    if (!safe || !pool_.registerSlot(id, va, pa, backingBytes, protoBytes)) {
      mem->release();
      freeUnpinnedPool();
      return false;
    }
    poolMem_[i] = mem;
    syncDmaRange(va, backingBytes);
  }
  return true;
}

void QteeBackend::freeUnpinnedPool()
{
  for (unsigned i = 0u; i < DmaPool16K::kSlotCount; ++i) {
    const auto id = static_cast<PoolSlotId>(i);
    if (poolMem_[i] && !pool_.slot(id).pinned) {
      if (pool_.slot(id).va && pool_.slot(id).backingBytes) {
        cover::auth::secureZero(pool_.slot(id).va, pool_.slot(id).backingBytes);
      }
      poolMem_[i]->release();
      poolMem_[i] = nullptr;
    }
  }
  if (rpmbScratch_) {
    cover::auth::secureZero(rpmbScratch_, kRpmbReqScratchBytes);
    IOFreeData(rpmbScratch_, kRpmbReqScratchBytes);
    rpmbScratch_ = nullptr;
  }
}

bool QteeBackend::tryBindNativeUfsOnce(IOService *owner, BindState *outState)
{
  if (outState) *outState = BindState::ufsUnavailable;
  if (!owner || ufsBound_) return ufsBound_;

  BindState fpState = BindState::pending;
  if (!checkChannelStillFree(&fpState)) {
    if (outState) *outState = fpState;
    return false;
  }

  OSDictionary *match = IOService::serviceMatching("NativeUfs");
  if (!match) {
    if (outState) *outState = BindState::ufsUnavailable;
    return false;
  }
  IOService *ufs = IOService::copyMatchingService(match);
  match->release();
  if (!ufs) {
    if (outState) *outState = BindState::ufsUnavailable;
    return false;
  }

  ufs_rpmb::OwnerBindOut out = {};
  const IOReturn rc = ufs->callPlatformFunction(
      ufs_rpmb::kPlatformFnBind, false, owner, &out, nullptr, nullptr);
  if (rc != kIOReturnSuccess || out.ownerId == 0u || out.verifierToken == 0u) {
    ufs->release();
    if (outState) {
      *outState = (rc == kIOReturnExclusiveAccess || rc == kIOReturnUnsupported)
                      ? BindState::bindRejected
                      : BindState::pending;
    }
    return false;
  }
  ufsService_ = ufs;
  bindCred_ = out;
  ufsBound_ = true;
  if (outState) *outState = BindState::bound;
  return true;
}

bool QteeBackend::bindStartupBounded()
{
  const uint64_t deadline = kernelNowMs(nullptr) + kBindInitWaitMs;
  BindState lastState = BindState::pending;
  for (;;) {
    if (__atomic_load_n(&stopAtomic_, __ATOMIC_ACQUIRE) != 0u) return false;
    if (tryBindNativeUfsOnce(owner_, &lastState)) {
      IOLockLock(workerLock_);
      coord_.setBoundReady(true);
      diag_.bound = 1u;
      diag_.bindState = BindState::bound;
      mirrorCancelWatermarksLocked();
      bumpDiagLocked();
      IOLockUnlock(workerLock_);
      return true;
    }
    if (lastState == BindState::fpOccupied || lastState == BindState::fpLookupFailed ||
        lastState == BindState::bindRejected || kernelNowMs(nullptr) >= deadline) {
      IOLockLock(workerLock_);
      coord_.setBoundReady(false);
      diag_.bound = 0u;
      diag_.bindState = lastState;
      mirrorCancelWatermarksLocked();
      bumpDiagLocked();
      IOLockUnlock(workerLock_);
      return false;
    }
    kernelSleepMs(kBindPollSliceMs);
  }
}

void QteeBackend::unbindNativeUfs()
{
  if (!ufsBound_ || !ufsService_) return;
  ufs_rpmb::OwnerProof proof = {bindCred_.ownerId, 1u, bindCred_.verifierToken};
  (void)ufsService_->callPlatformFunction(
      ufs_rpmb::kPlatformFnUnbind, false, &proof, nullptr, nullptr, nullptr);
  cover::auth::secureZero(&bindCred_, sizeof(bindCred_));
  cover::auth::secureZero(&proof, sizeof(proof));
  ufsBound_ = false;
  ufsService_->release();
  ufsService_ = nullptr;
  if (workerLock_) {
    IOLockLock(workerLock_);
    diag_.bound = 0u;
    diag_.ready = 0u;
    diag_.bindState = BindState::unbound;
    bumpDiagLocked();
    IOLockUnlock(workerLock_);
  }
}

bool QteeBackend::start(IOService *owner, cover::CoverAuth *auth,
                        uint32_t backendBootArg, bool coverAuthEnabled,
                        void (*wakeServeFn)(void *ctx), void *wakeServeCtx)
{
  if (!owner || !auth) return false;
  unsigned ufsRpmbRo = 0u;
  PE_parse_boot_argn("native-ufs-rpmb-ro", &ufsRpmbRo, sizeof(ufsRpmbRo));

  const BackendPrecheckConfig pre = {
      backendBootArg,
      coverAuthEnabled,
      ufsRpmbRo,
      hasEmbeddedDevauthTa(),
      readFpBootArgOn(),
  };
  const EnableDecision decision = shouldStartBackendPrecheck(pre);
  if (!decision.enabled) {
    // Strict zero side effects when OFF: 0 IORegistry queries, 0 locks, 0 DMA, 0 threads.
    diag_ = {};
    diag_.enableReject = decision.reason;
    diag_.bindState = BindState::disabled;
    return false;
  }

  workerLock_ = IOLockAlloc();
  if (!workerLock_) return false;
  if (!preallocatePool()) {
    IOLockFree(workerLock_);
    workerLock_ = nullptr;
    return false;
  }

  owner_ = owner;
  auth_ = auth;
  wakeServeFn_ = wakeServeFn;
  wakeServeCtx_ = wakeServeCtx;
  coord_.reset();
  coord_.markWorkerStarted();
  diag_ = {};
  diag_.enabled = 1u;
  diag_.enableReject = EnableReject::none;
  diag_.bindState = BindState::pending;
  __atomic_store_n(&readyAtomic_, 0u, __ATOMIC_RELEASE);
  __atomic_store_n(&faultedAtomic_, 0u, __ATOMIC_RELEASE);
  __atomic_store_n(&stopAtomic_, 0u, __ATOMIC_RELEASE);
  __atomic_store_n(&suspendedAtomic_, 0u, __ATOMIC_RELEASE);
  __atomic_store_n(&activeJobSeqAtomic_, 0u, __ATOMIC_RELEASE);
  __atomic_store_n(&activeJobGenAtomic_, 0u, __ATOMIC_RELEASE);
  __atomic_store_n(&cancelledThroughSeqAtomic_, 0u, __ATOMIC_RELEASE);
  __atomic_store_n(&cancelledThroughGenAtomic_, 0u, __ATOMIC_RELEASE);
  __atomic_store_n(&diagSeqAtomic_, 1u, __ATOMIC_RELEASE);

  owner_->retain();  // Independent worker reference; released on worker exit.
  thread_t thread = nullptr;
  if (kernel_thread_start(&QteeBackend::workerEntry, this, &thread) != KERN_SUCCESS) {
    IOLockLock(workerLock_);
    (void)coord_.onWorkerExit();
    IOLockUnlock(workerLock_);
    owner_->release();
    freeUnpinnedPool();
    IOLockFree(workerLock_);
    workerLock_ = nullptr;
    owner_ = nullptr;
    auth_ = nullptr;
    return false;
  }
  thread_set_thread_name(thread, "wn8030-offline-auth");
  thread_deallocate(thread);

  active_ = true;
  cover::AuthProvider prov = {};
  prov.ctx = this;
  prov.capabilities = &QteeBackend::capabilitiesThunk;
  prov.submit = &QteeBackend::submitThunk;
  prov.cancel = &QteeBackend::cancelThunk;
  auth_->setProvider(prov);
  return true;
}

cover::AuthCapabilities QteeBackend::capabilitiesThunk(void *ctx)
{
  auto *self = static_cast<QteeBackend *>(ctx);
  if (!self || !self->active_ ||
      __atomic_load_n(&self->readyAtomic_, __ATOMIC_ACQUIRE) == 0u ||
      __atomic_load_n(&self->faultedAtomic_, __ATOMIC_ACQUIRE) != 0u ||
      __atomic_load_n(&self->stopAtomic_, __ATOMIC_ACQUIRE) != 0u ||
      __atomic_load_n(&self->suspendedAtomic_, __ATOMIC_ACQUIRE) != 0u) {
    return {false, false};
  }
  return {true, true};
}

bool QteeBackend::submitThunk(void *ctx, const cover::AuthJob &job)
{
  auto *self = static_cast<QteeBackend *>(ctx);
  if (!self || !self->active_ || !self->workerLock_) return false;
  IOLockLock(self->workerLock_);
  const bool ok = self->coord_.submit(job, kernelNowMs(nullptr));
  if (ok) {
    self->diag_.lastSubmittedGen = self->coord_.lastSubmittedGen();
    self->bumpDiagLocked();
    IOLockWakeup(self->workerLock_, &self->wakeEvent_, false);
  }
  IOLockUnlock(self->workerLock_);
  return ok;
}

void QteeBackend::cancelThunk(void *ctx, cover::AuthRequestId id)
{
  auto *self = static_cast<QteeBackend *>(ctx);
  if (!self || !self->workerLock_) return;
  IOLockLock(self->workerLock_);
  self->coord_.cancel(id);
  self->mirrorCancelWatermarksLocked();
  self->bumpDiagLocked();
  IOLockWakeup(self->workerLock_, &self->wakeEvent_, false);
  IOLockUnlock(self->workerLock_);
}

void QteeBackend::onBlank(cover::CoverAuth *auth)
{
  if (auth) auth->suspend();
  if (!workerLock_) return;
  IOLockLock(workerLock_);
  coord_.onBlank();
  mirrorCancelWatermarksLocked();
  bumpDiagLocked();
  IOLockWakeup(workerLock_, &wakeEvent_, false);
  IOLockUnlock(workerLock_);
}

void QteeBackend::onUnblank()
{
  if (!workerLock_ || !active_) return;
  IOLockLock(workerLock_);
  coord_.onUnblank();
  mirrorCancelWatermarksLocked();
  bumpDiagLocked();
  IOLockWakeup(workerLock_, &wakeEvent_, false);
  IOLockUnlock(workerLock_);
}

bool QteeBackend::drainRoundLocked(uint32_t timeoutMs)
{
  if (!coord_.isInFlight() || coord_.isWorkerExited()) return true;
  uint64_t deadline = 0u;
  clock_interval_to_deadline(timeoutMs, kMillisecondScale, &deadline);
  while (coord_.isInFlight() && !coord_.isWorkerExited()) {
    if (IOLockSleepDeadline(workerLock_, &drainEvent_, deadline, THREAD_UNINT) == THREAD_TIMED_OUT) {
      break;
    }
  }
  return !coord_.isInFlight() || coord_.isWorkerExited();
}

void QteeBackend::suspendAndDrain(cover::CoverAuth *auth, uint32_t timeoutMs)
{
  if (auth) auth->suspend();
  if (!workerLock_) return;
  IOLockLock(workerLock_);
  coord_.setSuspended(true);
  mirrorCancelWatermarksLocked();
  IOLockWakeup(workerLock_, &wakeEvent_, false);
  const bool drained = drainRoundLocked(timeoutMs);
  if (!drained) {
    // Timeout without draining: quarantine backend permanently (forbid subsequent auth),
    // never unbind UFS early while worker may still be using it.
    coord_.onSuspendDrainTimeout();
    diag_.suspendDrainTimedOut = 1u;
    diag_.quarantined = 1u;
    mirrorCancelWatermarksLocked();
  }
  bumpDiagLocked();
  IOLockUnlock(workerLock_);
}

void QteeBackend::resumeFromSleep()
{
  if (!workerLock_ || !active_) return;
  IOLockLock(workerLock_);
  // Never clears cancelledThroughGen_/cancelledThroughSeq_ or faulted/quarantined state.
  coord_.setSuspended(false);
  mirrorCancelWatermarksLocked();
  bumpDiagLocked();
  IOLockWakeup(workerLock_, &wakeEvent_, false);
  IOLockUnlock(workerLock_);
}

void QteeBackend::stopAndDrain(cover::CoverAuth *auth, uint32_t timeoutMs)
{
  if (auth) auth->setProvider(cover::AuthProvider{});
  __atomic_store_n(&stopAtomic_, 1u, __ATOMIC_RELEASE);
  __atomic_store_n(&suspendedAtomic_, 1u, __ATOMIC_RELEASE);

  StopDrainAction action = StopDrainAction::alreadyUnbound;
  if (workerLock_) {
    IOLockLock(workerLock_);
    coord_.requestStop();
    mirrorCancelWatermarksLocked();
    IOLockWakeup(workerLock_, &wakeEvent_, false);
    uint64_t deadline = 0u;
    clock_interval_to_deadline(timeoutMs, kMillisecondScale, &deadline);
    while (!coord_.isWorkerExited()) {
      if (IOLockSleepDeadline(workerLock_, &drainEvent_, deadline, THREAD_UNINT) == THREAD_TIMED_OUT) {
        break;
      }
    }
    action = coord_.decideStopUnbind();
    if (action == StopDrainAction::timedOutWorkerOwnsUnbind) {
      diag_.stopDrainTimedOut = 1u;
      diag_.quarantined = 1u;
      mirrorCancelWatermarksLocked();
    }
    bumpDiagLocked();
    IOLockUnlock(workerLock_);
  }
  active_ = false;
  if (action == StopDrainAction::callerUnbindsNow) {
    unbindNativeUfs();
    freeUnpinnedPool();
  }
}

BackendDiagSnapshot QteeBackend::snapshotDiag()
{
  BackendDiagSnapshot copy = {};
  if (!workerLock_) return diag_;
  IOLockLock(workerLock_);
  copy = diag_;
  IOLockUnlock(workerLock_);
  return copy;
}

void QteeBackend::publishDiag(IOService *owner, uint32_t busSentCount)
{
  if (!owner || !active_) return;
  const uint32_t seq = __atomic_load_n(&diagSeqAtomic_, __ATOMIC_ACQUIRE);
  if (seq == publishedDiagSeq_ && busSentCount == publishedBusSent_) return;
  if (workerLock_) {
    IOLockLock(workerLock_);
    diag_.roundsBusSent = busSentCount;
    IOLockUnlock(workerLock_);
  }
  const BackendDiagSnapshot snap = snapshotDiag();
  publishedDiagSeq_ = seq;
  publishedBusSent_ = busSentCount;

  char line[384] = {};
  snprintf(line, sizeof(line),
           "bind=%s ready=%u fault=%u quar=%u fail=%s reject=%s br=%s:%s:%s:iss=%u:type=%#x "
           "ta=%#x rsp=%u smc=%d mink=%d claim=%#x rel=%#x rpmb_fail=%s/%s rpmb_batch=%u/%u/%u "
           "rpmb_ok=%u/%u err=%u wref=%u ucb=%u att=%u inv=%u gate=%u pub=%u bus=%u rej=%u",
           bindStateName(snap.bindState), snap.ready, snap.faulted, snap.quarantined,
           roundStageName(snap.firstFailureStage), deliveryRejectName(snap.lastDeliveryReject),
           bridgeOpKindName(snap.lastBridgeFail.op), poolSlotName(snap.lastBridgeFail.slot),
           bridgeOpVerdictName(snap.lastBridgeFail.verdict), snap.lastBridgeFail.issued,
           snap.lastBridgeFail.smcType, snap.lastTaStatus, snap.lastRspLen, snap.lastSmcStatus,
           snap.lastMinkResult, static_cast<unsigned>(snap.lastClaimIoReturn),
           static_cast<unsigned>(snap.lastReleaseIoReturn),
           rpmbFailClassName(snap.lastRoundRpmb.firstFailClass),
           rpmbFailClassName(snap.firstRpmbFailClass),
           snap.rpmbReadAttempts, snap.rpmbReadPassed, snap.rpmbReadRejected,
           snap.lastRoundRpmb.readsSucceeded, snap.totalRpmb.readsSucceeded,
           snap.totalRpmb.readErrors, snap.totalRpmb.writesRefused,
           snap.totalRpmb.unhandledCallbacks, snap.roundsAttempted,
           snap.roundsServiceInvoked, snap.roundsGatePassed, snap.roundsPublished,
           snap.roundsBusSent, snap.roundsRejected);
  owner->setProperty("piano-keyboard-auth-diag", line);
  owner->setProperty("piano-keyboard-auth-fail-stage", roundStageName(snap.firstFailureStage));
  owner->setProperty("piano-keyboard-auth-rpmb-fail", rpmbFailClassName(snap.firstRpmbFailClass));
  owner->setProperty("piano-keyboard-auth-rpmb-last-fail",
                     rpmbFailClassName(snap.lastRoundRpmb.firstFailClass));
  owner->setProperty("piano-keyboard-auth-rpmb-attempts", uint64_t(snap.rpmbReadAttempts), 32);
  owner->setProperty("piano-keyboard-auth-rpmb-passed", uint64_t(snap.rpmbReadPassed), 32);
  owner->setProperty("piano-keyboard-auth-rpmb-rejected", uint64_t(snap.rpmbReadRejected), 32);
  owner->setProperty("piano-keyboard-auth-ready", uint64_t(snap.ready), 32);
  owner->setProperty("piano-keyboard-auth-faulted", uint64_t(snap.faulted), 32);
  owner->setProperty("piano-keyboard-auth-ta-status", uint64_t(snap.lastTaStatus), 32);
  owner->setProperty("piano-keyboard-auth-rsp-len", uint64_t(snap.lastRspLen), 32);
  owner->setProperty("piano-keyboard-auth-rpmb-reads", uint64_t(snap.totalRpmb.readsSucceeded), 32);
  owner->setProperty("piano-keyboard-auth-bus-sent", uint64_t(snap.roundsBusSent), 32);
}

void QteeBackend::destroyLock()
{
  if (!workerLock_) return;
  IOLockLock(workerLock_);
  const bool exited = coord_.isWorkerExited();
  IOLockUnlock(workerLock_);
  if (exited) {
    IOLockFree(workerLock_);
    workerLock_ = nullptr;
  }
}

void QteeBackend::workerEntry(void *arg, wait_result_t)
{
  auto *self = static_cast<QteeBackend *>(arg);
  self->workerMain();
  IOService *owner = self->owner_;
  bool workerMustUnbind = false;
  if (self->workerLock_) {
    IOLockLock(self->workerLock_);
    workerMustUnbind = self->coord_.onWorkerExit();
    self->mirrorCancelWatermarksLocked();
    IOLockWakeup(self->workerLock_, &self->drainEvent_, false);
    IOLockUnlock(self->workerLock_);
  }
  if (workerMustUnbind) {
    // Sole last user after stopAndDrain() timeout: safe single-point unbind & cleanup.
    self->unbindNativeUfs();
    self->freeUnpinnedPool();
  }
  if (owner) owner->release();
  thread_terminate(current_thread());
}

void QteeBackend::workerMain()
{
  // Complete single-use NativeUfs runtime binding after registerService() publishes PianoKeyboard.
  (void)bindStartupBounded();

  for (;;) {
    ActiveJobRecord rec = {};
    IOLockLock(workerLock_);
    while (!coord_.isStopping() &&
           (!coord_.hasPending() || coord_.isSuspended() || coord_.isFaulted() || !coord_.isBoundReady())) {
      IOLockSleep(workerLock_, &wakeEvent_, THREAD_UNINT);
    }
    if (coord_.isStopping()) {
      IOLockUnlock(workerLock_);
      break;
    }
    const bool got = coord_.takePending(&rec);
    if (got) {
      __atomic_store_n(&activeJobSeqAtomic_, rec.jobSeq, __ATOMIC_RELEASE);
      __atomic_store_n(&activeJobGenAtomic_, rec.job.id.connectionGen, __ATOMIC_RELEASE);
    }
    IOLockUnlock(workerLock_);
    if (!got) continue;

    runRound(rec);

    IOLockLock(workerLock_);
    if (pool_.isFaulted()) {
      coord_.latchFaulted();
      diag_.quarantined = 1u;
    }
    diag_.pinnedDmaSlots = pool_.pinnedCount();
    // Shared production completion + scrub order: finishJob(seq) FIRST, then scrub rec!
    (void)coord_.finishAndScrubActiveJob(rec);
    __atomic_store_n(&activeJobSeqAtomic_, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&activeJobGenAtomic_, 0u, __ATOMIC_RELEASE);
    mirrorCancelWatermarksLocked();
    bumpDiagLocked();
    IOLockWakeup(workerLock_, &drainEvent_, false);
    IOLockUnlock(workerLock_);
  }
}

bool QteeBackend::bridgeSlot(PoolSlotId id, const DeadlineBudget &budget, int32_t *outSmc,
                             int32_t *outType, BridgeDiagRecord *outFail)
{
  if (outSmc) *outSmc = 0;
  if (outType) *outType = 0;
  DmaPoolSlot *s = pool_.checkout(id);
  if (!s) {
    if (outFail && outFail->op == DmaPool16K::BridgeOpKind::none) {
      *outFail = {DmaPool16K::BridgeOpKind::create, id, DmaPool16K::BridgeOpVerdict::notIssued,
                  0u, 0u};
    }
    return false;
  }
  syncDmaRange(s->va, s->backingBytes);

  const ScmAcquireStatus lst = tryAcquireScmNonPreemptive(
      &gKeyboardAuthScmLock.lock, budget, &kernelNowMs, nullptr);
  if (lst != ScmAcquireStatus::ok) {
    (void)pool_.recycle(id);
    if (outSmc) *outSmc = lst == ScmAcquireStatus::cancelled ? -4 : -16;
    if (outFail && outFail->op == DmaPool16K::BridgeOpKind::none) {
      *outFail = {DmaPool16K::BridgeOpKind::create, id, DmaPool16K::BridgeOpVerdict::notIssued,
                  0u, 0u};
    }
    return false;
  }
  bool cancelled = false, timedOut = false, pending = false, issued = false;
  // Pass exact protocol mapping length (4 MiB / 4 KiB / 24 KiB), NEVER inflated 16 KiB backing!
  const auto res = callSmcBounded(
      pianofp::wire::bridgeCreate(s->pa, s->protocolBytes), budget, true,
      &cancelled, &timedOut, &pending, &issued);
  sm8750_scm_kernel_give(&gKeyboardAuthScmLock);

  const DmaPool16K::BridgeSmcOutcome bo {
      issued, cancelled, timedOut, pending, res.status, res.type, res.result,
  };
  const DmaPool16K::BridgeOpVerdict verdict = pool_.applyBridgeCreateOutcome(id, bo);
  if (outSmc) *outSmc = static_cast<int32_t>(res.status);
  if (outType) *outType = res.status == 0 ? static_cast<int32_t>(res.type) : 0;
  if (verdict == DmaPool16K::BridgeOpVerdict::ok) return true;

  if (pool_.isFaulted()) {
    __atomic_store_n(&faultedAtomic_, 1u, __ATOMIC_RELEASE);
  }
  if (outFail && outFail->op == DmaPool16K::BridgeOpKind::none) {
    *outFail = {DmaPool16K::BridgeOpKind::create, id, verdict,
                static_cast<uint8_t>(issued ? 1u : 0u), static_cast<uint32_t>(res.type)};
  }
  return false;
}

bool QteeBackend::unbridgeSlot(PoolSlotId id, const DeadlineBudget &tdBudget,
                               BridgeDiagRecord *outFail)
{
  const DmaPoolSlot &s = pool_.slot(id);
  if (!s.checkedOut) return true;
  if (!s.bridged) return pool_.recycle(id);
  if (pool_.isFaulted() || s.pinned || s.hwOwned || s.tzMemRefs != 0u || s.tzMapRefs != 0u ||
      tdBudget.expired(kernelNowMs(nullptr))) {
    pool_.quarantineSlot(id);
    __atomic_store_n(&faultedAtomic_, 1u, __ATOMIC_RELEASE);
    if (outFail && outFail->op == DmaPool16K::BridgeOpKind::none) {
      *outFail = {DmaPool16K::BridgeOpKind::destroy, id, DmaPool16K::BridgeOpVerdict::notIssued,
                  0u, 0u};
    }
    return false;
  }
  const ScmAcquireStatus lst = tryAcquireScmNonPreemptive(
      &gKeyboardAuthScmLock.lock, tdBudget, &kernelNowMs, nullptr);
  if (lst != ScmAcquireStatus::ok) {
    pool_.quarantineSlot(id);
    __atomic_store_n(&faultedAtomic_, 1u, __ATOMIC_RELEASE);
    if (outFail && outFail->op == DmaPool16K::BridgeOpKind::none) {
      *outFail = {DmaPool16K::BridgeOpKind::destroy, id, DmaPool16K::BridgeOpVerdict::notIssued,
                  0u, 0u};
    }
    return false;
  }
  bool cancelled = false, timedOut = false, pending = false, issued = false;
  const auto res = callSmcBounded(
      pianofp::wire::bridgeDelete(s.bridgeHandle), tdBudget, true,
      &cancelled, &timedOut, &pending, &issued);
  sm8750_scm_kernel_give(&gKeyboardAuthScmLock);

  const DmaPool16K::BridgeSmcOutcome bo {
      issued, cancelled, timedOut, pending, res.status, res.type, res.result,
  };
  const DmaPool16K::BridgeOpVerdict verdict = pool_.applyBridgeDeleteOutcome(id, bo);
  if (verdict == DmaPool16K::BridgeOpVerdict::ok) return true;

  __atomic_store_n(&faultedAtomic_, 1u, __ATOMIC_RELEASE);
  if (outFail && outFail->op == DmaPool16K::BridgeOpKind::none) {
    *outFail = {DmaPool16K::BridgeOpKind::destroy, id, verdict,
                static_cast<uint8_t>(issued ? 1u : 0u), static_cast<uint32_t>(res.type)};
  }
  return false;
}

int QteeBackend::findLiveMap(uint32_t id) const
{
  for (unsigned i = 0u; i < kMaxTrackedMaps; ++i) {
    if (rpmbLiveMaps_[i] == id && rpmbLiveMapRefs_[i] > 0u) return static_cast<int>(i);
  }
  return -1;
}

bool QteeBackend::addLiveMap(uint32_t id)
{
  for (unsigned i = 0u; i < kMaxTrackedMaps; ++i) {
    if (rpmbLiveMaps_[i] == 0u || rpmbLiveMapRefs_[i] == 0u) {
      rpmbLiveMaps_[i] = id;
      rpmbLiveMapRefs_[i] = 1u;
      ++rpmbMapRefs_;
      (void)pool_.setTzRefs(PoolSlotId::RpmbShm, rpmbMemRefs_, rpmbMapRefs_);
      return true;
    }
  }
  return false;
}

void QteeBackend::noteLocalRelease(uint32_t id)
{
  if (id == kRpmbMemObj && rpmbMemRefs_ > 0u) {
    --rpmbMemRefs_;
    (void)pool_.setTzRefs(PoolSlotId::RpmbShm, rpmbMemRefs_, rpmbMapRefs_);
  } else if (id == kRpmbCboObj && rpmbCboRefs_ > 0u) {
    --rpmbCboRefs_;
  } else {
    const int idx = findLiveMap(id);
    if (idx >= 0) {
      --rpmbLiveMapRefs_[idx];
      if (rpmbLiveMapRefs_[idx] == 0u) rpmbLiveMaps_[idx] = 0u;
      if (rpmbMapRefs_ > 0u) --rpmbMapRefs_;
      (void)pool_.setTzRefs(PoolSlotId::RpmbShm, rpmbMemRefs_, rpmbMapRefs_);
    }
  }
}

int32_t QteeBackend::dispatchCallback(const pianofp::wire::Message &msg,
                                      const DeadlineBudget &budget,
                                      MinkDiag &diag,
                                      bool allowRpmbCallbacks)
{
  const uint32_t op = msg.op & 0xffffu;
  const uint32_t counts = msg.counts.word();

  if ((op == pianofp::wire::kRelease || op == pianofp::wire::kRetain) && counts == 0u) {
    if (msg.object == pianofp::wire::kPrimordial) return 0;
    if (allowRpmbCallbacks && rpmbArmed_) {
      const bool liveMem = (msg.object == kRpmbMemObj && rpmbMemRefs_ > 0u);
      const bool liveCbo = (msg.object == kRpmbCboObj && rpmbCboRefs_ > 0u);
      const int mapIdx = findLiveMap(msg.object);
      if (liveMem || liveCbo || mapIdx >= 0) {
        if (op == pianofp::wire::kRelease) {
          noteLocalRelease(msg.object);
          return 0;
        }
        if (rpmbAcceptingOps_) {
          if (liveMem) ++rpmbMemRefs_;
          else if (liveCbo) ++rpmbCboRefs_;
          else {
            ++rpmbLiveMapRefs_[mapIdx];
            ++rpmbMapRefs_;
          }
          (void)pool_.setTzRefs(PoolSlotId::RpmbShm, rpmbMemRefs_, rpmbMapRefs_);
          return 0;
        }
      }
    }
    diag.unhandledCb = true;
    ++roundRpmb_.unhandledCallbacks;
    return pianofp::wire::kUnavailable;
  }

  if (msg.object == pianofp::wire::kPrimordial) {
    if (op == 1u && counts == 0u) {
      if (!budget.cancelled() && !budget.expired(kernelNowMs(nullptr))) kernelSleepMs(1u);
      return 0;
    }
    if (op == 2u && counts == 1u && msg.size(0) >= 4u) {
      uint32_t ms = pianofp::wire::get32(msg.buffer(0));
      const uint32_t rem = budget.remainingMs(kernelNowMs(nullptr), 1000u);
      if (ms > rem) ms = rem;
      while (ms > 0u && !budget.cancelled() && !budget.expired(kernelNowMs(nullptr))) {
        const uint32_t slice = ms > 10u ? 10u : ms;
        kernelSleepMs(slice);
        ms -= slice;
      }
      return 0;
    }
    if (allowRpmbCallbacks && rpmbArmed_ && rpmbAcceptingOps_ &&
        op == 0u && counts == 0x1110u && msg.size(0) >= 20u) {
      const uint32_t inObj = msg.inObject(0);
      const bool validMem = (inObj == kRpmbMemObj && rpmbMemRefs_ > 0u) || (findLiveMap(inObj) >= 0);
      const DmaPoolSlot &rs = pool_.slot(PoolSlotId::RpmbShm);
      if (validMem && rs.bridged && !rs.pinned && rpmbNextMap_ < kRpmbMapEnd) {
        const uint32_t newId = rpmbNextMap_;
        if (addLiveMap(newId)) {
          ++rpmbNextMap_;
          pianofp::wire::mappingInfo(msg.buffer(0), rs.pa, rs.protocolBytes);
          msg.setSize(0, 20u);
          msg.setOutObject(0, newId);
          return 0;
        }
      }
    }
    diag.unhandledCb = true;
    ++roundRpmb_.unhandledCallbacks;
    return pianofp::wire::kInvalid;
  }

  if (allowRpmbCallbacks && rpmbArmed_ && rpmbAcceptingOps_ &&
      msg.object == kRpmbCboObj && rpmbCboRefs_ > 0u) {
    if (op == 1u) return 0;
    const DmaPoolSlot &rs = pool_.slot(PoolSlotId::RpmbShm);
    if (op == 0u && counts == 0x4020u && msg.size(1) >= 4u &&
        rpmbMapRefs_ > 0u && rs.bridged && !rs.pinned) {
      syncDmaRange(rs.va, rs.backingBytes);
      // Enforce strict protocolBytes (24 KiB) bound on listener SHM, never backingBytes (32 KiB).
      const int32_t rc = dispatchRpmbListenerBuffer(
          rs.va, rs.protocolBytes, rpmbScratch_, kRpmbReqScratchBytes, roundDesc_,
          rpmbReadWindow_, roundRpmb_,
          [this](const uint8_t *reqFrame, uint16_t nBlocks, uint8_t *dst,
                 uint32_t dstCap, uint16_t *outGot) -> bool {
            const uint64_t seq = __atomic_load_n(&activeJobSeqAtomic_, __ATOMIC_ACQUIRE);
            const uint64_t gen = __atomic_load_n(&activeJobGenAtomic_, __ATOMIC_ACQUIRE);
            if (!ufsService_ || !roundLease_.valid() || isCurrentJobCancelled(seq, gen) ||
                kernelNowMs(nullptr) >= roundWorkDeadlineMs_) {
              return false;
            }
            ufs_rpmb::RpmbReadArgs args = {};
            args.lease = roundLease_;
            args.proof = roundProof_;
            args.reqFrame = reqFrame;
            args.expectedBlocks = nBlocks;
            args.outFrames = dst;
            args.outCapBytes = dstCap;
            args.outReceivedBlocks = outGot;
            args.deadlineMs = roundWorkDeadlineMs_;
            const IOReturn r = ufsService_->callPlatformFunction(
                ufs_rpmb::kPlatformFnRead, false, &args, nullptr, nullptr, nullptr);
            if (r == kIOReturnLockedRead) {
              roundUfsQuarantined_ = true;
              pool_.onUfsQuarantine();
            }
            return r == kIOReturnSuccess;
          });
      syncDmaRange(rs.va, rs.backingBytes);
      if (rc == 0 && pianofp::wire::listenerReply(msg)) return 0;
      return pianofp::wire::kUnavailable;
    }
    diag.unhandledCb = true;
    ++roundRpmb_.unhandledCallbacks;
    return pianofp::wire::kInvalid;
  }

  diag.unhandledCb = true;
  ++roundRpmb_.unhandledCallbacks;
  return pianofp::wire::kUnavailable;
}

bool QteeBackend::runMinkCall(const pianofp::wire::Call &call, const DeadlineBudget &budget,
                              MinkDiag &diag, bool allowRpmbCallbacks, bool allowBusyResubmit,
                              bool *outInitialSmcIssued)
{
  diag = {};
  if (outInitialSmcIssued) *outInitialSmcIssued = false;
  const DmaPoolSlot &inSlot = pool_.slot(PoolSlotId::Invoke);
  const DmaPoolSlot &outSlot = pool_.slot(PoolSlotId::Callback);
  if (!inSlot.bridged || !outSlot.bridged || pool_.isFaulted()) {
    diag.minkResult = -5;
    diag.faulted = true;
    return false;
  }
  const uint32_t used = pianofp::wire::pack(inSlot.va, inSlot.protocolBytes, call);
  if (!used) {
    diag.minkResult = -22;
    return false;
  }

  const ScmAcquireStatus lst = tryAcquireScmNonPreemptive(
      &gKeyboardAuthScmLock.lock, budget, &kernelNowMs, nullptr);
  if (lst != ScmAcquireStatus::ok) {
    cover::auth::secureZero(inSlot.va, used);
    diag.smcStatus = lst == ScmAcquireStatus::cancelled ? -4 : -16;
    diag.cancelled = (lst == ScmAcquireStatus::cancelled);
    diag.timedOut = (lst == ScmAcquireStatus::timedOut);
    return false;
  }

  (void)pool_.setHwOwned(PoolSlotId::Invoke, true);
  (void)pool_.setHwOwned(PoolSlotId::Callback, true);
  cover::auth::secureZero(outSlot.va, outSlot.backingBytes);
  syncDmaRange(inSlot.va, used);
  syncDmaRange(outSlot.va, outSlot.backingBytes);

  bool cancelled = false, timedOut = false, pendingInTz = false;
  // Pass outInitialSmcIssued ONLY on the initial invoke SMC (NEVER on continuation responses).
  auto res = callSmcBounded(
      pianofp::wire::invoke(inSlot.pa, outSlot.pa), budget, allowBusyResubmit,
      &cancelled, &timedOut, &pendingInTz, outInitialSmcIssued);

  bool malformed = false, finished = false, cbPending = false;
  uint8_t lastHdr[16] = {};
  for (unsigned n = 0u;; ++n) {
    syncDmaRange(outSlot.va, outSlot.backingBytes);
    diag.smcStatus = static_cast<int32_t>(res.status);
    if (res.status != 0 || cancelled || timedOut || pendingInTz) break;
    if (res.type != pianofp::wire::kCallbackPending) {
      diag.minkResult = static_cast<int32_t>(res.result);
      if (!cbPending || memcmp(outSlot.va, lastHdr, sizeof(lastHdr)) != 0) {
        malformed |= !pianofp::wire::asyncReleases(
            outSlot.va, outSlot.protocolBytes, 0u,
            [this](uint32_t id) { noteLocalRelease(id); });
      }
      cbPending = false;
      finished = true;
      break;
    }
    cbPending = true;
    if (n >= kMaxCallbacksPerInvoke || budget.cancelled() || budget.expired(kernelNowMs(nullptr))) {
      timedOut = budget.expired(kernelNowMs(nullptr)) || n >= kMaxCallbacksPerInvoke;
      cancelled = budget.cancelled();
      pendingInTz = true;
      break;
    }
    ++diag.callbacks;
    pianofp::wire::Message m = {};
    const bool parsed = pianofp::wire::parse(outSlot.va, outSlot.protocolBytes, true, m);
    malformed |= !parsed;
    int32_t answer = pianofp::wire::kInvalid;
    if (parsed) {
      malformed |= !pianofp::wire::asyncReleases(
          outSlot.va, outSlot.protocolBytes, m.end,
          [this](uint32_t id) { noteLocalRelease(id); });
      if (!malformed) answer = dispatchCallback(m, budget, diag, allowRpmbCallbacks);
      cover::auth::secureZero(outSlot.va + m.end, outSlot.protocolBytes - m.end);
    }
    pianofp::wire::put32(outSlot.va, static_cast<uint32_t>(answer));
    memcpy(lastHdr, outSlot.va, sizeof(lastHdr));
    syncDmaRange(outSlot.va, outSlot.backingBytes);
    res = callSmcBounded(pianofp::wire::response(outSlot.pa), budget, true,
                         &cancelled, &timedOut, &pendingInTz);
  }

  if (finished && !diag.minkResult && !malformed) {
    syncDmaRange(inSlot.va, used);
    malformed = !pianofp::wire::unpack(inSlot.va, used, call);
  }
  sm8750_scm_kernel_give(&gKeyboardAuthScmLock);

  diag.cancelled = cancelled;
  diag.timedOut = timedOut;
  if (cbPending || pendingInTz || malformed) {
    diag.faulted = true;
    pool_.quarantineActive();
    __atomic_store_n(&faultedAtomic_, 1u, __ATOMIC_RELEASE);
    return false;
  }
  (void)pool_.setHwOwned(PoolSlotId::Invoke, false);
  (void)pool_.setHwOwned(PoolSlotId::Callback, false);
  return finished && diag.smcStatus == 0 && diag.minkResult == 0 && !diag.unhandledCb;
}

TeardownOutcome QteeBackend::teardownRound(const ufs_rpmb::OwnerProof &proof,
                                           const ufs_rpmb::LeaseToken &lease,
                                           bool hasLease,
                                           uint64_t handshakeDeadlineMs,
                                           BridgeDiagRecord *outBridgeFail)
{
  TeardownOutcome td = {};
  rpmbReadWindow_ = false;
  rpmbAcceptingOps_ = false;
  // ONE single shared teardown ceiling across unload, all releases, all 3 bridgeDeletes, and lease release.
  const uint64_t tdStartMs = kernelNowMs(nullptr);
  const uint64_t tdDeadlineMs = computeSharedTeardownDeadline(handshakeDeadlineMs, tdStartMs);
  const DeadlineBudget tdBudget = {tdDeadlineMs, &QteeBackend::teardownCancelThunk, this};

  auto releaseRemote = [this, &tdBudget, &td](uint32_t &obj) {
    if (!obj) return;
    if (pool_.isFaulted() || tdBudget.expired(kernelNowMs(nullptr))) {
      if (tdBudget.expired(kernelNowMs(nullptr))) td.teardownTimedOut = true;
      td.handlesReleasedOk = false;
      pool_.quarantineActive();
      __atomic_store_n(&faultedAtomic_, 1u, __ATOMIC_RELEASE);
      obj = 0u;
      return;
    }
    MinkDiag d = {};
    const pianofp::wire::Call c = {obj, pianofp::wire::kRelease, {0, 0, 0, 0}, nullptr, nullptr, nullptr};
    if (!runMinkCall(c, tdBudget, d, rpmbArmed_, true)) {
      if (d.timedOut) td.teardownTimedOut = true;
      td.handlesReleasedOk = false;
      pool_.quarantineActive();
      __atomic_store_n(&faultedAtomic_, 1u, __ATOMIC_RELEASE);
    }
    obj = 0u;
  };

  if (taObj_ && taLoaded_) {
    if (pool_.isFaulted() || tdBudget.expired(kernelNowMs(nullptr))) {
      if (tdBudget.expired(kernelNowMs(nullptr))) td.teardownTimedOut = true;
      td.unloadOk = false;
      pool_.quarantineActive();
      __atomic_store_n(&faultedAtomic_, 1u, __ATOMIC_RELEASE);
    } else {
      MinkDiag d = {};
      const pianofp::wire::Call c = {taObj_, kQseeComUnloadOp, {0, 0, 0, 0}, nullptr, nullptr, nullptr};
      if (!runMinkCall(c, tdBudget, d, rpmbArmed_, true)) {
        if (d.timedOut) td.teardownTimedOut = true;
        td.unloadOk = false;
        pool_.quarantineActive();
        __atomic_store_n(&faultedAtomic_, 1u, __ATOMIC_RELEASE);
      }
    }
    taLoaded_ = false;
  }
  releaseRemote(taObj_);
  releaseRemote(loaderObj_);
  releaseRemote(registerObj_);
  releaseRemote(clientEnv_);

  if (rpmbCboRefs_ != 0u || rpmbMemRefs_ != 0u || rpmbMapRefs_ != 0u) {
    td.refsZeroOk = false;
    pool_.quarantineSlot(PoolSlotId::RpmbShm);
    __atomic_store_n(&faultedAtomic_, 1u, __ATOMIC_RELEASE);
  }
  const bool bRpmb = unbridgeSlot(PoolSlotId::RpmbShm, tdBudget, outBridgeFail);
  const bool bCb = unbridgeSlot(PoolSlotId::Callback, tdBudget, outBridgeFail);
  const bool bIn = unbridgeSlot(PoolSlotId::Invoke, tdBudget, outBridgeFail);
  if (tdBudget.expired(kernelNowMs(nullptr)) && (!bRpmb || !bCb || !bIn)) {
    td.teardownTimedOut = true;
  }
  td.bridgesDeletedOk = bRpmb && bCb && bIn;
  if (!td.bridgesDeletedOk) {
    __atomic_store_n(&faultedAtomic_, 1u, __ATOMIC_RELEASE);
  }

  rpmbArmed_ = false;
  if (hasLease) {
    if (!ufsService_) {
      td.leaseReleasedOk = false;
      td.releaseIoReturn = kIOReturnNotReady;
    } else {
      ufs_rpmb::LeaseToken lt = lease;
      ufs_rpmb::OwnerProof pr = proof;
      const IOReturn relRc = ufsService_->callPlatformFunction(
          ufs_rpmb::kPlatformFnRelease, false, &lt, &pr, nullptr, nullptr);
      td.releaseIoReturn = static_cast<int32_t>(relRc);
      td.leaseReleasedOk = (relRc == kIOReturnSuccess);
      if (!td.leaseReleasedOk) {
        pool_.quarantineActive();
        __atomic_store_n(&faultedAtomic_, 1u, __ATOMIC_RELEASE);
      }
    }
  }
  return td;
}

void QteeBackend::runRound(const ActiveJobRecord &rec)
{
  roundRpmb_ = {};
  roundDesc_ = {};
  roundLease_ = {};
  roundProof_ = {bindCred_.ownerId, rec.job.id.connectionGen, bindCred_.verifierToken};
  roundWorkDeadlineMs_ = 0u;
  roundUfsQuarantined_ = false;
  clientEnv_ = loaderObj_ = registerObj_ = taObj_ = 0u;
  taLoaded_ = rpmbArmed_ = rpmbAcceptingOps_ = rpmbReadWindow_ = false;
  rpmbNextMap_ = kRpmbMapBase;
  rpmbMemRefs_ = rpmbCboRefs_ = rpmbMapRefs_ = 0u;
  for (unsigned i = 0u; i < kMaxTrackedMaps; ++i) {
    rpmbLiveMaps_[i] = 0u;
    rpmbLiveMapRefs_[i] = 0u;
  }

  RoundOutcome outcome = {};
  RoundStage stage = RoundStage::precheck;
  RoundStage firstFailure = RoundStage::idle;
  BridgeDiagRecord bridgeFail = {};
  int32_t claimRcDiag = 0;
  uint8_t token[16] = {};
  bool hasLease = false;
  bool serviceInvoked = false;
  cover::auth::secureZero(roundRspOutBuf_, sizeof(roundRspOutBuf_));

  const uint64_t jobSeq = rec.jobSeq;
  const uint64_t jobGen = rec.job.id.connectionGen;
  const uint64_t now = kernelNowMs(nullptr);
  const HandshakeStageBudget hs = computeWorkDeadline(rec.deadlineMs, now);
  roundWorkDeadlineMs_ = hs.workDeadlineMs;

  if (isCurrentJobCancelled(jobSeq, jobGen)) {
    outcome.cancelled = true;
    noteFirstFailureStage(firstFailure, RoundStage::precheck);
  } else if (!ufsService_ || !ufsBound_) {
    stage = RoundStage::bind;
    outcome.smcStatus = -16;
    noteFirstFailureStage(firstFailure, RoundStage::bind);
  } else if (!checkChannelStillFree()) {
    stage = RoundStage::channel;
    outcome.smcStatus = -16;
    noteFirstFailureStage(firstFailure, RoundStage::channel);
  } else if (pool_.isFaulted() || !pool_.allReady() || !hasEmbeddedDevauthTa()) {
    stage = RoundStage::precheck;
    outcome.faulted = pool_.isFaulted();
    outcome.smcStatus = -16;
    noteFirstFailureStage(firstFailure, RoundStage::precheck);
  } else if (hs.workExpired) {
    stage = RoundStage::precheck;
    outcome.timedOut = true;
    noteFirstFailureStage(firstFailure, RoundStage::precheck);
  } else {
    stage = RoundStage::claimLease;
    ufs_rpmb::RpmbClaimArgs claimArgs = {};
    claimArgs.proof = roundProof_;
    // Claim strictly obeys workDeadlineMs (NEVER consumes kTeardownReserveMs).
    claimArgs.deadlineMs = hs.workDeadlineMs;
    claimArgs.outDesc = &roundDesc_;
    claimArgs.outLease = &roundLease_;
    const IOReturn claimRc = ufsService_->callPlatformFunction(
        ufs_rpmb::kPlatformFnClaim, false, &claimArgs, nullptr, nullptr, nullptr);
    claimRcDiag = static_cast<int32_t>(claimRc);
    if (claimRc == kIOReturnLockedRead) {
      roundUfsQuarantined_ = true;
      pool_.onUfsQuarantine();
      outcome.quarantined = true;
      noteFirstFailureStage(firstFailure, RoundStage::claimLease);
    } else if (claimRc != kIOReturnSuccess || !roundLease_.valid() || !roundDesc_.verified) {
      outcome.smcStatus = claimRcDiag;
      noteFirstFailureStage(firstFailure, RoundStage::claimLease);
    } else {
      hasLease = true;
      const uint64_t setupLimit = kernelNowMs(nullptr) + kQteeSetupBudgetMs;
      const DeadlineBudget setupBudget = {
          setupLimit < hs.workDeadlineMs ? setupLimit : hs.workDeadlineMs,
          &QteeBackend::roundCancelThunk, this,
      };
      const DeadlineBudget execBudget = {hs.workDeadlineMs, &QteeBackend::roundCancelThunk, this};

      stage = RoundStage::bridgeCreate;
      int32_t bSmc = 0;
      int32_t bType = 0;
      bool ready = !isCurrentJobCancelled(jobSeq, jobGen) &&
                   bridgeSlot(PoolSlotId::Invoke, setupBudget, &bSmc, &bType, &bridgeFail) &&
                   bridgeSlot(PoolSlotId::Callback, setupBudget, &bSmc, &bType, &bridgeFail) &&
                   bridgeSlot(PoolSlotId::RpmbShm, setupBudget, &bSmc, &bType, &bridgeFail);
      if (!ready) {
        outcome.bridgeCreateFailed = true;
        noteFirstFailureStage(firstFailure, RoundStage::bridgeCreate);
      }

      pianofp::wire::Buffer buf = {};
      MinkDiag diag = {};
      uint32_t obj = 0u;
      if (ready) {
        stage = RoundStage::qteeSetup;
        if (!isCurrentJobCancelled(jobSeq, jobGen)) {
          ready = runMinkCall(pianofp::wire::registerLegacy(buf, obj), setupBudget, diag, false, true) &&
                  isSecureObject(obj);
          if (ready) clientEnv_ = obj;
        } else {
          ready = false;
        }
        if (ready && !isCurrentJobCancelled(jobSeq, jobGen)) {
          obj = 0u;
          ready = runMinkCall(pianofp::wire::open(clientEnv_, pianofp::wire::kLoaderUid, buf, obj),
                              setupBudget, diag, false, true) && isSecureObject(obj);
          if (ready) loaderObj_ = obj;
        } else {
          ready = false;
        }
        if (ready && !isCurrentJobCancelled(jobSeq, jobGen)) {
          obj = 0u;
          ready = runMinkCall(pianofp::wire::open(clientEnv_, pianofp::wire::kListenerUid, buf, obj),
                              setupBudget, diag, false, true) && isSecureObject(obj);
          if (ready) registerObj_ = obj;
        } else {
          ready = false;
        }
        if (ready && !isCurrentJobCancelled(jobSeq, jobGen)) {
          rpmbArmed_ = true;
          rpmbAcceptingOps_ = true;
          rpmbMemRefs_ = 1u;
          rpmbCboRefs_ = 1u;
          (void)pool_.setTzRefs(PoolSlotId::RpmbShm, rpmbMemRefs_, rpmbMapRefs_);
          const uint32_t lid = kRpmbListenerId;
          const uint32_t objs[2] = {kRpmbCboObj, kRpmbMemObj};
          ready = runMinkCall(pianofp::wire::registerListener(registerObj_, lid, buf, objs),
                              setupBudget, diag, true, true);
        } else {
          ready = false;
        }
        if (!ready) noteFirstFailureStage(firstFailure, RoundStage::qteeSetup);
      }

      if (ready && !isCurrentJobCancelled(jobSeq, jobGen)) {
        stage = RoundStage::taLoad;
        cover::auth::secureZero(roundDistName_, sizeof(roundDistName_));
        uint32_t distLen = 0u;
        obj = 0u;
        const pianofp::wire::Buffer loadBufs[3] = {
            {embeddedDevauthTaData(), nullptr, embeddedDevauthTaSize()},
            {kDevauthServiceName, nullptr, static_cast<uint32_t>(sizeof(kDevauthServiceName))},
            {nullptr, roundDistName_, sizeof(roundDistName_)},
        };
        const pianofp::wire::Call loadCall = {
            loaderObj_, kQseeComLoadFromBufferOp, {2, 1, 0, 1}, loadBufs, nullptr, &obj, &distLen,
        };
        rpmbReadWindow_ = true;
        ready = runMinkCall(loadCall, setupBudget, diag, true, true) && isSecureObject(obj);
        rpmbReadWindow_ = false;
        cover::auth::secureZero(roundDistName_, sizeof(roundDistName_));
        if (ready) {
          taObj_ = obj;
          taLoaded_ = true;
        } else {
          noteFirstFailureStage(firstFailure, RoundStage::taLoad);
        }
      } else if (ready) {
        ready = false;
        noteFirstFailureStage(firstFailure, RoundStage::taLoad);
      }

      // Hard gate: ANY RPMB failure/refusal/malformed/quarantine during TA load stops BEFORE 0x2020!
      if (ready) {
        stage = RoundStage::loadRpmbGate;
        if (!loadPhaseRpmbHealthy(roundRpmb_, pool_.isFaulted(), roundUfsQuarantined_)) {
          outcome.loadPhaseRpmbFailed = true;
          ready = false;
          noteFirstFailureStage(firstFailure, RoundStage::loadRpmbGate);
        }
      }

      if (ready && !isCurrentJobCancelled(jobSeq, jobGen)) {
        stage = RoundStage::devauthInvoke;
        cover::auth::secureZero(roundReqBuf_, sizeof(roundReqBuf_));
        cover::auth::secureZero(roundRspInBuf_, sizeof(roundRspInBuf_));
        cover::auth::secureZero(roundReqOutBuf_, sizeof(roundReqOutBuf_));
        cover::auth::secureZero(roundRspOutBuf_, sizeof(roundRspOutBuf_));
        uint32_t is64 = 1u;
        const uint32_t inObjs[4] = {0u, 0u, 0u, 0u};
        uint32_t outLens[2] = {0u, 0u};
        if (encodeDevauth0x2020Request(rec.job.uid, rec.job.challenge, roundReqBuf_)) {
          const pianofp::wire::Buffer bufs[6] = {
              {roundReqBuf_, nullptr, sizeof(roundReqBuf_)},
              {roundRspInBuf_, nullptr, sizeof(roundRspInBuf_)},
              {nullptr, nullptr, 0u},
              {&is64, nullptr, sizeof(is64)},
              {nullptr, roundReqOutBuf_, sizeof(roundReqOutBuf_)},
              {nullptr, roundRspOutBuf_, sizeof(roundRspOutBuf_)},
          };
          const pianofp::wire::Call call = {
              taObj_, kQseeComSendRequestOp, {4, 2, 4, 0}, bufs, inObjs, nullptr, outLens,
          };
          rpmbReadWindow_ = true;
          const bool callOk = runMinkCall(call, execBudget, diag, true, false, &serviceInvoked);
          rpmbReadWindow_ = false;
          outcome.smcStatus = diag.smcStatus;
          outcome.minkResult = diag.minkResult;
          outcome.rspLen = outLens[1];
          outcome.cancelled = diag.cancelled || isCurrentJobCancelled(jobSeq, jobGen);
          outcome.timedOut = diag.timedOut;
          outcome.faulted = diag.faulted || pool_.isFaulted();
          outcome.quarantined = roundUfsQuarantined_ || pool_.isUfsQuarantined();
          if (!callOk || outcome.rspLen != kDevauthWireBytes) {
            noteFirstFailureStage(firstFailure, RoundStage::devauthInvoke);
          }
        } else {
          noteFirstFailureStage(firstFailure, RoundStage::devauthInvoke);
        }
        cover::auth::secureZero(roundReqBuf_, sizeof(roundReqBuf_));
        cover::auth::secureZero(roundRspInBuf_, sizeof(roundRspInBuf_));
        cover::auth::secureZero(roundReqOutBuf_, sizeof(roundReqOutBuf_));
      } else {
        outcome.smcStatus = diag.smcStatus ? diag.smcStatus : bSmc;
        outcome.minkResult = diag.minkResult ? diag.minkResult : bType;
        outcome.rspLen = 0u;
        outcome.cancelled = diag.cancelled || isCurrentJobCancelled(jobSeq, jobGen);
        outcome.timedOut = diag.timedOut;
        outcome.faulted = diag.faulted || pool_.isFaulted();
        outcome.quarantined = roundUfsQuarantined_ || pool_.isUfsQuarantined();
        noteFirstFailureStage(firstFailure, stage);
      }
    }
  }

  stage = RoundStage::teardown;
  const TeardownOutcome td =
      teardownRound(roundProof_, roundLease_, hasLease, rec.deadlineMs, &bridgeFail);
  if (!td.bridgesDeletedOk) {
    noteFirstFailureStage(firstFailure, RoundStage::bridgeDelete);
  } else if (!td.clean() || !td.leaseReleasedOk) {
    noteFirstFailureStage(firstFailure, RoundStage::teardown);
  }
  outcome.serviceInvoked = serviceInvoked;
  if (!serviceInvoked) outcome.rspLen = 0u;
  outcome.teardownClean = td.clean();
  outcome.leaseReleased = td.leaseReleasedOk;
  outcome.rpmb = roundRpmb_;
  outcome.faulted |= pool_.isFaulted();
  outcome.quarantined |= roundUfsQuarantined_ || pool_.isUfsQuarantined();
  outcome.cancelled |= isCurrentJobCancelled(jobSeq, jobGen);

  stage = RoundStage::deliveryGate;
  const uint32_t observedTaStatus =
      (serviceInvoked && outcome.rspLen == kDevauthWireBytes)
          ? pianofp::wire::get32(roundRspOutBuf_ + 0u)
          : 0xffffffffu;
  const DeliveryVerdict verdict = evaluateDeliveryGate(outcome, roundRspOutBuf_, token);
  cover::auth::secureZero(roundRspOutBuf_, sizeof(roundRspOutBuf_));
  if (!verdict.deliverable) {
    noteFirstFailureStage(firstFailure, RoundStage::deliveryGate);
  }

  // Publish completion FIRST before counting roundsPublished (NEVER pre-increment!).
  bool allowPublish = false;
  IOLockLock(workerLock_);
  allowPublish = !coord_.isStopping() && !coord_.isJobCancelled(jobSeq, jobGen);
  IOLockUnlock(workerLock_);

  bool published = false;
  if (auth_ && allowPublish && __atomic_load_n(&stopAtomic_, __ATOMIC_ACQUIRE) == 0u) {
    cover::AuthCompletion comp = {};
    comp.id = rec.job.id;
    comp.stage = rec.job.stage;
    comp.status = verdict.deliverable ? 0 : verdict.completionStatus;
    if (verdict.deliverable) memcpy(comp.out, token, 16u);
    published = auth_->publishCompletion(comp);
    cover::auth::secureZero(&comp, sizeof(comp));
    if (published && wakeServeFn_ && __atomic_load_n(&stopAtomic_, __ATOMIC_ACQUIRE) == 0u) {
      wakeServeFn_(wakeServeCtx_);
    }
  }
  if (verdict.deliverable && !published) {
    noteFirstFailureStage(firstFailure, RoundStage::publish);
  }

  // Record persistent sanitized diagnostics under short workerLock_ via shared production
  // recordRoundAccounting() (same code exercised by host tests).
  RoundAccountingInput acct = {};
  acct.initialInvokeIssued = serviceInvoked;
  acct.gatePassed = verdict.deliverable;
  acct.publishSucceeded = published;
  acct.cancelled = outcome.cancelled;
  acct.timedOut = outcome.timedOut;
  acct.loadPhaseRpmbBlocked = outcome.loadPhaseRpmbFailed;
  acct.finalStage = stage;
  acct.firstFailureStage = firstFailure;
  acct.deliveryReject = verdict.reject;
  acct.bridgeFail = bridgeFail;
  acct.smcStatus = outcome.smcStatus;
  acct.minkResult = outcome.minkResult;
  acct.claimIoReturn = claimRcDiag;
  acct.observedTaStatus = observedTaStatus;
  acct.rspLen = serviceInvoked ? outcome.rspLen : 0u;
  acct.completedGen = jobGen;
  acct.teardown = td;
  acct.roundRpmb = roundRpmb_;

  IOLockLock(workerLock_);
  recordRoundAccounting(diag_, acct);
  bumpDiagLocked();
  IOLockUnlock(workerLock_);

  cover::auth::secureZero(token, sizeof(token));
  cover::auth::secureZero(&roundProof_, sizeof(roundProof_));
}

}  // namespace cover::auth
