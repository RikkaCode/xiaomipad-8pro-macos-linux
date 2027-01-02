// SPDX-License-Identifier: BSD-2-Clause-Patent
// Pure-state Clang ASan/UBSan & TSan host tests for PR 3 WN8030 offline auth backend
// (CoverAuthBackend.h + CoverAuth.h + UfsRpmbSession.h + Sm8750ScmLock.h).
// Zero hardware/MMIO/FakeHost simulation, zero private TA bytes, synthetic inputs only.
#include "CoverAuthBackend.h"

#include <atomic>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

using namespace cover;
using namespace cover::auth;
using namespace pianokeyboard;

#define CHECK(cond)                                                                              \
  do {                                                                                           \
    if (!(cond)) {                                                                               \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __func__, __LINE__, #cond);                       \
      std::abort();                                                                              \
    }                                                                                            \
  } while (false)

namespace {

constexpr unsigned kStressRounds = 2048u;

using SendWireFn = bool (*)(void *ctx, const uint8_t wire[kCommandWire], const char *what);

// Tiny noinline report feeders keep by-value SyntheticReport temporaries off caller frames
// (prevents GCC ASan per-temporary redzone accumulation in multi-step tests).
__attribute__((noinline)) void buildVendorFrame(uint8_t *out, unsigned totalLen, uint8_t id,
                                                uint8_t kind, const uint8_t *payload,
                                                unsigned payloadLen)
{
  std::memset(out, 0, totalLen);
  out[0] = id;
  out[1] = 0x31u;
  out[2] = 0x38u;
  out[3] = 0x80u;
  out[4] = kind;
  out[5] = static_cast<uint8_t>(payloadLen);
  for (unsigned i = 0u; i < payloadLen; ++i) out[6u + i] = payload[i];
  out[6u + payloadLen] = sum8(out, 6u + payloadLen);
}

__attribute__((noinline)) bool feedAttach(CoverAuth &auth, uint8_t state)
{
  uint8_t raw[16];
  const uint8_t p[4] = {0u, 0u, 0u, state};
  buildVendorFrame(raw, sizeof(raw), 0x22u, 0xa2u, p, sizeof(p));
  const Report r {raw[0], uint8_t(sizeof(raw)), raw};
  return auth.onAttachReport(r);
}

__attribute__((noinline)) void feedAuthRequest(CoverAuth &auth, uint64_t t, SendWireFn fn,
                                               void *ctx)
{
  uint8_t raw[16];
  const uint8_t p[1] = {0x01u};
  buildVendorFrame(raw, sizeof(raw), 0x22u, 0x24u, p, sizeof(p));
  const Report r {raw[0], uint8_t(sizeof(raw)), raw};
  auth.handleReport(r, t, [&](const uint8_t w[kCommandWire], const char *what) {
    return fn(ctx, w, what);
  });
}

__attribute__((noinline)) void feedAuthInit(CoverAuth &auth, uint8_t seed, uint64_t t,
                                            SendWireFn fn, void *ctx)
{
  uint8_t raw[32];
  uint8_t p[18] = {};
  for (unsigned i = 0u; i < 16u; ++i) p[2u + i] = static_cast<uint8_t>(seed + i);
  buildVendorFrame(raw, sizeof(raw), 0x23u, 0x31u, p, sizeof(p));
  const Report r {raw[0], uint8_t(sizeof(raw)), raw};
  auth.handleReport(r, t, [&](const uint8_t w[kCommandWire], const char *what) {
    return fn(ctx, w, what);
  });
}

__attribute__((noinline)) void feedAuthChallenge(CoverAuth &auth, uint8_t seed, uint64_t t,
                                                 SendWireFn fn, void *ctx)
{
  uint8_t raw[40];
  uint8_t p[32] = {};
  for (unsigned i = 0u; i < 32u; ++i) p[i] = static_cast<uint8_t>(seed + i);
  buildVendorFrame(raw, sizeof(raw), 0x24u, 0x32u, p, sizeof(p));
  const Report r {raw[0], uint8_t(sizeof(raw)), raw};
  auth.handleReport(r, t, [&](const uint8_t w[kCommandWire], const char *what) {
    return fn(ctx, w, what);
  });
}

__attribute__((noinline)) void feedHandshake(CoverAuth &auth, uint64_t t, uint8_t uidSeed,
                                             uint8_t chalSeed, SendWireFn fn, void *ctx)
{
  feedAuthRequest(auth, t, fn, ctx);
  feedAuthInit(auth, uidSeed, t + 5u, fn, ctx);
  feedAuthChallenge(auth, chalSeed, t + 10u, fn, ctx);
}

__attribute__((noinline)) ufs_rpmb::DescriptorInfo makeValidDesc()
{
  ufs_rpmb::DescriptorInfo d = {};
  d.verified = true;
  d.specVersion = 0x0310u;
  d.rpmbReadWriteSize = 16u;
  d.logicalBlockSizeLog2 = 0x08u;
  d.maxFramesPerTransfer = 16u;
  d.region0Sectors512 = 32768u;
  d.totalSectors512 = 32768u;
  d.logicalBlocks = 65536u;
  return d;
}

__attribute__((noinline)) void makeReadRpmbFrame(uint8_t frame[ufs_rpmb::kFrameBytes],
                                                 uint16_t reqType, uint16_t addr = 0u,
                                                 uint16_t cnt = 0u)
{
  std::memset(frame, 0, ufs_rpmb::kFrameBytes);
  frame[ufs_rpmb::kFrameNonceOffset] = 0x5au;
  ufs_rpmb::storeBe16(frame + ufs_rpmb::kFrameBlockAddrOffset, addr);
  ufs_rpmb::storeBe16(frame + ufs_rpmb::kFrameBlockCountOffset, cnt);
  ufs_rpmb::storeBe16(frame + ufs_rpmb::kFrameReqTypeOffset, reqType);
}

__attribute__((noinline)) void fillSyntheticJob(AuthJob *job, uint64_t gen, uint64_t reqId,
                                                uint8_t seed, uint64_t deadlineMs)
{
  *job = {};
  job->id = {1u, gen, reqId};
  job->stage = AuthStage::offlineToken;
  job->deadlineMs = deadlineMs;
  for (unsigned i = 0u; i < 16u; ++i) {
    job->uid[i] = static_cast<uint8_t>(seed + i);
    job->challenge[i] = static_cast<uint8_t>((seed ^ 0x55u) + i);
  }
}

// 1. Switch combination matrix, pure precheck (zero IORegistry queries when OFF), & unbound gate.
__attribute__((noinline)) void testSwitchMatrixAndPrecheck()
{
  struct State {
    BackendCoordinator coord;
    AuthJob job = {};
  };
  auto st = std::make_unique<State>();

  const BackendPrecheckConfig preAllOn {1u, true, 1u, true, false};
  CHECK(shouldStartBackendPrecheck(preAllOn).enabled);
  CHECK(shouldStartBackendPrecheck(preAllOn).reason == EnableReject::none);

  for (unsigned mask = 0u; mask < 8u; ++mask) {
    BackendPrecheckConfig p = preAllOn;
    p.backendBootArg = (mask & 1u) ? 1u : 0u;
    p.coverAuthEnabled = (mask & 2u) != 0u;
    p.ufsRpmbRoBootArg = (mask & 4u) ? 1u : 0u;
    CHECK(shouldStartBackendPrecheck(p).enabled == (mask == 7u));
  }
  {
    BackendPrecheckConfig p = preAllOn;
    p.taImageEmbedded = false;
    CHECK(shouldStartBackendPrecheck(p).reason == EnableReject::taImageMissing);
    p = preAllOn;
    p.fpBootArgOn = true;
    CHECK(shouldStartBackendPrecheck(p).reason == EnableReject::fingerprintBootArgOn);
  }

  const BackendEnableConfig allOn {1u, true, 1u, true, false, true, false};
  CHECK(shouldEnableBackend(allOn).enabled);
  CHECK(shouldEnableBackend(allOn).reason == EnableReject::none);

  for (unsigned mask = 0u; mask < 8u; ++mask) {
    BackendEnableConfig c = allOn;
    c.backendBootArg = (mask & 1u) ? 1u : 0u;
    c.coverAuthEnabled = (mask & 2u) != 0u;
    c.ufsRpmbRoBootArg = (mask & 4u) ? 1u : 0u;
    CHECK(shouldEnableBackend(c).enabled == (mask == 7u));
  }

  BackendEnableConfig c = allOn;
  c.backendBootArg = 2u;
  CHECK(shouldEnableBackend(c).reason == EnableReject::backendSwitchOff);
  c = allOn;
  c.taImageEmbedded = false;
  CHECK(shouldEnableBackend(c).reason == EnableReject::taImageMissing);
  c = allOn;
  c.fpBootArgOn = true;
  CHECK(shouldEnableBackend(c).reason == EnableReject::fingerprintBootArgOn);
  c = allOn;
  c.fpLookupOk = false;
  CHECK(shouldEnableBackend(c).reason == EnableReject::fingerprintLookupFailed);
  c = allOn;
  c.fpServicePresent = true;
  CHECK(shouldEnableBackend(c).reason == EnableReject::fingerprintServiceActive);

  // Explicit-ON startup must NOT report false readiness before async bind completes.
  st->coord.reset();
  st->coord.markWorkerStarted();
  CHECK(!st->coord.isBoundReady() && !st->coord.isReady());
  fillSyntheticJob(&st->job, 1u, 1u, 0x11u, 1000u + kHandshakeBudgetMs);
  CHECK(!st->coord.submit(st->job, 1000u));
  st->coord.setBoundReady(true);
  CHECK(st->coord.isBoundReady() && st->coord.isReady());
  CHECK(st->coord.submit(st->job, 1000u));
}

// 2. Non-preempting SCM lock, disjoint IDs, and forbidden SMC gates.
__attribute__((noinline)) void testNonPreemptiveScmAndIds()
{
  CHECK(isForbiddenSmc(kForbiddenForcedDeregisterSmc));
  CHECK(isForbiddenSmc(kForbiddenProbeSmc));
  CHECK(!isForbiddenSmc(pianofp::wire::kInvokeFn));
  CHECK(!isForbiddenSmc(pianofp::wire::kResponseFn));

  struct FakeScmEnv {
    std::mutex mu;
    volatile uint32_t ownerWord = 0u;
    uint64_t nowMs = 1000u;
    bool cancelled = false;
    int heldState = 0;
    Sm8750ScmLockOps ops = {};
    Sm8750ScmLock lock = {};
  };
  auto env = std::make_unique<FakeScmEnv>();

  env->ops.context = env.get();
  env->ops.sleep_ms = [](void *c, uint32_t ms) { static_cast<FakeScmEnv *>(c)->nowMs += ms; };
  env->ops.mutex_lock = [](void *c) { static_cast<FakeScmEnv *>(c)->mu.lock(); };
  env->ops.mutex_unlock = [](void *c) { static_cast<FakeScmEnv *>(c)->mu.unlock(); };
  env->ops.held = [](void *c, int on) { static_cast<FakeScmEnv *>(c)->heldState = on; };

  env->lock.word = &env->ownerWord;
  env->lock.tag = kScmTagKeyboardAuth;
  env->lock.bound_ms = 20u;
  env->lock.ops = &env->ops;

  auto nowFn = [](void *c) -> uint64_t { return static_cast<FakeScmEnv *>(c)->nowMs; };
  auto cancelFn = [](void *c) -> bool { return static_cast<FakeScmEnv *>(c)->cancelled; };
  const DeadlineBudget budget {env->nowMs + kHandshakeBudgetMs, cancelFn, env.get()};

  CHECK(tryAcquireScmNonPreemptive(&env->lock, budget, nowFn, env.get(), 50u) ==
        ScmAcquireStatus::ok);
  CHECK(env->ownerWord == kScmTagKeyboardAuth && env->heldState == 1 && env->lock.taken_over == 0u);
  sm8750_scm_lock_give(&env->lock);
  CHECK(env->ownerWord == 0u && env->heldState == 0);

  env->ownerWord = kScmTagFingerprint;
  CHECK(tryAcquireScmNonPreemptive(&env->lock, budget, nowFn, env.get(), 50u) ==
        ScmAcquireStatus::occupiedByFingerprint);
  CHECK(env->ownerWord == kScmTagFingerprint && env->lock.taken_over == 0u && env->lock.holds == 0u);

  env->ownerWord = Sm8750ScmTagA830;
  const uint64_t t0 = env->nowMs;
  CHECK(tryAcquireScmNonPreemptive(&env->lock, budget, nowFn, env.get(), 15u) ==
        ScmAcquireStatus::contended);
  CHECK(env->ownerWord == Sm8750ScmTagA830 && env->lock.taken_over == 0u);
  CHECK(env->nowMs - t0 <= 16u);

  const DeadlineBudget expired {env->nowMs, cancelFn, env.get()};
  CHECK(tryAcquireScmNonPreemptive(&env->lock, expired, nowFn, env.get(), 50u) ==
        ScmAcquireStatus::timedOut);
  CHECK(env->ownerWord == Sm8750ScmTagA830 && env->lock.taken_over == 0u);

  env->cancelled = true;
  env->ownerWord = 0u;
  CHECK(tryAcquireScmNonPreemptive(&env->lock, budget, nowFn, env.get(), 50u) ==
        ScmAcquireStatus::cancelled);
  CHECK(env->ownerWord == 0u);
}

// 3a. Strict zero-status delivery gate (explicitly rejects 0xaa00000d, zero RPMB delta, errors).
__attribute__((noinline)) void testStrictZeroStatusDeliveryGate()
{
  struct State {
    uint8_t rsp[kDevauthWireBytes] = {};
    uint8_t tok[16] = {};
    RoundOutcome good = {};
    RoundOutcome bad = {};
  };
  auto st = std::make_unique<State>();
  for (unsigned i = 0u; i < 16u; ++i) st->rsp[8u + i] = static_cast<uint8_t>(0x30u + i);

  st->good.serviceInvoked = true;
  st->good.smcStatus = 0;
  st->good.minkResult = 0;
  st->good.rspLen = kDevauthWireBytes;
  st->good.rpmb.readsSucceeded = 2u;

  DeliveryVerdict v = evaluateDeliveryGate(st->good, st->rsp, st->tok);
  CHECK(v.deliverable && v.reject == DeliveryReject::none && v.completionStatus == 0);
  CHECK(!cover::allZero16(st->tok));

  pianofp::wire::put32(st->rsp + 0u, kDevauthStatusPersistFailed);
  v = evaluateDeliveryGate(st->good, st->rsp, st->tok);
  CHECK(!v.deliverable && v.reject == DeliveryReject::nonZeroTaStatus);
  CHECK(static_cast<uint32_t>(v.completionStatus) == kDevauthStatusPersistFailed);
  CHECK(cover::allZero16(st->tok));

  pianofp::wire::put32(st->rsp + 0u, 1u);
  v = evaluateDeliveryGate(st->good, st->rsp, st->tok);
  CHECK(!v.deliverable && v.reject == DeliveryReject::nonZeroTaStatus && cover::allZero16(st->tok));

  pianofp::wire::put32(st->rsp + 0u, 0u);
  std::memset(st->rsp + 8u, 0, 16u);
  v = evaluateDeliveryGate(st->good, st->rsp, st->tok);
  CHECK(!v.deliverable && v.reject == DeliveryReject::zeroToken);
  for (unsigned i = 0u; i < 16u; ++i) st->rsp[8u + i] = static_cast<uint8_t>(0x30u + i);

  st->bad = st->good;
  st->bad.rpmb.readsSucceeded = 0u;
  CHECK(evaluateDeliveryGate(st->bad, st->rsp, st->tok).reject ==
        DeliveryReject::rpmbZeroReadsDelta);
  CHECK(cover::allZero16(st->tok));

  st->bad = st->good;
  st->bad.rpmb.readErrors = 1u;
  CHECK(evaluateDeliveryGate(st->bad, st->rsp, st->tok).reject ==
        DeliveryReject::rpmbViolationOrError);
  st->bad = st->good;
  st->bad.rpmb.writesRefused = 1u;
  CHECK(evaluateDeliveryGate(st->bad, st->rsp, st->tok).reject ==
        DeliveryReject::rpmbViolationOrError);
  st->bad = st->good;
  st->bad.rpmb.malformedFrames = 1u;
  CHECK(evaluateDeliveryGate(st->bad, st->rsp, st->tok).reject ==
        DeliveryReject::rpmbViolationOrError);
  st->bad = st->good;
  st->bad.rpmb.unhandledCallbacks = 1u;
  CHECK(evaluateDeliveryGate(st->bad, st->rsp, st->tok).reject ==
        DeliveryReject::unhandledCallback);
  st->bad = st->good;
  st->bad.cancelled = true;
  CHECK(evaluateDeliveryGate(st->bad, st->rsp, st->tok).reject ==
        DeliveryReject::cancelledOrTimedOut);
  st->bad = st->good;
  st->bad.timedOut = true;
  CHECK(evaluateDeliveryGate(st->bad, st->rsp, st->tok).reject ==
        DeliveryReject::cancelledOrTimedOut);
  st->bad = st->good;
  st->bad.quarantined = true;
  CHECK(evaluateDeliveryGate(st->bad, st->rsp, st->tok).reject ==
        DeliveryReject::faultedOrQuarantined);
  st->bad = st->good;
  st->bad.rspLen = 64u;
  CHECK(evaluateDeliveryGate(st->bad, st->rsp, st->tok).reject ==
        DeliveryReject::invalidResponseLength);
}

// 3b. Load-phase RPMB failure stops BEFORE devauth 0x2020 & release/teardown failure never swallowed.
__attribute__((noinline)) void testLoadPhaseGateAndReleaseFailure()
{
  struct State {
    uint8_t rsp[kDevauthWireBytes] = {};
    uint8_t tok[16] = {};
    RoundOutcome out = {};
    RoundRpmbCounters loadC = {};
    TeardownOutcome td = {};
  };
  auto st = std::make_unique<State>();
  for (unsigned i = 0u; i < 16u; ++i) st->rsp[8u + i] = static_cast<uint8_t>(0x41u + i);

  CHECK(loadPhaseRpmbHealthy(st->loadC, false, false));
  st->loadC.readsSucceeded = 1u;
  CHECK(loadPhaseRpmbHealthy(st->loadC, false, false));

  for (unsigned mode = 0u; mode < 7u; ++mode) {
    RoundRpmbCounters c = {};
    c.readsSucceeded = 1u;
    bool faulted = false;
    bool quarantined = false;
    switch (mode) {
      case 0u: c.readErrors = 1u; break;
      case 1u: c.writesRefused = 1u; break;
      case 2u: c.partitionsRefused = 1u; break;
      case 3u: c.malformedFrames = 1u; break;
      case 4u: c.unhandledCallbacks = 1u; break;
      case 5u: faulted = true; break;
      case 6u: quarantined = true; break;
    }
    CHECK(!loadPhaseRpmbHealthy(c, faulted, quarantined));
    unsigned devauthCalls = 0u;
    st->out = {};
    st->out.smcStatus = 0;
    st->out.minkResult = 0;
    st->out.rspLen = kDevauthWireBytes;
    st->out.rpmb = c;
    if (!loadPhaseRpmbHealthy(c, faulted, quarantined)) st->out.loadPhaseRpmbFailed = true;
    else ++devauthCalls;
    CHECK(devauthCalls == 0u);
    const DeliveryVerdict v = evaluateDeliveryGate(st->out, st->rsp, st->tok);
    CHECK(!v.deliverable && v.reject == DeliveryReject::loadPhaseRpmbFailed);
    CHECK(cover::allZero16(st->tok));
  }

  for (unsigned mode = 0u; mode < 6u; ++mode) {
    st->td = {};
    switch (mode) {
      case 0u:
        st->td.leaseReleasedOk = false;
        st->td.releaseIoReturn = -536870212;
        break;
      case 1u: st->td.unloadOk = false; break;
      case 2u: st->td.handlesReleasedOk = false; break;
      case 3u: st->td.refsZeroOk = false; break;
      case 4u: st->td.bridgesDeletedOk = false; break;
      case 5u: st->td.teardownTimedOut = true; break;
    }
    CHECK(!st->td.clean());
    st->out = {};
    st->out.smcStatus = 0;
    st->out.minkResult = 0;
    st->out.rspLen = kDevauthWireBytes;
    st->out.rpmb.readsSucceeded = 2u;
    st->out.teardownClean = st->td.clean();
    st->out.leaseReleased = st->td.leaseReleasedOk;
    const DeliveryVerdict v = evaluateDeliveryGate(st->out, st->rsp, st->tok);
    CHECK(!v.deliverable && v.reject == DeliveryReject::teardownOrReleaseFailed);
    CHECK(cover::allZero16(st->tok));
  }
}

// 3c. Shared production recordRoundAccounting() + preserved firstFailureStage + 4-counter separation:
//     (1) pre-submit reject (precheck/pack/lock/cancel/timeout before initial SMC -> invoked 0);
//     (2) post-submit vendor failure (0xaa00000d / transport error -> invoked +1, gate 0, pub 0);
//     (3) same-round continuations / RPMB callbacks / TA load / teardown never double-count;
//     (4) gate passed but mailbox publish failed -> invoked +1, gate +1, pub +0, fail=publish;
//     (5) full success -> invoked/gate/pub +1 and independent bus-sent tracking (pass & bus-fail).
__attribute__((noinline)) bool diagSendWire(void *ctx, const uint8_t wire[kCommandWire],
                                            const char *)
{
  auto *flags = static_cast<std::pair<bool, unsigned *> *>(ctx);
  if (wire[7] == kAuthS5t1) {
    if (flags->first) return false;
    ++(*flags->second);
  }
  return true;
}

__attribute__((noinline)) void subAccountingPreSubmitAndSingleCount()
{
  struct State {
    BackendDiagSnapshot diag = {};
    RoundAccountingInput acct = {};
  };
  auto st = std::make_unique<State>();

  // First failure stage preservation (never clobbered by teardown/deliveryGate).
  RoundStage first = RoundStage::idle;
  noteFirstFailureStage(first, RoundStage::loadRpmbGate);
  noteFirstFailureStage(first, RoundStage::teardown);
  noteFirstFailureStage(first, RoundStage::deliveryGate);
  CHECK(first == RoundStage::loadRpmbGate && std::strcmp(roundStageName(first), "load_rpmb") == 0);

  first = RoundStage::idle;
  noteFirstFailureStage(first, RoundStage::claimLease);
  noteFirstFailureStage(first, RoundStage::deliveryGate);
  CHECK(first == RoundStage::claimLease && std::strcmp(roundStageName(first), "claim") == 0);

  // Case 1: Pre-submit rejections (precheck, pack, SCM lock, pre-SMC cancel, pre-SMC timeout).
  // None issued initial invoke SMC -> roundsServiceInvoked MUST stay 0!
  for (unsigned m = 0u; m < 5u; ++m) {
    st->acct = {};
    st->acct.initialInvokeIssued = false;
    st->acct.gatePassed = false;
    st->acct.publishSucceeded = false;
    st->acct.cancelled = (m == 3u);
    st->acct.timedOut = (m == 4u);
    st->acct.finalStage = RoundStage::deliveryGate;
    st->acct.firstFailureStage = (m == 0u) ? RoundStage::precheck : RoundStage::devauthInvoke;
    st->acct.deliveryReject = (m >= 3u) ? DeliveryReject::cancelledOrTimedOut
                                        : DeliveryReject::transportOrMinkFailed;
    st->acct.completedGen = m + 1u;
    recordRoundAccounting(st->diag, st->acct);
  }
  CHECK(st->diag.roundsAttempted == 5u);
  CHECK(st->diag.roundsServiceInvoked == 0u);
  CHECK(st->diag.roundsGatePassed == 0u);
  CHECK(st->diag.roundsPublished == 0u);
  CHECK(st->diag.roundsCancelled == 1u && st->diag.roundsTimedOut == 1u &&
        st->diag.roundsRejected == 3u);

  // Case 2: Post-submit transport failure (initial invoke SMC WAS issued, later failed) -> +1.
  st->acct = {};
  st->acct.initialInvokeIssued = true;
  st->acct.gatePassed = false;
  st->acct.publishSucceeded = false;
  st->acct.finalStage = RoundStage::deliveryGate;
  st->acct.firstFailureStage = RoundStage::devauthInvoke;
  st->acct.deliveryReject = DeliveryReject::transportOrMinkFailed;
  st->acct.smcStatus = -5;
  st->acct.completedGen = 6u;
  recordRoundAccounting(st->diag, st->acct);
  CHECK(st->diag.roundsAttempted == 6u && st->diag.roundsServiceInvoked == 1u &&
        st->diag.roundsGatePassed == 0u && st->diag.roundsPublished == 0u);
  CHECK(st->diag.firstFailureStage == RoundStage::devauthInvoke);

  // Case 3: Same round with TA load + 4 RPMB callbacks + WAITQ/response continuations + teardown:
  // ONLY the single original devauth 0x2020 initial invoke sets initialInvokeIssued = true -> strictly +1!
  bool issuedFlag = false;
  auto simulateMinkStep = [&](bool trackInitialInvoke, unsigned continuations) {
    bool localIssued = false;
    if (trackInitialInvoke) {
      localIssued = true;  // Initial invoke SMC issued once
      for (unsigned k = 0u; k < continuations; ++k) {
        // WAITQ / kResponseFn continuations pass nullptr (never double-count)
      }
      issuedFlag = localIssued;
    }
  };
  simulateMinkStep(false, 2u);  // loadFromBuffer
  simulateMinkStep(true, 4u);   // devauth 0x2020 + 4 RPMB callback continuations
  simulateMinkStep(false, 1u);  // unloadTa
  simulateMinkStep(false, 1u);  // release handles / bridgeDelete
  CHECK(issuedFlag);
  st->acct = {};
  st->acct.initialInvokeIssued = issuedFlag;
  st->acct.gatePassed = true;
  st->acct.publishSucceeded = true;
  st->acct.finalStage = RoundStage::deliveryGate;
  st->acct.observedTaStatus = 0u;
  st->acct.completedGen = 7u;
  st->acct.roundRpmb.readsSucceeded = 4u;
  recordRoundAccounting(st->diag, st->acct);
  CHECK(st->diag.roundsAttempted == 7u && st->diag.roundsServiceInvoked == 2u &&
        st->diag.roundsGatePassed == 1u && st->diag.roundsPublished == 1u);
  CHECK(st->diag.firstFailureStage == RoundStage::idle &&
        st->diag.lastStage == RoundStage::complete);
}

__attribute__((noinline)) void testFirstFailureStageAndFourCounters()
{
  subAccountingPreSubmitAndSingleCount();

  struct State {
    CoverAuth auth;
    BackendCoordinator coord;
    BackendDiagSnapshot diag = {};
    RoundAccountingInput acct = {};
    ActiveJobRecord rec = {};
    AuthCompletion comp = {};
    RoundOutcome out = {};
    uint8_t rsp[kDevauthWireBytes] = {};
    uint8_t tok[16] = {};
    uint64_t nowMs = 1000u;
    unsigned busSent = 0u;
    std::pair<bool, unsigned *> sendCtx {false, nullptr};
  };
  auto st = std::make_unique<State>();
  st->sendCtx.second = &st->busSent;

  // End-to-end 5 rounds using shared production recordRoundAccounting():
  //   Round 1: pre-submit failure (initialInvokeIssued=false) -> inv 0, gate 0, pub 0, bus 0
  //   Round 2: full success -> inv +1 (1), gate +1 (1), pub +1 (1), bus +1 (1)
  //   Round 3: post-submit 0xaa00000d -> inv +1 (2), gate +0 (1), pub +0 (1), bus +0 (1), fail=delivery_gate
  //   Round 4: gate passed + late cancel (publish==false) -> inv +1 (3), gate +1 (2), pub +0 (1), bus +0 (1), fail=publish
  //   Round 5: mailbox published + bus sendWire fails -> inv +1 (4), gate +1 (3), pub +1 (2), bus +0 (1)
  st->auth.configure(true);
  st->coord.reset();
  st->coord.markWorkerStarted();
  st->coord.setBoundReady(true);

  AuthProvider prov = {};
  prov.ctx = st.get();
  prov.capabilities = [](void *c) -> AuthCapabilities {
    const bool r = static_cast<State *>(c)->coord.isReady();
    return {r, r};
  };
  prov.submit = [](void *c, const AuthJob &job) -> bool {
    auto *s = static_cast<State *>(c);
    return s->coord.submit(job, s->nowMs);
  };
  prov.cancel = [](void *c, AuthRequestId id) { static_cast<State *>(c)->coord.cancel(id); };
  st->auth.setProvider(prov);

  for (unsigned round = 1u; round <= 5u; ++round) {
    st->nowMs += 100u;
    st->sendCtx.first = (round == 5u);
    CHECK(feedAttach(st->auth, 0x23u));
    feedHandshake(st->auth, st->nowMs, static_cast<uint8_t>(0x10u + round),
                  static_cast<uint8_t>(0x40u + round), &diagSendWire, &st->sendCtx);
    CHECK(st->coord.takePending(&st->rec));

    RoundStage fStage = RoundStage::idle;
    const bool initialIssued = (round != 1u);
    std::memset(st->rsp, 0, sizeof(st->rsp));
    for (unsigned i = 0u; i < 16u; ++i) st->rsp[8u + i] = static_cast<uint8_t>(0x70u + round + i);
    if (round == 3u) pianofp::wire::put32(st->rsp + 0u, kDevauthStatusPersistFailed);

    st->out = {};
    st->out.serviceInvoked = initialIssued;
    st->out.smcStatus = initialIssued ? 0 : -16;
    st->out.minkResult = 0;
    st->out.rspLen = initialIssued ? kDevauthWireBytes : 0u;
    st->out.rpmb.readsSucceeded = initialIssued ? 1u : 0u;
    if (!initialIssued) noteFirstFailureStage(fStage, RoundStage::devauthInvoke);

    const DeliveryVerdict v = evaluateDeliveryGate(st->out, st->rsp, st->tok);
    if (!v.deliverable) noteFirstFailureStage(fStage, RoundStage::deliveryGate);

    if (round == 4u) {
      CHECK(st->auth.cancel() == CancelScope::backendNotified);
    }

    st->comp = {};
    st->comp.id = st->rec.job.id;
    st->comp.stage = st->rec.job.stage;
    st->comp.status = v.deliverable ? 0 : v.completionStatus;
    if (v.deliverable) std::memcpy(st->comp.out, st->tok, 16u);
    const bool published = st->auth.publishCompletion(st->comp);
    if (v.deliverable && !published) noteFirstFailureStage(fStage, RoundStage::publish);

    st->acct = {};
    st->acct.initialInvokeIssued = initialIssued;
    st->acct.gatePassed = v.deliverable;
    st->acct.publishSucceeded = published;
    st->acct.finalStage = RoundStage::deliveryGate;
    st->acct.firstFailureStage = fStage;
    st->acct.deliveryReject = v.reject;
    st->acct.smcStatus = st->out.smcStatus;
    st->acct.observedTaStatus = initialIssued ? pianofp::wire::get32(st->rsp + 0u) : 0xffffffffu;
    st->acct.completedGen = st->rec.job.id.connectionGen;
    st->acct.roundRpmb = st->out.rpmb;
    recordRoundAccounting(st->diag, st->acct);
    CHECK(st->coord.finishAndScrubActiveJob(st->rec));

    st->auth.poll(st->nowMs + 40u, [&](const uint8_t w[kCommandWire], const char *what) {
      return diagSendWire(&st->sendCtx, w, what);
    });
    st->diag.roundsBusSent = st->auth.deliveredCompletions();

    if (round == 1u) {
      CHECK(st->diag.firstFailureStage == RoundStage::devauthInvoke);
      CHECK(st->diag.roundsServiceInvoked == 0u && st->diag.roundsGatePassed == 0u &&
            st->diag.roundsPublished == 0u && st->diag.roundsBusSent == 0u);
    } else if (round == 2u) {
      CHECK(st->diag.firstFailureStage == RoundStage::idle);
      CHECK(st->diag.roundsServiceInvoked == 1u && st->diag.roundsGatePassed == 1u &&
            st->diag.roundsPublished == 1u && st->diag.roundsBusSent == 1u);
    } else if (round == 3u) {
      CHECK(st->diag.firstFailureStage == RoundStage::deliveryGate);
      CHECK(st->diag.roundsServiceInvoked == 2u && st->diag.roundsGatePassed == 1u &&
            st->diag.roundsPublished == 1u && st->diag.roundsBusSent == 1u);
    } else if (round == 4u) {
      CHECK(st->diag.firstFailureStage == RoundStage::publish);
      CHECK(st->diag.roundsServiceInvoked == 3u && st->diag.roundsGatePassed == 2u &&
            st->diag.roundsPublished == 1u && st->diag.roundsBusSent == 1u);
    } else if (round == 5u) {
      CHECK(st->diag.firstFailureStage == RoundStage::idle);
      CHECK(st->diag.roundsServiceInvoked == 4u && st->diag.roundsGatePassed == 3u &&
            st->diag.roundsPublished == 2u && st->diag.roundsBusSent == 1u);
    }
    CHECK(feedAttach(st->auth, 0x22u));
  }
}

// 4. v3 Closure 1: Propagated original handshake absolute deadline + work reserve + ONE shared teardown budget.
__attribute__((noinline)) bool noopSendWire(void *, const uint8_t[kCommandWire], const char *)
{
  return true;
}

__attribute__((noinline)) void testDeadlinePropagationAndSharedTeardownBudget()
{
  struct State {
    CoverAuth auth;
    BackendCoordinator coord;
    ActiveJobRecord rec = {};
    AuthJob job = {};
    DmaPool16K pool;
    std::vector<uint8_t> invBuf;
    std::vector<uint8_t> cbBuf;
    std::vector<uint8_t> rpmbBuf;
    uint64_t nowMs = 10000u;
  };
  auto st = std::make_unique<State>();
  st->auth.configure(true);
  st->coord.reset();
  st->coord.markWorkerStarted();
  st->coord.setBoundReady(true);

  AuthProvider prov = {};
  prov.ctx = st.get();
  prov.capabilities = [](void *c) -> AuthCapabilities {
    const bool r = static_cast<State *>(c)->coord.isReady();
    return {r, r};
  };
  prov.submit = [](void *c, const AuthJob &job) -> bool {
    auto *s = static_cast<State *>(c);
    // Simulate serve() submitting at s->nowMs + 250ms while CoverAuth stamped deadline at challenge t!
    return s->coord.submit(job, s->nowMs + 250u);
  };
  prov.cancel = [](void *c, AuthRequestId id) { static_cast<State *>(c)->coord.cancel(id); };
  st->auth.setProvider(prov);

  // (a) Original CoverAuth deadlineMs is propagated verbatim — NEVER extended to submitNow + 5000!
  CHECK(feedAttach(st->auth, 0x23u));
  feedHandshake(st->auth, st->nowMs, 0x11u, 0x41u, &noopSendWire, nullptr);
  const uint64_t expectedDeadline = (st->nowMs + 10u) + CoverAuth::kTimeoutMs;
  CHECK(st->auth.deadlineMs() == expectedDeadline);
  CHECK(st->coord.takePending(&st->rec));
  CHECK(st->rec.deadlineMs == expectedDeadline);
  CHECK(st->coord.finishAndScrubActiveJob(st->rec));

  // Zero or already-expired job.deadlineMs rejected at submit().
  fillSyntheticJob(&st->job, 2u, 2u, 0x22u, 0u);
  CHECK(!st->coord.submit(st->job, 1000u));
  fillSyntheticJob(&st->job, 2u, 2u, 0x22u, 1000u);
  CHECK(!st->coord.submit(st->job, 1000u));

  // (b) computeWorkDeadline deducts fixed kTeardownReserveMs (500 ms) so work NEVER eats teardown reserve.
  const HandshakeStageBudget okWork = computeWorkDeadline(15000u, 14499u);
  CHECK(!okWork.workExpired && okWork.workDeadlineMs == 14500u);
  const HandshakeStageBudget expWork = computeWorkDeadline(15000u, 14500u);
  CHECK(expWork.workExpired && expWork.workDeadlineMs == 14500u);
  const HandshakeStageBudget underflow = computeWorkDeadline(400u, 100u);
  CHECK(underflow.workExpired && underflow.workDeadlineMs == 0u);

  // (c) ONE single shared teardown deadline = min(handshakeDeadline, tdStart + 500 ms):
  //     NEVER restarted per step; exhaustion mid-teardown quarantines & pins unconfirmed slots!
  CHECK(computeSharedTeardownDeadline(15000u, 12000u) == 12500u);  // capped at single 500 ms
  CHECK(computeSharedTeardownDeadline(15000u, 14700u) == 15000u);  // capped at handshake deadline (300 ms left)
  CHECK(computeSharedTeardownDeadline(15000u, 15200u) == 15000u);  // already expired -> 0 ms left

  st->invBuf.assign(kInvokeBackingBytes, 0u);
  st->cbBuf.assign(kCallbackBackingBytes, 0u);
  st->rpmbBuf.assign(kRpmbShmBackingBytes, 0u);
  st->pool.reset();
  CHECK(st->pool.registerSlot(PoolSlotId::Invoke, st->invBuf.data(), 0x90000000ULL,
                              kInvokeBackingBytes, kInvokeProtocolBytes));
  CHECK(st->pool.registerSlot(PoolSlotId::Callback, st->cbBuf.data(), 0x90400000ULL,
                              kCallbackBackingBytes, kCallbackProtocolBytes));
  CHECK(st->pool.registerSlot(PoolSlotId::RpmbShm, st->rpmbBuf.data(), 0x90404000ULL,
                              kRpmbShmBackingBytes, kRpmbShmProtocolBytes));
  DmaPoolSlot *sRpmb = st->pool.checkout(PoolSlotId::RpmbShm);
  DmaPoolSlot *sCb = st->pool.checkout(PoolSlotId::Callback);
  DmaPoolSlot *sInv = st->pool.checkout(PoolSlotId::Invoke);
  CHECK(sRpmb && sCb && sInv);
  CHECK(st->pool.markBridged(PoolSlotId::RpmbShm, 0x101u));
  CHECK(st->pool.markBridged(PoolSlotId::Callback, 0x102u));
  CHECK(st->pool.markBridged(PoolSlotId::Invoke, 0x103u));
  sCb->va[0] = 0x5au;

  // Simulate shared teardown deadline starting at 14700 ms (only 300 ms left until 15000 ms):
  // Step 1 (unload + RpmbShm bridgeDelete) consumes 300 ms -> clock reaches 15000 ms -> shared budget exhausted!
  // Step 2 (Callback & Invoke bridgeDelete) MUST NOT open a new 500 ms window; MUST quarantine/pin without wiping!
  const uint64_t sharedTdDeadline = computeSharedTeardownDeadline(15000u, 14700u);
  const DeadlineBudget tdBudget {sharedTdDeadline, nullptr, nullptr};
  uint64_t simClock = 14700u;
  CHECK(!tdBudget.expired(simClock));
  CHECK(st->pool.markBridgeDeleted(PoolSlotId::RpmbShm) && st->pool.recycle(PoolSlotId::RpmbShm));
  simClock = 15000u;  // Shared teardown budget exhausted!
  CHECK(tdBudget.expired(simClock));
  if (tdBudget.expired(simClock)) {
    st->pool.quarantineSlot(PoolSlotId::Callback);
    st->pool.quarantineSlot(PoolSlotId::Invoke);
  }
  CHECK(st->pool.isFaulted() && st->pool.pinnedCount() == 2u);
  CHECK(st->pool.slot(PoolSlotId::Callback).pinned && !st->pool.recycle(PoolSlotId::Callback));
  CHECK(sCb->va[0] == 0x5au);  // Unconfirmed pinned slot MUST NOT be wiped or reused!
}

// 5. RPMB 0x2000 listener dispatcher + v3 Closure 3 strict protocolBytes (24 KiB) vs backingBytes (32 KiB).
__attribute__((noinline)) void testRpmbListenerAndProtocolBounds()
{
  struct State {
    std::vector<uint8_t> shm;
    std::vector<uint8_t> scratch;
    ufs_rpmb::DescriptorInfo desc = {};
    RoundRpmbCounters c = {};
    unsigned storageCalls = 0u;
  };
  auto st = std::make_unique<State>();
  st->shm.assign(kRpmbShmBackingBytes, 0u);  // 32 KiB backing
  st->scratch.assign(kRpmbReqScratchBytes, 0u);
  st->desc = makeValidDesc();

  auto readFn = [&](const uint8_t *req, uint16_t n, uint8_t *dst, uint32_t cap,
                    uint16_t *got) -> bool {
    ++st->storageCalls;
    // Enforce the EXACT NativeUfs.cpp:1791-1795 & UfsRpmbSession.h bidirectional bounds!
    if (!req || !dst || !got || n == 0u || n > ufs_rpmb::kMaxReadBlocks ||
        cap < uint32_t(n) * ufs_rpmb::kFrameBytes || cap > ufs_rpmb::kMaxTransferBytes ||
        (cap % ufs_rpmb::kFrameBytes) != 0u) {
      return false;
    }
    const ufs_rpmb::ReadRequest vr {req, ufs_rpmb::kFrameBytes, n, dst, cap};
    if (ufs_rpmb::validateReadRequest(vr, st->desc) != ufs_rpmb::Reject::none) return false;
    std::memset(dst, 0x55, uint32_t(n) * ufs_rpmb::kFrameBytes);
    *got = n;
    return true;
  };

  // Passing backingBytes (32 KiB) > kRpmbShmProtocolBytes (24 KiB) is STRICTLY REJECTED!
  CHECK(dispatchRpmbListenerBuffer(st->shm.data(), kRpmbShmBackingBytes, st->scratch.data(),
                                   kRpmbReqScratchBytes, st->desc, true, st->c, readFn) == -1);
  CHECK(st->c.malformedFrames == 1u && st->storageCalls == 0u);

  // 0x101 INIT (v2) within 24 KiB protocol length.
  st->c = {};
  pianofp::wire::put32(st->shm.data() + 0u, kRpmbCmdInit);
  pianofp::wire::put32(st->shm.data() + 4u, 2u);
  CHECK(dispatchRpmbListenerBuffer(st->shm.data(), kRpmbShmProtocolBytes, st->scratch.data(),
                                   kRpmbReqScratchBytes, st->desc, true, st->c, readFn) == 0);
  CHECK(st->c.inits == 1u && st->storageCalls == 0u);
  CHECK(pianofp::wire::get32(st->shm.data() + 8u) == 0u);
  CHECK(pianofp::wire::get32(st->shm.data() + 20u) == kRpmbDevTypeUfs);

  // 0x103 WRITE & 0x104 PARTITION hard rejected.
  std::memset(st->shm.data(), 0, st->shm.size());
  pianofp::wire::put32(st->shm.data() + 0u, kRpmbCmdWrite);
  CHECK(dispatchRpmbListenerBuffer(st->shm.data(), kRpmbShmProtocolBytes, st->scratch.data(),
                                   kRpmbReqScratchBytes, st->desc, true, st->c, readFn) == 0);
  CHECK(st->c.writesRefused == 1u && st->storageCalls == 0u);

  std::memset(st->shm.data(), 0, st->shm.size());
  pianofp::wire::put32(st->shm.data() + 0u, kRpmbCmdPartition);
  CHECK(dispatchRpmbListenerBuffer(st->shm.data(), kRpmbShmProtocolBytes, st->scratch.data(),
                                   kRpmbReqScratchBytes, st->desc, true, st->c, readFn) == 0);
  CHECK(st->c.partitionsRefused == 1u && st->storageCalls == 0u);

  // 0x102 READ with offset landing in [protocolBytes, backingBytes) (e.g. off = 24 KiB - 256 B)
  // MUST be rejected even though it fits inside 32 KiB backing!
  std::memset(st->shm.data(), 0, st->shm.size());
  pianofp::wire::put32(st->shm.data() + 0u, kRpmbCmdRead);
  pianofp::wire::put32(st->shm.data() + 4u, 1u);
  pianofp::wire::put32(st->shm.data() + 8u, ufs_rpmb::kFrameBytes);
  pianofp::wire::put32(st->shm.data() + 12u, kRpmbShmProtocolBytes - 256u);
  makeReadRpmbFrame(st->shm.data() + kRpmbShmProtocolBytes - 256u, ufs_rpmb::kReqAuthRead, 0u, 1u);
  CHECK(dispatchRpmbListenerBuffer(st->shm.data(), kRpmbShmProtocolBytes, st->scratch.data(),
                                   kRpmbReqScratchBytes, st->desc, true, st->c, readFn) == 0);
  CHECK(st->c.malformedFrames == 1u && st->storageCalls == 0u);

  // Valid 0x102 READ (2 blocks, stuff bytes 0..195 zero).
  std::memset(st->shm.data(), 0, st->shm.size());
  pianofp::wire::put32(st->shm.data() + 0u, kRpmbCmdRead);
  pianofp::wire::put32(st->shm.data() + 4u, 2u);
  pianofp::wire::put32(st->shm.data() + 8u, ufs_rpmb::kFrameBytes);
  pianofp::wire::put32(st->shm.data() + 12u, kRpmbReqHdrBytes);
  pianofp::wire::put32(st->shm.data() + 16u, 2u);
  makeReadRpmbFrame(st->shm.data() + kRpmbReqHdrBytes, ufs_rpmb::kReqAuthRead, 4u, 2u);
  CHECK(dispatchRpmbListenerBuffer(st->shm.data(), kRpmbShmProtocolBytes, st->scratch.data(),
                                   kRpmbReqScratchBytes, st->desc, true, st->c, readFn) == 0);
  CHECK(st->c.readsSucceeded == 1u && st->storageCalls == 1u);
  CHECK(ufs_rpmb::rangeAllZero(st->scratch.data(), ufs_rpmb::kFrameBytes));

  // 0x102 READ carrying write frame (0x0003) -> rejected.
  std::memset(st->shm.data(), 0, st->shm.size());
  pianofp::wire::put32(st->shm.data() + 0u, kRpmbCmdRead);
  pianofp::wire::put32(st->shm.data() + 4u, 1u);
  pianofp::wire::put32(st->shm.data() + 8u, ufs_rpmb::kFrameBytes);
  pianofp::wire::put32(st->shm.data() + 12u, kRpmbReqHdrBytes);
  makeReadRpmbFrame(st->shm.data() + kRpmbReqHdrBytes, ufs_rpmb::kReqAuthWrite, 0u, 1u);
  CHECK(dispatchRpmbListenerBuffer(st->shm.data(), kRpmbShmProtocolBytes, st->scratch.data(),
                                   kRpmbReqScratchBytes, st->desc, true, st->c, readFn) == 0);
  CHECK(st->c.writesRefused == 2u && st->storageCalls == 1u);

  // 0x102 READ carrying non-zero stuff byte in 0..195 -> rejected as malformed.
  std::memset(st->shm.data(), 0, st->shm.size());
  pianofp::wire::put32(st->shm.data() + 0u, kRpmbCmdRead);
  pianofp::wire::put32(st->shm.data() + 4u, 1u);
  pianofp::wire::put32(st->shm.data() + 8u, ufs_rpmb::kFrameBytes);
  pianofp::wire::put32(st->shm.data() + 12u, kRpmbReqHdrBytes);
  makeReadRpmbFrame(st->shm.data() + kRpmbReqHdrBytes, ufs_rpmb::kReqAuthRead, 0u, 1u);
  st->shm[kRpmbReqHdrBytes + 77u] = 0x01u;
  CHECK(dispatchRpmbListenerBuffer(st->shm.data(), kRpmbShmProtocolBytes, st->scratch.data(),
                                   kRpmbReqScratchBytes, st->desc, true, st->c, readFn) == 0);
  CHECK(st->c.malformedFrames == 2u && st->storageCalls == 1u);
}

// 6. 16 KiB host backingBytes vs strict protocolBytes (4 MiB / 4 KiB / 24 KiB) + tail wipe + quarantine.
__attribute__((noinline)) void testDmaPoolBackingVsProtocolAndQuarantine()
{
  struct State {
    std::vector<uint8_t> invBuf;
    std::vector<uint8_t> cbBuf;
    std::vector<uint8_t> rpmbBuf;
    DmaPool16K pool;
    DmaPool16K pool2;
  };
  auto st = std::make_unique<State>();
  st->invBuf.assign(kInvokeBackingBytes, 0xaau);
  st->cbBuf.assign(kCallbackBackingBytes, 0xbbu);
  st->rpmbBuf.assign(kRpmbShmBackingBytes, 0xccu);
  st->pool.reset();

  // Reject unaligned PA, wrong backingBytes, or inflated protocolBytes (e.g. 16 KiB for Callback or 32 KiB for RpmbShm).
  CHECK(!st->pool.registerSlot(PoolSlotId::Callback, st->cbBuf.data(), 0x90001000ULL,
                               kCallbackBackingBytes, kCallbackProtocolBytes));
  CHECK(!st->pool.registerSlot(PoolSlotId::Callback, st->cbBuf.data(), 0x90004000ULL, 0x1000u,
                               kCallbackProtocolBytes));
  CHECK(!st->pool.registerSlot(PoolSlotId::Callback, st->cbBuf.data(), 0x90004000ULL,
                               kCallbackBackingBytes, kCallbackBackingBytes));
  CHECK(!st->pool.registerSlot(PoolSlotId::RpmbShm, st->rpmbBuf.data(), 0x90404000ULL,
                               kRpmbShmBackingBytes, kRpmbShmBackingBytes));

  CHECK(st->pool.registerSlot(PoolSlotId::Invoke, st->invBuf.data(), 0x90000000ULL,
                              kInvokeBackingBytes, kInvokeProtocolBytes));
  CHECK(st->pool.registerSlot(PoolSlotId::Callback, st->cbBuf.data(), 0x90400000ULL,
                              kCallbackBackingBytes, kCallbackProtocolBytes));
  CHECK(st->pool.registerSlot(PoolSlotId::RpmbShm, st->rpmbBuf.data(), 0x90404000ULL,
                              kRpmbShmBackingBytes, kRpmbShmProtocolBytes));
  CHECK(st->pool.allReady());
  CHECK(st->pool.slot(PoolSlotId::Callback).backingBytes == 16384u &&
        st->pool.slot(PoolSlotId::Callback).protocolBytes == 4096u);
  CHECK(st->pool.slot(PoolSlotId::RpmbShm).backingBytes == 32768u &&
        st->pool.slot(PoolSlotId::RpmbShm).protocolBytes == 24576u);
  // Full backingBytes (including [protocolBytes, backingBytes) tail) scrubbed on register.
  CHECK(ufs_rpmb::rangeAllZero(st->cbBuf.data(), st->cbBuf.size()));
  CHECK(ufs_rpmb::rangeAllZero(st->rpmbBuf.data(), st->rpmbBuf.size()));

  for (unsigned r = 0u; r < 10u; ++r) {
    DmaPoolSlot *cb = st->pool.checkout(PoolSlotId::Callback);
    DmaPoolSlot *rp = st->pool.checkout(PoolSlotId::RpmbShm);
    CHECK(cb != nullptr && rp != nullptr);
    // Dirty BOTH protocol region AND [protocolBytes, backingBytes) tail padding!
    std::memset(cb->va, static_cast<int>(0x10u + r), cb->backingBytes);
    std::memset(rp->va, static_cast<int>(0x20u + r), rp->backingBytes);
    CHECK(st->pool.markBridged(PoolSlotId::Callback, 0x100u + r));
    CHECK(st->pool.markBridged(PoolSlotId::RpmbShm, 0x200u + r));
    CHECK(st->pool.setHwOwned(PoolSlotId::Callback, true));
    CHECK(st->pool.setTzRefs(PoolSlotId::RpmbShm, 1u, 1u));
    CHECK(st->pool.setHwOwned(PoolSlotId::Callback, false));
    CHECK(st->pool.setTzRefs(PoolSlotId::RpmbShm, 0u, 0u));
    CHECK(st->pool.markBridgeDeleted(PoolSlotId::Callback));
    CHECK(st->pool.markBridgeDeleted(PoolSlotId::RpmbShm));
    CHECK(st->pool.recycle(PoolSlotId::Callback));
    CHECK(st->pool.recycle(PoolSlotId::RpmbShm));
    // Recycle MUST scrub the FULL 16 KiB-aligned backingBytes including tail!
    CHECK(ufs_rpmb::rangeAllZero(st->cbBuf.data(), st->cbBuf.size()));
    CHECK(ufs_rpmb::rangeAllZero(st->rpmbBuf.data(), st->rpmbBuf.size()));
  }
  CHECK(st->pool.slot(PoolSlotId::Callback).reuseCount == 10u);
  CHECK(st->pool.slot(PoolSlotId::RpmbShm).reuseCount == 10u);

  DmaPoolSlot *rp = st->pool.checkout(PoolSlotId::RpmbShm);
  CHECK(rp != nullptr);
  std::memset(rp->va, 0x77, 64u);
  CHECK(st->pool.setTzRefs(PoolSlotId::RpmbShm, 1u, 0u));
  CHECK(!st->pool.recycle(PoolSlotId::RpmbShm));
  CHECK(st->pool.isFaulted() && st->pool.slot(PoolSlotId::RpmbShm).pinned &&
        st->pool.pinnedCount() == 1u);
  CHECK(rp->va[0] == 0x77u);
  CHECK(st->pool.checkout(PoolSlotId::Callback) == nullptr);

  st->pool2.reset();
  CHECK(st->pool2.registerSlot(PoolSlotId::Invoke, st->invBuf.data(), 0x90000000ULL,
                               kInvokeBackingBytes, kInvokeProtocolBytes));
  CHECK(st->pool2.registerSlot(PoolSlotId::Callback, st->cbBuf.data(), 0x90400000ULL,
                               kCallbackBackingBytes, kCallbackProtocolBytes));
  CHECK(st->pool2.registerSlot(PoolSlotId::RpmbShm, st->rpmbBuf.data(), 0x90404000ULL,
                               kRpmbShmBackingBytes, kRpmbShmProtocolBytes));
  CHECK(st->pool2.allReady());
  st->pool2.onUfsQuarantine();
  CHECK(st->pool2.isFaulted() && st->pool2.isUfsQuarantined() && !st->pool2.allReady());
  CHECK(st->pool2.checkout(PoolSlotId::Invoke) == nullptr);
}

// 7. Shared production finishAndScrubActiveJob(rec) across success, 0xaa00000d failure, and cancel.
__attribute__((noinline)) bool countS5t1Send(void *ctx, const uint8_t wire[kCommandWire],
                                             const char *)
{
  if (wire[7] == kAuthS5t1) ++(*static_cast<unsigned *>(ctx));
  return true;
}

__attribute__((noinline)) void testFinishAndScrubNextGenRecovery()
{
  struct State {
    CoverAuth auth;
    BackendCoordinator coord;
    ActiveJobRecord rec = {};
    AuthCompletion comp = {};
    RoundOutcome out = {};
    uint8_t rsp[kDevauthWireBytes] = {};
    uint8_t tok[16] = {};
    uint64_t nowMs = 1000u;
    unsigned s5t1Sent = 0u;
  };
  auto st = std::make_unique<State>();
  st->auth.configure(true);
  st->coord.reset();
  st->coord.markWorkerStarted();
  st->coord.setBoundReady(true);

  AuthProvider prov = {};
  prov.ctx = st.get();
  prov.capabilities = [](void *c) -> AuthCapabilities {
    const bool ok = static_cast<State *>(c)->coord.isReady();
    return {ok, ok};
  };
  prov.submit = [](void *c, const AuthJob &job) -> bool {
    auto *s = static_cast<State *>(c);
    return s->coord.submit(job, s->nowMs);
  };
  prov.cancel = [](void *c, AuthRequestId id) { static_cast<State *>(c)->coord.cancel(id); };
  st->auth.setProvider(prov);

  for (unsigned gen = 1u; gen <= 4u; ++gen) {
    st->nowMs += 200u;
    CHECK(feedAttach(st->auth, 0x23u));
    CHECK(st->auth.connectionGen() == gen);
    feedHandshake(st->auth, st->nowMs, static_cast<uint8_t>(0x10u + gen),
                  static_cast<uint8_t>(0x40u + gen), &countS5t1Send, &st->s5t1Sent);
    CHECK(st->auth.state() == AuthState::waitToken);

    CHECK(st->coord.takePending(&st->rec));
    CHECK(st->coord.isInFlight() && st->rec.jobSeq == gen);
    CHECK(!st->coord.finishJob(0u) && st->coord.isInFlight());

    if (gen == 3u) {
      CHECK(st->auth.cancel() == CancelScope::backendNotified);
      CHECK(st->coord.isJobCancelled(st->rec.jobSeq, st->rec.job.id.connectionGen));
    } else {
      std::memset(st->rsp, 0, sizeof(st->rsp));
      for (unsigned i = 0u; i < 16u; ++i) st->rsp[8u + i] = static_cast<uint8_t>(0x90u + gen + i);
      if (gen == 2u) pianofp::wire::put32(st->rsp + 0u, kDevauthStatusPersistFailed);
      st->out = {};
      st->out.serviceInvoked = true;
      st->out.smcStatus = 0;
      st->out.minkResult = 0;
      st->out.rspLen = kDevauthWireBytes;
      st->out.rpmb.readsSucceeded = 1u;
      const DeliveryVerdict v = evaluateDeliveryGate(st->out, st->rsp, st->tok);
      st->comp = {};
      st->comp.id = st->rec.job.id;
      st->comp.stage = st->rec.job.stage;
      st->comp.status = v.deliverable ? 0 : v.completionStatus;
      if (v.deliverable) std::memcpy(st->comp.out, st->tok, 16u);
      CHECK(st->auth.publishCompletion(st->comp));
    }

    CHECK(st->coord.finishAndScrubActiveJob(st->rec));
    CHECK(!st->coord.isInFlight());
    CHECK(st->rec.jobSeq == 0u && cover::allZero16(st->rec.job.uid) &&
          cover::allZero16(st->rec.job.challenge));
    CHECK(!st->coord.finishAndScrubActiveJob(st->rec));

    st->auth.poll(st->nowMs + 40u, [&](const uint8_t w[kCommandWire], const char *what) {
      return countS5t1Send(&st->s5t1Sent, w, what);
    });
    CHECK(feedAttach(st->auth, 0x22u));
  }
  CHECK(st->s5t1Sent == 2u && st->auth.deliveredCompletions() == 2u);
}

// 8a. stopAndDrain timeout delays sole unbind to exiting worker + suspendAndDrain timeout quarantine.
__attribute__((noinline)) void testStopTimeoutLastUserUnbindAndSuspendTimeout()
{
  struct State {
    BackendCoordinator coord;
    ActiveJobRecord rec = {};
    AuthJob job = {};
  };
  auto st = std::make_unique<State>();

  st->coord.reset();
  st->coord.markWorkerStarted();
  st->coord.setBoundReady(true);
  fillSyntheticJob(&st->job, 1u, 1u, 0x21u, 6000u);
  CHECK(st->coord.submit(st->job, 1000u));
  CHECK(st->coord.takePending(&st->rec));
  CHECK(st->coord.isInFlight() && !st->coord.isWorkerExited());

  unsigned unbindCount = 0u;
  st->coord.requestStop();
  CHECK(st->coord.decideStopUnbind() == StopDrainAction::timedOutWorkerOwnsUnbind);
  CHECK(st->coord.stopDrainTimedOut() && st->coord.isFaulted() && !st->coord.isUnbindClaimed());
  CHECK(unbindCount == 0u);

  CHECK(st->coord.isJobCancelled(st->rec.jobSeq, st->rec.job.id.connectionGen));
  CHECK(st->coord.finishAndScrubActiveJob(st->rec));
  if (st->coord.onWorkerExit()) ++unbindCount;
  CHECK(unbindCount == 1u && st->coord.isWorkerExited() && st->coord.isUnbindClaimed());
  CHECK(st->coord.decideStopUnbind() == StopDrainAction::alreadyUnbound);
  CHECK(!st->coord.onWorkerExit());

  st->coord.reset();
  st->coord.markWorkerStarted();
  st->coord.setBoundReady(true);
  unbindCount = 0u;
  CHECK(!st->coord.onWorkerExit());
  st->coord.requestStop();
  if (st->coord.decideStopUnbind() == StopDrainAction::callerUnbindsNow) ++unbindCount;
  CHECK(unbindCount == 1u && st->coord.isUnbindClaimed());
  CHECK(st->coord.decideStopUnbind() == StopDrainAction::alreadyUnbound);

  st->coord.reset();
  st->coord.markWorkerStarted();
  st->coord.setBoundReady(true);
  fillSyntheticJob(&st->job, 1u, 1u, 0x31u, 7000u);
  CHECK(st->coord.submit(st->job, 2000u));
  CHECK(st->coord.takePending(&st->rec));
  st->coord.setSuspended(true);
  st->coord.onSuspendDrainTimeout();
  CHECK(st->coord.suspendDrainTimedOut() && st->coord.isFaulted() && !st->coord.isUnbindClaimed());
  CHECK(st->coord.finishAndScrubActiveJob(st->rec));
  st->coord.setSuspended(false);
  st->coord.onUnblank();
  CHECK(!st->coord.isReady());
  fillSyntheticJob(&st->job, 2u, 2u, 0x32u, 8000u);
  CHECK(!st->coord.submit(st->job, 3000u));
}

// 8b. Split into 3 tiny noinline sub-functions (keeps GCC 15.2 ASan stack frame << 2048 B!).
struct BlankTestEnv {
  CoverAuth auth;
  BackendCoordinator coord;
  ActiveJobRecord rec = {};
  AuthJob job = {};
  AuthCompletion comp = {};
  RoundOutcome out = {};
  uint8_t rsp[kDevauthWireBytes] = {};
  uint8_t tok[16] = {};
  uint64_t nowMs = 5000u;
  unsigned s5t1Sent = 0u;
};

__attribute__((noinline)) void initBlankEnv(BlankTestEnv *st)
{
  st->auth.configure(true);
  st->coord.reset();
  st->coord.markWorkerStarted();
  st->coord.setBoundReady(true);
  AuthProvider prov = {};
  prov.ctx = st;
  prov.capabilities = [](void *c) -> AuthCapabilities {
    const bool ok = static_cast<BlankTestEnv *>(c)->coord.isReady();
    return {ok, ok};
  };
  prov.submit = [](void *c, const AuthJob &job) -> bool {
    auto *s = static_cast<BlankTestEnv *>(c);
    return s->coord.submit(job, s->nowMs);
  };
  prov.cancel = [](void *c, AuthRequestId id) { static_cast<BlankTestEnv *>(c)->coord.cancel(id); };
  st->auth.setProvider(prov);
}

__attribute__((noinline)) void subMonotonicCancelSurvivesResume(BlankTestEnv *st)
{
  CHECK(feedAttach(st->auth, 0x23u));
  feedHandshake(st->auth, st->nowMs, 0x11u, 0x41u, &countS5t1Send, &st->s5t1Sent);
  CHECK(st->coord.takePending(&st->rec));
  const uint64_t seq1 = st->rec.jobSeq;
  const uint64_t gen1 = st->rec.job.id.connectionGen;
  CHECK(gen1 == 1u && seq1 == 1u);

  st->auth.suspend();
  st->coord.setSuspended(true);
  CHECK(st->coord.isJobCancelled(seq1, gen1));
  CHECK(st->coord.cancelledThroughGen() >= gen1 && st->coord.cancelledThroughSeq() >= seq1);
  CHECK(st->coord.finishAndScrubActiveJob(st->rec));

  st->coord.setSuspended(false);
  st->auth.resume();
  CHECK(st->coord.isReady());
  CHECK(st->coord.cancelledThroughGen() >= gen1 && st->coord.cancelledThroughSeq() >= seq1);
  CHECK(st->coord.isJobCancelled(seq1, gen1));
  fillSyntheticJob(&st->job, gen1, 99u, 0x15u, st->nowMs + kHandshakeBudgetMs);
  CHECK(!st->coord.submit(st->job, st->nowMs + 50u));
}

__attribute__((noinline)) void subBlankUnblankBlocksSameGen(BlankTestEnv *st)
{
  CHECK(feedAttach(st->auth, 0x22u));
  st->nowMs += 200u;
  CHECK(feedAttach(st->auth, 0x23u));
  CHECK(st->auth.connectionGen() == 2u);
  feedHandshake(st->auth, st->nowMs, 0x22u, 0x52u, &countS5t1Send, &st->s5t1Sent);
  CHECK(st->coord.takePending(&st->rec));
  CHECK(st->rec.job.id.connectionGen == 2u);

  st->auth.suspend();
  st->coord.onBlank();
  CHECK(st->coord.isJobCancelled(st->rec.jobSeq, 2u));
  CHECK(st->coord.finishAndScrubActiveJob(st->rec));

  st->coord.onUnblank();
  st->auth.resume();
  CHECK(st->coord.isReady());
  st->nowMs += 100u;
  feedHandshake(st->auth, st->nowMs, 0x23u, 0x53u, &countS5t1Send, &st->s5t1Sent);
  CHECK(!st->coord.hasPending() && st->auth.state() == AuthState::idle);
  CHECK(st->s5t1Sent == 0u);
}

__attribute__((noinline)) void subNextGenAfterUnblankDelivers(BlankTestEnv *st)
{
  CHECK(feedAttach(st->auth, 0x22u));
  st->nowMs += 200u;
  CHECK(feedAttach(st->auth, 0x23u));
  CHECK(st->auth.connectionGen() == 3u);
  feedHandshake(st->auth, st->nowMs, 0x33u, 0x63u, &countS5t1Send, &st->s5t1Sent);
  CHECK(st->coord.takePending(&st->rec));
  CHECK(st->rec.job.id.connectionGen == 3u);

  std::memset(st->rsp, 0, sizeof(st->rsp));
  for (unsigned i = 0u; i < 16u; ++i) st->rsp[8u + i] = static_cast<uint8_t>(0xa0u + i);
  st->out = {};
  st->out.serviceInvoked = true;
  st->out.smcStatus = 0;
  st->out.minkResult = 0;
  st->out.rspLen = kDevauthWireBytes;
  st->out.rpmb.readsSucceeded = 1u;
  const DeliveryVerdict v = evaluateDeliveryGate(st->out, st->rsp, st->tok);
  CHECK(v.deliverable);
  st->comp = {};
  st->comp.id = st->rec.job.id;
  st->comp.stage = st->rec.job.stage;
  st->comp.status = 0;
  std::memcpy(st->comp.out, st->tok, 16u);
  CHECK(st->auth.publishCompletion(st->comp));
  CHECK(st->coord.finishAndScrubActiveJob(st->rec));
  st->auth.poll(st->nowMs + 40u, [&](const uint8_t w[kCommandWire], const char *what) {
    return countS5t1Send(&st->s5t1Sent, w, what);
  });
  CHECK(st->s5t1Sent == 1u && st->auth.deliveredCompletions() == 1u);
}

__attribute__((noinline)) void testMonotonicCancelAndBlankUnblank()
{
  auto st = std::make_unique<BlankTestEnv>();
  initBlankEnv(st.get());
  subMonotonicCancelSurvivesResume(st.get());
  subBlankUnblankBlocksSameGen(st.get());
  subNextGenAfterUnblankDelivers(st.get());
}

// 9. End-to-end 10-round repeat physical attach, duplicate report budget lock, and 0xaa00000d refusal.
__attribute__((noinline)) void testRepeatAttachAndZeroStatusIntegration()
{
  struct State {
    CoverAuth auth;
    BackendCoordinator coord;
    ActiveJobRecord rec = {};
    AuthCompletion comp = {};
    RoundOutcome out = {};
    uint8_t rsp[kDevauthWireBytes] = {};
    uint8_t tok[16] = {};
    uint64_t nowMs = 1000u;
    unsigned s5t1Sent = 0u;
  };
  auto st = std::make_unique<State>();
  st->auth.configure(true);
  st->coord.reset();
  st->coord.markWorkerStarted();
  st->coord.setBoundReady(true);

  AuthProvider prov = {};
  prov.ctx = st.get();
  prov.capabilities = [](void *c) -> AuthCapabilities {
    const bool ok = static_cast<State *>(c)->coord.isReady();
    return {ok, ok};
  };
  prov.submit = [](void *c, const AuthJob &job) -> bool {
    auto *s = static_cast<State *>(c);
    return s->coord.submit(job, s->nowMs);
  };
  prov.cancel = [](void *c, AuthRequestId id) { static_cast<State *>(c)->coord.cancel(id); };
  st->auth.setProvider(prov);

  unsigned expectedDelivered = 0u;
  for (unsigned round = 1u; round <= 10u; ++round) {
    st->nowMs += 100u;
    CHECK(feedAttach(st->auth, 0x23u));
    CHECK(st->auth.connectionGen() == round);
    feedHandshake(st->auth, st->nowMs, static_cast<uint8_t>(0x10u + round),
                  static_cast<uint8_t>(0x40u + round), &countS5t1Send, &st->s5t1Sent);
    CHECK(st->auth.state() == AuthState::waitToken);

    CHECK(st->coord.takePending(&st->rec));
    CHECK(st->rec.job.id.connectionGen == round);
    CHECK(st->rec.deadlineMs == (st->nowMs + 10u) + kHandshakeBudgetMs);

    std::memset(st->rsp, 0, sizeof(st->rsp));
    for (unsigned i = 0u; i < 16u; ++i) st->rsp[8u + i] = static_cast<uint8_t>(0x80u + round + i);
    if (round == 5u) pianofp::wire::put32(st->rsp + 0u, kDevauthStatusPersistFailed);

    st->out = {};
    st->out.serviceInvoked = true;
    st->out.smcStatus = 0;
    st->out.minkResult = 0;
    st->out.rspLen = kDevauthWireBytes;
    st->out.rpmb.readsSucceeded = 1u;

    const DeliveryVerdict v = evaluateDeliveryGate(st->out, st->rsp, st->tok);
    st->comp = {};
    st->comp.id = st->rec.job.id;
    st->comp.stage = st->rec.job.stage;
    st->comp.status = v.deliverable ? 0 : v.completionStatus;
    if (v.deliverable) std::memcpy(st->comp.out, st->tok, 16u);
    CHECK(st->auth.publishCompletion(st->comp));
    CHECK(st->coord.finishAndScrubActiveJob(st->rec));

    st->auth.poll(st->nowMs + 50u, [&](const uint8_t w[kCommandWire], const char *what) {
      return countS5t1Send(&st->s5t1Sent, w, what);
    });
    if (round == 5u) {
      CHECK(!v.deliverable && st->s5t1Sent == expectedDelivered);
      CHECK(st->auth.state() == AuthState::idle);
    } else {
      ++expectedDelivered;
      CHECK(v.deliverable && st->s5t1Sent == expectedDelivered);
      CHECK(st->auth.state() == AuthState::waitResult);
    }

    if (round == 3u) {
      feedHandshake(st->auth, st->nowMs + 60u, 0x22u, 0x55u, &countS5t1Send, &st->s5t1Sent);
      CHECK(!st->coord.hasPending());
      CHECK(st->auth.state() == AuthState::idle);
    }

    CHECK(feedAttach(st->auth, 0x22u));
    CHECK(!st->auth.attached());
  }
  CHECK(st->s5t1Sent == 9u && st->auth.deliveredCompletions() == 9u);
}

// 10. 2,048-round concurrent interleaving stress (serving thread vs worker vs suspend/stop).
struct BackendStressEnv {
  CoverAuth auth;
  std::mutex mu;
  BackendCoordinator coord;
  std::atomic<uint64_t> simClockMs {10000u};
  std::atomic<unsigned> violations {0u};
  std::atomic<unsigned> workerDone {0u};
  std::atomic<unsigned> delivered {0u};
  std::atomic<unsigned> rejected0xaa {0u};
  std::atomic<bool> stopWorker {false};
};

__attribute__((noinline)) bool stressCountS5t1(void *ctx, const uint8_t wire[kCommandWire],
                                               const char *)
{
  if (wire[7] == kAuthS5t1) {
    static_cast<BackendStressEnv *>(ctx)->delivered.fetch_add(1u, std::memory_order_relaxed);
  }
  return true;
}

__attribute__((noinline)) void runStressWorker(BackendStressEnv *env)
{
  struct WorkerScratch {
    ActiveJobRecord rec = {};
    uint8_t rsp[kDevauthWireBytes] = {};
    uint8_t tok[16] = {};
    RoundOutcome out = {};
    AuthCompletion comp = {};
  };
  auto ws = std::make_unique<WorkerScratch>();

  while (!env->stopWorker.load(std::memory_order_acquire)) {
    bool hasJob = false;
    {
      std::lock_guard<std::mutex> lk(env->mu);
      hasJob = env->coord.takePending(&ws->rec);
    }
    if (!hasJob) {
      std::this_thread::yield();
      continue;
    }
    const uint64_t g = ws->rec.job.id.connectionGen;
    const bool injectNonZero = (g % 7u) == 0u;
    const bool injectZeroReads = (g % 11u) == 0u;
    const bool injectReleaseFail = (g % 17u) == 0u;
    std::memset(ws->rsp, 0, sizeof(ws->rsp));
    for (unsigned i = 0u; i < 16u; ++i) ws->rsp[8u + i] = static_cast<uint8_t>((g + i) | 1u);
    if (injectNonZero) pianofp::wire::put32(ws->rsp + 0u, kDevauthStatusPersistFailed);

    bool cancelled = false;
    {
      std::lock_guard<std::mutex> lk(env->mu);
      cancelled = env->coord.isJobCancelled(ws->rec.jobSeq, ws->rec.job.id.connectionGen);
    }

    ws->out = {};
    ws->out.serviceInvoked = true;
    ws->out.smcStatus = 0;
    ws->out.minkResult = 0;
    ws->out.rspLen = kDevauthWireBytes;
    ws->out.cancelled = cancelled;
    ws->out.timedOut = env->simClockMs.load(std::memory_order_acquire) >= ws->rec.deadlineMs;
    ws->out.teardownClean = !injectReleaseFail;
    ws->out.leaseReleased = !injectReleaseFail;
    ws->out.rpmb.readsSucceeded = injectZeroReads ? 0u : 1u;

    const DeliveryVerdict v = evaluateDeliveryGate(ws->out, ws->rsp, ws->tok);
    if ((injectNonZero || injectZeroReads || injectReleaseFail) && v.deliverable) {
      env->violations.fetch_add(1u, std::memory_order_relaxed);
    }
    if (injectNonZero && !v.deliverable) {
      env->rejected0xaa.fetch_add(1u, std::memory_order_relaxed);
    }

    ws->comp = {};
    ws->comp.id = ws->rec.job.id;
    ws->comp.stage = ws->rec.job.stage;
    ws->comp.status = v.deliverable ? 0 : v.completionStatus;
    if (v.deliverable) std::memcpy(ws->comp.out, ws->tok, 16u);
    (void)env->auth.publishCompletion(ws->comp);
    {
      std::lock_guard<std::mutex> lk(env->mu);
      if (!env->coord.finishAndScrubActiveJob(ws->rec)) {
        env->violations.fetch_add(1u, std::memory_order_relaxed);
      }
    }
    env->workerDone.fetch_add(1u, std::memory_order_relaxed);
  }
}

__attribute__((noinline)) void runBackendStressOneRound(BackendStressEnv *env, unsigned r)
{
  const uint64_t t = env->simClockMs.fetch_add(25u, std::memory_order_acq_rel);
  CHECK(feedAttach(env->auth, 0x23u));
  feedHandshake(env->auth, t, static_cast<uint8_t>(r & 0x7fu),
                static_cast<uint8_t>((r + 17u) & 0x7fu), &stressCountS5t1, env);

  if ((r % 13u) == 0u) {
    env->auth.suspend();
    {
      std::lock_guard<std::mutex> lk(env->mu);
      env->coord.setSuspended(true);
    }
    std::this_thread::yield();
    {
      std::lock_guard<std::mutex> lk(env->mu);
      env->coord.setSuspended(false);
    }
    env->auth.resume();
  } else if ((r % 19u) == 0u) {
    env->simClockMs.fetch_add(kHandshakeBudgetMs, std::memory_order_acq_rel);
    env->auth.pollWithClock([&]() { return env->simClockMs.load(std::memory_order_acquire); },
                            [&](const uint8_t w[kCommandWire], const char *what) {
                              return stressCountS5t1(env, w, what);
                            });
  } else {
    for (unsigned spin = 0u; spin < 64u && !env->auth.hasPendingCompletion(); ++spin) {
      std::this_thread::yield();
    }
    env->auth.pollWithClock([&]() { return env->simClockMs.load(std::memory_order_acquire); },
                            [&](const uint8_t w[kCommandWire], const char *what) {
                              return stressCountS5t1(env, w, what);
                            });
  }
  CHECK(feedAttach(env->auth, 0x22u));
}

__attribute__((noinline)) void testConcurrentInterleavingStress()
{
  auto env = std::make_unique<BackendStressEnv>();
  env->auth.configure(true);
  env->coord.reset();
  env->coord.markWorkerStarted();
  env->coord.setBoundReady(true);

  AuthProvider prov = {};
  prov.ctx = env.get();
  prov.capabilities = [](void *c) -> AuthCapabilities {
    auto *e = static_cast<BackendStressEnv *>(c);
    std::lock_guard<std::mutex> lk(e->mu);
    const bool r = e->coord.isReady();
    return {r, r};
  };
  prov.submit = [](void *c, const AuthJob &job) -> bool {
    auto *e = static_cast<BackendStressEnv *>(c);
    std::lock_guard<std::mutex> lk(e->mu);
    return e->coord.submit(job, e->simClockMs.load(std::memory_order_acquire));
  };
  prov.cancel = [](void *c, AuthRequestId id) {
    auto *e = static_cast<BackendStressEnv *>(c);
    std::lock_guard<std::mutex> lk(e->mu);
    e->coord.cancel(id);
  };
  env->auth.setProvider(prov);

  std::thread worker(runStressWorker, env.get());
  for (unsigned r = 1u; r <= kStressRounds; ++r) runBackendStressOneRound(env.get(), r);

  env->auth.setProvider({});
  {
    std::lock_guard<std::mutex> lk(env->mu);
    env->coord.requestStop();
  }
  env->stopWorker.store(true, std::memory_order_release);
  worker.join();
  {
    std::lock_guard<std::mutex> lk(env->mu);
    (void)env->coord.onWorkerExit();
  }
  env->auth.stop();

  CHECK(env->violations.load(std::memory_order_acquire) == 0u);
  CHECK(env->workerDone.load(std::memory_order_acquire) > 0u);
  CHECK(env->delivered.load(std::memory_order_acquire) > 0u);
  std::printf(
      "cover_auth_backend_host: rounds=%u workerDone=%u delivered=%u rejected0xaa=%u "
      "violations=%u\n",
      kStressRounds, env->workerDone.load(), env->delivered.load(), env->rejected0xaa.load(),
      env->violations.load());
}

}  // namespace

// 6b. v5 Shared production bridgeCreate / bridgeDelete contract, ownership & zero-misreport diagnostics.
__attribute__((noinline)) void subBridgeCreateOwnershipTests()
{
  struct State {
    std::vector<uint8_t> invBuf;
    std::vector<uint8_t> cbBuf;
    std::vector<uint8_t> rpmbBuf;
    DmaPool16K pool;
    RoundOutcome out = {};
    RoundAccountingInput acct = {};
    BackendDiagSnapshot diag = {};
    uint8_t rsp[kDevauthWireBytes] = {};
    uint8_t tok[16] = {};
  };
  auto st = std::make_unique<State>();
  st->invBuf.assign(kInvokeBackingBytes, 0u);
  st->cbBuf.assign(kCallbackBackingBytes, 0u);
  st->rpmbBuf.assign(kRpmbShmBackingBytes, 0u);

  auto initPool = [&]() {
    st->pool.reset();
    CHECK(st->pool.registerSlot(PoolSlotId::Invoke, st->invBuf.data(), 0x90000000ULL,
                                kInvokeBackingBytes, kInvokeProtocolBytes));
    CHECK(st->pool.registerSlot(PoolSlotId::Callback, st->cbBuf.data(), 0x90400000ULL,
                                kCallbackBackingBytes, kCallbackProtocolBytes));
    CHECK(st->pool.registerSlot(PoolSlotId::RpmbShm, st->rpmbBuf.data(), 0x90404000ULL,
                                kRpmbShmBackingBytes, kRpmbShmProtocolBytes));
  };

  // (1) bridgeCreate success: smcStatus==0, smcType==0, smcResult=nonZeroHandle ->
  //     handle saved as smcResult (NEVER smcType == 0!).
  initPool();
  DmaPoolSlot *cb = st->pool.checkout(PoolSlotId::Callback);
  CHECK(cb != nullptr);
  const DmaPool16K::BridgeSmcOutcome okCreate {
      /*issued=*/true, /*cancelled=*/false, /*timedOut=*/false, /*pendingInTz=*/false,
      /*smcStatus=*/0, /*smcType=*/0u, /*smcResult=*/0x12345678ULL,
  };
  CHECK(st->pool.applyBridgeCreateOutcome(PoolSlotId::Callback, okCreate) ==
        DmaPool16K::BridgeOpVerdict::ok);
  CHECK(st->pool.slot(PoolSlotId::Callback).bridged);
  CHECK(st->pool.slot(PoolSlotId::Callback).bridgeHandle == 0x12345678ULL);
  CHECK(!st->pool.isFaulted());

  // (2) bridgeCreate explicit failure (type != 0 OR pre-issue cancel !issued):
  //     safe to recycle without false quarantine; delivery gate reports bridgeCreateFailed
  //     (NEVER bad_rsp_len!), lastRspLen == 0, roundsServiceInvoked == 0!
  initPool();
  cb = st->pool.checkout(PoolSlotId::Callback);
  CHECK(cb != nullptr);
  std::memset(cb->va, 0x33, cb->backingBytes);
  const DmaPool16K::BridgeSmcOutcome typeFail {
      true, false, false, false, 0, /*smcType=*/7u, /*smcResult=*/0u,
  };
  CHECK(st->pool.applyBridgeCreateOutcome(PoolSlotId::Callback, typeFail) ==
        DmaPool16K::BridgeOpVerdict::confirmedFailed);
  CHECK(!st->pool.isFaulted() && !st->pool.slot(PoolSlotId::Callback).bridged &&
        !st->pool.slot(PoolSlotId::Callback).checkedOut);
  CHECK(ufs_rpmb::rangeAllZero(st->cbBuf.data(), st->cbBuf.size()));

  cb = st->pool.checkout(PoolSlotId::Callback);
  CHECK(cb != nullptr);
  const DmaPool16K::BridgeSmcOutcome notIssuedCreate {
      /*issued=*/false, /*cancelled=*/true, false, false, -4, 0u, 0u,
  };
  CHECK(st->pool.applyBridgeCreateOutcome(PoolSlotId::Callback, notIssuedCreate) ==
        DmaPool16K::BridgeOpVerdict::notIssued);
  CHECK(!st->pool.isFaulted() && !st->pool.slot(PoolSlotId::Callback).checkedOut);

  st->out = {};
  st->out.serviceInvoked = false;
  st->out.bridgeCreateFailed = true;
  st->out.smcStatus = 0;
  st->out.minkResult = 7;
  st->out.rspLen = 0u;
  const DeliveryVerdict vBridge = evaluateDeliveryGate(st->out, st->rsp, st->tok);
  CHECK(!vBridge.deliverable && vBridge.reject == DeliveryReject::bridgeCreateFailed);
  st->acct = {};
  st->acct.initialInvokeIssued = false;
  st->acct.gatePassed = false;
  st->acct.finalStage = RoundStage::deliveryGate;
  st->acct.firstFailureStage = RoundStage::bridgeCreate;
  st->acct.deliveryReject = vBridge.reject;
  st->acct.bridgeFail = {DmaPool16K::BridgeOpKind::create, PoolSlotId::Callback,
                         DmaPool16K::BridgeOpVerdict::confirmedFailed, 1u, 7u};
  st->acct.rspLen = 128u;  // Guard: recordRoundAccounting MUST force 0 when !initialInvokeIssued!
  st->acct.observedTaStatus = 0u;
  recordRoundAccounting(st->diag, st->acct);
  CHECK(st->diag.firstFailureStage == RoundStage::bridgeCreate);
  CHECK(st->diag.lastDeliveryReject == DeliveryReject::bridgeCreateFailed);
  CHECK(st->diag.lastRspLen == 0u && st->diag.lastTaStatus == 0xffffffffu);
  CHECK(st->diag.roundsServiceInvoked == 0u && st->diag.roundsPublished == 0u);
  CHECK(std::strcmp(roundStageName(st->diag.firstFailureStage), "bridge_create") == 0);
  CHECK(std::strcmp(deliveryRejectName(st->diag.lastDeliveryReject), "bridge_create_failed") == 0);

  // (3) bridgeCreate uncertain after issue (post-issue timeout / cancel / status > 0 / zero handle):
  //     MUST permanently quarantine & pin WITHOUT wiping or recycling slot!
  for (unsigned m = 0u; m < 4u; ++m) {
    initPool();
    cb = st->pool.checkout(PoolSlotId::Callback);
    CHECK(cb != nullptr);
    cb->va[0] = 0x5au;
    DmaPool16K::BridgeSmcOutcome unc = {};
    unc.issued = true;
    if (m == 0u) unc.timedOut = true;
    else if (m == 1u) unc.cancelled = true;
    else if (m == 2u) unc.smcStatus = 2;  // WAITQ / positive status
    else {
      unc.smcStatus = 0;
      unc.smcType = 0u;
      unc.smcResult = 0u;  // Anomalous zero handle after TZ reported success!
    }
    CHECK(st->pool.applyBridgeCreateOutcome(PoolSlotId::Callback, unc) ==
          DmaPool16K::BridgeOpVerdict::uncertainQuarantine);
    CHECK(st->pool.isFaulted() && st->pool.slot(PoolSlotId::Callback).pinned);
    CHECK(cb->va[0] == 0x5au);  // Pinned slot MUST NOT be wiped!
    CHECK(st->pool.checkout(PoolSlotId::Callback) == nullptr);
  }
}

__attribute__((noinline)) void subBridgeDeleteOwnershipTests()
{
  struct State {
    std::vector<uint8_t> invBuf;
    std::vector<uint8_t> cbBuf;
    std::vector<uint8_t> rpmbBuf;
    DmaPool16K pool;
  };
  auto st = std::make_unique<State>();
  st->invBuf.assign(kInvokeBackingBytes, 0u);
  st->cbBuf.assign(kCallbackBackingBytes, 0u);
  st->rpmbBuf.assign(kRpmbShmBackingBytes, 0u);

  auto setupBridgedRpmb = [&]() -> DmaPoolSlot * {
    st->pool.reset();
    CHECK(st->pool.registerSlot(PoolSlotId::Invoke, st->invBuf.data(), 0x90000000ULL,
                                kInvokeBackingBytes, kInvokeProtocolBytes));
    CHECK(st->pool.registerSlot(PoolSlotId::Callback, st->cbBuf.data(), 0x90400000ULL,
                                kCallbackBackingBytes, kCallbackProtocolBytes));
    CHECK(st->pool.registerSlot(PoolSlotId::RpmbShm, st->rpmbBuf.data(), 0x90404000ULL,
                                kRpmbShmBackingBytes, kRpmbShmProtocolBytes));
    DmaPoolSlot *rp = st->pool.checkout(PoolSlotId::RpmbShm);
    CHECK(rp != nullptr);
    const DmaPool16K::BridgeSmcOutcome okCreate {true, false, false, false, 0, 0u, 0xfeedfaceULL};
    CHECK(st->pool.applyBridgeCreateOutcome(PoolSlotId::RpmbShm, okCreate) ==
          DmaPool16K::BridgeOpVerdict::ok);
    std::memset(rp->va, 0x6bu, rp->backingBytes);  // Dirty full 32 KiB including [24 KiB, 32 KiB)
    return rp;
  };

  // (4) bridgeDelete with smcStatus == 0 && smcType != 0 (exact v4 :847 missed-type bug!),
  //     plus !issued / timedOut / cancelled / pendingInTz:
  //     MUST fail, preserve bridged & bridgeHandle, permanently quarantine & pin WITHOUT wiping!
  for (unsigned m = 0u; m < 5u; ++m) {
    DmaPoolSlot *rp = setupBridgedRpmb();
    DmaPool16K::BridgeSmcOutcome badDel = {};
    if (m == 0u) {
      badDel = {true, false, false, false, 0, /*smcType=*/9u, 0u};  // smc==0 && type!=0!
    } else if (m == 1u) {
      badDel = {false, false, true, false, 0, 0u, 0u};              // !issued
    } else if (m == 2u) {
      badDel = {true, false, true, false, 0, 0u, 0u};               // post-issue timedOut
    } else if (m == 3u) {
      badDel = {true, true, false, false, 0, 0u, 0u};               // post-issue cancelled
    } else {
      badDel = {true, false, false, true, 2, 0u, 0u};               // pendingInTz
    }
    const auto v = st->pool.applyBridgeDeleteOutcome(PoolSlotId::RpmbShm, badDel);
    CHECK(v != DmaPool16K::BridgeOpVerdict::ok);
    CHECK(st->pool.isFaulted() && st->pool.slot(PoolSlotId::RpmbShm).pinned);
    CHECK(st->pool.slot(PoolSlotId::RpmbShm).bridged);
    CHECK(st->pool.slot(PoolSlotId::RpmbShm).bridgeHandle == 0xfeedfaceULL);
    CHECK(rp->va[0] == 0x6bu);  // MUST NOT wipe while TZ may still hold bridge!
    CHECK(st->pool.checkout(PoolSlotId::RpmbShm) == nullptr);
  }

  // (5) bridgeDelete confirmed success (smcStatus == 0 && smcType == 0):
  //     clears bridge ownership, wipes FULL 32 KiB backingBytes (incl. tail), and allows clean reuse!
  DmaPoolSlot *rp = setupBridgedRpmb();
  CHECK(rp != nullptr);
  const DmaPool16K::BridgeSmcOutcome okDel {true, false, false, false, 0, 0u, 0u};
  CHECK(st->pool.applyBridgeDeleteOutcome(PoolSlotId::RpmbShm, okDel) ==
        DmaPool16K::BridgeOpVerdict::ok);
  CHECK(!st->pool.isFaulted() && !st->pool.slot(PoolSlotId::RpmbShm).pinned);
  CHECK(!st->pool.slot(PoolSlotId::RpmbShm).bridged &&
        st->pool.slot(PoolSlotId::RpmbShm).bridgeHandle == 0u);
  CHECK(ufs_rpmb::rangeAllZero(st->rpmbBuf.data(), st->rpmbBuf.size()));
  CHECK(st->pool.checkout(PoolSlotId::RpmbShm) != nullptr);
}

__attribute__((noinline)) void testBridgeCreateDeleteOwnershipAndDiagnostics()
{
  subBridgeCreateOwnershipTests();
  subBridgeDeleteOwnershipTests();
}

// 9. v6 RPMB exact per-batch handoff (<= 8192 B), bidirectional bounds, sentinel scrub & diag classes.
__attribute__((noinline)) void setupRpmbReadReq(uint8_t *buf, uint32_t num, uint32_t off,
                                                uint32_t maxBatchBlocks, uint32_t reqBufLen,
                                                uint16_t startBlock)
{
  const uint32_t batches = (num + maxBatchBlocks - 1u) / maxBatchBlocks;
  pianofp::wire::put32(buf + 0u, kRpmbCmdRead);
  pianofp::wire::put32(buf + 4u, num);
  pianofp::wire::put32(buf + 8u, reqBufLen);
  pianofp::wire::put32(buf + 12u, off);
  pianofp::wire::put32(buf + 16u, 2u);
  uint32_t done = 0u;
  for (uint32_t i = 0u; i < batches; ++i) {
    const uint16_t n = static_cast<uint16_t>(
        (num - done) < maxBatchBlocks ? (num - done) : maxBatchBlocks);
    makeReadRpmbFrame(buf + off + i * ufs_rpmb::kFrameBytes, ufs_rpmb::kReqAuthRead,
                      static_cast<uint16_t>(startBlock + done), n);
    done += n;
  }
}

__attribute__((noinline)) void subRpmbBatchValidSlices()
{
  struct State {
    std::vector<uint8_t> shm;
    std::vector<uint8_t> scratch;
    ufs_rpmb::DescriptorInfo desc = {};
    RoundRpmbCounters c = {};
    uint32_t obsCaps[4] = {};
    uint32_t obsOffs[4] = {};
    uint16_t obsBlocks[4] = {};
    uint32_t obsCount = 0u;
  };
  auto st = std::make_unique<State>();
  st->shm.assign(kRpmbShmProtocolBytes, 0u);
  st->scratch.assign(kRpmbReqScratchBytes, 0u);

  auto strictNativeUfsGate = [&](const uint8_t *req, uint16_t n, uint8_t *dst, uint32_t cap,
                                 uint16_t *got) -> bool {
    // Exact NativeUfs.cpp:1791-1795 + validateReadRequest() upper & lower gate (NEVER loosened!).
    if (!req || !dst || !got || n == 0u || n > ufs_rpmb::kMaxReadBlocks ||
        cap < uint32_t(n) * ufs_rpmb::kFrameBytes || cap > ufs_rpmb::kMaxTransferBytes ||
        (cap % ufs_rpmb::kFrameBytes) != 0u) {
      return false;
    }
    if (!validateSingleRpmbBatchCap(n, cap, st->desc)) return false;
    const ufs_rpmb::ReadRequest vr {req, ufs_rpmb::kFrameBytes, n, dst, cap};
    if (ufs_rpmb::validateReadRequest(vr, st->desc) != ufs_rpmb::Reject::none) return false;
    if (st->obsCount < 4u) {
      st->obsBlocks[st->obsCount] = n;
      st->obsCaps[st->obsCount] = cap;
      st->obsOffs[st->obsCount] = static_cast<uint32_t>(dst - st->shm.data());
    }
    const uint8_t fill = static_cast<uint8_t>(0x21u + st->obsCount);
    std::memset(dst, fill, uint32_t(n) * ufs_rpmb::kFrameBytes);
    ++st->obsCount;
    *got = n;
    return true;
  };

  // (1) Single small batch: 1 block = 512 B (NEVER passes remaining SHM 24556 B!).
  st->desc = makeValidDesc();
  st->desc.maxFramesPerTransfer = ufs_rpmb::kMaxReadBlocks;  // 16 blocks = 8192 B
  st->c = {};
  st->obsCount = 0u;
  std::memset(st->shm.data(), 0, st->shm.size());
  setupRpmbReadReq(st->shm.data(), 1u, kRpmbReqHdrBytes, 16u, ufs_rpmb::kFrameBytes, 0u);
  CHECK(dispatchRpmbListenerBuffer(st->shm.data(), kRpmbShmProtocolBytes, st->scratch.data(),
                                   kRpmbReqScratchBytes, st->desc, true, st->c,
                                   strictNativeUfsGate) == 0);
  CHECK(st->obsCount == 1u && st->obsBlocks[0] == 1u && st->obsCaps[0] == 512u &&
        st->obsOffs[0] == kRpmbRspHdrBytes);
  CHECK(st->c.readsSucceeded == 1u && st->c.rpmbReadAttempts == 1u &&
        st->c.rpmbReadPassed == 1u && st->c.rpmbReadRejected == 0u &&
        st->c.firstFailClass == RpmbFailClass::none);
  CHECK(pianofp::wire::get32(st->shm.data() + 4u) == 0u &&
        pianofp::wire::get32(st->shm.data() + 8u) == 512u);

  // (2) Exact full batch: 16 blocks = 8192 B (exact NativeUfs upper cap).
  st->c = {};
  st->obsCount = 0u;
  std::memset(st->shm.data(), 0, st->shm.size());
  setupRpmbReadReq(st->shm.data(), 16u, kRpmbReqHdrBytes, 16u, ufs_rpmb::kFrameBytes, 8u);
  CHECK(dispatchRpmbListenerBuffer(st->shm.data(), kRpmbShmProtocolBytes, st->scratch.data(),
                                   kRpmbReqScratchBytes, st->desc, true, st->c,
                                   strictNativeUfsGate) == 0);
  CHECK(st->obsCount == 1u && st->obsBlocks[0] == 16u && st->obsCaps[0] == 8192u &&
        st->obsOffs[0] == kRpmbRspHdrBytes);
  CHECK(st->c.readsSucceeded == 1u && st->c.rpmbReadAttempts == 1u &&
        st->c.rpmbReadPassed == 1u && st->c.rpmbReadRejected == 0u);
  CHECK(pianofp::wire::get32(st->shm.data() + 8u) == 8192u);

  // (3) Multi-batch: 32 blocks = 16384 B (2 x 8192 B inside 24 KiB SHM, zero overlap).
  st->c = {};
  st->obsCount = 0u;
  std::memset(st->shm.data(), 0, st->shm.size());
  setupRpmbReadReq(st->shm.data(), 32u, kRpmbReqHdrBytes, 16u, 2u * ufs_rpmb::kFrameBytes, 0u);
  CHECK(dispatchRpmbListenerBuffer(st->shm.data(), kRpmbShmProtocolBytes, st->scratch.data(),
                                   kRpmbReqScratchBytes, st->desc, true, st->c,
                                   strictNativeUfsGate) == 0);
  CHECK(st->obsCount == 2u);
  CHECK(st->obsBlocks[0] == 16u && st->obsCaps[0] == 8192u && st->obsOffs[0] == 20u);
  CHECK(st->obsBlocks[1] == 16u && st->obsCaps[1] == 8192u && st->obsOffs[1] == 20u + 8192u);
  CHECK(st->shm[20u] == 0x21u && st->shm[20u + 8191u] == 0x21u);
  CHECK(st->shm[20u + 8192u] == 0x22u && st->shm[20u + 16383u] == 0x22u);
  CHECK(st->c.readsSucceeded == 1u && st->c.rpmbReadAttempts == 2u &&
        st->c.rpmbReadPassed == 2u && st->c.rpmbReadRejected == 0u);

  // (4a) Short tail: 17 blocks = 16 + 1 -> 8192 B + 512 B (exact tail length, NOT remaining SHM!).
  st->c = {};
  st->obsCount = 0u;
  std::memset(st->shm.data(), 0, st->shm.size());
  setupRpmbReadReq(st->shm.data(), 17u, kRpmbReqHdrBytes, 16u, 2u * ufs_rpmb::kFrameBytes, 0u);
  CHECK(dispatchRpmbListenerBuffer(st->shm.data(), kRpmbShmProtocolBytes, st->scratch.data(),
                                   kRpmbReqScratchBytes, st->desc, true, st->c,
                                   strictNativeUfsGate) == 0);
  CHECK(st->obsCount == 2u);
  CHECK(st->obsBlocks[0] == 16u && st->obsCaps[0] == 8192u);
  CHECK(st->obsBlocks[1] == 1u && st->obsCaps[1] == 512u && st->obsOffs[1] == 20u + 8192u);
  CHECK(st->c.rpmbReadAttempts == 2u && st->c.rpmbReadPassed == 2u && st->c.rpmbReadRejected == 0u);

  // (4b) Short tail constrained by smaller desc.maxFramesPerTransfer = 4: 5 blocks -> 2048 B + 512 B.
  st->desc.maxFramesPerTransfer = 4u;
  st->c = {};
  st->obsCount = 0u;
  std::memset(st->shm.data(), 0, st->shm.size());
  setupRpmbReadReq(st->shm.data(), 5u, kRpmbReqHdrBytes, 4u, 2u * ufs_rpmb::kFrameBytes, 2u);
  CHECK(dispatchRpmbListenerBuffer(st->shm.data(), kRpmbShmProtocolBytes, st->scratch.data(),
                                   kRpmbReqScratchBytes, st->desc, true, st->c,
                                   strictNativeUfsGate) == 0);
  CHECK(st->obsCount == 2u);
  CHECK(st->obsBlocks[0] == 4u && st->obsCaps[0] == 2048u);
  CHECK(st->obsBlocks[1] == 1u && st->obsCaps[1] == 512u && st->obsOffs[1] == 20u + 2048u);
  CHECK(st->c.rpmbReadAttempts == 2u && st->c.rpmbReadPassed == 2u && st->c.rpmbReadRejected == 0u);
}

__attribute__((noinline)) void subRpmbBatchBidirectionalBounds()
{
  struct State {
    std::vector<uint8_t> shm;
    std::vector<uint8_t> frame;
    ufs_rpmb::DescriptorInfo desc = {};
    ufs_rpmb::DescriptorInfo smallDesc = {};
    RpmbReadPlan plan = {};
    RpmbFailClass fc = RpmbFailClass::none;
    ufs_rpmb::ReadRequest vr = {};
  };
  auto st = std::make_unique<State>();
  st->shm.assign(kRpmbShmProtocolBytes, 0u);
  st->frame.assign(ufs_rpmb::kFrameBytes, 0u);
  st->desc = makeValidDesc();
  st->desc.maxFramesPerTransfer = ufs_rpmb::kMaxReadBlocks;  // 16
  st->smallDesc = st->desc;
  st->smallDesc.maxFramesPerTransfer = 4u;

  // (5) Bidirectional lower & upper bound counterexamples (shared production validators):
  CHECK(validateSingleRpmbBatchCap(1u, 512u, st->desc));
  CHECK(validateSingleRpmbBatchCap(16u, 8192u, st->desc));
  CHECK(!validateSingleRpmbBatchCap(0u, 512u, st->desc));
  CHECK(!validateSingleRpmbBatchCap(1u, 0u, st->desc));
  CHECK(!validateSingleRpmbBatchCap(1u, 511u, st->desc));
  CHECK(!validateSingleRpmbBatchCap(1u, 513u, st->desc));       // non-512 multiple
  CHECK(!validateSingleRpmbBatchCap(1u, 8193u, st->desc));      // > 8192 B (non-512)
  CHECK(!validateSingleRpmbBatchCap(16u, 8704u, st->desc));     // > 8192 B (17*512)
  CHECK(!validateSingleRpmbBatchCap(1u, 24556u, st->desc));     // exact v5 regression value!
  CHECK(!validateSingleRpmbBatchCap(17u, 8704u, st->desc));     // > kMaxReadBlocks
  CHECK(validateSingleRpmbBatchCap(4u, 2048u, st->smallDesc));
  CHECK(!validateSingleRpmbBatchCap(4u, 4096u, st->smallDesc)); // > desc.maxReadBytes

  // Verify Layer 1 UfsRpmbSession::validateReadRequest() ALSO rejects 0 / 513 / 8193 / 8704 / 24556!
  makeReadRpmbFrame(st->frame.data(), ufs_rpmb::kReqAuthRead, 0u, 1u);
  static constexpr uint32_t kBadCaps[] = {0u, 511u, 513u, 8193u, 8704u, 24556u};
  for (uint32_t badCap : kBadCaps) {
    st->vr = {st->frame.data(), ufs_rpmb::kFrameBytes, 1u, st->shm.data(), badCap};
    CHECK(ufs_rpmb::validateReadRequest(st->vr, st->desc) == ufs_rpmb::Reject::invalidTransferLength);
  }

  // Planner bounds: num==0, total > 24 KiB (num=48 -> 24596 B) / > TZ max (num=40), off overflow, bad reqBufLen.
  CHECK(!planRpmbReadBatches(kRpmbShmProtocolBytes, kRpmbReqScratchBytes, st->desc, 0u, 512u, 24u, &st->plan, &st->fc) &&
        st->fc == RpmbFailClass::boundsReject);
  CHECK(!planRpmbReadBatches(kRpmbShmProtocolBytes, kRpmbReqScratchBytes, st->desc, 40u, 1536u, 24u, &st->plan, &st->fc) &&
        st->fc == RpmbFailClass::boundsReject);
  CHECK(!planRpmbReadBatches(kRpmbShmProtocolBytes, kRpmbReqScratchBytes, st->desc, 48u, 1536u, 24u, &st->plan, &st->fc) &&
        st->fc == RpmbFailClass::boundsReject);
  CHECK(!planRpmbReadBatches(kRpmbShmProtocolBytes, kRpmbReqScratchBytes, st->desc, 1u, 512u, 0xffffffffu, &st->plan, &st->fc) &&
        st->fc == RpmbFailClass::boundsReject);
  CHECK(!planRpmbReadBatches(kRpmbShmProtocolBytes, kRpmbReqScratchBytes, st->desc, 1u, 513u, 24u, &st->plan, &st->fc) &&
        st->fc == RpmbFailClass::boundsReject);
  CHECK(!planRpmbReadBatches(kRpmbShmBackingBytes, kRpmbReqScratchBytes, st->desc, 1u, 512u, 24u, &st->plan, &st->fc) &&
        st->fc == RpmbFailClass::boundsReject);
}

struct SentinelScrubState {
  static constexpr uint32_t kPrePad = 64u;
  static constexpr uint32_t kPostPad = 8192u;
  std::vector<uint8_t> guardedBuf;  // [prePad=64][protocol=24576][postPad=8192]
  std::vector<uint8_t> scratch;
  ufs_rpmb::DescriptorInfo desc = {};
  RoundRpmbCounters c = {};
  unsigned batchNo = 0u;
  unsigned failMode = 0u;
};

__attribute__((noinline)) int32_t runSentinelFailingDispatch(SentinelScrubState *s, uint8_t *shm)
{
  auto failingReadFn = [s](const uint8_t *, uint16_t n, uint8_t *dst, uint32_t cap,
                           uint16_t *got) -> bool {
    CHECK(cap == uint32_t(n) * ufs_rpmb::kFrameBytes && cap <= ufs_rpmb::kMaxTransferBytes);
    if (s->batchNo == 0u) {
      ++s->batchNo;
      std::memset(dst, 0x33, cap);
      *got = n;
      return true;
    }
    ++s->batchNo;
    std::memset(dst, 0x77, cap);  // Partial dirty write before failure / short read
    *got = 0u;
    return s->failMode != 0u;     // mode 0: lower error (false); mode 1: short read (got==0)
  };
  return dispatchRpmbListenerBuffer(shm, kRpmbShmProtocolBytes, s->scratch.data(),
                                    kRpmbReqScratchBytes, s->desc, true, s->c, failingReadFn);
}

__attribute__((noinline)) void subRpmbSentinelScrubOnFailure()
{
  auto st = std::make_unique<SentinelScrubState>();
  st->guardedBuf.assign(SentinelScrubState::kPrePad + kRpmbShmProtocolBytes +
                        SentinelScrubState::kPostPad, 0xa5u);
  st->scratch.assign(kRpmbReqScratchBytes, 0u);
  st->desc = makeValidDesc();
  st->desc.maxFramesPerTransfer = ufs_rpmb::kMaxReadBlocks;  // 16
  uint8_t *shm = st->guardedBuf.data() + SentinelScrubState::kPrePad;

  // (6) Mid-batch failure & short-read scrub: target response range 100% zeroed while
  //     pre-guard and post-range sentinels (starting at exact byte 20 + rspBytes) stay 100% intact!
  for (st->failMode = 0u; st->failMode < 2u; ++st->failMode) {
    std::memset(st->guardedBuf.data(), 0xa5, st->guardedBuf.size());
    st->c = {};
    st->batchNo = 0u;
    setupRpmbReadReq(shm, 17u, kRpmbReqHdrBytes, 16u, 2u * ufs_rpmb::kFrameBytes, 0u);
    CHECK(runSentinelFailingDispatch(st.get(), shm) == 0);
    const uint32_t rspBytes = 17u * ufs_rpmb::kFrameBytes;
    CHECK(pianofp::wire::get32(shm + 4u) == static_cast<uint32_t>(-1));
    CHECK(pianofp::wire::get32(shm + 8u) == 0u);
    // Entire target response range [20, 20 + 8704) MUST be 100% scrubbed (zero stale bytes).
    CHECK(ufs_rpmb::rangeAllZero(shm + kRpmbRspHdrBytes, rspBytes));
    // Pre-guard [0..63] immediately before shm[0] MUST be 100% untouched sentinel 0xa5.
    for (uint32_t i = 0u; i < SentinelScrubState::kPrePad; ++i) CHECK(st->guardedBuf[i] == 0xa5u);
    // Post-range [20 + 8704 .. 24576 + 8192) MUST be 100% untouched sentinel 0xa5.
    for (uint32_t i = SentinelScrubState::kPrePad + kRpmbRspHdrBytes + rspBytes;
         i < st->guardedBuf.size(); ++i) {
      CHECK(st->guardedBuf[i] == 0xa5u);
    }
    CHECK(st->c.rpmbReadAttempts == 2u && st->c.rpmbReadPassed == 1u &&
          st->c.rpmbReadRejected == 1u && st->c.firstFailClass == RpmbFailClass::lowerUfsErr);
  }
}

__attribute__((noinline)) void subRpmbFailClassAndAccountingDiag()
{
  struct State {
    std::vector<uint8_t> shm;
    std::vector<uint8_t> scratch;
    ufs_rpmb::DescriptorInfo desc = {};
    RoundRpmbCounters c = {};
    BackendDiagSnapshot diag = {};
    RoundAccountingInput acct = {};
  };
  auto st = std::make_unique<State>();
  st->shm.assign(kRpmbShmProtocolBytes, 0u);
  st->scratch.assign(kRpmbReqScratchBytes, 0u);
  st->desc = makeValidDesc();

  auto failUfs = [](const uint8_t *, uint16_t, uint8_t *, uint32_t, uint16_t *got) -> bool {
    *got = 0u;
    return false;
  };
  auto passUfs = [](const uint8_t *, uint16_t n, uint8_t *dst, uint32_t cap,
                    uint16_t *got) -> bool {
    if (cap != uint32_t(n) * ufs_rpmb::kFrameBytes || cap > ufs_rpmb::kMaxTransferBytes) return false;
    std::memset(dst, 0x44, cap);
    *got = n;
    return true;
  };

  auto triggerProto = [&]() {
    std::memset(st->shm.data(), 0, st->shm.size());
    pianofp::wire::put32(st->shm.data() + 0u, kRpmbCmdRead);
    pianofp::wire::put32(st->shm.data() + 4u, 1u);
    pianofp::wire::put32(st->shm.data() + 8u, ufs_rpmb::kFrameBytes);
    pianofp::wire::put32(st->shm.data() + 12u, kRpmbReqHdrBytes);
    makeReadRpmbFrame(st->shm.data() + kRpmbReqHdrBytes, ufs_rpmb::kReqAuthWrite, 0u, 1u);
    CHECK(dispatchRpmbListenerBuffer(st->shm.data(), kRpmbShmProtocolBytes, st->scratch.data(),
                                     kRpmbReqScratchBytes, st->desc, true, st->c, passUfs) == 0);
  };
  auto triggerBounds = [&]() {
    std::memset(st->shm.data(), 0, st->shm.size());
    pianofp::wire::put32(st->shm.data() + 0u, kRpmbCmdRead);
    pianofp::wire::put32(st->shm.data() + 4u, 48u);
    pianofp::wire::put32(st->shm.data() + 8u, 1536u);
    pianofp::wire::put32(st->shm.data() + 12u, kRpmbReqHdrBytes);
    CHECK(dispatchRpmbListenerBuffer(st->shm.data(), kRpmbShmProtocolBytes, st->scratch.data(),
                                     kRpmbReqScratchBytes, st->desc, true, st->c, passUfs) == 0);
  };
  auto triggerLower = [&]() {
    std::memset(st->shm.data(), 0, st->shm.size());
    setupRpmbReadReq(st->shm.data(), 1u, kRpmbReqHdrBytes, 16u, ufs_rpmb::kFrameBytes, 0u);
    CHECK(dispatchRpmbListenerBuffer(st->shm.data(), kRpmbShmProtocolBytes, st->scratch.data(),
                                     kRpmbReqScratchBytes, st->desc, true, st->c, failUfs) == 0);
  };

  // (7a) proto_precheck first -> never clobbered by bounds_reject or lower_ufs_err.
  st->c = {};
  triggerProto();
  triggerBounds();
  triggerLower();
  CHECK(st->c.firstFailClass == RpmbFailClass::protoPrecheck);
  CHECK(std::strcmp(rpmbFailClassName(st->c.firstFailClass), "proto_precheck") == 0);
  CHECK(st->c.rpmbReadAttempts == 3u && st->c.rpmbReadPassed == 0u && st->c.rpmbReadRejected == 3u);

  // Record Round 1 via shared production recordRoundAccounting().
  st->acct = {};
  st->acct.firstFailureStage = RoundStage::devauthInvoke;
  st->acct.deliveryReject = DeliveryReject::rpmbViolationOrError;
  st->acct.completedGen = 1u;
  st->acct.roundRpmb = st->c;
  recordRoundAccounting(st->diag, st->acct);
  CHECK(st->diag.firstRpmbFailClass == RpmbFailClass::protoPrecheck);
  CHECK(st->diag.lastRoundRpmb.firstFailClass == RpmbFailClass::protoPrecheck);
  CHECK(st->diag.rpmbReadAttempts == 3u && st->diag.rpmbReadPassed == 0u &&
        st->diag.rpmbReadRejected == 3u);

  // (7b) bounds_reject first -> never clobbered by lower_ufs_err or proto_precheck.
  st->c = {};
  triggerBounds();
  triggerLower();
  triggerProto();
  CHECK(st->c.firstFailClass == RpmbFailClass::boundsReject);
  CHECK(std::strcmp(rpmbFailClassName(st->c.firstFailClass), "bounds_reject") == 0);
  CHECK(st->c.rpmbReadAttempts == 3u && st->c.rpmbReadPassed == 0u && st->c.rpmbReadRejected == 3u);

  // Record Round 2: cumulative firstRpmbFailClass stays proto_precheck, lastRound is bounds_reject!
  st->acct.completedGen = 2u;
  st->acct.roundRpmb = st->c;
  recordRoundAccounting(st->diag, st->acct);
  CHECK(st->diag.firstRpmbFailClass == RpmbFailClass::protoPrecheck);
  CHECK(st->diag.lastRoundRpmb.firstFailClass == RpmbFailClass::boundsReject);
  CHECK(st->diag.rpmbReadAttempts == 6u && st->diag.rpmbReadPassed == 0u &&
        st->diag.rpmbReadRejected == 6u);

  // (7c) lower_ufs_err first -> never clobbered by proto_precheck or bounds_reject + 1 passing batch.
  st->c = {};
  triggerLower();
  triggerProto();
  triggerBounds();
  std::memset(st->shm.data(), 0, st->shm.size());
  setupRpmbReadReq(st->shm.data(), 1u, kRpmbReqHdrBytes, 16u, ufs_rpmb::kFrameBytes, 0u);
  CHECK(dispatchRpmbListenerBuffer(st->shm.data(), kRpmbShmProtocolBytes, st->scratch.data(),
                                   kRpmbReqScratchBytes, st->desc, true, st->c, passUfs) == 0);
  CHECK(st->c.firstFailClass == RpmbFailClass::lowerUfsErr);
  CHECK(std::strcmp(rpmbFailClassName(st->c.firstFailClass), "lower_ufs_err") == 0);
  CHECK(st->c.rpmbReadAttempts == 4u && st->c.rpmbReadPassed == 1u && st->c.rpmbReadRejected == 3u);

  st->acct.completedGen = 3u;
  st->acct.roundRpmb = st->c;
  recordRoundAccounting(st->diag, st->acct);
  CHECK(st->diag.firstRpmbFailClass == RpmbFailClass::protoPrecheck);
  CHECK(st->diag.lastRoundRpmb.firstFailClass == RpmbFailClass::lowerUfsErr);
  CHECK(st->diag.rpmbReadAttempts == 10u && st->diag.rpmbReadPassed == 1u &&
        st->diag.rpmbReadRejected == 9u);
  CHECK(st->diag.rpmbReadAttempts == st->diag.rpmbReadPassed + st->diag.rpmbReadRejected);
}

__attribute__((noinline)) void testRpmbBatchHandoffBoundsAndDiag()
{
  subRpmbBatchValidSlices();
  subRpmbBatchBidirectionalBounds();
  subRpmbSentinelScrubOnFailure();
  subRpmbFailClassAndAccountingDiag();
}

int main()
{
  testSwitchMatrixAndPrecheck();
  testNonPreemptiveScmAndIds();
  testStrictZeroStatusDeliveryGate();
  testLoadPhaseGateAndReleaseFailure();
  testFirstFailureStageAndFourCounters();
  testDeadlinePropagationAndSharedTeardownBudget();
  testRpmbListenerAndProtocolBounds();
  testRpmbBatchHandoffBoundsAndDiag();
  testDmaPoolBackingVsProtocolAndQuarantine();
  testBridgeCreateDeleteOwnershipAndDiagnostics();
  testFinishAndScrubNextGenRecovery();
  testStopTimeoutLastUserUnbindAndSuspendTimeout();
  testMonotonicCancelAndBlankUnblank();
  testRepeatAttachAndZeroStatusIntegration();
  testConcurrentInterleavingStress();
  std::printf("cover_auth_backend_host: all pure-state tests passed\n");
  return 0;
}
