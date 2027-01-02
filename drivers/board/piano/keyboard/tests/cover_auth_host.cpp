// SPDX-License-Identifier: BSD-2-Clause-Patent
// Build: c++ -std=c++20 -O1 -g -Wall -Wextra -Werror -Wframe-larger-than=2048 -pthread
//        -fsanitize=address,undefined -fno-sanitize-recover=all -I.. cover_auth_host.cpp
//        -o /tmp/cover_auth_host && /tmp/cover_auth_host
//
// Host unit and concurrent interleaving tests for production CoverAuth (WN8030 offline auth
// lifecycle, unified attach validation, fresh-clock delivery expiry, monotonic wait-free mailbox,
// local vs backend cancellation, generation isolation, and bounded Dekker wakeup modeling).
// Uses synthetic placeholder bytes only (no private inputs, no hardware simulation, no real data).
#include "CoverAuth.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

using namespace cover;
using namespace pianokeyboard;

#define CHECK(cond)                                                                              \
  do {                                                                                           \
    if (!(cond)) {                                                                               \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __func__, __LINE__, #cond);                       \
      std::abort();                                                                              \
    }                                                                                            \
  } while (false)

namespace {

constexpr unsigned kStressRounds = 2048;
constexpr unsigned kDekkerRounds = 2000;
constexpr unsigned kBoundWaitMs = 2000;

template <class Pred>
bool waitUntilBounded(Pred &&pred, unsigned maxMs = kBoundWaitMs)
{
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(maxMs);
  while (!pred()) {
    if (std::chrono::steady_clock::now() >= deadline) return false;
    std::this_thread::yield();
  }
  return true;
}

struct SyntheticReport {
  std::vector<uint8_t> bytes;
  Report view() const { return {bytes[0], uint8_t(bytes.size()), bytes.data()}; }
};

__attribute__((noinline)) SyntheticReport makeVendor(uint8_t id, uint8_t kind,
                                                     const std::vector<uint8_t> &payload,
                                                     unsigned totalLen,
                                                     bool corruptChecksum = false)
{
  CHECK(totalLen >= 12 && 6u + payload.size() < totalLen);
  SyntheticReport r;
  r.bytes.assign(totalLen, 0);
  r.bytes[0] = id;
  r.bytes[1] = 0x31;
  r.bytes[2] = 0x38;
  r.bytes[3] = 0x80;
  r.bytes[4] = kind;
  r.bytes[5] = uint8_t(payload.size());
  for (size_t i = 0; i < payload.size(); ++i) r.bytes[6 + i] = payload[i];
  const uint8_t sum = sum8(r.bytes.data(), 6u + unsigned(payload.size()));
  r.bytes[6 + payload.size()] = corruptChecksum ? uint8_t(sum ^ 0xffu) : sum;
  return r;
}

__attribute__((noinline)) SyntheticReport makeAttach(uint8_t state, bool corruptChecksum = false)
{
  return makeVendor(0x22, 0xa2, {0x00, 0x00, 0x00, state}, 16, corruptChecksum);
}

__attribute__((noinline)) SyntheticReport makeAuthRequest(uint8_t tag = 0x01,
                                                          bool corruptChecksum = false)
{
  return makeVendor(0x22, 0x24, {tag}, 16, corruptChecksum);
}

__attribute__((noinline)) SyntheticReport makeAuthInit(uint8_t seed = 0x10,
                                                       bool corruptChecksum = false)
{
  std::vector<uint8_t> p(18, 0);
  for (unsigned i = 0; i < 16; ++i) p[2 + i] = uint8_t(seed + i);
  return makeVendor(0x23, 0x31, p, 32, corruptChecksum);
}

__attribute__((noinline)) SyntheticReport makeAuthChallenge(uint8_t seed = 0x40,
                                                            bool corruptChecksum = false)
{
  std::vector<uint8_t> p(32, 0);
  for (unsigned i = 0; i < 32; ++i) p[i] = uint8_t(seed + i);
  return makeVendor(0x24, 0x32, p, 40, corruptChecksum);
}

__attribute__((noinline)) SyntheticReport makeAuthResult(uint8_t code)
{
  return makeVendor(0x22, 0x22, {code}, 16);
}

__attribute__((noinline)) AuthCompletion makeCompletion(AuthRequestId id, AuthStage stage,
                                                        int32_t status, uint8_t seed = 0x80)
{
  AuthCompletion c{};
  c.id = id;
  c.stage = stage;
  c.status = status;
  for (unsigned i = 0; i < 16; ++i) c.out[i] = uint8_t(seed + i);
  return c;
}

struct WireLog {
  unsigned initCount = 0;
  unsigned s3t1Count = 0;
  unsigned s5t1Count = 0;
  bool failNext = false;
  uint8_t lastToken[16]{};

  bool send(const uint8_t wire[kCommandWire], const char *)
  {
    if (failNext) {
      failNext = false;
      return false;
    }
    CHECK(wire[0] == kRegRuntime && wire[3] == kChannelAuth);
    const uint8_t cmd = wire[7];
    if (cmd == kAuthInit) ++initCount;
    else if (cmd == kAuthS3t1) ++s3t1Count;
    else if (cmd == kAuthS5t1) {
      ++s5t1Count;
      std::memcpy(lastToken, wire + 9, 16);
    } else {
      CHECK(false);
    }
    return true;
  }
};

struct TestBackend {
  CoverAuth *auth = nullptr;
  bool ready = true;
  bool offline = true;
  bool acceptSubmit = true;
  bool checkInvalidOnCancel = true;
  bool reentrantPublishOnCancel = false;

  std::mutex mu;
  unsigned submitCount = 0;
  unsigned cancelCount = 0;
  AuthJob lastJob{};
  AuthRequestId lastCancelled{};

  AuthProvider provider()
  {
    AuthProvider p{};
    p.ctx = this;
    p.capabilities = [](void *ctx) -> AuthCapabilities {
      auto *b = static_cast<TestBackend *>(ctx);
      return {b->ready, b->offline};
    };
    p.submit = [](void *ctx, const AuthJob &job) -> bool {
      auto *b = static_cast<TestBackend *>(ctx);
      std::lock_guard<std::mutex> lk(b->mu);
      ++b->submitCount;
      b->lastJob = job;
      return b->acceptSubmit;
    };
    p.cancel = [](void *ctx, AuthRequestId id) {
      auto *b = static_cast<TestBackend *>(ctx);
      if (b->checkInvalidOnCancel && b->auth) {
        CHECK(b->auth->state() == AuthState::idle);
        CHECK(!b->auth->activeId().valid());
        CHECK(b->auth->deadlineMs() == 0);
        CHECK(b->auth->materialZeroed());
        CHECK(!b->auth->hasPendingCompletion());
      }
      if (b->reentrantPublishOnCancel && b->auth) {
        AuthCompletion late = makeCompletion(id, AuthStage::offlineToken, 0, 0x91);
        CHECK(!b->auth->publishCompletion(late));
      }
      std::lock_guard<std::mutex> lk(b->mu);
      ++b->cancelCount;
      b->lastCancelled = id;
    };
    return p;
  }
};

struct SingleFixture {
  WireLog wire;
  TestBackend backend;
  CoverAuth auth;

  void setup(bool enableProvider = true, bool doAttach = true)
  {
    backend.auth = &auth;
    auth.configure(true);
    if (enableProvider) auth.setProvider(backend.provider());
    if (doAttach) CHECK(auth.onAttachReport(makeAttach(0x23).view()));
  }
};

__attribute__((noinline)) void attachValid(CoverAuth &auth, uint8_t state = 0x23)
{
  CHECK(auth.onAttachReport(makeAttach(state).view()));
}

__attribute__((noinline)) void driveToWaitChallenge(CoverAuth &auth, WireLog &wire, uint64_t t,
                                                    uint8_t uidSeed = 0x10)
{
  auto send = [&](const uint8_t w[kCommandWire], const char *what) { return wire.send(w, what); };
  auth.handleReport(makeAuthRequest(0x01).view(), t, send);
  CHECK(auth.state() == AuthState::waitInit);
  auth.handleReport(makeAuthInit(uidSeed).view(), t + 10, send);
  CHECK(auth.state() == AuthState::waitChallenge);
}

__attribute__((noinline)) void driveToWaitToken(CoverAuth &auth, WireLog &wire, uint64_t t,
                                                uint8_t uidSeed = 0x10, uint8_t chalSeed = 0x40)
{
  auto send = [&](const uint8_t w[kCommandWire], const char *what) { return wire.send(w, what); };
  driveToWaitChallenge(auth, wire, t, uidSeed);
  auth.handleReport(makeAuthChallenge(chalSeed).view(), t + 20, send);
  CHECK(auth.state() == AuthState::waitToken);
}

// 1. Unified production attach validation & negative cases (bad checksum, short len, fail-closed detach).
__attribute__((noinline)) void testUnifiedAttachValidationAndNegatives()
{
  auto fx = std::make_unique<SingleFixture>();
  fx->auth.configure(true);
  auto send = [&](const uint8_t w[kCommandWire], const char *what) {
    return fx->wire.send(w, what);
  };

  CHECK(!fx->auth.onAttachReport(makeAttach(0x23, /*corruptChecksum=*/true).view()));
  CHECK(!fx->auth.attached() && fx->auth.connectionGen() == 0);

  SyntheticReport shortAttach = makeVendor(0x22, 0xa2, {0x00, 0x00, 0x23}, 16);
  CHECK(!fx->auth.onAttachReport(shortAttach.view()));
  CHECK(!fx->auth.attached() && fx->auth.connectionGen() == 0);

  SyntheticReport overrunAttach = makeAttach(0x23);
  overrunAttach.bytes[5] = 20;
  CHECK(!fx->auth.onAttachReport(overrunAttach.view()));
  CHECK(!fx->auth.attached() && fx->auth.connectionGen() == 0);

  fx->auth.noteProactiveInit(true, 100);
  fx->auth.handleReport(makeAuthRequest(0x01).view(), 110, send);
  CHECK(fx->auth.state() == AuthState::idle && fx->wire.initCount == 0);

  attachValid(fx->auth, 0x23);
  CHECK(fx->auth.attached() && fx->auth.connectionGen() == 1);

  CHECK(!fx->auth.onAttachReport(makeAttach(0x22, /*corruptChecksum=*/true).view()));
  CHECK(fx->auth.attached() && fx->auth.connectionGen() == 1);
  fx->auth.onLinkDetached();
  CHECK(!fx->auth.attached() && fx->auth.connectionGen() == 0);

  CHECK(!fx->auth.onAttachReport(makeAttach(0x23, /*corruptChecksum=*/true).view()));
  CHECK(!fx->auth.attached() && fx->auth.connectionGen() == 0);

  attachValid(fx->auth, 0x23);
  CHECK(fx->auth.attached() && fx->auth.connectionGen() == 2);
}

// 2. Default-off (auth=0), legacy no-provider handshake, and proactive-init stop/sleep pre-gate.
__attribute__((noinline)) void testDefaultOffLegacyAndProactivePreGate()
{
  CHECK(CoverAuth::allowProactiveInit(/*stopping=*/false, /*sleepWanted=*/false));
  CHECK(!CoverAuth::allowProactiveInit(/*stopping=*/true, /*sleepWanted=*/false));
  CHECK(!CoverAuth::allowProactiveInit(/*stopping=*/false, /*sleepWanted=*/true));
  CHECK(!CoverAuth::allowProactiveInit(/*stopping=*/true, /*sleepWanted=*/true));

  auto fx = std::make_unique<SingleFixture>();
  auto send = [&](const uint8_t w[kCommandWire], const char *what) {
    return fx->wire.send(w, what);
  };

  fx->auth.configure(false);
  fx->auth.handleReport(makeAttach(0x23).view(), 100, send);
  CHECK(fx->auth.attached() && fx->auth.connectionGen() == 1);
  fx->auth.noteProactiveInit(true, 105);
  fx->auth.handleReport(makeAuthRequest().view(), 110, send);
  fx->auth.handleReport(makeAuthInit().view(), 120, send);
  fx->auth.handleReport(makeAuthChallenge().view(), 130, send);
  CHECK(fx->wire.initCount == 0 && fx->wire.s3t1Count == 0 && fx->wire.s5t1Count == 0);
  CHECK(fx->auth.state() == AuthState::idle && fx->auth.deadlineMs() == 0);

  fx->auth.configure(true);
  CHECK(!fx->auth.hasProvider());
  fx->auth.handleReport(makeAuthRequest(0x01, /*corruptChecksum=*/true).view(), 200, send);
  CHECK(fx->wire.initCount == 0 && fx->auth.state() == AuthState::idle);

  fx->auth.noteProactiveInit(true, 205);
  CHECK(fx->auth.state() == AuthState::waitInit);
  fx->auth.handleReport(makeAuthRequest(0x01).view(), 210, send);
  CHECK(fx->wire.initCount == 1 && fx->auth.state() == AuthState::waitInit &&
        fx->auth.deadlineMs() == 210 + CoverAuth::kTimeoutMs);
  const uint64_t req1 = fx->auth.requestId();
  fx->auth.handleReport(makeAuthInit(0x10).view(), 220, send);
  CHECK(fx->wire.s3t1Count == 1 && fx->auth.state() == AuthState::waitChallenge);
  fx->auth.handleReport(makeAuthChallenge(0x40).view(), 230, send);
  CHECK(fx->wire.s5t1Count == 0 && fx->auth.state() == AuthState::idle &&
        fx->auth.deadlineMs() == 0);
  CHECK(fx->auth.refused() == 0 && fx->auth.materialZeroed());

  fx->auth.handleReport(makeAuthRequest(0x64).view(), 300, send);
  CHECK(fx->auth.connectionGen() == 1 && fx->auth.requestId() > req1);
  fx->auth.handleReport(makeAuthInit(0x20).view(), 310, send);
  fx->auth.handleReport(makeAuthChallenge(0x50).view(), 320, send);
  CHECK(fx->wire.initCount == 2 && fx->wire.s3t1Count == 2 && fx->wire.s5t1Count == 0);
  CHECK(fx->auth.state() == AuthState::idle && fx->auth.refused() == 0);

  fx->auth.handleReport(makeAuthInit(0x30).view(), 400, send);
  CHECK(fx->wire.s3t1Count == 3 && fx->auth.state() == AuthState::waitChallenge);
  fx->auth.handleReport(makeAuthChallenge(0x60).view(), 410, send);
  CHECK(fx->wire.s5t1Count == 0 && fx->auth.state() == AuthState::idle);
}

// 3. Deterministic fresh-clock delivery expiry (split into noinline subcases for small ASan frames).
__attribute__((noinline)) void testFreshClockExpiryCaseA()
{
  auto fx = std::make_unique<SingleFixture>();
  fx->setup();
  auto send = [&](const uint8_t w[kCommandWire], const char *what) {
    return fx->wire.send(w, what);
  };

  driveToWaitToken(fx->auth, fx->wire, 1000);
  const AuthRequestId id = fx->auth.activeId();
  const uint64_t deadline = fx->auth.deadlineMs();
  CHECK(deadline == 1020 + CoverAuth::kTimeoutMs);
  CHECK(fx->auth.publishCompletion(makeCompletion(id, AuthStage::offlineToken, 0, 0x51)));

  unsigned call = 0;
  auto advancingClock = [&]() -> uint64_t { return (call++ == 0) ? (deadline - 1) : deadline; };
  fx->auth.pollWithClock(advancingClock, send);
  CHECK(call == 2);
  CHECK(fx->wire.s5t1Count == 0 && fx->auth.deliveredCompletions() == 0);
  CHECK(fx->auth.timeouts() == 1 && fx->auth.droppedCompletions() == 1);
  CHECK(fx->auth.state() == AuthState::idle && !fx->auth.hasPendingCompletion() &&
        fx->auth.materialZeroed());
}

__attribute__((noinline)) void testFreshClockExpiryCaseB()
{
  auto fx = std::make_unique<SingleFixture>();
  fx->setup();
  auto send = [&](const uint8_t w[kCommandWire], const char *what) {
    return fx->wire.send(w, what);
  };

  driveToWaitToken(fx->auth, fx->wire, 2000);
  const AuthRequestId id = fx->auth.activeId();
  const uint64_t deadline = fx->auth.deadlineMs();
  CHECK(fx->auth.expired(deadline) && !fx->auth.expired(deadline - 1));
  CHECK(fx->auth.publishCompletion(makeCompletion(id, AuthStage::offlineToken, 0, 0x52)));

  fx->auth.pollWithClock([deadline] { return deadline; }, send);
  CHECK(fx->wire.s5t1Count == 0 && fx->auth.deliveredCompletions() == 0);
  CHECK(fx->auth.timeouts() == 1 && fx->auth.state() == AuthState::idle &&
        !fx->auth.hasPendingCompletion());
}

__attribute__((noinline)) void testFreshClockExpiryCaseC()
{
  auto fx = std::make_unique<SingleFixture>();
  fx->setup();
  auto send = [&](const uint8_t w[kCommandWire], const char *what) {
    return fx->wire.send(w, what);
  };

  driveToWaitToken(fx->auth, fx->wire, 3000);
  const AuthRequestId id = fx->auth.activeId();
  const uint64_t deadline = fx->auth.deadlineMs();
  CHECK(fx->auth.publishCompletion(makeCompletion(id, AuthStage::offlineToken, 0, 0x53)));

  fx->auth.pollWithClock([deadline] { return deadline - 1; }, send);
  CHECK(fx->wire.s5t1Count == 1 && fx->auth.deliveredCompletions() == 1 &&
        fx->auth.timeouts() == 0);
  CHECK(fx->auth.state() == AuthState::waitResult && fx->auth.materialZeroed());
}

__attribute__((noinline)) void testFreshClockDeliveryExpiry()
{
  testFreshClockExpiryCaseA();
  testFreshClockExpiryCaseB();
  testFreshClockExpiryCaseC();
}

// 4. Local cancel (waitChallenge) vs backend-notified cancel (waitToken) + strict invalidate-first.
__attribute__((noinline)) void testCancelLocalOnly()
{
  auto fx = std::make_unique<SingleFixture>();
  fx->setup();
  auto send = [&](const uint8_t w[kCommandWire], const char *what) {
    return fx->wire.send(w, what);
  };

  driveToWaitChallenge(fx->auth, fx->wire, 500);
  CHECK(!fx->auth.materialZeroed());
  CHECK(fx->auth.cancel() == CancelScope::localOnly);
  CHECK(fx->backend.cancelCount == 0 && fx->auth.state() == AuthState::idle &&
        fx->auth.materialZeroed());
  CHECK(fx->auth.cancel() == CancelScope::none);

  fx->auth.handleReport(makeAuthChallenge().view(), 550, send);
  CHECK(fx->backend.submitCount == 0 && fx->auth.state() == AuthState::idle);
}

__attribute__((noinline)) void testCancelBackendMode(unsigned mode)
{
  auto fx = std::make_unique<SingleFixture>();
  fx->backend.checkInvalidOnCancel = true;
  fx->backend.reentrantPublishOnCancel = true;
  fx->setup();
  auto send = [&](const uint8_t w[kCommandWire], const char *what) {
    return fx->wire.send(w, what);
  };

  driveToWaitToken(fx->auth, fx->wire, 1000);
  const AuthRequestId id = fx->auth.activeId();
  CHECK(id.valid() && id.connectionGen == 1 && fx->backend.submitCount == 1);

  switch (mode) {
    case 0: CHECK(fx->auth.cancel() == CancelScope::backendNotified); break;
    case 1: attachValid(fx->auth, 0x22); break;
    case 2: fx->auth.suspend(); break;
    case 3: fx->auth.setLidClosed(true); break;
    case 4: fx->auth.stop(); break;
    case 5: fx->auth.handleReport(makeAuthRequest(0x64).view(), 1100, send); break;
  }

  CHECK(fx->backend.cancelCount == 1 && fx->backend.lastCancelled == id);
  CHECK(!fx->auth.hasPendingCompletion());

  CHECK(!fx->auth.publishCompletion(makeCompletion(id, AuthStage::offlineToken, 0, 0x77)));
  fx->auth.poll(1210, send);
  CHECK(fx->auth.deliveredCompletions() == 0 && fx->wire.s5t1Count == 0);
  CHECK(fx->auth.droppedCompletions() >= 2);
}

__attribute__((noinline)) void testCancelOrderAndScopeDistinction()
{
  testCancelLocalOnly();
  for (unsigned mode = 0; mode < 6; ++mode) testCancelBackendMode(mode);
}

// 5. Complete published, then cancelled BEFORE consume (all triggers + wire refusal).
__attribute__((noinline)) void testCompleteThenCancelMode(unsigned mode)
{
  auto fx = std::make_unique<SingleFixture>();
  fx->setup();
  auto send = [&](const uint8_t w[kCommandWire], const char *what) {
    return fx->wire.send(w, what);
  };

  driveToWaitToken(fx->auth, fx->wire, 2000);
  const AuthRequestId id = fx->auth.activeId();

  CHECK(fx->auth.publishCompletion(makeCompletion(id, AuthStage::offlineToken, 0, 0x99)));
  CHECK(fx->auth.hasPendingCompletion());

  const uint32_t droppedBefore = fx->auth.droppedCompletions();
  switch (mode) {
    case 0: attachValid(fx->auth, 0x22); break;
    case 1: fx->auth.onLinkDetached(); break;
    case 2: fx->auth.suspend(); break;
    case 3: fx->auth.setLidClosed(true); break;
    case 4: fx->auth.stop(); break;
    case 5: fx->auth.handleReport(makeAuthRequest(0x64).view(), 2100, send); break;
    case 6: fx->auth.poll(2020 + CoverAuth::kTimeoutMs, send); break;
  }

  CHECK(!fx->auth.hasPendingCompletion());
  CHECK(fx->auth.droppedCompletions() == droppedBefore + 1);
  CHECK(fx->backend.cancelCount == 1 && fx->backend.lastCancelled == id);

  fx->auth.poll(2200, send);
  CHECK(fx->wire.s5t1Count == 0 && fx->auth.deliveredCompletions() == 0);
  CHECK(fx->auth.materialZeroed());
}

__attribute__((noinline)) void testCompleteThenWireRefusal()
{
  auto fx = std::make_unique<SingleFixture>();
  fx->setup();
  auto send = [&](const uint8_t w[kCommandWire], const char *what) {
    return fx->wire.send(w, what);
  };

  driveToWaitToken(fx->auth, fx->wire, 3000);
  const AuthRequestId id = fx->auth.activeId();
  CHECK(fx->auth.publishCompletion(makeCompletion(id, AuthStage::offlineToken, 0, 0xaa)));
  fx->wire.failNext = true;
  fx->auth.poll(3050, send);
  CHECK(fx->wire.s5t1Count == 0 && fx->auth.deliveredCompletions() == 0 &&
        fx->auth.state() == AuthState::idle);
  CHECK(fx->auth.materialZeroed());
}

__attribute__((noinline)) void testCompleteThenCancelBeforeConsume()
{
  for (unsigned mode = 0; mode < 7; ++mode) testCompleteThenCancelMode(mode);
  testCompleteThenWireRefusal();
}

// 6. Mailbox orphan-slot immunity: wrong-instance same-seq completions + concurrent cancel.
__attribute__((noinline)) void testDirectMailboxMismatch()
{
  struct DirectState {
    AuthMailbox mb;
    AuthCompletion out{};
  };
  auto ds = std::make_unique<DirectState>();
  const AuthRequestId realId{10, 1, 1};
  const AuthRequestId fakeId{20, 1, 1};
  CHECK(ds->mb.arm(realId, AuthStage::offlineToken));
  CHECK(!ds->mb.publish(makeCompletion(fakeId, AuthStage::offlineToken, 0, 0xaa)));
  CHECK(!ds->mb.hasPending());
  CHECK(!ds->mb.invalidate());
  CHECK(!ds->mb.hasPending());
  const AuthRequestId nextId{10, 2, 2};
  CHECK(ds->mb.arm(nextId, AuthStage::offlineToken));
  CHECK(ds->mb.publish(makeCompletion(nextId, AuthStage::offlineToken, 0, 0xbc)));
  CHECK(ds->mb.hasPending());
  CHECK(ds->mb.consume(nextId, AuthStage::offlineToken, &ds->out));
  CHECK(ds->out.out[0] == 0xbc && !ds->mb.hasPending());
}

__attribute__((noinline)) void runWrongInstanceSpammer(CoverAuth *authA, uint64_t wrongInstance,
                                                       std::atomic<bool> *stopSpam,
                                                       std::atomic<uint64_t> *targetGen,
                                                       std::atomic<uint64_t> *targetReq)
{
  while (!stopSpam->load(std::memory_order_acquire)) {
    AuthRequestId forged{wrongInstance, targetGen->load(std::memory_order_relaxed),
                         targetReq->load(std::memory_order_relaxed)};
    (void)authA->publishCompletion(makeCompletion(forged, AuthStage::offlineToken, 0, 0xee));
  }
}

__attribute__((noinline)) void testWrongInstanceSameSeqAndNoOrphanSlots()
{
  struct DualFixture {
    WireLog wire;
    TestBackend backendA;
    TestBackend backendB;
    CoverAuth authA;
    CoverAuth authB;
    std::atomic<bool> stopSpam{false};
    std::atomic<uint64_t> targetGen{1};
    std::atomic<uint64_t> targetReq{1};
  };
  auto df = std::make_unique<DualFixture>();
  auto send = [&](const uint8_t w[kCommandWire], const char *what) {
    return df->wire.send(w, what);
  };

  df->backendA.auth = &df->authA;
  df->backendB.auth = &df->authB;
  df->authA.configure(true);
  df->authB.configure(true);
  df->authA.setProvider(df->backendA.provider());
  df->authB.setProvider(df->backendB.provider());
  attachValid(df->authA, 0x23);
  attachValid(df->authB, 0x23);

  driveToWaitToken(df->authA, df->wire, 1000, 0x11, 0x41);
  driveToWaitToken(df->authB, df->wire, 1000, 0x22, 0x52);
  const AuthRequestId idA = df->authA.activeId();
  const AuthRequestId idB = df->authB.activeId();
  CHECK(idA.instance != idB.instance);
  CHECK(idA.connectionGen == idB.connectionGen && idA.requestId == idB.requestId);

  for (unsigned k = 0; k < 16; ++k) {
    CHECK(!df->authA.publishCompletion(
        makeCompletion(idB, AuthStage::offlineToken, 0, uint8_t(0x80 + k))));
    CHECK(!df->authA.hasPendingCompletion());
  }
  CHECK(df->authA.state() == AuthState::waitToken && df->wire.s5t1Count == 0);

  std::thread spammer(runWrongInstanceSpammer, &df->authA, idB.instance, &df->stopSpam,
                      &df->targetGen, &df->targetReq);

  uint64_t t = 2000;
  for (unsigned round = 0; round < AuthMailbox::kSlots * 16; ++round) {
    if (round > 0) {
      driveToWaitToken(df->authA, df->wire, t, uint8_t(round & 0xffu),
                       uint8_t((round + 1) & 0xffu));
    }
    const AuthRequestId cur = df->authA.activeId();
    df->targetGen.store(cur.connectionGen, std::memory_order_relaxed);
    df->targetReq.store(cur.requestId, std::memory_order_relaxed);
    CHECK(df->authA.cancel() == CancelScope::backendNotified);
    CHECK(!df->authA.hasPendingCompletion());
    t += 100;
  }

  df->stopSpam.store(true, std::memory_order_release);
  spammer.join();

  driveToWaitToken(df->authA, df->wire, t, 0x31, 0x61);
  const AuthRequestId finalId = df->authA.activeId();
  CHECK(!df->authA.hasPendingCompletion());
  CHECK(df->authA.publishCompletion(makeCompletion(finalId, AuthStage::offlineToken, 0, 0x77)));
  CHECK(df->authA.hasPendingCompletion());
  df->authA.poll(t + 40, send);
  CHECK(df->authA.deliveredCompletions() == 1 && df->wire.s5t1Count == 1 &&
        !df->authA.hasPendingCompletion());
  CHECK(df->wire.lastToken[0] == 0x77 && df->wire.lastToken[15] == uint8_t(0x77 + 15));

  testDirectMailboxMismatch();
}

// 7. Generation change, duplicate attach, multi-message within one gen, strict zero status.
__attribute__((noinline)) void testGenerationIsolationDuplicatesAndStrictZeroStatus()
{
  auto fx = std::make_unique<SingleFixture>();
  fx->setup(/*enableProvider=*/true, /*doAttach=*/false);
  auto send = [&](const uint8_t w[kCommandWire], const char *what) {
    return fx->wire.send(w, what);
  };

  fx->auth.handleReport(makeAttach(0x23).view(), 200, send);
  CHECK(fx->auth.connectionGen() == 1);
  fx->auth.handleReport(makeAttach(0x23).view(), 210, send);
  fx->auth.handleReport(makeAttach(0x43).view(), 220, send);
  CHECK(fx->auth.connectionGen() == 1);

  driveToWaitToken(fx->auth, fx->wire, 300, 0x11, 0x41);
  const AuthRequestId gen1Req1 = fx->auth.activeId();
  driveToWaitToken(fx->auth, fx->wire, 400, 0x12, 0x42);
  const AuthRequestId gen1Req2 = fx->auth.activeId();
  CHECK(gen1Req2.connectionGen == 1 && gen1Req2.requestId > gen1Req1.requestId);

  fx->auth.handleReport(makeAttach(0x22).view(), 500, send);
  CHECK(!fx->auth.attached() && fx->auth.connectionGen() == 0);
  fx->auth.handleReport(makeAttach(0x23).view(), 600, send);
  CHECK(fx->auth.attached() && fx->auth.connectionGen() == 2);

  driveToWaitToken(fx->auth, fx->wire, 700, 0x13, 0x43);
  const AuthRequestId gen2Req3 = fx->auth.activeId();
  CHECK(gen2Req3.connectionGen == 2);

  CHECK(!fx->auth.publishCompletion(makeCompletion(gen1Req1, AuthStage::offlineToken, 0, 0xaa)));
  CHECK(!fx->auth.publishCompletion(makeCompletion(gen1Req2, AuthStage::offlineToken, 0, 0xbb)));
  AuthRequestId badGen = gen2Req3;
  badGen.connectionGen = 0;
  CHECK(!fx->auth.publishCompletion(makeCompletion(badGen, AuthStage::offlineToken, 0, 0xcc)));
  CHECK(!fx->auth.publishCompletion(makeCompletion(gen2Req3, AuthStage::none, 0, 0xee)));

  {
    auto ok = std::make_unique<AuthCompletion>(
        makeCompletion(gen2Req3, AuthStage::offlineToken, 0, 0x55));
    CHECK(fx->auth.publishCompletion(*ok));
    CHECK(!fx->auth.publishCompletion(*ok));
    fx->auth.poll(740, send);
    CHECK(fx->wire.s5t1Count == 1 && fx->auth.deliveredCompletions() == 1);
    CHECK(!fx->auth.publishCompletion(*ok));
  }

  static constexpr int32_t kBadStatuses[] = {static_cast<int32_t>(0xaa00000du), -1, 1, 0x100};
  uint64_t t = 2000;
  for (int32_t st : kBadStatuses) {
    driveToWaitToken(fx->auth, fx->wire, t);
    CHECK(fx->auth.publishCompletion(
        makeCompletion(fx->auth.activeId(), AuthStage::offlineToken, st, 0x71)));
    fx->auth.poll(t + 50, send);
    CHECK(fx->auth.state() == AuthState::idle && fx->auth.materialZeroed());
    t += 200;
  }
  driveToWaitToken(fx->auth, fx->wire, t);
  {
    auto zeroTok = std::make_unique<AuthCompletion>();
    zeroTok->id = fx->auth.activeId();
    zeroTok->stage = AuthStage::offlineToken;
    zeroTok->status = 0;
    CHECK(fx->auth.publishCompletion(*zeroTok));
  }
  fx->auth.poll(t + 50, send);
  CHECK(fx->auth.refused() == 5 && fx->auth.deliveredCompletions() == 1 &&
        fx->wire.s5t1Count == 1);
}

// 8. Detach during waitChallenge, blank/unblank + attach query, authResult 0, stop & destruction.
__attribute__((noinline)) void testDetachDuringWaitChallenge()
{
  auto fx = std::make_unique<SingleFixture>();
  fx->setup();
  auto send = [&](const uint8_t w[kCommandWire], const char *what) {
    return fx->wire.send(w, what);
  };

  driveToWaitChallenge(fx->auth, fx->wire, 1000, 0x21);
  attachValid(fx->auth, 0x22);
  CHECK(fx->auth.state() == AuthState::idle && fx->auth.materialZeroed() &&
        fx->backend.cancelCount == 0);
  fx->auth.handleReport(makeAuthChallenge(0x41).view(), 1050, send);
  attachValid(fx->auth, 0x23);
  CHECK(fx->auth.connectionGen() == 2);
  fx->auth.handleReport(makeAuthChallenge(0x41).view(), 1100, send);
  CHECK(fx->backend.submitCount == 0);
}

__attribute__((noinline)) void testBlankUnblankAndAuthResultZero()
{
  auto fx = std::make_unique<SingleFixture>();
  fx->setup();
  auto send = [&](const uint8_t w[kCommandWire], const char *what) {
    return fx->wire.send(w, what);
  };

  driveToWaitToken(fx->auth, fx->wire, 2000);
  const AuthRequestId preBlank = fx->auth.activeId();
  fx->auth.suspend();
  CHECK(fx->auth.state() == AuthState::idle && fx->backend.cancelCount == 1 &&
        fx->auth.connectionGen() == 1);
  CHECK(!fx->auth.publishCompletion(makeCompletion(preBlank, AuthStage::offlineToken, 0, 0xaa)));

  fx->auth.resume();
  fx->auth.handleReport(makeAttach(0x23).view(), 2500, send);
  CHECK(fx->auth.connectionGen() == 1);
  driveToWaitToken(fx->auth, fx->wire, 2600);
  const AuthRequestId postUnblank = fx->auth.activeId();
  CHECK(postUnblank.connectionGen == 1 && postUnblank.requestId > preBlank.requestId);
  CHECK(fx->auth.publishCompletion(makeCompletion(postUnblank, AuthStage::offlineToken, 0, 0xbb)));
  fx->auth.poll(2650, send);
  CHECK(fx->auth.deliveredCompletions() == 1 && fx->auth.state() == AuthState::waitResult);
  fx->auth.handleReport(makeAuthResult(0).view(), 2660, send);
  CHECK(fx->auth.state() == AuthState::idle && fx->backend.cancelCount == 1);
}

__attribute__((noinline)) void testStopAndDestructionCancel()
{
  auto backend = std::make_unique<TestBackend>();
  auto wire = std::make_unique<WireLog>();
  backend->checkInvalidOnCancel = true;
  {
    auto auth = std::make_unique<CoverAuth>();
    backend->auth = auth.get();
    auth->configure(true);
    auth->setProvider(backend->provider());
    attachValid(*auth, 0x23);
    driveToWaitToken(*auth, *wire, 3000);
    CHECK(auth->state() == AuthState::waitToken && backend->cancelCount == 0);
  }
  backend->auth = nullptr;
  CHECK(backend->cancelCount == 1);
}

__attribute__((noinline)) void testWaitChallengeBlankUnblankAndShutdown()
{
  testDetachDuringWaitChallenge();
  testBlankUnblankAndAuthResultZero();
  testStopAndDestructionCancel();
}

// 9. Bounded Dekker publish-to-wait wakeup model (2,000 rounds, caller-owned wake pattern for PR 3).
struct HostWaiter {
  std::mutex mu;
  std::condition_variable cv;
  std::atomic<uint32_t> gen{0};

  uint32_t now() const { return gen.load(std::memory_order_acquire); }
  void kick()
  {
    gen.fetch_add(1, std::memory_order_release);
    std::lock_guard<std::mutex> lk(mu);
    cv.notify_one();
  }
  bool wait(uint32_t seen, unsigned timeoutMs)
  {
    if (now() != seen) return true;
    std::unique_lock<std::mutex> lk(mu);
    return cv.wait_for(lk, std::chrono::milliseconds(timeoutMs), [&] { return now() != seen; });
  }
};

struct DekkerEnv {
  TestBackend backend;
  HostWaiter waiter;
  CoverAuth auth;
  WireLog wire;
  std::mutex jobMu;
  std::condition_variable jobCv;
  bool jobReady = false;
  bool stopWorker = false;
  AuthRequestId pendingId{};
};

__attribute__((noinline)) void runDekkerWorker(DekkerEnv *env)
{
  for (;;) {
    AuthRequestId id{};
    {
      std::unique_lock<std::mutex> lk(env->jobMu);
      env->jobCv.wait(lk, [&] { return env->jobReady || env->stopWorker; });
      if (env->stopWorker) break;
      id = env->pendingId;
      env->jobReady = false;
    }
    if (env->auth.publishCompletion(makeCompletion(id, AuthStage::offlineToken, 0, 0x42))) {
      env->waiter.kick();
    }
  }
}

__attribute__((noinline)) void dekkerInit(DekkerEnv *env)
{
  env->backend.auth = &env->auth;
  env->auth.configure(true);
  env->auth.setProvider(env->backend.provider());
  attachValid(env->auth, 0x23);
}

__attribute__((noinline)) void dekkerPollOne(DekkerEnv *env, uint64_t t)
{
  env->auth.poll(t, [env](const uint8_t w[kCommandWire], const char *what) {
    return env->wire.send(w, what);
  });
}

__attribute__((noinline)) void dekkerRunOneRound(DekkerEnv *env, unsigned r, uint64_t t)
{
  driveToWaitToken(env->auth, env->wire, t);
  const AuthRequestId id = env->auth.activeId();
  {
    std::lock_guard<std::mutex> lk(env->jobMu);
    env->pendingId = id;
    env->jobReady = true;
  }
  env->jobCv.notify_one();

  const uint32_t seen = env->waiter.now();
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
  if (!env->auth.hasPendingCompletion()) {
    CHECK(env->waiter.wait(seen, kBoundWaitMs));
  }
  dekkerPollOne(env, t + 30);
  CHECK(env->auth.deliveredCompletions() == r + 1 && env->auth.state() == AuthState::waitResult);
  env->auth.cancel();
}

__attribute__((noinline)) void dekkerStopWorker(DekkerEnv *env)
{
  {
    std::lock_guard<std::mutex> lk(env->jobMu);
    env->stopWorker = true;
  }
  env->jobCv.notify_one();
}

__attribute__((noinline)) void testDekkerWakeupHandoff()
{
  auto env = std::make_unique<DekkerEnv>();
  dekkerInit(env.get());

  std::thread worker(runDekkerWorker, env.get());

  uint64_t t = 10000;
  for (unsigned r = 0; r < kDekkerRounds; ++r) {
    dekkerRunOneRound(env.get(), r, t);
    t += 100;
  }

  dekkerStopWorker(env.get());
  worker.join();
  env->auth.stop();
  CHECK(env->wire.s5t1Count == kDekkerRounds);
}

// 10. Multi-threaded interleaving stress (2,048 rounds, all waits strictly bounded).
struct StressEnv {
  CoverAuth auth;
  std::mutex mu;
  std::condition_variable cv;
  bool hasJob = false;
  bool done = false;
  AuthJob job{};
  unsigned round = 0;
  unsigned activeRound = 0;

  std::atomic<uint64_t> validDelivered{0};
  std::atomic<uint64_t> invalidDelivered{0};
  std::atomic<uint64_t> cancelCallbacks{0};
  std::atomic<uint64_t> cancelledAfterPublish{0};

  std::vector<uint8_t> deliveredPerReq;
  std::vector<uint8_t> validReq;
  std::vector<uint64_t> reqGen;
  std::vector<uint8_t> reqCancelled;

  StressEnv()
      : deliveredPerReq(kStressRounds * 4 + 64, 0),
        validReq(kStressRounds * 4 + 64, 0),
        reqGen(kStressRounds * 4 + 64, 0),
        reqCancelled(kStressRounds * 4 + 64, 0)
  {
  }
};

__attribute__((noinline)) void runStressBackendThread(StressEnv *st)
{
  auto job = std::make_unique<AuthJob>();
  AuthRequestId prevId{};
  for (;;) {
    unsigned round = 0;
    {
      std::unique_lock<std::mutex> lk(st->mu);
      st->cv.wait(lk, [&] { return st->hasJob || st->done; });
      if (st->done && !st->hasJob) break;
      *job = st->job;
      round = st->round;
      st->hasJob = false;
    }

    if (prevId.valid())
      st->auth.publishCompletion(makeCompletion(prevId, AuthStage::offlineToken, 0, 0xe1));
    if (round % 9 == 0) {
      AuthRequestId wrongInst = job->id;
      wrongInst.instance += 100;
      st->auth.publishCompletion(makeCompletion(wrongInst, AuthStage::offlineToken, 0, 0xe4));
    }
    if (round % 11 == 0)
      st->auth.publishCompletion(makeCompletion(job->id, AuthStage::none, 0, 0xe2));
    if (round % 13 == 0) {
      st->auth.publishCompletion(
          makeCompletion(job->id, AuthStage::offlineToken, static_cast<int32_t>(0xaa00000du), 0xe3));
    } else {
      const uint8_t seed = uint8_t((round & 0x7fu) | 0x01u);
      st->auth.publishCompletion(makeCompletion(job->id, AuthStage::offlineToken, 0, seed));
      st->auth.publishCompletion(
          makeCompletion(job->id, AuthStage::offlineToken, 0, uint8_t(seed ^ 0x55u)));
    }
    prevId = job->id;
  }
}

__attribute__((noinline)) bool stressSendWire(StressEnv *st, const uint8_t wire[kCommandWire],
                                              const char *)
{
  if (wire[7] == kAuthS5t1) {
    const AuthRequestId cur = st->auth.activeId();
    const bool ok = cur.valid() && cur.requestId < st->validReq.size() &&
                    st->validReq[cur.requestId] && !st->reqCancelled[cur.requestId] &&
                    cur.connectionGen == st->reqGen[cur.requestId] && (st->activeRound % 13 != 0);
    if (!ok) {
      st->invalidDelivered.fetch_add(1, std::memory_order_relaxed);
    } else {
      ++st->deliveredPerReq[cur.requestId];
      CHECK(st->deliveredPerReq[cur.requestId] <= 1);
      st->validDelivered.fetch_add(1, std::memory_order_relaxed);
    }
  }
  return true;
}

__attribute__((noinline)) void stressFeedRequest(StressEnv *st, uint8_t tag, uint64_t t)
{
  const SyntheticReport rep = makeAuthRequest(tag);
  st->auth.handleReport(rep.view(), t, [st](const uint8_t w[kCommandWire], const char *what) {
    return stressSendWire(st, w, what);
  });
}

__attribute__((noinline)) void stressFeedInit(StressEnv *st, uint8_t seed, uint64_t t)
{
  const SyntheticReport rep = makeAuthInit(seed);
  st->auth.handleReport(rep.view(), t, [st](const uint8_t w[kCommandWire], const char *what) {
    return stressSendWire(st, w, what);
  });
}

__attribute__((noinline)) void stressFeedChallenge(StressEnv *st, uint8_t seed, uint64_t t)
{
  const SyntheticReport rep = makeAuthChallenge(seed);
  st->auth.handleReport(rep.view(), t, [st](const uint8_t w[kCommandWire], const char *what) {
    return stressSendWire(st, w, what);
  });
}

__attribute__((noinline)) void stressPoll(StressEnv *st, uint64_t t)
{
  st->auth.poll(t, [st](const uint8_t w[kCommandWire], const char *what) {
    return stressSendWire(st, w, what);
  });
}

__attribute__((noinline)) void stressApplyScenario(StressEnv *st, uint64_t reqId, unsigned scenario,
                                                   uint64_t t)
{
  if (scenario == 0) {
    st->reqCancelled[reqId] = 1;
    attachValid(st->auth, 0x22);
    attachValid(st->auth, 0x23);
  } else if (scenario == 1) {
    std::this_thread::yield();
    st->reqCancelled[reqId] = 1;
    if (st->auth.hasPendingCompletion())
      st->cancelledAfterPublish.fetch_add(1, std::memory_order_relaxed);
    st->auth.suspend();
    st->auth.resume();
  } else if (scenario == 2) {
    CHECK(waitUntilBounded([st] { return st->auth.hasPendingCompletion(); }));
    st->cancelledAfterPublish.fetch_add(1, std::memory_order_relaxed);
    st->reqCancelled[reqId] = 1;
    st->auth.setLidClosed(true);
    st->auth.setLidClosed(false);
  } else if (scenario == 3) {
    std::this_thread::yield();
    st->reqCancelled[reqId] = 1;
    stressPoll(st, t + 20 + CoverAuth::kTimeoutMs);
  } else if (scenario == 4) {
    std::this_thread::yield();
    st->reqCancelled[reqId] = 1;
    stressFeedRequest(st, 0x64, t + 40);
    st->auth.cancel();
  } else {
    CHECK(waitUntilBounded(
        [st] { return st->auth.state() != AuthState::waitToken || st->auth.hasPendingCompletion(); }));
    stressPoll(st, t + 40);
    st->auth.cancel();
  }
}

__attribute__((noinline)) void runStressRound(StressEnv *st, unsigned r, uint64_t t)
{
  st->activeRound = r;
  if (r % 5 == 0) {
    attachValid(st->auth, 0x22);
    attachValid(st->auth, 0x23);
  } else if (r % 7 == 0) {
    const uint64_t beforeGen = st->auth.connectionGen();
    attachValid(st->auth, 0x23);
    CHECK(st->auth.connectionGen() == beforeGen);
  }

  {
    std::lock_guard<std::mutex> lk(st->mu);
    st->round = r;
  }

  stressFeedRequest(st, 0x01, t);
  stressFeedInit(st, uint8_t(r & 0xffu), t + 10);

  if (r % 17 == 0) {
    attachValid(st->auth, 0x22);
    stressFeedChallenge(st, uint8_t(r & 0xffu), t + 20);
    CHECK(st->auth.state() == AuthState::idle && st->auth.materialZeroed());
    attachValid(st->auth, 0x23);
    return;
  }

  stressFeedChallenge(st, uint8_t(r & 0xffu), t + 20);
  const AuthRequestId cur = st->auth.activeId();
  CHECK(cur.valid() && cur.requestId < st->validReq.size());
  st->validReq[cur.requestId] = 1;
  st->reqGen[cur.requestId] = cur.connectionGen;

  stressApplyScenario(st, cur.requestId, r % 8, t);
  stressPoll(st, t + 60);
  CHECK(!st->auth.hasPendingCompletion() && st->auth.materialZeroed());
}

__attribute__((noinline)) void testConcurrentInterleavingStress()
{
  auto st = std::make_unique<StressEnv>();

  AuthProvider prov{};
  prov.ctx = st.get();
  prov.capabilities = [](void *) -> AuthCapabilities { return {true, true}; };
  prov.submit = [](void *ctx, const AuthJob &job) -> bool {
    auto *s = static_cast<StressEnv *>(ctx);
    std::lock_guard<std::mutex> lk(s->mu);
    s->job = job;
    s->hasJob = true;
    s->cv.notify_one();
    return true;
  };
  prov.cancel = [](void *ctx, AuthRequestId) {
    auto *s = static_cast<StressEnv *>(ctx);
    CHECK(s->auth.state() == AuthState::idle);
    CHECK(!s->auth.activeId().valid());
    CHECK(!s->auth.hasPendingCompletion());
    CHECK(s->auth.materialZeroed());
    s->cancelCallbacks.fetch_add(1, std::memory_order_relaxed);
  };

  st->auth.configure(true);
  st->auth.setProvider(prov);

  std::thread backendThread(runStressBackendThread, st.get());

  uint64_t t = 100000;
  attachValid(st->auth, 0x23);
  for (unsigned r = 0; r < kStressRounds; ++r) {
    runStressRound(st.get(), r, t);
    t += 100;
  }

  {
    std::lock_guard<std::mutex> lk(st->mu);
    st->done = true;
  }
  st->cv.notify_one();
  backendThread.join();

  CHECK(st->invalidDelivered.load() == 0);
  CHECK(st->validDelivered.load() > 0);
  CHECK(st->auth.droppedCompletions() > 0);
  CHECK(st->cancelledAfterPublish.load() > 0);
  CHECK(st->cancelCallbacks.load() > 0);
  CHECK(st->auth.refused() > 0);
  for (uint8_t count : st->deliveredPerReq) CHECK(count <= 1);

  std::printf(
      "cover_auth_host: stress %u rounds: valid_delivered=%llu invalid_delivered=%llu "
      "dropped=%u cancelled_after_publish=%llu cancel_callbacks=%llu refused=%u timeouts=%u\n",
      kStressRounds, (unsigned long long)st->validDelivered.load(),
      (unsigned long long)st->invalidDelivered.load(), st->auth.droppedCompletions(),
      (unsigned long long)st->cancelledAfterPublish.load(),
      (unsigned long long)st->cancelCallbacks.load(), st->auth.refused(), st->auth.timeouts());
}

}  // namespace

int main()
{
  testUnifiedAttachValidationAndNegatives();
  testDefaultOffLegacyAndProactivePreGate();
  testFreshClockDeliveryExpiry();
  testCancelOrderAndScopeDistinction();
  testCompleteThenCancelBeforeConsume();
  testWrongInstanceSameSeqAndNoOrphanSlots();
  testGenerationIsolationDuplicatesAndStrictZeroStatus();
  testWaitChallengeBlankUnblankAndShutdown();
  testDekkerWakeupHandoff();
  testConcurrentInterleavingStress();
  std::printf(
      "cover_auth_host: all deterministic tests, %u bounded Dekker wakeup rounds, and %u "
      "interleaving rounds passed\n",
      kDekkerRounds, kStressRounds);
  return 0;
}
