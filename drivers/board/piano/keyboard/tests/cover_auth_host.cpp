// SPDX-License-Identifier: BSD-2-Clause-Patent
// Build: c++ -std=c++20 -O1 -g -Wall -Wextra -Werror -pthread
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

SyntheticReport makeVendor(uint8_t id, uint8_t kind, const std::vector<uint8_t> &payload, unsigned totalLen,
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

SyntheticReport makeAttach(uint8_t state, bool corruptChecksum = false)
{
  return makeVendor(0x22, 0xa2, {0x00, 0x00, 0x00, state}, 16, corruptChecksum);
}

SyntheticReport makeAuthRequest(uint8_t tag = 0x01, bool corruptChecksum = false)
{
  return makeVendor(0x22, 0x24, {tag}, 16, corruptChecksum);
}

SyntheticReport makeAuthInit(uint8_t seed = 0x10, bool corruptChecksum = false)
{
  std::vector<uint8_t> p(18, 0);
  for (unsigned i = 0; i < 16; ++i) p[2 + i] = uint8_t(seed + i);
  return makeVendor(0x23, 0x31, p, 32, corruptChecksum);
}

SyntheticReport makeAuthChallenge(uint8_t seed = 0x40, bool corruptChecksum = false)
{
  std::vector<uint8_t> p(32, 0);
  for (unsigned i = 0; i < 32; ++i) p[i] = uint8_t(seed + i);
  return makeVendor(0x24, 0x32, p, 40, corruptChecksum);
}

SyntheticReport makeAuthResult(uint8_t code)
{
  return makeVendor(0x22, 0x22, {code}, 16);
}

AuthCompletion makeCompletion(AuthRequestId id, AuthStage stage, int32_t status, uint8_t seed = 0x80)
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

void attachValid(CoverAuth &auth, uint8_t state = 0x23)
{
  CHECK(auth.onAttachReport(makeAttach(state).view()));
}

void driveToWaitChallenge(CoverAuth &auth, WireLog &wire, uint64_t t, uint8_t uidSeed = 0x10)
{
  auto send = [&](const uint8_t w[kCommandWire], const char *what) { return wire.send(w, what); };
  auth.handleReport(makeAuthRequest(0x01).view(), t, send);
  CHECK(auth.state() == AuthState::waitInit);
  auth.handleReport(makeAuthInit(uidSeed).view(), t + 10, send);
  CHECK(auth.state() == AuthState::waitChallenge);
}

void driveToWaitToken(CoverAuth &auth, WireLog &wire, uint64_t t, uint8_t uidSeed = 0x10, uint8_t chalSeed = 0x40)
{
  auto send = [&](const uint8_t w[kCommandWire], const char *what) { return wire.send(w, what); };
  driveToWaitChallenge(auth, wire, t, uidSeed);
  auth.handleReport(makeAuthChallenge(chalSeed).view(), t + 20, send);
  CHECK(auth.state() == AuthState::waitToken);
}

// 1. Unified production attach validation & negative cases (bad checksum, short len, fail-closed detach).
void testUnifiedAttachValidationAndNegatives()
{
  WireLog wire;
  auto send = [&](const uint8_t w[kCommandWire], const char *what) { return wire.send(w, what); };

  CoverAuth auth;
  auth.configure(true);

  CHECK(!auth.onAttachReport(makeAttach(0x23, /*corruptChecksum=*/true).view()));
  CHECK(!auth.attached() && auth.connectionGen() == 0);

  SyntheticReport shortAttach = makeVendor(0x22, 0xa2, {0x00, 0x00, 0x23}, 16);
  CHECK(!auth.onAttachReport(shortAttach.view()));
  CHECK(!auth.attached() && auth.connectionGen() == 0);

  SyntheticReport overrunAttach = makeAttach(0x23);
  overrunAttach.bytes[5] = 20;
  CHECK(!auth.onAttachReport(overrunAttach.view()));
  CHECK(!auth.attached() && auth.connectionGen() == 0);

  auth.noteProactiveInit(true, 100);
  auth.handleReport(makeAuthRequest(0x01).view(), 110, send);
  CHECK(auth.state() == AuthState::idle && wire.initCount == 0);

  attachValid(auth, 0x23);
  CHECK(auth.attached() && auth.connectionGen() == 1);

  CHECK(!auth.onAttachReport(makeAttach(0x22, /*corruptChecksum=*/true).view()));
  CHECK(auth.attached() && auth.connectionGen() == 1);
  auth.onLinkDetached();
  CHECK(!auth.attached() && auth.connectionGen() == 0);

  CHECK(!auth.onAttachReport(makeAttach(0x23, /*corruptChecksum=*/true).view()));
  CHECK(!auth.attached() && auth.connectionGen() == 0);

  attachValid(auth, 0x23);
  CHECK(auth.attached() && auth.connectionGen() == 2);
}

// 2. Default-off (auth=0), legacy no-provider handshake, and proactive-init stop/sleep pre-gate.
void testDefaultOffLegacyAndProactivePreGate()
{
  // Pre-gate used by PianoKeyboard::sendAttachCommands() BEFORE transmitting proactive kAuthInit.
  CHECK(CoverAuth::allowProactiveInit(/*stopping=*/false, /*sleepWanted=*/false));
  CHECK(!CoverAuth::allowProactiveInit(/*stopping=*/true, /*sleepWanted=*/false));
  CHECK(!CoverAuth::allowProactiveInit(/*stopping=*/false, /*sleepWanted=*/true));
  CHECK(!CoverAuth::allowProactiveInit(/*stopping=*/true, /*sleepWanted=*/true));

  WireLog wire;
  auto send = [&](const uint8_t w[kCommandWire], const char *what) { return wire.send(w, what); };

  CoverAuth auth;
  auth.configure(false);
  auth.handleReport(makeAttach(0x23).view(), 100, send);
  CHECK(auth.attached() && auth.connectionGen() == 1);
  auth.noteProactiveInit(true, 105);
  auth.handleReport(makeAuthRequest().view(), 110, send);
  auth.handleReport(makeAuthInit().view(), 120, send);
  auth.handleReport(makeAuthChallenge().view(), 130, send);
  CHECK(wire.initCount == 0 && wire.s3t1Count == 0 && wire.s5t1Count == 0);
  CHECK(auth.state() == AuthState::idle && auth.deadlineMs() == 0);

  auth.configure(true);
  CHECK(!auth.hasProvider());
  auth.handleReport(makeAuthRequest(0x01, /*corruptChecksum=*/true).view(), 200, send);
  CHECK(wire.initCount == 0 && auth.state() == AuthState::idle);

  // Proactive init followed by 0x24 MUST NOT suppress init (matches baseline authReply).
  auth.noteProactiveInit(true, 205);
  CHECK(auth.state() == AuthState::waitInit);
  auth.handleReport(makeAuthRequest(0x01).view(), 210, send);
  CHECK(wire.initCount == 1 && auth.state() == AuthState::waitInit && auth.deadlineMs() == 210 + CoverAuth::kTimeoutMs);
  const uint64_t req1 = auth.requestId();
  auth.handleReport(makeAuthInit(0x10).view(), 220, send);
  CHECK(wire.s3t1Count == 1 && auth.state() == AuthState::waitChallenge);
  auth.handleReport(makeAuthChallenge(0x40).view(), 230, send);
  CHECK(wire.s5t1Count == 0 && auth.state() == AuthState::idle && auth.deadlineMs() == 0);
  CHECK(auth.refused() == 0 && auth.materialZeroed());

  auth.handleReport(makeAuthRequest(0x64).view(), 300, send);
  CHECK(auth.connectionGen() == 1 && auth.requestId() > req1);
  auth.handleReport(makeAuthInit(0x20).view(), 310, send);
  auth.handleReport(makeAuthChallenge(0x50).view(), 320, send);
  CHECK(wire.initCount == 2 && wire.s3t1Count == 2 && wire.s5t1Count == 0);
  CHECK(auth.state() == AuthState::idle && auth.refused() == 0);

  auth.handleReport(makeAuthInit(0x30).view(), 400, send);
  CHECK(wire.s3t1Count == 3 && auth.state() == AuthState::waitChallenge);
  auth.handleReport(makeAuthChallenge(0x60).view(), 410, send);
  CHECK(wire.s5t1Count == 0 && auth.state() == AuthState::idle);
}

// 3. Deterministic fresh-clock delivery expiry (ZERO real sleep!):
//    (a) now == deadline at entry rejected;
//    (b) now == deadline - 1 at entry, advancing to now == deadline right before delivery -> REJECTED;
//    (c) now == deadline - 1 at both samples -> delivered once.
void testFreshClockDeliveryExpiry()
{
  WireLog wire;
  auto send = [&](const uint8_t w[kCommandWire], const char *what) { return wire.send(w, what); };

  // A: Entry sample is not expired (deadline - 1), second sample right before wire write hits deadline -> rejected!
  {
    TestBackend backend;
    CoverAuth auth;
    backend.auth = &auth;
    auth.configure(true);
    auth.setProvider(backend.provider());
    attachValid(auth, 0x23);

    driveToWaitToken(auth, wire, 1000);
    const AuthRequestId id = auth.activeId();
    const uint64_t deadline = auth.deadlineMs();
    CHECK(deadline == 1020 + CoverAuth::kTimeoutMs);
    CHECK(auth.publishCompletion(makeCompletion(id, AuthStage::offlineToken, 0, 0x51)));

    unsigned call = 0;
    auto advancingClock = [&]() -> uint64_t {
      return (call++ == 0) ? (deadline - 1) : deadline;
    };
    auth.pollWithClock(advancingClock, send);
    CHECK(call == 2);
    CHECK(wire.s5t1Count == 0 && auth.deliveredCompletions() == 0);
    CHECK(auth.timeouts() == 1 && auth.droppedCompletions() == 1);
    CHECK(auth.state() == AuthState::idle && !auth.hasPendingCompletion() && auth.materialZeroed());
  }

  // B: Exact boundary now == deadline at entry -> rejected immediately on first sample.
  {
    TestBackend backend;
    CoverAuth auth;
    backend.auth = &auth;
    auth.configure(true);
    auth.setProvider(backend.provider());
    attachValid(auth, 0x23);

    driveToWaitToken(auth, wire, 2000);
    const AuthRequestId id = auth.activeId();
    const uint64_t deadline = auth.deadlineMs();
    CHECK(auth.expired(deadline) && !auth.expired(deadline - 1));
    CHECK(auth.publishCompletion(makeCompletion(id, AuthStage::offlineToken, 0, 0x52)));

    auth.pollWithClock([deadline] { return deadline; }, send);
    CHECK(wire.s5t1Count == 0 && auth.deliveredCompletions() == 0);
    CHECK(auth.timeouts() == 1 && auth.state() == AuthState::idle && !auth.hasPendingCompletion());
  }

  // C: Both samples at deadline - 1 -> delivered once.
  {
    TestBackend backend;
    CoverAuth auth;
    backend.auth = &auth;
    auth.configure(true);
    auth.setProvider(backend.provider());
    attachValid(auth, 0x23);

    driveToWaitToken(auth, wire, 3000);
    const AuthRequestId id = auth.activeId();
    const uint64_t deadline = auth.deadlineMs();
    CHECK(auth.publishCompletion(makeCompletion(id, AuthStage::offlineToken, 0, 0x53)));

    auth.pollWithClock([deadline] { return deadline - 1; }, send);
    CHECK(wire.s5t1Count == 1 && auth.deliveredCompletions() == 1 && auth.timeouts() == 0);
    CHECK(auth.state() == AuthState::waitResult && auth.materialZeroed());
  }
}

// 4. Local cancel (waitChallenge) vs backend-notified cancel (waitToken) + strict invalidate-first order.
void testCancelOrderAndScopeDistinction()
{
  WireLog wire;
  auto send = [&](const uint8_t w[kCommandWire], const char *what) { return wire.send(w, what); };

  {
    TestBackend backend;
    CoverAuth auth;
    backend.auth = &auth;
    auth.configure(true);
    auth.setProvider(backend.provider());
    attachValid(auth, 0x23);

    driveToWaitChallenge(auth, wire, 500);
    CHECK(!auth.materialZeroed());
    CHECK(auth.cancel() == CancelScope::localOnly);
    CHECK(backend.cancelCount == 0 && auth.state() == AuthState::idle && auth.materialZeroed());
    CHECK(auth.cancel() == CancelScope::none);

    auth.handleReport(makeAuthChallenge().view(), 550, send);
    CHECK(backend.submitCount == 0 && auth.state() == AuthState::idle);
  }

  for (unsigned mode = 0; mode < 6; ++mode) {
    TestBackend backend;
    CoverAuth auth;
    backend.auth = &auth;
    backend.checkInvalidOnCancel = true;
    backend.reentrantPublishOnCancel = true;
    auth.configure(true);
    auth.setProvider(backend.provider());
    attachValid(auth, 0x23);

    driveToWaitToken(auth, wire, 1000);
    const AuthRequestId id = auth.activeId();
    CHECK(id.valid() && id.connectionGen == 1 && backend.submitCount == 1);

    switch (mode) {
    case 0: CHECK(auth.cancel() == CancelScope::backendNotified); break;
    case 1: attachValid(auth, 0x22); break;
    case 2: auth.suspend(); break;
    case 3: auth.setLidClosed(true); break;
    case 4: auth.stop(); break;
    case 5: auth.handleReport(makeAuthRequest(0x64).view(), 1100, send); break;
    }

    CHECK(backend.cancelCount == 1 && backend.lastCancelled == id);
    CHECK(!auth.hasPendingCompletion());

    const AuthCompletion late = makeCompletion(id, AuthStage::offlineToken, 0, 0x77);
    CHECK(!auth.publishCompletion(late));
    auth.poll(1210, send);
    CHECK(auth.deliveredCompletions() == 0 && wire.s5t1Count == 0);
    CHECK(auth.droppedCompletions() >= 2);
  }
}

// 5. Complete published, then cancelled BEFORE consume (all triggers + wire refusal).
void testCompleteThenCancelBeforeConsume()
{
  for (unsigned mode = 0; mode < 7; ++mode) {
    WireLog wire;
    auto send = [&](const uint8_t w[kCommandWire], const char *what) { return wire.send(w, what); };

    TestBackend backend;
    CoverAuth auth;
    backend.auth = &auth;
    auth.configure(true);
    auth.setProvider(backend.provider());
    attachValid(auth, 0x23);

    driveToWaitToken(auth, wire, 2000);
    const AuthRequestId id = auth.activeId();

    CHECK(auth.publishCompletion(makeCompletion(id, AuthStage::offlineToken, 0, 0x99)));
    CHECK(auth.hasPendingCompletion());

    const uint32_t droppedBefore = auth.droppedCompletions();
    switch (mode) {
    case 0: attachValid(auth, 0x22); break;
    case 1: auth.onLinkDetached(); break;
    case 2: auth.suspend(); break;
    case 3: auth.setLidClosed(true); break;
    case 4: auth.stop(); break;
    case 5: auth.handleReport(makeAuthRequest(0x64).view(), 2100, send); break;
    case 6: auth.poll(2020 + CoverAuth::kTimeoutMs, send); break;
    }

    CHECK(!auth.hasPendingCompletion());
    CHECK(auth.droppedCompletions() == droppedBefore + 1);
    CHECK(backend.cancelCount == 1 && backend.lastCancelled == id);

    auth.poll(2200, send);
    CHECK(wire.s5t1Count == 0 && auth.deliveredCompletions() == 0);
    CHECK(auth.materialZeroed());
  }

  {
    WireLog wire;
    auto send = [&](const uint8_t w[kCommandWire], const char *what) { return wire.send(w, what); };

    TestBackend backend;
    CoverAuth auth;
    backend.auth = &auth;
    auth.configure(true);
    auth.setProvider(backend.provider());
    attachValid(auth, 0x23);

    driveToWaitToken(auth, wire, 3000);
    const AuthRequestId id = auth.activeId();
    CHECK(auth.publishCompletion(makeCompletion(id, AuthStage::offlineToken, 0, 0xaa)));
    wire.failNext = true;
    auth.poll(3050, send);
    CHECK(wire.s5t1Count == 0 && auth.deliveredCompletions() == 0 && auth.state() == AuthState::idle);
    CHECK(auth.materialZeroed());
  }
}

// 6. Mailbox orphan-slot immunity: wrong-instance same-seq completions + concurrent cancel + next round delivery.
__attribute__((noinline)) void testWrongInstanceSameSeqAndNoOrphanSlots()
{
  WireLog wire;
  auto send = [&](const uint8_t w[kCommandWire], const char *what) { return wire.send(w, what); };

  // Two distinct CoverAuth instances both starting at (connectionGen=1, requestId=1).
  TestBackend backendA, backendB;
  auto authAPtr = std::make_unique<CoverAuth>();
  auto authBPtr = std::make_unique<CoverAuth>();
  CoverAuth &authA = *authAPtr;
  CoverAuth &authB = *authBPtr;
  backendA.auth = &authA;
  backendB.auth = &authB;
  authA.configure(true);
  authB.configure(true);
  authA.setProvider(backendA.provider());
  authB.setProvider(backendB.provider());
  attachValid(authA, 0x23);
  attachValid(authB, 0x23);

  driveToWaitToken(authA, wire, 1000, 0x11, 0x41);
  driveToWaitToken(authB, wire, 1000, 0x22, 0x52);
  const AuthRequestId idA = authA.activeId();
  const AuthRequestId idB = authB.activeId();
  CHECK(idA.instance != idB.instance);
  CHECK(idA.connectionGen == idB.connectionGen && idA.requestId == idB.requestId);

  // Spam wrong-instance same-(gen, req) completions into authA and directly into an AuthMailbox:
  // must NEVER claim, roll back, or disarm authA's armed slot, and must NEVER leak hasPending().
  for (unsigned k = 0; k < 16; ++k) {
    CHECK(!authA.publishCompletion(makeCompletion(idB, AuthStage::offlineToken, 0, uint8_t(0x80 + k))));
    CHECK(!authA.hasPendingCompletion());
  }
  CHECK(authA.state() == AuthState::waitToken && wire.s5t1Count == 0);

  // Concurrent wrong-instance spam + cancel cycles (> 4x kSlots) must leave ZERO orphaned slots,
  // allowing subsequent rounds to arm and deliver cleanly!
  std::atomic<bool> stopSpam{false};
  std::atomic<uint64_t> targetGen{1};
  std::atomic<uint64_t> targetReq{1};
  std::thread spammer([&] {
    while (!stopSpam.load(std::memory_order_acquire)) {
      AuthRequestId forged{idB.instance, targetGen.load(std::memory_order_relaxed),
                           targetReq.load(std::memory_order_relaxed)};
      (void)authA.publishCompletion(makeCompletion(forged, AuthStage::offlineToken, 0, 0xee));
    }
  });

  uint64_t t = 2000;
  for (unsigned round = 0; round < AuthMailbox::kSlots * 16; ++round) {
    if (round > 0) {
      driveToWaitToken(authA, wire, t, uint8_t(round & 0xffu), uint8_t((round + 1) & 0xffu));
    }
    const AuthRequestId cur = authA.activeId();
    targetGen.store(cur.connectionGen, std::memory_order_relaxed);
    targetReq.store(cur.requestId, std::memory_order_relaxed);
    CHECK(authA.cancel() == CancelScope::backendNotified);
    CHECK(!authA.hasPendingCompletion());
    t += 100;
  }

  stopSpam.store(true, std::memory_order_release);
  spammer.join();

  // After 64 cancel cycles under wrong-instance contention, all 4 mailbox slots must remain healthy
  // and the very next legitimate round must arm, publish, and deliver cleanly!
  driveToWaitToken(authA, wire, t, 0x31, 0x61);
  const AuthRequestId finalId = authA.activeId();
  CHECK(!authA.hasPendingCompletion());
  CHECK(authA.publishCompletion(makeCompletion(finalId, AuthStage::offlineToken, 0, 0x77)));
  CHECK(authA.hasPendingCompletion());
  authA.poll(t + 40, send);
  CHECK(authA.deliveredCompletions() == 1 && wire.s5t1Count == 1 && !authA.hasPendingCompletion());
  CHECK(wire.lastToken[0] == 0x77 && wire.lastToken[15] == uint8_t(0x77 + 15));

  // Also test AuthMailbox directly with mismatched instance colliding on (gen, req) and no rollback.
  {
    AuthMailbox mb;
    const AuthRequestId realId{10, 1, 1};
    const AuthRequestId fakeId{20, 1, 1};
    CHECK(mb.arm(realId, AuthStage::offlineToken));
    CHECK(!mb.publish(makeCompletion(fakeId, AuthStage::offlineToken, 0, 0xaa)));
    CHECK(!mb.hasPending());
    CHECK(!mb.invalidate());
    CHECK(!mb.hasPending());
    // Re-arm and deliver on next ticket.
    const AuthRequestId nextId{10, 2, 2};
    CHECK(mb.arm(nextId, AuthStage::offlineToken));
    CHECK(mb.publish(makeCompletion(nextId, AuthStage::offlineToken, 0, 0xbc)));
    CHECK(mb.hasPending());
    AuthCompletion out{};
    CHECK(mb.consume(nextId, AuthStage::offlineToken, &out));
    CHECK(out.out[0] == 0xbc && !mb.hasPending());
  }
}

// 7. Generation change, duplicate attach, multi-message within one gen, strict zero status (incl. 0xaa00000d).
void testGenerationIsolationDuplicatesAndStrictZeroStatus()
{
  WireLog wire;
  auto send = [&](const uint8_t w[kCommandWire], const char *what) { return wire.send(w, what); };

  TestBackend backend;
  CoverAuth auth;
  backend.auth = &auth;
  auth.configure(true);
  auth.setProvider(backend.provider());

  auth.handleReport(makeAttach(0x23).view(), 200, send);
  CHECK(auth.connectionGen() == 1);
  auth.handleReport(makeAttach(0x23).view(), 210, send);
  auth.handleReport(makeAttach(0x43).view(), 220, send);
  CHECK(auth.connectionGen() == 1);

  driveToWaitToken(auth, wire, 300, 0x11, 0x41);
  const AuthRequestId gen1Req1 = auth.activeId();
  driveToWaitToken(auth, wire, 400, 0x12, 0x42);
  const AuthRequestId gen1Req2 = auth.activeId();
  CHECK(gen1Req2.connectionGen == 1 && gen1Req2.requestId > gen1Req1.requestId);

  auth.handleReport(makeAttach(0x22).view(), 500, send);
  CHECK(!auth.attached() && auth.connectionGen() == 0);
  auth.handleReport(makeAttach(0x23).view(), 600, send);
  CHECK(auth.attached() && auth.connectionGen() == 2);

  driveToWaitToken(auth, wire, 700, 0x13, 0x43);
  const AuthRequestId gen2Req3 = auth.activeId();
  CHECK(gen2Req3.connectionGen == 2);

  CHECK(!auth.publishCompletion(makeCompletion(gen1Req1, AuthStage::offlineToken, 0, 0xaa)));
  CHECK(!auth.publishCompletion(makeCompletion(gen1Req2, AuthStage::offlineToken, 0, 0xbb)));
  AuthRequestId badGen = gen2Req3;
  badGen.connectionGen = 0;
  CHECK(!auth.publishCompletion(makeCompletion(badGen, AuthStage::offlineToken, 0, 0xcc)));
  CHECK(!auth.publishCompletion(makeCompletion(gen2Req3, AuthStage::none, 0, 0xee)));

  const AuthCompletion ok = makeCompletion(gen2Req3, AuthStage::offlineToken, 0, 0x55);
  CHECK(auth.publishCompletion(ok));
  CHECK(!auth.publishCompletion(ok));  // duplicate before consume
  auth.poll(740, send);
  CHECK(wire.s5t1Count == 1 && auth.deliveredCompletions() == 1);
  CHECK(!auth.publishCompletion(ok));  // duplicate after consume

  // Strict zero-status rejection (0xaa00000d, -1, 1, 0x100, and all-zero 16-byte token).
  const int32_t badStatuses[] = {static_cast<int32_t>(0xaa00000du), -1, 1, 0x100};
  uint64_t t = 2000;
  for (int32_t st : badStatuses) {
    driveToWaitToken(auth, wire, t);
    CHECK(auth.publishCompletion(makeCompletion(auth.activeId(), AuthStage::offlineToken, st, 0x71)));
    auth.poll(t + 50, send);
    CHECK(auth.state() == AuthState::idle && auth.materialZeroed());
    t += 200;
  }
  driveToWaitToken(auth, wire, t);
  AuthCompletion zeroTok{};
  zeroTok.id = auth.activeId();
  zeroTok.stage = AuthStage::offlineToken;
  zeroTok.status = 0;
  CHECK(auth.publishCompletion(zeroTok));
  auth.poll(t + 50, send);
  CHECK(auth.refused() == 5 && auth.deliveredCompletions() == 1 && wire.s5t1Count == 1);
}

// 8. Detach during waitChallenge, blank/unblank + attach query, authResult 0, stop & destruction.
void testWaitChallengeBlankUnblankAndShutdown()
{
  WireLog wire;
  auto send = [&](const uint8_t w[kCommandWire], const char *what) { return wire.send(w, what); };

  // Detach during waitChallenge.
  {
    TestBackend backend;
    CoverAuth auth;
    backend.auth = &auth;
    auth.configure(true);
    auth.setProvider(backend.provider());
    attachValid(auth, 0x23);

    driveToWaitChallenge(auth, wire, 1000, 0x21);
    attachValid(auth, 0x22);
    CHECK(auth.state() == AuthState::idle && auth.materialZeroed() && backend.cancelCount == 0);
    auth.handleReport(makeAuthChallenge(0x41).view(), 1050, send);
    attachValid(auth, 0x23);
    CHECK(auth.connectionGen() == 2);
    auth.handleReport(makeAuthChallenge(0x41).view(), 1100, send);
    CHECK(backend.submitCount == 0);
  }

  // Blank/unblank + attach query keeps gen 1; authResult 0 cancels waitResult locally.
  {
    TestBackend backend;
    CoverAuth auth;
    backend.auth = &auth;
    auth.configure(true);
    auth.setProvider(backend.provider());
    attachValid(auth, 0x23);

    driveToWaitToken(auth, wire, 2000);
    const AuthRequestId preBlank = auth.activeId();
    auth.suspend();
    CHECK(auth.state() == AuthState::idle && backend.cancelCount == 1 && auth.connectionGen() == 1);
    CHECK(!auth.publishCompletion(makeCompletion(preBlank, AuthStage::offlineToken, 0, 0xaa)));

    auth.resume();
    auth.handleReport(makeAttach(0x23).view(), 2500, send);
    CHECK(auth.connectionGen() == 1);
    driveToWaitToken(auth, wire, 2600);
    const AuthRequestId postUnblank = auth.activeId();
    CHECK(postUnblank.connectionGen == 1 && postUnblank.requestId > preBlank.requestId);
    CHECK(auth.publishCompletion(makeCompletion(postUnblank, AuthStage::offlineToken, 0, 0xbb)));
    auth.poll(2650, send);
    CHECK(auth.deliveredCompletions() == 1 && auth.state() == AuthState::waitResult);
    auth.handleReport(makeAuthResult(0).view(), 2660, send);
    CHECK(auth.state() == AuthState::idle && backend.cancelCount == 1);
  }

  // Stop & destruction cancel in-flight request cleanly without dangling wake pointers.
  {
    TestBackend backend;
    backend.checkInvalidOnCancel = true;
    {
      CoverAuth auth;
      backend.auth = &auth;
      auth.configure(true);
      auth.setProvider(backend.provider());
      attachValid(auth, 0x23);
      driveToWaitToken(auth, wire, 3000);
      CHECK(auth.state() == AuthState::waitToken && backend.cancelCount == 0);
    }
    backend.auth = nullptr;
    CHECK(backend.cancelCount == 1);
  }
}

// 9. Bounded Dekker publish-to-wait wakeup model (2,000 rounds, caller-owned wake pattern for PR 3).
// NOTE (blind spot): Exercises CoverAuth::publishCompletion() (SEQ_CST) + hasPendingCompletion()
// against a host std::condition_variable waiter mirroring PianoKeyboard::waitForEdge() + kickServe().
// Does NOT execute XNU's assert_wait_timeout_with_leeway / thread_block / thread_wakeup_prim or
// Sm8750Irq.h::tlmm::Pin::wait().
__attribute__((noinline)) void testDekkerWakeupHandoff()
{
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

  TestBackend backend;
  HostWaiter waiter;
  CoverAuth auth;
  backend.auth = &auth;
  auth.configure(true);
  auth.setProvider(backend.provider());
  attachValid(auth, 0x23);

  WireLog wire;
  auto send = [&](const uint8_t w[kCommandWire], const char *what) { return wire.send(w, what); };

  std::mutex jobMu;
  std::condition_variable jobCv;
  bool jobReady = false;
  bool stopWorker = false;
  AuthRequestId pendingId{};

  std::thread worker([&] {
    for (;;) {
      AuthRequestId id{};
      {
        std::unique_lock<std::mutex> lk(jobMu);
        jobCv.wait(lk, [&] { return jobReady || stopWorker; });
        if (stopWorker) break;
        id = pendingId;
        jobReady = false;
      }
      // PR 3 caller-owned wake contract: wake only when publishCompletion() returns true;
      // worker is stopped and joined before auth.stop() and resource release.
      if (auth.publishCompletion(makeCompletion(id, AuthStage::offlineToken, 0, 0x42))) waiter.kick();
    }
  });

  uint64_t t = 10000;
  for (unsigned r = 0; r < kDekkerRounds; ++r) {
    driveToWaitToken(auth, wire, t);
    const AuthRequestId id = auth.activeId();
    {
      std::lock_guard<std::mutex> lk(jobMu);
      pendingId = id;
      jobReady = true;
    }
    jobCv.notify_one();

    const uint32_t seen = waiter.now();
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (!auth.hasPendingCompletion()) {
      CHECK(waiter.wait(seen, kBoundWaitMs));
    }
    auth.poll(t + 30, send);
    CHECK(auth.deliveredCompletions() == r + 1 && auth.state() == AuthState::waitResult);
    auth.cancel();
    t += 100;
  }

  {
    std::lock_guard<std::mutex> lk(jobMu);
    stopWorker = true;
  }
  jobCv.notify_one();
  worker.join();
  auth.stop();
  CHECK(wire.s5t1Count == kDekkerRounds);
}

// 10. Multi-threaded interleaving stress (2,048 rounds, all waits strictly bounded):
//     Asserts valid completions delivered <= 1 per request, invalid deliveries == 0,
//     and zero orphaned mailbox slots across concurrent cancel/publish races.
__attribute__((noinline)) void testConcurrentInterleavingStress()
{
  struct StressState {
    CoverAuth *auth = nullptr;
    std::mutex mu;
    std::condition_variable cv;
    bool hasJob = false;
    bool done = false;
    AuthJob job{};
    unsigned round = 0;

    std::atomic<uint64_t> validDelivered{0};
    std::atomic<uint64_t> invalidDelivered{0};
    std::atomic<uint64_t> cancelCallbacks{0};
    std::atomic<uint64_t> cancelledAfterPublish{0};
  };

  StressState st;
  CoverAuth auth;
  st.auth = &auth;

  std::vector<uint8_t> deliveredPerReq(kStressRounds * 4 + 64, 0);
  std::vector<uint8_t> validReq(kStressRounds * 4 + 64, 0);
  std::vector<uint64_t> reqGen(kStressRounds * 4 + 64, 0);
  std::vector<uint8_t> reqCancelled(kStressRounds * 4 + 64, 0);

  AuthProvider prov{};
  prov.ctx = &st;
  prov.capabilities = [](void *) -> AuthCapabilities { return {true, true}; };
  prov.submit = [](void *ctx, const AuthJob &job) -> bool {
    auto *s = static_cast<StressState *>(ctx);
    std::lock_guard<std::mutex> lk(s->mu);
    s->job = job;
    s->hasJob = true;
    s->cv.notify_one();
    return true;
  };
  prov.cancel = [](void *ctx, AuthRequestId) {
    auto *s = static_cast<StressState *>(ctx);
    CHECK(s->auth->state() == AuthState::idle);
    CHECK(!s->auth->activeId().valid());
    CHECK(!s->auth->hasPendingCompletion());
    CHECK(s->auth->materialZeroed());
    s->cancelCallbacks.fetch_add(1, std::memory_order_relaxed);
  };

  auth.configure(true);
  auth.setProvider(prov);

  std::thread backendThread([&] {
    AuthRequestId prevId{};
    for (;;) {
      AuthJob job{};
      unsigned round = 0;
      {
        std::unique_lock<std::mutex> lk(st.mu);
        st.cv.wait(lk, [&] { return st.hasJob || st.done; });
        if (st.done && !st.hasJob) break;
        job = st.job;
        round = st.round;
        st.hasJob = false;
      }

      if (prevId.valid())
        auth.publishCompletion(makeCompletion(prevId, AuthStage::offlineToken, 0, 0xe1));
      if (round % 9 == 0) {
        AuthRequestId wrongInst = job.id;
        wrongInst.instance += 100;
        auth.publishCompletion(makeCompletion(wrongInst, AuthStage::offlineToken, 0, 0xe4));
      }
      if (round % 11 == 0)
        auth.publishCompletion(makeCompletion(job.id, AuthStage::none, 0, 0xe2));
      if (round % 13 == 0) {
        auth.publishCompletion(makeCompletion(job.id, AuthStage::offlineToken, static_cast<int32_t>(0xaa00000du), 0xe3));
      } else {
        const uint8_t seed = uint8_t((round & 0x7fu) | 0x01u);
        auth.publishCompletion(makeCompletion(job.id, AuthStage::offlineToken, 0, seed));
        auth.publishCompletion(makeCompletion(job.id, AuthStage::offlineToken, 0, uint8_t(seed ^ 0x55u)));
      }
      prevId = job.id;
    }
  });

  uint64_t t = 100000;
  attachValid(auth, 0x23);

  for (unsigned r = 0; r < kStressRounds; ++r) {
    if (r % 5 == 0) {
      attachValid(auth, 0x22);
      attachValid(auth, 0x23);
    } else if (r % 7 == 0) {
      const uint64_t beforeGen = auth.connectionGen();
      attachValid(auth, 0x23);
      CHECK(auth.connectionGen() == beforeGen);
    }

    auto sendWire = [&](const uint8_t wire[kCommandWire], const char *) -> bool {
      if (wire[7] == kAuthS5t1) {
        const AuthRequestId cur = auth.activeId();
        const bool ok = cur.valid() && cur.requestId < validReq.size() && validReq[cur.requestId] &&
                        !reqCancelled[cur.requestId] && cur.connectionGen == reqGen[cur.requestId] &&
                        (r % 13 != 0);
        if (!ok) {
          st.invalidDelivered.fetch_add(1, std::memory_order_relaxed);
        } else {
          ++deliveredPerReq[cur.requestId];
          CHECK(deliveredPerReq[cur.requestId] <= 1);
          st.validDelivered.fetch_add(1, std::memory_order_relaxed);
        }
      }
      return true;
    };

    {
      std::lock_guard<std::mutex> lk(st.mu);
      st.round = r;
    }

    auth.handleReport(makeAuthRequest(0x01).view(), t, sendWire);
    auth.handleReport(makeAuthInit(uint8_t(r & 0xffu)).view(), t + 10, sendWire);

    if (r % 17 == 0) {
      attachValid(auth, 0x22);
      auth.handleReport(makeAuthChallenge(uint8_t(r & 0xffu)).view(), t + 20, sendWire);
      CHECK(auth.state() == AuthState::idle && auth.materialZeroed());
      attachValid(auth, 0x23);
      t += 100;
      continue;
    }

    auth.handleReport(makeAuthChallenge(uint8_t(r & 0xffu)).view(), t + 20, sendWire);
    const AuthRequestId cur = auth.activeId();
    CHECK(cur.valid() && cur.requestId < validReq.size());
    validReq[cur.requestId] = 1;
    reqGen[cur.requestId] = cur.connectionGen;

    const unsigned scenario = r % 8;
    if (scenario == 0) {
      reqCancelled[cur.requestId] = 1;
      attachValid(auth, 0x22);
      attachValid(auth, 0x23);
    } else if (scenario == 1) {
      std::this_thread::yield();
      reqCancelled[cur.requestId] = 1;
      if (auth.hasPendingCompletion()) st.cancelledAfterPublish.fetch_add(1, std::memory_order_relaxed);
      auth.suspend();
      auth.resume();
    } else if (scenario == 2) {
      CHECK(waitUntilBounded([&] { return auth.hasPendingCompletion(); }));
      st.cancelledAfterPublish.fetch_add(1, std::memory_order_relaxed);
      reqCancelled[cur.requestId] = 1;
      auth.setLidClosed(true);
      auth.setLidClosed(false);
    } else if (scenario == 3) {
      std::this_thread::yield();
      reqCancelled[cur.requestId] = 1;
      auth.poll(t + 20 + CoverAuth::kTimeoutMs, sendWire);
    } else if (scenario == 4) {
      std::this_thread::yield();
      reqCancelled[cur.requestId] = 1;
      auth.handleReport(makeAuthRequest(0x64).view(), t + 40, sendWire);
      auth.cancel();
    } else {
      CHECK(waitUntilBounded([&] { return auth.state() != AuthState::waitToken || auth.hasPendingCompletion(); }));
      auth.poll(t + 40, sendWire);
      auth.cancel();
    }

    auth.poll(t + 60, sendWire);
    CHECK(!auth.hasPendingCompletion() && auth.materialZeroed());
    t += 100;
  }

  {
    std::lock_guard<std::mutex> lk(st.mu);
    st.done = true;
  }
  st.cv.notify_one();
  backendThread.join();

  CHECK(st.invalidDelivered.load() == 0);
  CHECK(st.validDelivered.load() > 0);
  CHECK(auth.droppedCompletions() > 0);
  CHECK(st.cancelledAfterPublish.load() > 0);
  CHECK(st.cancelCallbacks.load() > 0);
  CHECK(auth.refused() > 0);
  for (uint8_t count : deliveredPerReq) CHECK(count <= 1);

  std::printf("cover_auth_host: stress %u rounds: valid_delivered=%llu invalid_delivered=%llu "
              "dropped=%u cancelled_after_publish=%llu cancel_callbacks=%llu refused=%u timeouts=%u\n",
              kStressRounds, (unsigned long long)st.validDelivered.load(),
              (unsigned long long)st.invalidDelivered.load(), auth.droppedCompletions(),
              (unsigned long long)st.cancelledAfterPublish.load(),
              (unsigned long long)st.cancelCallbacks.load(), auth.refused(), auth.timeouts());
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
  std::printf("cover_auth_host: all deterministic tests, %u bounded Dekker wakeup rounds, and %u interleaving rounds passed\n",
              kDekkerRounds, kStressRounds);
  return 0;
}
