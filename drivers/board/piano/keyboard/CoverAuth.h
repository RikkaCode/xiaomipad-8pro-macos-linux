// SPDX-License-Identifier: BSD-2-Clause-Patent
// Production WN8030 offline cover authentication session state machine, cancellation
// ordering, and stale-completion isolation.
//
// Freestanding kernel header: no heap, no STL, no OS locks, no spinlocks, no threads,
// and no external callbacks invoked while mutating state. Authentication never runs in IRQ context.
//
// Wake & shutdown contract for future PR 3 backend workers (no backend is wired in PR 1):
//   - CoverAuth does NOT store a wake callback pointer to PianoKeyboard in PR 1, eliminating any
//     dangling-resource risk during threadMain() teardown.
//   - publishCompletion() transitions the active slot to kReady with SEQ_CST ordering and returns
//     true iff the completion was published. A future PR 3 worker calls kickServe() itself only
//     when publishCompletion() returns true, and PianoKeyboard::threadMain() MUST stop and join
//     that worker (draining all in-flight publish/kick calls) BEFORE fAuthSession.stop(),
//     cover::releaseResources(), and keyboard->release().
#ifndef PIANO_KEYBOARD_COVER_AUTH_H
#define PIANO_KEYBOARD_COVER_AUTH_H

#include "Wn8030Piano.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace cover {

using namespace pianokeyboard;

inline void wipeBytes(void *p, size_t n)
{
  volatile uint8_t *v = static_cast<volatile uint8_t *>(p);
  for (size_t i = 0; i < n; ++i) v[i] = 0;
}

inline bool allZero16(const uint8_t b[16])
{
  uint8_t acc = 0;
  for (unsigned i = 0; i < 16; ++i) acc |= b[i];
  return acc == 0;
}

// Attribution tuple for every async authentication job and completion:
//   instance      unique CoverAuth instance ID (never 0)
//   connectionGen increments ONLY on validated physical detach->attach transitions (0 = detached/invalid)
//   requestId     monotonic per-attempt identifier distinguishing messages within one connection
struct AuthRequestId {
  uint64_t instance = 0;
  uint64_t connectionGen = 0;
  uint64_t requestId = 0;

  bool valid() const { return instance != 0 && connectionGen != 0 && requestId != 0; }
  bool operator==(const AuthRequestId &o) const
  {
    return instance == o.instance && connectionGen == o.connectionGen && requestId == o.requestId;
  }
  bool operator!=(const AuthRequestId &o) const { return !(*this == o); }
};

enum class AuthState : uint8_t { idle, waitInit, waitChallenge, waitToken, waitResult };
enum class AuthStage : uint8_t { none, offlineToken };

// Distinguishes local state invalidation (waitInit/waitChallenge/waitResult, where no backend job
// is in flight) from invalidation followed by backend cancel notification (waitToken).
enum class CancelScope : uint8_t { none, localOnly, backendNotified };

inline const char *authStateName(AuthState s)
{
  switch (s) {
  case AuthState::idle: return "idle";
  case AuthState::waitInit: return "wait_init";
  case AuthState::waitChallenge: return "wait_challenge";
  case AuthState::waitToken: return "wait_token";
  case AuthState::waitResult: return "wait_result";
  }
  return "unknown";
}

struct AuthCapabilities {
  bool ready = false;
  bool offline = false;
};

struct AuthJob {
  AuthRequestId id{};
  AuthStage stage = AuthStage::none;
  uint64_t deadlineMs = 0;  // Original CoverAuth handshake absolute deadline (ms)
  uint8_t uid[16]{};
  uint8_t hostChallenge[16]{};
  uint8_t kbdToken[16]{};
  uint8_t challenge[16]{};
};

// Strict upstream completion contract: only status == 0 with a non-zero 16-byte token is deliverable.
struct AuthCompletion {
  AuthRequestId id{};
  AuthStage stage = AuthStage::none;
  int32_t status = -1;
  uint8_t out[16]{};
};

// Minimal single-channel async backend contract (completions arrive via CoverAuth::publishCompletion).
struct AuthProvider {
  void *ctx = nullptr;
  AuthCapabilities (*capabilities)(void *ctx) = nullptr;
  bool (*submit)(void *ctx, const AuthJob &job) = nullptr;
  void (*cancel)(void *ctx, AuthRequestId id) = nullptr;

  bool attached() const { return submit != nullptr; }
};

// Strictly monotonic, wait-free bounded-slot completion handoff (no spinlocks, no state rollback).
// Each arm() mints a fresh 61-bit monotonic ticket paired with a 3-bit state in Slot::stateWord:
//   kFree -> kArmed -> { kFree (cancel) | kWriting -> { kReady (publish) | kCancelled (cancel) } }
//   kReady -> kFree (consume or cancel); kCancelled -> kFree (sole publisher cleanup)
// Full untruncated (instance, connectionGen, requestId, stage) is verified BEFORE any CAS so
// mismatched completions never mutate or roll back a slot, and invalidate() terminates in at most
// two straight-line CAS checks without ever leaving an orphaned kArmed or kReady slot.
class AuthMailbox {
 public:
  static constexpr unsigned kSlots = 4;

  AuthMailbox() = default;
  AuthMailbox(const AuthMailbox &) = delete;
  AuthMailbox &operator=(const AuthMailbox &) = delete;
  ~AuthMailbox() { wipeAll(); }

  // Serving-thread only: arms a kFree slot in O(kSlots) with zero spinning.
  bool arm(AuthRequestId id, AuthStage stage)
  {
    if (!id.valid() || stage == AuthStage::none || activeSlot_ >= 0) return false;
    for (unsigned i = 0; i < kSlots; ++i) {
      if (__atomic_load_n(&slots_[i].stateWord, __ATOMIC_ACQUIRE) != kFree) continue;
      Slot &s = slots_[i];
      __atomic_store_n(&s.armedInstance, id.instance, __ATOMIC_RELAXED);
      __atomic_store_n(&s.armedGen, id.connectionGen, __ATOMIC_RELAXED);
      __atomic_store_n(&s.armedReq, id.requestId, __ATOMIC_RELAXED);
      __atomic_store_n(&s.armedStage, uint8_t(stage), __ATOMIC_RELAXED);
      wipeBytes(&s.payload, sizeof s.payload);
      const uint64_t ticket = ++nextTicket_;
      __atomic_store_n(&s.stateWord, makeState(ticket, kArmed), __ATOMIC_RELEASE);
      activeSlot_ = int(i);
      activeTicket_ = ticket;
      return true;
    }
    return false;
  }

  // Thread-safe backend publisher (non-IRQ context only; zero spinlocks, zero rollback).
  // Returns true iff this completion won the armed ticket and published to kReady (SEQ_CST).
  bool publish(const AuthCompletion &c)
  {
    if (!c.id.valid() || c.stage != AuthStage::offlineToken) return false;
    for (unsigned i = 0; i < kSlots; ++i) {
      Slot &s = slots_[i];
      const uint64_t w = __atomic_load_n(&s.stateWord, __ATOMIC_ACQUIRE);
      if ((w & kStateMask) != kArmed) continue;
      const uint64_t inst = __atomic_load_n(&s.armedInstance, __ATOMIC_RELAXED);
      const uint64_t gen = __atomic_load_n(&s.armedGen, __ATOMIC_RELAXED);
      const uint64_t req = __atomic_load_n(&s.armedReq, __ATOMIC_RELAXED);
      const uint8_t stg = __atomic_load_n(&s.armedStage, __ATOMIC_RELAXED);
      if (inst != c.id.instance || gen != c.id.connectionGen || req != c.id.requestId || stg != uint8_t(c.stage))
        continue;

      uint64_t expected = w;
      const uint64_t writing = (w & ~kStateMask) | kWriting;
      if (!__atomic_compare_exchange_n(&s.stateWord, &expected, writing, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        continue;

      s.payload = c;
      uint64_t cur = writing;
      // SEQ_CST on kWriting -> kReady acts as the Dekker fence before the caller wakes the waiter.
      if (!__atomic_compare_exchange_n(&s.stateWord, &cur, (w & ~kStateMask) | kReady, false,
                                       __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE)) {
        wipeBytes(&s.payload, sizeof s.payload);
        __atomic_store_n(&s.stateWord, kFree, __ATOMIC_RELEASE);
        return false;
      }
      return true;
    }
    return false;
  }

  // Serving-thread only: matches consume() 1:1 on the active (slot, ticket).
  bool hasPending() const
  {
    if (activeSlot_ < 0) return false;
    return __atomic_load_n(&slots_[activeSlot_].stateWord, __ATOMIC_ACQUIRE) == makeState(activeTicket_, kReady);
  }

  // Serving-thread only: consumes the active kReady slot at most once and releases it to kFree.
  bool consume(AuthRequestId expectedId, AuthStage expectedStage, AuthCompletion *out)
  {
    if (!hasPending() || !expectedId.valid() || expectedStage == AuthStage::none) return false;
    Slot &s = slots_[activeSlot_];
    const bool match = (s.payload.id == expectedId && s.payload.stage == expectedStage);
    if (match) *out = s.payload;
    wipeBytes(&s.payload, sizeof s.payload);
    activeSlot_ = -1;
    activeTicket_ = 0;
    __atomic_store_n(&s.stateWord, kFree, __ATOMIC_RELEASE);
    return match;
  }

  // Serving-thread only: straight-line monotonic revocation (no loops, zero orphaned slots).
  // Returns true iff a kReady payload was discarded before consumption.
  bool invalidate()
  {
    if (activeSlot_ < 0) return false;
    Slot &s = slots_[activeSlot_];
    const uint64_t t = activeTicket_;
    activeSlot_ = -1;
    activeTicket_ = 0;

    uint64_t expected = makeState(t, kArmed);
    if (__atomic_compare_exchange_n(&s.stateWord, &expected, kFree, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
      wipeBytes(&s.payload, sizeof s.payload);
      return false;
    }
    if (expected == makeState(t, kWriting)) {
      if (__atomic_compare_exchange_n(&s.stateWord, &expected, makeState(t, kCancelled), false,
                                       __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return false;  // publisher sees kCancelled, wipes payload, and transitions kCancelled -> kFree
    }
    if (expected == makeState(t, kReady)) {
      wipeBytes(&s.payload, sizeof s.payload);
      __atomic_store_n(&s.stateWord, kFree, __ATOMIC_RELEASE);
      return true;
    }
    return false;
  }

 private:
  enum SlotState : uint64_t { kFree = 0, kArmed = 1, kWriting = 2, kReady = 3, kCancelled = 4 };
  static constexpr uint64_t kStateMask = 7u;
  static constexpr uint64_t makeState(uint64_t ticket, SlotState st) { return (ticket << 3) | uint64_t(st); }

  struct Slot {
    volatile uint64_t stateWord = kFree;
    volatile uint64_t armedInstance = 0;
    volatile uint64_t armedGen = 0;
    volatile uint64_t armedReq = 0;
    volatile uint8_t armedStage = 0;
    AuthCompletion payload{};
  };

  void wipeAll()
  {
    activeSlot_ = -1;
    activeTicket_ = 0;
    for (unsigned i = 0; i < kSlots; ++i) {
      wipeBytes(&slots_[i].payload, sizeof slots_[i].payload);
      __atomic_store_n(&slots_[i].stateWord, kFree, __ATOMIC_RELEASE);
    }
  }

  Slot slots_[kSlots]{};
  uint64_t nextTicket_ = 0;
  uint64_t activeTicket_ = 0;
  int activeSlot_ = -1;
};

class CoverAuth {
 public:
  // Linux hid-nanosic-wn8030.c:1075 uses a 5000 ms authentication wait timeout (units: ms).
  static constexpr uint64_t kTimeoutMs = 5000;

  // Shared gate for sendAttachCommands(): never transmit proactive kAuthInit once stop or sleep is requested.
  static bool allowProactiveInit(bool stopping, bool sleepWanted) { return !stopping && !sleepWanted; }

  CoverAuth() : instance_(nextInstance()) {}
  CoverAuth(const CoverAuth &) = delete;
  CoverAuth &operator=(const CoverAuth &) = delete;
  ~CoverAuth() { stop(); }

  void configure(bool enabled)
  {
    enabled_ = enabled;
    if (!enabled_) cancel();
  }

  // Caller must detach the provider (setProvider({}) or stop()) before destroying p.ctx.
  void setProvider(AuthProvider p)
  {
    cancel();
    provider_ = p;
  }

  bool hasProvider() const { return provider_.attached(); }
  bool attached() const { return attached_; }
  AuthState state() const { return state_; }
  uint64_t connectionGen() const { return attached_ ? connectionGen_ : 0; }
  uint64_t requestId() const { return activeId_.requestId; }
  AuthRequestId activeId() const { return activeId_; }
  uint64_t deadlineMs() const { return deadlineMs_; }
  bool expired(uint64_t nowMs) const { return deadlineMs_ != 0 && nowMs >= deadlineMs_; }
  AuthStage expectedStage() const { return state_ == AuthState::waitToken ? AuthStage::offlineToken : AuthStage::none; }
  bool waitingForProvider() const { return live() && provider_.attached() && expectedStage() != AuthStage::none; }
  bool hasPendingCompletion() const { return mailbox_.hasPending(); }
  bool materialZeroed() const { return allZero16(uid_) && allZero16(hostChallenge_); }

  uint32_t deliveredCompletions() const { return deliveredCompletions_; }
  uint32_t droppedCompletions() const { return __atomic_load_n(&droppedCompletions_, __ATOMIC_RELAXED); }
  uint32_t refused() const { return refused_; }
  uint32_t timeouts() const { return timeouts_; }

  // Single validated attach entry point shared by PianoKeyboard::dispatch() and host tests.
  // Invalid reports (bad length or vendor checksum) NEVER create or advance connectionGen.
  bool onAttachReport(const Report &r)
  {
    if (!validAttachReport(r)) return false;
    const bool on = connectedBit(r.bytes[9]);
    if (on == attached_) return true;
    cancel();
    attached_ = on;
    if (on) ++connectionGen_;
    return true;
  }

  // Fail-closed detach notification from underlying link observation (can ONLY detach and cancel;
  // never creates or advances connectionGen). Preserves invariant: auth.attached() ==> link attached.
  void onLinkDetached()
  {
    if (!attached_) return;
    cancel();
    attached_ = false;
  }

  void setLidClosed(bool closed)
  {
    if (closed == lidClosed_) return;
    lidClosed_ = closed;
    if (lidClosed_) cancel();
  }

  // Blank or system sleep cancels any in-flight exchange while preserving physical attachment and connectionGen.
  void suspend()
  {
    suspended_ = true;
    cancel();
  }

  void resume()
  {
    if (stopped_) return;
    suspended_ = false;
  }

  void stop()
  {
    stopped_ = true;
    cancel();
  }

  void noteProactiveInit(bool busOk, uint64_t nowMs)
  {
    if (!enabled_ || !live()) return;
    cancel();
    if (!busOk) return;
    beginAttempt();
    state_ = AuthState::waitInit;
    deadlineMs_ = nowMs + kTimeoutMs;
  }

  // Always invalidates local state and mailbox FIRST, then notifies the backend only when a
  // backend job was actually submitted (waitToken). Waiting for cover challenge (waitChallenge)
  // performs local invalidation only (CancelScope::localOnly).
  CancelScope cancel()
  {
    const bool hadActive = (state_ != AuthState::idle);
    const AuthRequestId oldId = activeId_;
    const bool notify = providerInFlight_ && provider_.cancel != nullptr && oldId.valid();
    if (mailbox_.invalidate()) __atomic_fetch_add(&droppedCompletions_, 1u, __ATOMIC_RELAXED);
    activeId_ = {};
    state_ = AuthState::idle;
    deadlineMs_ = 0;
    providerInFlight_ = false;
    wipeMaterial();
    if (notify) {
      provider_.cancel(provider_.ctx, oldId);
      return CancelScope::backendNotified;
    }
    return hadActive ? CancelScope::localOnly : CancelScope::none;
  }

  bool tick(uint64_t nowMs)
  {
    if (!expired(nowMs) || state_ == AuthState::idle) return false;
    ++timeouts_;
    cancel();
    return true;
  }

  // Thread-safe backend completion publisher (non-IRQ context only).
  bool publishCompletion(const AuthCompletion &c)
  {
    if (c.id.instance != instance_ || !mailbox_.publish(c)) {
      __atomic_fetch_add(&droppedCompletions_, 1u, __ATOMIC_RELAXED);
      return false;
    }
    return true;
  }

  template <class Send>
  void handleReport(const Report &r, uint64_t nowMs, Send &&sendWire)
  {
    if (stopped_) return;
    tick(nowMs);
    int att = -1;
    const Vendor v = vendorKind(r, &att);
    if (!validVendorChecksum(r)) return;
    const unsigned len = r.bytes[5];
    if (v == Vendor::attach) {
      onAttachReport(r);
      return;
    }
    if (v == Vendor::ack || !enabled_ || !live()) return;

    uint8_t wire[kCommandWire];
    if (v == Vendor::authRequest) {
      if (len != 1) return;
      cancel();
      beginAttempt();
      authInit(wire);
      const bool ok = sendWire(wire, "init (MIAUTH)");
      wipeBytes(wire, sizeof wire);
      if (ok) {
        state_ = AuthState::waitInit;
        deadlineMs_ = nowMs + kTimeoutMs;
      } else {
        cancel();
      }
      return;
    }

    if (v == Vendor::authInit) {
      if (len < 18) return;
      if (!provider_.attached()) {
        // Without a backend, preserve legacy init + offline s3t1 without consuming auth budget.
        if (state_ != AuthState::waitInit) {
          cancel();
          beginAttempt();
        }
      } else {
        if (state_ != AuthState::waitInit) return;
        const AuthCapabilities caps = provider_.capabilities ? provider_.capabilities(provider_.ctx) : AuthCapabilities{};
        if (!caps.ready || !caps.offline) {
          ++refused_;
          cancel();
          return;
        }
        memcpy(uid_, r.bytes + 8, 16);
      }
      memcpy(hostChallenge_, kOfflineHostChallenge, 16);
      authS3t1(wire);
      const bool ok = sendWire(wire, "s3t1");
      wipeBytes(wire, sizeof wire);
      if (ok) {
        state_ = AuthState::waitChallenge;
        deadlineMs_ = nowMs + kTimeoutMs;
      } else {
        cancel();
      }
      return;
    }

    if (v == Vendor::authChallenge) {
      if (len < 32) return;
      if (!provider_.attached()) {
        // Legacy no-backend path: never send s5t1 and do not consume auth budget.
        cancel();
        return;
      }
      if (state_ != AuthState::waitChallenge) return;
      if (!mailbox_.arm(activeId_, AuthStage::offlineToken)) {
        ++refused_;
        cancel();
        return;
      }
      AuthJob job{};
      job.id = activeId_;
      job.stage = AuthStage::offlineToken;
      memcpy(job.uid, uid_, 16);
      memcpy(job.hostChallenge, hostChallenge_, 16);
      memcpy(job.kbdToken, r.bytes + 6, 16);
      memcpy(job.challenge, r.bytes + 22, 16);
      state_ = AuthState::waitToken;
      deadlineMs_ = nowMs + kTimeoutMs;
      job.deadlineMs = deadlineMs_;
      providerInFlight_ = true;
      const bool ok = provider_.submit(provider_.ctx, job);
      wipeBytes(&job, sizeof job);
      if (!ok) {
        ++refused_;
        providerInFlight_ = false;
        cancel();
      }
      return;
    }

    if (v == Vendor::authResult && len >= 1 && state_ == AuthState::waitResult && r.bytes[6] == 0) cancel();
  }

  // Samples fresh time via nowFn() on entry AND again immediately before wire delivery,
  // strictly rejecting now >= deadlineMs_.
  template <class Now, class Send>
  void pollWithClock(Now &&nowFn, Send &&sendWire)
  {
    if (tick(nowFn()) || !waitingForProvider()) return;
    AuthCompletion c{};
    if (!mailbox_.consume(activeId_, expectedStage(), &c)) return;
    providerInFlight_ = false;
    deliverCompletion(c, nowFn, sendWire);
    wipeBytes(&c, sizeof c);
  }

  template <class Send>
  void poll(uint64_t nowMs, Send &&sendWire)
  {
    pollWithClock([nowMs] { return nowMs; }, sendWire);
  }

 private:
  static uint64_t nextInstance()
  {
    static volatile uint64_t g = 0;
    return __atomic_add_fetch(&g, 1u, __ATOMIC_RELAXED);
  }

  bool live() const { return !stopped_ && !suspended_ && !lidClosed_ && attached_ && connectionGen_ != 0; }
  void beginAttempt() { activeId_ = {instance_, connectionGen_, ++requestSeq_}; }
  void wipeMaterial()
  {
    wipeBytes(uid_, sizeof uid_);
    wipeBytes(hostChallenge_, sizeof hostChallenge_);
  }

  template <class Now, class Send>
  bool deliverCompletion(const AuthCompletion &c, Now &&nowFn, Send &&sendWire)
  {
    // Upstream policy: strictly accept status == 0 only (never relax non-zero status codes).
    if (c.status != 0 || allZero16(c.out)) {
      ++refused_;
      cancel();
      return false;
    }
    const uint64_t deliverNow = nowFn();
    if (!live() || expired(deliverNow)) {
      if (expired(deliverNow)) ++timeouts_;
      __atomic_fetch_add(&droppedCompletions_, 1u, __ATOMIC_RELAXED);
      cancel();
      return false;
    }
    uint8_t wire[kCommandWire];
    authS5t1(wire, c.out);
    const bool ok = sendWire(wire, "s5t1");
    wipeBytes(wire, sizeof wire);
    wipeMaterial();
    if (ok) {
      ++deliveredCompletions_;
      state_ = AuthState::waitResult;
      deadlineMs_ = deliverNow + kTimeoutMs;
    } else {
      cancel();
    }
    return ok;
  }

  const uint64_t instance_;
  uint64_t connectionGen_ = 0;
  uint64_t requestSeq_ = 0;
  uint64_t deadlineMs_ = 0;
  AuthRequestId activeId_{};
  AuthProvider provider_{};
  AuthMailbox mailbox_{};
  AuthState state_ = AuthState::idle;
  uint8_t uid_[16]{};
  uint8_t hostChallenge_[16]{};
  uint32_t deliveredCompletions_ = 0;
  volatile uint32_t droppedCompletions_ = 0;
  uint32_t refused_ = 0;
  uint32_t timeouts_ = 0;
  bool enabled_ = false;
  bool attached_ = false;
  bool lidClosed_ = false;
  bool suspended_ = false;
  bool stopped_ = false;
  bool providerInFlight_ = false;
};

}  // namespace cover

#endif
