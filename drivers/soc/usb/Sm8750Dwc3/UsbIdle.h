// SPDX-License-Identifier: BSD-2-Clause-Patent
// The USB thread's wait between passes. The core's interrupt (SPI 133) and the producers' kicks (console and pipe writers, the
// network queues, sleep, the hand-off) end it. Timers cover gadget deadlines, the live host backstop and USB-C role sampling.
// Portable (tests/usb_idle_host.cpp).
#pragma once
#include <stdint.h>

namespace sm8750usb {

// A lost interrupt, or a log line printed where the kernel may not wake a thread, waits at most this long while a host is there:
// a host gives a standard request 5 s (USB 2.0 section 9.2.6.4; Linux USB_CTRL_GET_TIMEOUT).
constexpr uint32_t kBackstopMs = 1000;

// High/full-speed link states (DSTS.USBLNKST): 3 suspend (L2), 4 disconnected, 5 early suspend. No host traffic until a resume or a
// reset, and those arrive as events.
constexpr bool linkAsleep(uint32_t state) { return state == 3 || state == 4 || state == 5; }

// hostThere: a bus reset or a connection since the last disconnect. lineLive: the interrupt is enabled at the GIC (not after a storm).
constexpr bool needsBackstop(bool hostThere, uint32_t linkState, bool lineLive)
{
  return !lineLive || (hostThere && !linkAsleep(linkState));
}

// PianoPower publishes the role without kicking this thread. With session valid forced on,
// unplug can leave the gadget configured in L2. Keep the wall-idle poll on both sides of entry.
constexpr uint32_t kRolePollMs = 250;  // Sm8750Dwc3.cpp wall-idle role poll (commit 1f710afd)
struct UsbWait {
  uint32_t ms;
  bool strict;
};

constexpr UsbWait usbWait(uint32_t period, bool enabled, bool idle, bool configured, uint32_t linkState, bool lineLive)
{
  // Without SPI 133 even an active host must be polled. Timer leeway would add 31 ms to each full wait.
  const bool poll = !lineLive || (enabled && (idle || !configured || linkAsleep(linkState)));
  return {poll && period > kRolePollMs ? kRolePollMs : period, poll};
}

// The core interrupt's primary handler: events pending (GEVNTCOUNT) with the interrupt unmasked -> mask it (GEVNTSIZ bit 31: the
// level line drops) and wake the thread, which unmasks after it has taken the events; anything else is an entry with nothing to
// deassert, for the storm guard.
enum class IrqAction : uint8_t { mask, stray };
constexpr IrqAction dwc3IrqAction(uint32_t gevntcount, uint32_t gevntsiz)
{
  return (gevntcount & 0xffffu) && !(gevntsiz & (1u << 31)) ? IrqAction::mask : IrqAction::stray;
}

}  // namespace sm8750usb
