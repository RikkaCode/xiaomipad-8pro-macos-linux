// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host test of UsbIdle.h: when the USB thread's wait has the backstop, and the interrupt handler's decision.
#include "UsbIdle.h"
#include <cstdio>
#include "../../../../common/irq/Sm8750Irq.h"

using namespace sm8750usb;
static int failures;
#define CHECK(c) do { if (!(c)) { std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); ++failures; } } while (0)

int main()
{
  constexpr uint32_t kOn = 0, kSuspend = 3, kDisconnected = 4, kEarlySuspend = 5, kReset = 14, kResume = 15;
  // No cable, a host that left, a host asleep: no backstop.
  CHECK(!needsBackstop(false, kOn, true) && !needsBackstop(false, kDisconnected, true));
  CHECK(!needsBackstop(true, kSuspend, true) && !needsBackstop(true, kDisconnected, true) && !needsBackstop(true, kEarlySuspend, true));
  // A host on a live link, also while it resets or resumes the port: a lost interrupt must not outlast its request.
  CHECK(needsBackstop(true, kOn, true) && needsBackstop(true, kReset, true) && needsBackstop(true, kResume, true));
  CHECK(kBackstopMs * 2 <= 5000);
  // A line the storm guard turned off delivers nothing: the timer is all there is, whatever the link says.
  CHECK(needsBackstop(false, kDisconnected, false) && needsBackstop(true, kSuspend, false));
  CHECK(linkAsleep(3) && linkAsleep(4) && linkAsleep(5) && !linkAsleep(0) && !linkAsleep(2) && !linkAsleep(14) && !linkAsleep(15));

  // Check the actual wait budget including the shared waiter's timer leeway.
  auto bounded = [](UsbWait wait, uint32_t deadline) {
    CHECK(wait.ms > 0 && wait.ms == deadline);
    CHECK(wait.ms + sm8750irq::waitLeewayMs(wait.ms, wait.strict) <= deadline);
  };
  bounded(usbWait(60000, true, false, true, kSuspend, true), 250);
  bounded(usbWait(60000, true, false, true, kDisconnected, true), 250);
  bounded(usbWait(60000, true, false, true, kEarlySuspend, true), 250);
  bounded(usbWait(60000, true, false, false, kDisconnected, true), 250);
  bounded(usbWait(1000, true, false, false, kOn, true), 250);
  bounded(usbWait(60000, true, true, false, kOn, true), 250);
  bounded(usbWait(17, true, false, true, kSuspend, true), 17);
  bounded(usbWait(kBackstopMs, true, false, true, kOn, false), 250);
  bounded(usbWait(125, true, false, true, kOn, false), 125);
  bounded(usbWait(1, true, false, true, kOn, false), 1);
  const UsbWait active = usbWait(kBackstopMs, true, false, true, kOn, true);
  CHECK(active.ms == 1000 && sm8750irq::waitLeewayMs(active.ms, active.strict) == 125);
  const UsbWait disabled = usbWait(60000, false, false, false, kDisconnected, true);
  CHECK(disabled.ms == 60000 && !disabled.strict);

  CHECK(dwc3IrqAction(4, 0x1000) == IrqAction::mask);
  CHECK(dwc3IrqAction(4, 0x80001000u) == IrqAction::stray);   // masked and still entered: the mask did not drop the line
  CHECK(dwc3IrqAction(0, 0x1000) == IrqAction::stray);        // nothing pending
  CHECK(dwc3IrqAction(0x10000, 0x1000) == IrqAction::stray);  // only bits 15:0 count
  if (failures) {
    std::printf("usb_idle_host: %d failure(s)\n", failures);
    return 1;
  }
  std::printf("usb_idle_host: all passed\n");
  return 0;
}
