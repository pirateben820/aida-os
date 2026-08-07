# Pi 5: X1001 NVMe board, H505 cooler, and the throttle flag

Machine: Raspberry Pi 5 Model B Rev 1.0, Debian-based OS, Kingston SNV2S1000G (NV2 1TB)
on a Geekworm X1001, H505 active cooler, X1200 UPS below, all inside an X1200-C1 metal case.

---

## 0. Read this first: your flag is a POWER flag, not a heat flag

`vcgencmd get_throttled` returned `0x50000`. The official bit table is:

| Bit | Hex | Meaning |
|---|---|---|
| 0 | 0x1 | Under-voltage detected (now) |
| 1 | 0x2 | Arm frequency capped (now) |
| 2 | 0x4 | Currently throttled |
| 3 | 0x8 | Soft temperature limit active (now) |
| 16 | 0x10000 | Under-voltage **has occurred** |
| 17 | 0x20000 | Arm frequency capping **has occurred** |
| 18 | 0x40000 | Throttling **has occurred** |
| 19 | 0x80000 | Soft temperature limit **has occurred** |

`0x50000` = `0x10000 + 0x40000` = **bit 16 and bit 18**.

- Bit 16 — under-voltage has happened since boot.
- Bit 18 — throttling has happened since boot. **On the Pi, an under-voltage event is
  itself what trips the throttle bit.** These two almost always appear together and mean
  one thing: a power dip.
- Bit 19 — the soft *temperature* limit — is **NOT set**. If you had hit a thermal limit
  you would see `0x80000` in there, and the value would be `0xd0000`.

**So: no thermal event has been recorded on this board.** The brief mentions "bit 18 =
soft temperature limit" — that is a misreading. Bit 18 is generic throttling; the
temperature bit is 19.

63.7 °C is also nowhere near trouble. The Pi 5 does not begin soft throttling until
80 °C and does not hard-throttle until 85 °C. 63.7 °C under sustained load with an
active cooler is a healthy number.

**Real problem vs cosmetic:**

- Under-voltage (bit 16): **real**, and worth chasing — see §5.
- Throttling (bit 18): **real but secondary** — it is the consequence of the same dip.
- Temperature: **not flagged, not a problem today.** The heat section below is
  preventative, not remedial.

The flags are sticky since boot. A single sub-second dip 15 hours ago still shows.
They clear on reboot, so a fresh flag after a clean reboot is the signal to watch.

---

## 1. X1001 configuration — `/boot/firmware/config.txt`

### What must be there

```ini
# --- X1001 NVMe (added <date>) ---
dtparam=pciex1
```

`dtparam=nvme` is an exact alias for the same thing; use one, not both. Without this
line the PCIe connector stays off and the drive never appears.

The X1001 is **not** a HAT+ with an ID EEPROM (unlike the official Raspberry Pi M.2
HAT+), so the firmware will not auto-enable PCIe for it. The explicit `dtparam` is
required, and so is `PCIE_PROBE=1` in the bootloader EEPROM if you boot from the drive.

### Bootloader EEPROM (separate from config.txt)

```
sudo rpi-eeprom-config --edit
```

Geekworm's documented values for NVMe boot on the X1001:

```
BOOT_ORDER=0xf416
PCIE_PROBE=1
POWER_OFF_ON_HALT=1
```

`BOOT_ORDER` reads right-to-left: `6`=NVMe, `1`=SD, `4`=USB, `f`=restart the loop.
So `0xf416` is NVMe → SD → USB → repeat. `PCIE_PROBE=1` tells the bootloader to probe a
non-HAT+ PCIe board. `POWER_OFF_ON_HALT=1` is unrelated to NVMe but is the correct
setting for a UPS build — it drops power properly on `shutdown` instead of idling.

Also relevant to your under-voltage flag, in the **same EEPROM file**:

```
PSU_MAX_CURRENT=5000
```

The Pi 5 negotiates supply capability over USB-PD. When the board is powered through the
X1200's pogo pins rather than its own USB-C port, that negotiation does not happen and
the firmware assumes a weak supply. Geekworm's own X120x FAQ says to set
`PSU_MAX_CURRENT=5000` for exactly this. You already have `usb_max_current_enable=1` in
config.txt — that is the *other half* of the same fix, and it only covers USB port
budgeting. Set both.

### PCIe Gen 3 — the honest position

- **Officially:** the Pi 5's PCIe link is certified at **Gen 2 only** (5 GT/s).
  Raspberry Pi's wording: the Pi 5 "is not certified for Gen 3.0 speeds, and connections
  to PCIe devices at these speeds may be unstable."
- **Geekworm markets** the X1001 as "supports PCIe 2.0 & PCIe 3.0". That is a statement
  about the board's traces, not a guarantee about your SSD. Geekworm's own wiki carries
  the Raspberry Pi warning verbatim.
- **The knob:**
  ```ini
  dtparam=pciex1_gen=3
  ```
  It must come *after* `dtparam=pciex1`.
- **The trade-off:** roughly 450 MB/s at Gen 2 versus roughly 800–900 MB/s at Gen 3 —
  a genuine near-doubling. The cost is that some drives (particularly DRAM-less ones,
  which yours is) go from stable to intermittently dropping the controller. Gen 3 also
  makes the SSD run measurably hotter, which matters in your sealed stack.

**My recommendation for this machine: leave it at Gen 2.** You are running Postgres,
Gitea, Jellyfin and a media stack off this drive. Sequential throughput is not your
bottleneck; those workloads are random-IO and latency bound, and Gen 2 is not limiting
them. A drive that drops its controller mid-transaction on a Postgres volume is a far
worse outcome than 400 MB/s of unused sequential headroom. The NV2 is also the exact
class of drive that shows up in the failure reports (§2).

### How to test Gen 3 safely, if you want the number anyway

1. **Set up the escape hatch first.** Put a known-good bootable SD card in the slot and
   temporarily flip the boot order so SD wins:
   ```
   sudo rpi-eeprom-config --edit     # set BOOT_ORDER=0xf461
   ```
   `0xf461` = SD → NVMe → USB. Now a broken NVMe config cannot lock you out: the Pi
   boots the SD card, and from there you mount the NVMe boot partition and undo the edit.
2. Take a backup of your Postgres/Gitea data before deliberately destabilising the disk.
   This is not a formality — a controller reset under write load can corrupt.
3. Add the line, reboot, then confirm the link actually negotiated Gen 3:
   ```
   sudo lspci -vv -s $(lspci | grep -i non-volatile | cut -d' ' -f1) | grep -i lnksta
   ```
   You want `Speed 8GT/s, Width x1`. If it says `5GT/s`, the link fell back and you have
   gained nothing.
4. Beat on it for at least an hour and watch for errors:
   ```
   sudo fio --name=torture --filename=/var/tmp/fio.bin --size=4G --rw=randrw \
            --bs=4k --iodepth=32 --numjobs=4 --runtime=3600 --time_based --group_reporting
   # in another shell:
   sudo dmesg -w | grep -Ei 'nvme|pcie'
   ```
   Watch drive temperature at the same time (§5). Any of these in dmesg means **back it
   out immediately**: `controller is down`, `CSTS=0xffffffff`, `will reset`,
   `I/O ... QID`, `Unable to change power state from D3cold to D0`.
5. Restore `BOOT_ORDER=0xf416` when you are done experimenting.

### How to back it out if the machine will not boot

`/boot/firmware/` is a plain FAT32 partition, readable from any other computer.

- **Easiest:** boot the SD card (see above), then
  ```
  sudo nano /boot/firmware/config.txt      # if SD is now the running root
  # or, if you booted SD and need the NVMe's copy:
  sudo mkdir -p /mnt/nvmeboot
  sudo mount /dev/nvme0n1p1 /mnt/nvmeboot
  sudo nano /mnt/nvmeboot/config.txt       # comment out dtparam=pciex1_gen=3
  sudo umount /mnt/nvmeboot
  ```
- **No SD card handy:** power down, pull the SSD off the X1001, put it in a USB-M.2
  enclosure on your laptop. Windows mounts the FAT32 boot partition as a drive letter;
  edit `config.txt` in Notepad, put it back.
- **Always** add the Gen 3 line as its own commented-and-dated block so it is obvious
  what to delete under pressure.

There is no "safe mode" that ignores config.txt on the Pi 5, which is why the SD-first
boot order is worth the two minutes.

---

## 2. The Kingston NV2 (SNV2S1000G) on a Pi 5

### The core issue: the NV2 is not one drive

The NV2 is Kingston's budget DRAM-less line. Kingston explicitly reserves the right to
change the controller and NAND without changing the model number, and it has done so
repeatedly. NV2 units in the wild have shipped with Silicon Motion SM2267XT, SM2269XT,
Phison E19T and InnoGrit controllers — same box, same part number, different silicon,
sometimes different by region and batch. Tom's Hardware's review of the drive flagged
exactly this ("cheap but risky").

That is why community reports contradict each other. "Does the NV2 work on a Pi 5" has
no answer. **Your specific unit** either works or does not, and the only authority is
your own `dmesg`.

### Documented NV2-on-Pi-5 failure modes

Reported by multiple users on the Raspberry Pi forums and Pimoroni's forums:

- Drive not detected at all — nothing in `lspci`, no `/dev/nvme0n1` in `lsblk`.
- `nvme nvme0: controller is down; will reset: CSTS=0xffffffff`
- `Does your device have a faulty power saving mode enabled?` (the kernel's own hint)
- `Unable to change power state from D3cold to D0`
- Works fine as a data disk but fails intermittently as a *boot* disk.

One user with an NV2 2TB found neither Gen 2 nor Gen 3 made it reliable as a boot drive,
tried every workaround below, and eventually gave up and moved the boot volume to a
different SSD, keeping the Kingston for data only.

Countering that: NV2 500GB and 1TB units are also reported working fine on the X1001
specifically, including at Gen 3.

### What Geekworm and the community say to avoid

Geekworm's own incompatibility list (from the X1001 wiki and their NVMe boot page):

- **Phison-controller drives** — the headline "avoid" category. Named: WD Blue SN550 /
  SN580 / SN5000, WD Black SN850 / SN770, WD SN740 / SN810, **Kingston NV3**,
  Corsair MP600, Inland tn446.
- **Maxio MAP1202 controller** — not backward compatible with PCIe Gen 2 at all.
- **Polaris controller** — reported compatibility issues.
- **Micron 2450 and 2200 (MTFDHBA256TCH)** — detected but will not boot.
- Also on community lists: fanxiang S500 Pro.
- Not related to compatibility but worth stating: M.2 **SATA** and Key-B NGFF drives do
  not work on any of these boards. Key-M NVMe only, 2230/2242/2260/2280.

Note what is and is not on that list. The **NV3 is blacklisted** (it's Phison). The
**NV2 is not blacklisted** — it is in the "usually fine, sometimes not" bucket.
Geekworm's key caveat: *whether an SSD works on a Pi 5 does not depend on which X10xx
board you use* — it is a Pi-5-and-controller matter, so swapping the X1001 for another
adapter will not fix a drive-level incompatibility.

### Your situation

You have 16 hours of uptime under real sustained load — Postgres, Gitea, Jellyfin, a
media stack — with no reported I/O errors. That is meaningful evidence that **you drew a
good unit.** The verdict is in `dmesg`, not in forum threads:

```
sudo dmesg | grep -Ei 'nvme|pcie|CSTS|D3cold'
```

If that is clean after 16 hours of that workload, do not go looking for a problem. Leave
Gen 2 on and get on with your life.

### Workarounds, if errors do appear

Apply **one at a time**, least invasive first, and confirm each before adding the next.

1. Disable NVMe autonomous power state transitions (APST). Edit
   `/boot/firmware/cmdline.txt` — it is a **single line**, append to the end, space
   separated, do not add a newline:
   ```
   nvme_core.default_ps_max_latency_us=0
   ```
   This is the standard fix for the "faulty power saving mode" family of errors and it
   targets DRAM-less drives specifically.
2. Disable only the L0s PCIe link power state, in `/boot/firmware/config.txt`:
   ```ini
   dtparam=pciex1_no_l0s
   ```
   Preferred over blanket ASPM disabling — many drives have a broken L0s but a working
   L1, and this keeps the rest of the power management intact. (Beware: forum posts of
   this often contain the typo `dtparm=`. It is `dtparam=`.)
3. Last resort, blanket disable, in `cmdline.txt`:
   ```
   pcie_aspm=off pcie_port_pm=off
   ```
   This costs idle power and runs the board warmer. Only if 1 and 2 fail.

APST and PCIe ASPM are independent mechanisms — APST parks the SSD controller and flash,
ASPM parks the PCIe link — which is why the two fixes are separate and why one can work
where the other does not.

---

## 3. The H505 active cooler

### Does it need configuring? No.

The H505 is a 4-pin 3007 blower fan on an aluminium heatsink. It plugs into the Pi 5's
**dedicated fan header** — the small white 4-pin JST connector between the USB-C jack and
the micro-HDMI ports — not into GPIO pins.

That header is managed by the Raspberry Pi firmware and the kernel's `pwm-fan` /
thermal-cooling-device stack. **There is nothing to install, no script to run, no service
to enable, no GPIO wiring.** Any guide telling you to wire a Pi 5 cooler to GPIO14 and
run a Python fan daemon is describing a *generic* PWM fan, not this one. Ignore it.

The 4 pins are: +5V, ground, tacho (RPM back to the Pi), PWM (speed out to the fan). The
tacho line is why you can read actual RPM, which makes verification easy.

### The default curve

Firmware defaults, in millidegrees C, PWM 0–255:

| Level | Temp threshold | Hysteresis | PWM speed |
|---|---|---|---|
| 0 | `fan_temp0=50000` (50 °C) | `fan_temp0_hyst=5000` | `fan_temp0_speed=75` |
| 1 | `fan_temp1=60000` (60 °C) | `fan_temp1_hyst=5000` | `fan_temp1_speed=125` |
| 2 | `fan_temp2=67500` (67.5 °C) | `fan_temp2_hyst=5000` | `fan_temp2_speed=175` |
| 3 | `fan_temp3=75000` (75 °C) | `fan_temp3_hyst=5000` | `fan_temp3_speed=250` |

Below 50 °C the fan stops entirely. Hysteresis means a level does not release until the
temperature falls 5 °C below its threshold — so level 0 engages at 50 °C and disengages
at 45 °C.

**At your reported 63.7 °C the fan should be sitting at level 1, PWM 125 of 255**, and
should be audible. If it is silent at 63.7 °C, the fan is not plugged in or not being
driven — check §5.

Raspberry Pi's own cooling blog post quotes a 60 / 67.5 / 75 curve for the official
Active Cooler; current firmware adds the 50 °C first step above it. Read the live values
rather than trusting either document (§5).

### Changing the curve

Add overrides to `/boot/firmware/config.txt` — you only need to specify the ones you are
changing:

```ini
# --- fan curve: start earlier, run the stack cooler ---
dtparam=fan_temp0=45000
dtparam=fan_temp0_hyst=3000
dtparam=fan_temp0_speed=100
dtparam=fan_temp1=55000
dtparam=fan_temp1_speed=150
```

Reboot to apply. This is a firmware/device-tree parameter, not a runtime setting.

For your build — sealed metal case, SSD stacked above, lithium cells below, permanent
server workload — starting the fan at 45 °C rather than 50 °C and running it slightly
harder is a reasonable trade of a little noise for lower steady-state temperature
everywhere in the stack. The blower is the only air movement in that box.

### A known non-problem

A reported "temperature oscillates about 4 °C on an ~8 minute cycle" with the H505 is
**normal hysteresis behaviour**, confirmed as such: the CPU warms to 50 °C, the fan
kicks in, cools it to 45 °C, the fan stops, repeat. Not a fault. Reducing
`fan_temp0_hyst` shortens the cycle; setting `fan_temp0` low enough that the fan never
stops eliminates it.

---

## 4. Airflow in this stack, and whether it runs hot

### The physical situation

Bottom to top inside the X1200-C1:

```
   [ case lid ]
   [ Kingston NV2 SSD  ]  <- no airflow over it, no heatsink
   [ X1001 PCB         ]  <- sits directly above the blower's intake
   [ H505 blower + fin stack ]
   [ Raspberry Pi 5    ]
   [ X1200 UPS + 2x 18650 cells ]
   [ case floor ]
```

Two things follow from that geometry, and they are different problems:

**a) Blower intake restriction — the CPU-side concern.**
The H505 is a *blower*, not an axial fan: it pulls air in through the top of its housing
and pushes it sideways through the fin stack. The X1001 mounts on top of the Pi with
standoffs, directly over that intake. Geekworm lists the H505 and X1001 as compatible
with each other and with the X1200-C1, and the case is designed with vents for the
stack, so this configuration is supported and generally works — your 63.7 °C confirms
it. But the clearance is small, and anything that further blocks the intake (a cable
routed across it, a thick SSD label, an aftermarket SSD heatsink) will cost you.

**b) SSD temperature — the underrated one.**
The SSD is the component with no cooling at all. It is sandwiched between the X1001 PCB
and the case lid, out of the blower's path entirely. NVMe drives begin thermal-throttling
around 70–75 °C composite temperature — a *lower* threshold than the CPU's 80 °C — and
the drive reports it independently, so it will **not** show up in `vcgencmd get_throttled`
at all. If Jellyfin transcodes feel like they stall or Postgres latency spikes without
any CPU throttle flag, check the drive temperature before anything else.

**c) The batteries.** Two 18650 cells sit under a board dissipating 8–12 W in a closed
metal box. Lithium cells degrade faster warm; sustained elevated temperature will
shorten their calendar life and their usable capacity. This is a slow cost, not an
acute one, but it is a real argument for running the fan a bit harder than default.

### Is the stack known to run hot?

The X1200-C1 is explicitly designed for the Pi 5 + active cooler + top-mounted NVMe
combination and Geekworm claims a vented design for it. It is not a known-bad
combination. The general community pattern for *any* stacked Pi 5 NVMe build is that
**the CPU is fine and the drive is the hot part** — the drive sits close to the board
with no airflow, and adding a thermal pad or improving case airflow is the standard
advice. Reports of NVMe overheating on Geekworm multi-drive boards are common enough that
people write monitoring scripts for it.

### What people do about it

In rough order of effort:

1. **Lower `fan_temp0`** so the blower runs more of the time. Free, no disassembly.
2. **Stay on PCIe Gen 2.** Gen 3 makes the SSD run hotter for throughput you are not
   using. This is a cooling measure as much as a stability one.
3. **Thermal pad on the SSD**, bridging it to the case lid or the X1001's metal. Use a
   thin (1–1.5 mm) pad and check clearance before you close the case — a finned
   aftermarket SSD heatsink will usually **not** fit under the X1200-C1 lid and can bow
   the board. Measure first.
4. **Keep the vent faces clear.** In a rack or a shelf, the case's vented sides need
   open air on both sides; the blower exhausts sideways, so a wall against the exhaust
   face is worse than one against the top.
5. **Orientation.** Standing the case so the vents are vertical improves convection when
   the fan is at low duty.
6. Some people run the case with the top panel off for permanently-loaded servers. This
   defeats the point of buying it, but it is what heavy users do.

### Verdict for your machine

63.7 °C CPU with no thermal flag set is **fine**. Do not tear the stack apart. The two
things actually worth doing:

- **Measure the SSD's temperature** — it is the unmeasured, unflagged, lower-threshold
  component in the stack, and nothing you have looked at so far would have revealed a
  problem with it.
- **Chase the under-voltage**, which is the flag you actually have.

---

## 5. Commands to check current state

Paste these into a shell on the Pi.

### The throttle flags

```bash
vcgencmd get_throttled                    # 0x0 is clean; 0x50000 is what you have
vcgencmd measure_temp                     # CPU temp
vcgencmd measure_volts core               # core voltage
vcgencmd pmic_read_adc                    # full PMIC rail dump — this is the good one
vcgencmd pmic_read_adc | grep EXT5V_V     # the input rail. Should read ~5.0-5.1V
```

`EXT5V_V` is the number Geekworm asks for when diagnosing X120x under-voltage. Well under
4.8 V points at the pogo-pin contact between the Pi and the X1200 — their FAQ names loose
brass standoffs causing poor pogo-pin contact as the usual cause, and suggests clearing
the leads of GPIO pins 3 and 5 on the underside of the Pi's PCB and reseating.

Watch it live over a few minutes of load:

```bash
watch -n 2 'vcgencmd get_throttled; vcgencmd measure_temp; vcgencmd pmic_read_adc | grep -E "EXT5V_V|VDD_CORE_V"'
```

The flags are sticky until reboot, so to test whether a *current* fix worked, reboot and
see whether bit 16 comes back.

### Firmware and EEPROM

```bash
vcgencmd bootloader_version
sudo rpi-eeprom-config                    # shows BOOT_ORDER, PCIE_PROBE, PSU_MAX_CURRENT
vcgencmd get_config int | grep -Ei 'pciex1|fan_temp|usb_max'
cat /boot/firmware/config.txt
cat /boot/firmware/cmdline.txt
```

`vcgencmd get_config int` shows what the firmware **actually applied**, which is the
authority — not what you think you wrote in config.txt.

### PCIe link and the NVMe drive

```bash
lspci                                                    # is the controller there at all
lspci -nn | grep -i non-volatile                         # controller vendor + device ID
sudo lspci -vv | grep -A2 -i 'lnkcap\|lnksta'            # negotiated vs capable speed
lsblk -o NAME,SIZE,MODEL,SERIAL,MOUNTPOINT
sudo nvme list                                           # needs: sudo apt install nvme-cli
sudo nvme id-ctrl /dev/nvme0 | grep -Ei 'mn|fr|sn'       # model / firmware rev / serial
```

`LnkSta: Speed 5GT/s` = Gen 2 (expected). `8GT/s` = Gen 3. `2.5GT/s` = it fell back to
Gen 1, which means something is wrong.

To identify which controller silicon your particular NV2 actually has:

```bash
lspci -nn | grep -i non-volatile
# the [xxxx:xxxx] vendor:device pair identifies the controller
# 2646:xxxx = Kingston-branded; 1987:xxxx = Phison; 126f:xxxx = Silicon Motion
```

### Drive temperature and health — do this one

```bash
sudo nvme smart-log /dev/nvme0n1 | grep -Ei 'temperature|critical|percentage|warning'
sudo nvme smart-log /dev/nvme0n1                         # full output
cat /sys/class/hwmon/hwmon*/name                         # find the nvme hwmon
cat /sys/class/hwmon/hwmon*/temp1_input                  # millidegrees C
```

Look at `temperature`, `warning temperature time` and `critical composite temperature
time` — the last two are cumulative counters. **If either is non-zero, the drive has
been throttling and you have a real cooling problem that no CPU metric would show you.**
Also check `percentage used` and `media errors`.

### NVMe error history

```bash
sudo dmesg | grep -Ei 'nvme|pcie'
sudo dmesg | grep -Ei 'CSTS|controller is down|D3cold|reset|I/O error'
sudo journalctl -k -b -g nvme
sudo journalctl -k --since "24 hours ago" -g 'nvme|pcie'
sudo nvme error-log /dev/nvme0 | head -40
```

Clean output here after 16 hours of Postgres + Jellyfin load is your strongest evidence
that the NV2 unit is a good one.

### The fan — is it actually running and controlled?

```bash
# current cooling level: 0 = off, 1-4 = the curve levels
cat /sys/class/thermal/cooling_device0/type          # should say pwm-fan
cat /sys/class/thermal/cooling_device0/cur_state
cat /sys/class/thermal/cooling_device0/max_state

# actual measured RPM from the tacho wire — this is the proof it is spinning
cat /sys/devices/platform/cooling_fan/hwmon/*/fan1_input

# the PWM value being commanded
cat /sys/devices/platform/cooling_fan/hwmon/*/pwm1

# watch it respond to temperature in real time
watch -n 1 'vcgencmd measure_temp; \
  cat /sys/class/thermal/cooling_device0/cur_state; \
  cat /sys/devices/platform/cooling_fan/hwmon/*/fan1_input'
```

**How to read it:**

- `fan1_input` returning a plausible RPM (roughly 2000–7000 for the 3007 blower) and
  changing when `cur_state` changes = fan is connected, powered, and under firmware
  control. Everything is fine.
- `fan1_input` = `0` while `cur_state` > 0 = **the fan is being commanded but not
  spinning.** Cable not seated in the Pi's fan header, or the fan is dead. Real problem.
- `/sys/devices/platform/cooling_fan/` missing entirely = the firmware does not see a fan
  at all. Check the connector is on the Pi 5's 4-pin fan header and not somewhere else.
- `cur_state` stuck at max regardless of temperature = the firmware failed to detect the
  tacho and defaulted to full speed. Usually a bad seat on the connector; a bootloader
  EEPROM update has fixed this for others.

Force it to prove itself:

```bash
# load all four cores for 60s and watch the fan step up through the curve
sudo apt install -y stress-ng
stress-ng --cpu 4 --timeout 60s &
watch -n 1 'vcgencmd measure_temp; cat /sys/class/thermal/cooling_device0/cur_state; \
  cat /sys/devices/platform/cooling_fan/hwmon/*/fan1_input'
```

You should see the temperature climb, `cur_state` step 1 → 2 → 3, and RPM rise with it.
If that happens, the cooler is working exactly as designed and needs no attention.

### One-shot summary

```bash
printf 'throttled: %s\n' "$(vcgencmd get_throttled)"
printf 'cpu temp : %s\n' "$(vcgencmd measure_temp)"
printf 'ssd temp : %s\n' "$(sudo nvme smart-log /dev/nvme0n1 | awk '/^temperature/{print $3, $4}')"
printf 'fan rpm  : %s\n' "$(cat /sys/devices/platform/cooling_fan/hwmon/*/fan1_input)"
printf 'fan level: %s\n' "$(cat /sys/class/thermal/cooling_device0/cur_state)"
printf 'ext5v    : %s\n' "$(vcgencmd pmic_read_adc | awk '/EXT5V_V/{print $NF}')"
printf 'pcie     : %s\n' "$(sudo lspci -vv 2>/dev/null | awk '/LnkSta:/{print $2, $3; exit}')"
printf 'nvme errs: %s\n' "$(dmesg | grep -ci nvme.*error)"
```

---

## Summary of actions

| Priority | Action | Why |
|---|---|---|
| 1 | Set `PSU_MAX_CURRENT=5000` in `rpi-eeprom-config` | The under-voltage flag is the only real flag you have; you are powered via UPS pogo pins so PD negotiation never happens |
| 2 | Check `vcgencmd pmic_read_adc \| grep EXT5V_V` under load | Confirms whether the dip is supply-side or pogo-pin contact |
| 3 | Reseat the Pi on the X1200, check standoff tightness | Geekworm's named #1 cause of exactly this warning |
| 4 | Run `sudo nvme smart-log` and check warning/critical temp counters | The unmeasured component; throttles at 70–75 °C and never appears in `get_throttled` |
| 5 | Verify fan RPM is non-zero and tracks temperature | Cheap; rules out a dead or unplugged blower |
| 6 | Consider `dtparam=fan_temp0=45000` | Cheapest insurance for the SSD and the 18650 cells |
| — | Do **not** enable PCIe Gen 3 | DRAM-less drive, database workload, sealed case, no throughput benefit for this use |
| — | Do **not** treat 63.7 °C as a problem | Soft limit is 80 °C and the temperature bit (19) is not set |

---

## Sources

- [Geekworm X1001 wiki](https://wiki.geekworm.com/X1001)
- [Geekworm: NVMe SSD boot with the Raspberry Pi 5](https://wiki.geekworm.com/NVMe_SSD_boot_with_the_Raspberry_Pi_5)
- [Geekworm X1001 product page](https://geekworm.com/products/x1001)
- [Geekworm H505 wiki](https://wiki.geekworm.com/H505)
- [Geekworm Active Cooler product page](https://geekworm.com/products/geekworm-active-cooler-set)
- [Geekworm X120x UPS FAQ](https://wiki.geekworm.com/Template:X120x-FAQ)
- [Geekworm X1200-C1 case](https://geekworm.com/products/x1200-c1)
- [Geekworm forum: H505 temperature fluctuation](https://geekworm.com/community/forum/topic/210090/active-cooler-h505-strange-temperature-fluctuation)
- [Raspberry Pi: Heating and cooling Raspberry Pi 5](https://www.raspberrypi.com/news/heating-and-cooling-raspberry-pi-5/)
- [Raspberry Pi OS documentation (get_throttled bit table)](https://www.raspberrypi.com/documentation/computers/os.html)
- [RPi forums: Kingston NV2 2TB io errors in Pi 5](https://forums.raspberrypi.com/viewtopic.php?t=382664)
- [RPi forums: Kingston NV2 not detected](https://forums.raspberrypi.com/viewtopic.php?t=384508)
- [RPi forums: nvme I/O errors on many setups](https://forums.raspberrypi.com/viewtopic.php?t=367297)
- [RPi forums: NVMe useful commands and disabling APST](https://forums.raspberrypi.com/viewtopic.php?t=368054)
- [RPi forums: PCIe issues using Geekworm X1001](https://forums.raspberrypi.com/viewtopic.php?t=363734)
- [RPi forums: Booting from M.2 drive (Geekworm X1001)](https://forums.raspberrypi.com/viewtopic.php?t=382040)
- [RPi forums: Pi 5 thermal throttling at 80C or 85C](https://forums.raspberrypi.com/viewtopic.php?t=368073)
- [RPi forums: Monitor fan speed on the Pi5](https://forums.raspberrypi.com/viewtopic.php?t=373809)
- [RPi forums: get_throttled returns 0xd0000 and 0x50000](https://forums.raspberrypi.com/viewtopic.php?t=240215)
- [Tom's Hardware: Kingston NV2 SSD Review](https://www.tomshardware.com/reviews/kingston-nv2-ssd)
- [Gough's Tech Zone: Kingston NV2 1TB review](https://goughlui.com/2023/06/04/quick-review-kingston-nv2-1tb-nvme-ssd-pcie3-0x4/)
- [Raspberry Pi PCIe Database (Jeff Geerling)](https://pipci.jeffgeerling.com/)
- [Pimoroni forums: NVMe Base and Kingston NV2](https://forums.pimoroni.com/t/issues-with-nvme-base-and-kingston-nv2-2tb-pcie-4-0/24865)
