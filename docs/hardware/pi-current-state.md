# plabs-pi — actual hardware state

Live inspection of `pirateben@192.168.88.7` on **2026-08-06 ~19:40 MST**. Read-only; nothing was
changed and nothing was installed. Every number below came off the running machine.

Machine: Raspberry Pi 5 Model B Rev 1.0 · kernel `6.6.31+rpt-rpi-2712` (Debian, built 2024-05-29) ·
firmware/bootloader `2024/06/05` · root on `/dev/nvme0n1p2` (918 GB, 5% used).

---

## Headline

**The `0x50000` is not what it was read as, and it is not a current fault.**

The prompt assumed bit 18 = "soft temperature limit". It is not. The Raspberry Pi firmware bits are:

| Bit | Meaning | Set? |
|---|---|---|
| 0 | Under-voltage **right now** | no |
| 1 | ARM frequency capped **right now** | no |
| 2 | Throttled **right now** | no |
| 3 | Soft temperature limit active **right now** | no |
| 16 | Under-voltage **has occurred** since boot | **yes** |
| 17 | ARM frequency capping has occurred | no |
| 18 | **Throttling** has occurred since boot | **yes** |
| 19 | **Soft temperature limit** has occurred | **no** |

`0x50000` = bits 16 + 18 = *under-voltage happened once, and the firmware throttled because of it.*
Bit 19 is clear, so **there has been no thermal event at all** in this uptime. Bit 18 here is a
downstream effect of bit 16, not a second independent problem. There is one sticky event to explain,
not two.

---

## 1. Power and thermal history

### The single under-voltage event in this boot

Real boot ≈ **03:06:46**. The only under-voltage in this uptime:

```
Aug 06 04:48:25  kernel: hwmon hwmon4: Undervoltage detected!
Aug 06 04:48:27  kernel: hwmon hwmon4: Voltage normalised
```

**Two seconds long, 1 h 42 m after boot** — so not a boot-time inrush artefact.

What was happening 36 seconds earlier:

```
Aug 06 04:47:49  login[1155]: pam_unix(login:auth): authentication failure ... tty=/dev/tty1
Aug 06 04:47:52  login[1155]: FAILED LOGIN (2) on '/dev/tty1' FOR 'UNKNOWN'
Aug 06 04:48:04  systemd[1]: getty@tty1.service: Deactivated successfully / restarted
```

That is a **physical keyboard at the machine**, mistyping a password, one minute before the dip.
Docker was idle (only two runc mount teardowns), load was low, no backup or transcode ran. This
correlates with a human touching the hardware, not with compute load.

### Under-voltage across the whole journal (98 events since May)

```
May 19  4     May 27  3     Jul 19  4   <- X1200 + case installed this day
May 20  2     May 28  4     Jul 20  1
May 21  8     May 29 32     Jul 21  6   <- all inside 06:42-06:44, one physical session
May 23  1     May 30 10     Aug 06 13   <- 12 of them inside 00:48-00:56, assembly/reboots
May 24  2                                    the 13th is the 04:48 event above
May 25  4
May 26  4
```

**The load-correlation answer is unambiguous: Jul 22 → Aug 05 is a fourteen-day continuous run with
zero under-voltage events**, carrying the full container stack. Every cluster lines up with a day
someone had hands on the box. The power delivery is not sagging under workload.

### Rails and temperature, measured now

| Reading | Value | Verdict |
|---|---|---|
| `EXT5V_V` (5 V input at the PMIC) | **5.06 – 5.11 V**, sampled repeatedly | healthy; the under-voltage trip is ~4.63 V |
| `VDD_CORE_V` / `VDD_CORE_A` | 0.808 V @ 1.536 A | normal |
| `BATT_V` | 0.000 V | expected — no RTC coin cell fitted (see §7) |
| CPU temperature | 63.1 °C idle, 66.4 °C under a light task | fine; Pi 5 soft limit is 80 °C |
| RP1 southbridge (`rp1_adc`) | 71.7 °C | normal for RP1, it always runs hot |
| ARM clock at idle | 1 500 MHz | **not throttling** — `arm_freq_min=1500` is the idle floor. `arm_freq=2400`, boost on. |

`sudo dmesg -T` timestamps on this machine are unreliable and should not be quoted. The Pi 5 booted
with **no RTC backup** (`rpi-rtc: setting system clock to 1970-01-01`), timesyncd restored a stale
value, then stepped the clock at 03:10:22. Anything stamped before 03:10 in this boot is fiction.
Use `journalctl -k`, which records real time at ingest — that is where 04:48:25 comes from.

---

## 2. Configuration — `/boot/firmware/config.txt`

There is **no `.bak`**; the file was last modified Jul 19 06:50 (the day the X1200 went in).
Contents are stock Raspberry Pi OS plus one line:

```
dtparam=i2c_arm=on          # gives /dev/i2c-1 — this is what lets the UPS be read
dtparam=audio=on
camera_auto_detect=1
display_auto_detect=1
auto_initramfs=1
dtoverlay=vc4-kms-v3d
max_framebuffers=2
disable_fw_kms_setup=1
arm_64bit=1
disable_overscan=1
arm_boost=1
[cm4] otg_mode=1
[cm5] dtoverlay=dwc2,dr_mode=host
[all]
usb_max_current_enable=1    # the only non-default line
```

Notes:

- **No PCIe overlay and no PCIe generation setting.** There is no `dtparam=pciex1`, no
  `dtparam=pciex1_gen=3`, no `dtparam=nvme`. Current firmware brings the slot up on its own — the
  kernel reports `brcm-pcie: Forcing gen 2` and the drive boots. So the absence is not a bug, but it
  does mean the link is running at **Gen 2 by default** (see §5).
- **No fan settings.** None are needed; the fan is driven from device tree (§3).
- `usb_max_current_enable=1` is present and is the right call here — but understand what it does. It
  does not measure anything. It tells the firmware *"assume a 5 A supply, allow the full 1.6 A USB
  budget"*. Because the X1200 feeds the Pi through the **GPIO header**, the USB-C PD negotiation that
  normally proves a 5 A supply never happens, so the firmware would otherwise assume 3 A and cap USB.
  This line is a promise you are making to the firmware, not a fact it verified.
- `arm_boost=1` is a Pi 4 setting and is a **no-op on a Pi 5**. Harmless clutter.
- The `[cm4]` and `[cm5]` blocks never apply on a Pi 5 Model B. Also harmless.
- EEPROM config is minimal: `BOOT_UART=1`, `POWER_OFF_ON_HALT=0`, `BOOT_ORDER=0xf461`. There is **no
  `PSU_MAX_CURRENT` entry**.

---

## 3. The fan (H505) — working correctly, firmware-driven

Detected as `hwmon3` = `pwmfan` on `/sys/devices/platform/cooling_fan`, registered as a thermal
cooling device with a device-tree node (`cooling-levels`, `rpm-regmap`, `pwms`).

Observed it actually respond during the session:

| CPU temp | PWM | RPM | Cooling state |
|---|---|---|---|
| 62.8 °C | 125 / 255 | 6 767 | 2 of 4 |
| 71.1 °C | 175 / 255 | 8 831 | 3 of 4 |
| 71.6 °C | 175 / 255 | 8 928 | 3 of 4 |

Trip points on `thermal_zone0`: **50 / 60 / 67.5 / 75 °C active steps, 110 °C critical.**

The fan is detected, tachometer works, PWM tracks temperature, and the kernel thermal governor
(`step_wise`) is the thing driving it. Nothing to fix.

---

## 4. The UPS (X1200) — present, answering, monitored

- I2C enabled: `/dev/i2c-1`, `/dev/i2c-11`, `/dev/i2c-12` all present.
- `i2c-tools` was **already installed** (4.3-2+b3) — nothing was installed by this inspection.
- `sudo i2cdetect -y 1` → **one device at `0x36`**. That is the MAX1704x fuel gauge on the X1200.
- Live read right now: **4.147 V per cell, 95.3 % charge.**

A **custom** monitor is installed and running — not a Geekworm script:

- `/usr/local/bin/x1200-monitor.py`
- `/etc/systemd/system/x1200-ups.service` — enabled, active, up 16 h, `Restart=always`
- Polls 0x36 every 30 s; shuts down at ≤10 % or ≤3.20 V, after 3 consecutive confirming reads;
  warns at 25 %. Reads the power-loss pin (`gpiochip4` line 6) for logging only.
- The power-loss line currently reads **1** (mains present). It read **0** at 02:41 while the pack
  was being drained — so the pin is real and inverted-active, even though Geekworm does not document it.

It has already proven itself. At 02:41–02:42 today it logged the pack dropping to **2.96 V / 28.7 %**
and started counting strikes. The pack has since recharged to 4.147 V / 95.3 %.

`/sys/class/power_supply/` is **empty** — there is no kernel battery driver, so nothing except this
script knows the UPS exists. That is expected for the X1200.

---

## 5. The NVMe — Kingston SNV2S1000G

**Link (from `lspci -vv` on `0000:01:00.0`):**

```
LnkCap: Speed 16GT/s, Width x4
LnkSta: Speed 5GT/s (downgraded), Width x1 (downgraded)
kernel: 4.000 Gb/s available PCIe bandwidth, limited by 5.0 GT/s PCIe x1 link
```

Read the word "downgraded" carefully — it is `lspci` comparing against the *drive's* capability, not a
fault report.

- **x1 is a hard limit of the platform.** The Pi 5 exposes a single PCIe lane. The X1001 is an x1
  board. This can never be x4 and is not a problem.
- **Gen 2 (5 GT/s) is the firmware default** and is the one genuinely leaveable-on-the-table item.
  Roughly 450 MB/s usable now; Gen 3 would give roughly double. Raspberry Pi does not guarantee
  Gen 3 signal integrity, which is why it is opt-in.

**Errors: none.** `DevSta: CorrErr- NonFatalErr- FatalErr- UnsupReq-`, all `UESta`/`CESta` flags clear,
AER enabled with no first-error pointer. No PCIe or NVMe errors anywhere in the kernel log.

**Health (`smartctl`; `nvme-cli` is not installed and was not installed):**

| Field | Value | Verdict |
|---|---|---|
| Overall self-assessment | **PASSED** | |
| Critical Warning | 0x00 | clean |
| Percentage Used | **1 %** | essentially new |
| Available Spare | 100 % (threshold 10 %) | clean |
| Media and Data Integrity Errors | **0** | clean |
| Error Information Log Entries | **0** | clean |
| Power On Hours | 9 158 | |
| Data Units Written | 4.87 TB | modest |
| Power Cycles | 75 | |
| **Unsafe Shutdowns** | **49** | see below |
| Composite temperature | 50–51 °C | fine |
| Sensor 1 / **Sensor 2** / Sensor 3 | 60 / **78** / 51 °C | **watch this** |
| Warning Comp. Temp Time | 0 | composite never crossed 75 °C |
| Thermal Temp 1 transitions / time | 1 / 28 799 s | ~8 h of the drive's own thermal management, lifetime |

Two things worth naming plainly:

1. **Sensor 2 sits at 78 °C**, above the drive's own 75 °C warning threshold — but the *composite*
   temperature that actually triggers throttling is 50 °C, and `Warning Comp. Temperature Time` is 0.
   So nothing is being throttled today. Still: the X1001 sits sandwiched under the Pi inside the
   C1 case with no dedicated airflow, and on a DRAM-less drive under sustained write load that hot
   spot is the first thing that will move. This is the one thermal number on the machine that
   deserves a follow-up, and it is a storage number, not an SoC number.
2. **49 unsafe shutdowns out of 75 power cycles.** That is the drive's memory of life *before* the
   UPS, and it is exactly the failure the X1200 was bought to end. It is history, not a live fault —
   but it is the receipt that justifies the purchase.

---

## 6. Load correlation

Load average at inspection: **0.18 / 0.19 / 0.17** — near idle. **31 containers**, all up ~17 h:

`community-bot`, `community-site`, `community-transcoder`, `community-lavalink`, `alex-db` (pgvector),
`alex-api` (PostgREST), `gitea`, `gitea-mcp`, `vaultwarden`, `jellyfin`, `jellyseerr`, `sonarr`,
`radarr`, `bazarr`, `prowlarr`, `qbittorrent`, `gluetun`, `flaresolverr`, `jdownloader2`, `downtify`,
`immich-server`, `immich-machine-learning`, `immich-redis`, `immich-postgres`, `pihole`, `searxng`,
`crafty`, `dashy`, `portainer`, `plabs-tunnel` (cloudflared), `openspeedtest`. Plus CasaOS, tailscaled
and Xvnc on the host.

No container was above 0.53 % CPU. **The busiest containers do not coincide with the 04:48 event** —
that window shows only idle chatter, DNS timeouts and a failed console login.

Two non-power things surfaced that are worth knowing:

- **Memory is tight.** 7.9 GB total, 4.0 GB used, **88 MB free**, and **swap is 100 % consumed
  (199 MB / 199 MB, 32 KB free)**. Thirty-one containers on 8 GB. Nothing is OOM-killing yet, but
  there is no headroom, and swap thrash on NVMe is what drives that 78 °C hot spot.
- `immich-postgres` reports **(unhealthy)**.

---

## 7. Other findings, incidental but real

- **The RTC has no backup cell.** `BATT_V = 0.000 V`, and this boot began with
  `rpi-rtc: setting system clock to 1970-01-01T00:00:13 UTC`. Every reboot starts with a wrong clock
  until NTP lands. That is why `who -b` (02:17), systemd (02:43) and `dmesg -T` (03:06) all disagree.
  It corrupts your forensics, and on a machine hosting Postgres and Gitea it is worth fixing.
- **The OS is roughly two years stale.** Kernel built 2024-05-29, firmware 2024-06-05.
  `rpi-eeprom-update` says "up to date" — but that only compares against the *installed*
  `rpi-eeprom` package, which is itself from 2024. It is not telling you what upstream has.
- One USB device attached: an HP Business Slim Keyboard. Consistent with the physical-console
  activity at 04:47.

---

## Verdict: real problem vs. artefact

| Finding | Real or artefact |
|---|---|
| `0x50000` sticky flags | **Artefact of one 2-second event.** Sticky bits never clear until reboot. Bit 18 is a consequence of bit 16, not a separate thermal fault. |
| "Bit 18 = soft temperature limit" | **Misread.** Bit 19 is the soft temperature bit and it is **clear**. No thermal event occurred. |
| 63.7 °C at idle | **Normal.** Soft limit is 80 °C, fan is actively managing it. |
| The 04:48 under-voltage | **Real event, benign cause.** 36 s after a physical console login, 2 s long, at idle. Consistent with the box being touched. |
| Under-voltage under load | **Does not happen.** 14 continuous days (Jul 22 – Aug 5) under the full stack with zero events. |
| GPIO power feed + `usb_max_current_enable=1` | **Inherent to this design.** Powering a Pi 5 through the GPIO header bypasses USB-C PD negotiation and the input e-fuse. The Pi cannot verify the supply, so it takes your word for it and reports honestly when the rail dips. Occasional sticky bit-16 is the normal cost of a GPIO-fed Pi 5. |
| NVMe at "downgraded x1" | **Artefact of wording.** x1 is the platform maximum. |
| NVMe at Gen 2 | **Real but optional.** ~half the achievable throughput, left on the table by default. |
| NVMe sensor 2 at 78 °C | **Real, and the item most worth watching.** Composite is 50 °C so nothing throttles today, but the X1001 has no airflow in the C1 case. |
| 49 unsafe shutdowns | **Real history, already addressed** by the UPS. Not a live fault. |
| Fan, UPS, I2C, fuel gauge, monitor service | **All working.** No action needed. |
| RAM/swap exhausted, `immich-postgres` unhealthy | **Real, unrelated to power.** |
| RTC with no cell | **Real.** Cheap to fix, makes every future log readable. |
| 2-year-old kernel/firmware | **Real.** Worth a considered update, not an emergency. |
