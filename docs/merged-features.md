# Merged Marauder / HaleHound features

AxD v1.7.9 base plus active and passive tools inspired by
[ESP32Marauder](https://github.com/AWOK559/ESP32Marauder) and
[HaleHound-CYD](https://github.com/JesseCHale/HaleHound-CYD), reimplemented in
AxD style. Active tests are for authorized RF testing only.

## Attacks menu

The **Attacks** home tile now opens a grouped picker (same card/paging layout as
Monitor): **Wi-Fi Classic**, **Wi-Fi Advanced**, **BLE Spam**, and
**Broadcast**. Every active
test passes through the Active Confirm gate when enabled in Settings and records
start/stop entries in the firmware audit log.

### Wi-Fi Classic
Existing AxD tools, unchanged: Beacon Flood, Evil Portal, Evil Twin, Probe Lure.
Deauth and Handshake capture still launch from a scanned Wi-Fi result.

### Wi-Fi Advanced (`wifiattacks.ino`)

Targeted against the AP last selected in Wi-Fi Scan (BSSID, channel, SSID, auth
are captured when the test starts; without a target the tool shows a no-target
screen). Bursts run every `kWifiAttackBurstMs` (40 ms) on the target channel via
`esp_wifi_80211_tx(WIFI_IF_STA, …)`.

| Mode | What it sends |
| --- | --- |
| SAE Commit Flood | WPA3 SAE Authentication Commit frames (`FC 0xB0`, algorithm 3, transaction 1, group 19 P-256) with a fresh random local station MAC and an mbedtls-generated scalar / x‖y element per frame. |
| Bad Msg EAPOL | Malformed EAPOL-Key message 1 to broadcast: 153-byte WPA2 template, or the 131-byte WPA3 variant (EAPOL length `0x005F`, key-info `0xCB`, truncated key data) when the target advertises a WPA3 AKM. |
| Assoc Sleep | Association Requests with the Power Management bit set (`FC 0x1000`), random station MAC per frame, target SSID and a standard IE set (rates, power capability, channels, RSN, operating classes, vendor). |
| CSA Beacon | Spoofed beacons from the target BSSID carrying a Channel Switch Announcement IE (tag 37) pointing at a different channel in the same band. |
| Quiet Beacon | Spoofed beacons from the target BSSID carrying a Quiet IE (tag 40) with country, power-constraint, TIM, and extended-rates context. |
| Probe Flood | Directed Probe Requests (`FC 0x40`) for the target SSID from a fresh random local station MAC per frame, broadcast to all APs on the target channel. |
| Auth Flood | Open-system Authentication Requests (`FC 0xB0`, algorithm 0, transaction 1) to the target BSSID from a fresh random local station MAC per frame, stressing the AP's client/state table. |

SAE crypto (mbedtls CTR-DRBG / ECP P-256) is initialized at start and freed at
stop. The screen shows IDLE/TRANSMITTING, target details, frames sent, failures,
and elapsed time; the footer toggles Start/Stop and Back returns to the group.

### BLE Spam (`bleattack.ino`)

Legacy BLE proximity-advertiser tester with 8 profiles: Sour Apple, Apple Juice,
SwiftPair, Samsung, Fast Pair, Flipper, Spam All (rotates the others), and
FindMy Spoof. Each cycle (90 ms) builds a ≤ 31-byte non-connectable legacy
advertisement, assigns a fresh random static address, and starts advertising.

Requires the NimBLE Broadcaster role (`CONFIG_BT_NIMBLE_ROLE_BROADCASTER`),
legacy (non-extended) advertising, and a non-headless build. The `gatt-audit`
profile used by `dual-c5-touch`, `dual-c5-mini`, and `nm-cyd-c5` disables only
the Peripheral role so Broadcaster stays available; the `observer` profile
disables it and shows a "not available on this build" screen, and the headless
bridge always reports it unavailable because its BLE radio hosts the phone GATT
link.

### BLE Spoof / Broadcast (`blespoof.ino`)

Legacy BLE broadcaster with 5 profiles:
- **RID Spoof (BLE)** — ASTM F3411 Open Drone ID service data (UUID `0xFFFA`,
  app code `0x0D`) rotating Basic ID, Location/Vector, Self-ID, System, and
  Operator ID messages so the on-device Drone Remote ID scanner sees a complete
  test aircraft.
- **iBeacon Broadcast** — Apple iBeacon manufacturer data (`0x004C`, type
  `0x02 0x15`).
- **Eddystone-URL** — `https://example.com`.
- **Eddystone-UID** — fixed namespace / instance.
- **Eddystone-TLM** — battery / temperature / advertisement counters.

Broadcasts a ≤ 31-byte legacy advertisement with a stable random static address
every `kBleSpoofCycleMs` (120 ms). Performs the same Broadcaster-role gating as
BLE Spam (unavailable on `observer` and headless bridge builds) and passes
through the Active Confirm gate with audit-log entries.

## Recon > Bluetooth additions

### Drone Remote ID (`droneid.ino`)

Passive ASTM F3411 BLE Remote ID scanner. Listens for legacy advertisements with
service data UUID `0xFFFA`; NimBLE returns service data with the UUID stripped,
so the payload starts at the Open Drone ID application code `0x0D`, followed by
a message counter and one or more 25-byte ODID messages (or a Message Pack).

Decoded messages: Basic ID (ID/UA type, 20-byte UAS ID), Location/Vector
(lat/lon E7, pressure/geodetic altitude, height, horizontal/vertical speed,
direction, operational status), Self-ID description, System (operator location),
and Operator ID. Entries merge by MAC address or by UAS ID.

- Screen: paged cards showing the UAS ID (or MAC), RSSI, and decoded coordinates;
  Back returns to Recon > Bluetooth, Save exports the table.
- Serial telemetry: `$DRONEID,<addr>,<uasId>,<operatorId>,<rssi>,<lat>,<lon>,<alt_geo_m>,<height_m>,<speed_mps>,<direction_deg>,<description>`
  (rate-limited to one line per second per drone; forwarded over the bridge as
  telemetry source `kSourceDroneId = 12` in headless builds).
- SD export: `/awokxdag/drone_remote_id.csv`.

### BLE Beacons (`blebeacon.ino`)

Passive analyzer for common beacon families:

- **iBeacon** — manufacturer data company `0x004C`, type `0x02 0x15`; UUID,
  major, minor, TX power.
- **Eddystone** — service data UUID `0xFEAA`: UID (namespace/instance), URL
  (scheme-prefix + expansion decoding), TLM (battery mV, temperature, advertise
  count), and eID (8-byte ID).
- **Find My** — manufacturer data company `0x004C`, type `0x12`; status byte and
  key prefix.

- Screen: paged cards showing the beacon kind, identifier, RSSI, and detail;
  Back returns to Recon > Bluetooth, Save exports the table.
- Serial telemetry: `$BLEBEACON,<addr>,<kind>,<rssi>,<identifier>,<details>`
  (rate-limited to one line per second per beacon; bridge telemetry source
  `kSourceBleBeacon = 13`).
- SD export: `/awokxdag/ble_beacons.csv`.

Both scanners follow the AxD passive-tool pattern: `ToolBuffer` result tables in
PSRAM, `ToolQueue` POD hit handoff from the NimBLE callback to the loop task,
memory released on stop with a `logMemory` entry.

## Serial shortcuts

`i` health report · `a` Attacks menu · `o` Drone Remote ID · `v` BLE Beacons ·
`h` Home/stop the running tool. While any tool is active only `h` is accepted;
active tools also stop through the existing `stopActiveTools()` cleanup path.

## Phone / bridge control

The Web Bluetooth control page (`website/public/control.html`) exposes the new
tools through bridge opcodes, matching the existing `kAxdCmd*` dispatch in
`AWOKxDAG/link.ino`:

| Opcode | Command | Arg | Notes |
| --- | --- | --- | --- |
| 72 | `kAxdCmdDroneId` | 0 | Start passive Drone Remote ID on the target chip |
| 73 | `kAxdCmdBleBeacons` | 0 | Start passive BLE Beacons on the target chip |
| 74 | `kAxdCmdBleAttack` | 0–7 | BLE Spam profile (Sour Apple … FindMy Spoof); needs Broadcaster (Screen chip) |
| 75 | `kAxdCmdWifiAttack` | 0–6 | Wi-Fi Advanced mode (SAE Commit, Bad EAPOL, Assoc Sleep, CSA, Quiet, Probe Flood, Auth Flood); needs a selected AP on the target chip |
| 76 | `kAxdCmdBleSpoof` | 0–4 | BLE Spoof broadcaster (RID Spoof, iBeacon, Eddystone-URL/UID/TLM); needs Broadcaster (Screen chip) |

`kAxdCmdStopHome` (255) stops any of them through `stopActiveTools()`. The
control page adds command buttons (including per-mode `data-arg` buttons), lists
status views 59–63 by name, and logs `$DRONEID` / `$BLEBEACON` telemetry lines
(source 12 / 13) in the Terminal tab.

## Build profiles

NimBLE role flags in `scripts/build_firmware.py`:

| Profile | Disabled roles | Notes |
| --- | --- | --- |
| `gatt-audit` | Peripheral only | Central, Observer, and Broadcaster remain enabled; used by Dual C5 Touch/Mini and NM-CYD-C5. |
| `observer` | Central, Peripheral, Broadcaster | Default for classic ESP32 / Cardputer / Pancake; BLE Spam unavailable. |
| `bridge` | Central | Headless bridge keeps Peripheral + Broadcaster for the phone link; BLE Spam still gated off by `AWOK_HEADLESS`. |

`--compile-only` verification of the merged tree (2026-12-31):

| Board | Flash | RAM |
| --- | --- | --- |
| `dual-c5-touch` | 70 % (2,367,397 B) | 47 % (154,484 B) |
| `dual-c5-mini` | 70 % (2,355,031 B) | 43 % (142,164 B) |
| `dual-c5-bridge` | 64 % (2,163,285 B) | 39 % (129,280 B) |
| `pancake-c5` | 70 % (2,350,795 B) | 46 % (153,324 B) |

Stock baseline at HEAD was 69 % flash / 47 % RAM on `dual-c5-touch`.

## Hardware validation (AWOK Dual C5)

Both chips were flashed with the merged build (`build ID ea4ca75607d3_089dd34e6647`,
esptool hash verified):

- Flipper/bridge chip (MAC `…10:8c`) — `dual-c5-bridge`, health reply confirms
  `board=Dual C5 Bridge firmware=1.7.9`.
- Screen/touch chip (MAC `…10:70`) — `dual-c5-touch`, clean boot, SD mounted,
  health reply confirms `board=Dual C5 Touch firmware=1.7.9`.

Serial smoke tests on the Screen chip: `o` started/stopped Drone Remote ID and
wrote `/awokxdag/drone_remote_id.csv`; `v` decoded four live Find My beacons,
streamed `$BLEBEACON` lines, and wrote `/awokxdag/ble_beacons.csv`; `a` opened
the new Attacks menu.

The bridge opcodes were smoke-tested on the Screen chip with `$CMD` after
flashing build `e8cd31334efe` (`dual-c5-touch`): `72` / `255` started and stopped
Drone Remote ID, `73` / `255` decoded 5 live Find My beacons and wrote
`/awokxdag/ble_beacons.csv`, `74` / `255` started BLE Spam (Sour Apple; 24
advertisements) and stopped it, and `75` reported "no target AP selected"
without transmitting. The matching `dual-c5-bridge` package for `e8cd31334efe`
is built in `build/dual-c5-bridge-1.7.9/` for the next cable swap.

Interactive touch testing of the BLE Spam profiles, Wi-Fi Advanced modes, and
Drone Remote ID against live aircraft traffic is still pending.

## Limitations

- Drone Remote ID is BLE-only (ASTM F3411 Bluetooth 4 service data); Wi-Fi
  Beacon/NAN Remote ID frames are not decoded by this tool.
- BLE Spam is unavailable on the headless bridge and on observer-only builds.
- Wi-Fi Advanced requires a target AP selected from a prior Wi-Fi Scan.

## HaleHound-CYD v3.5.5 hybrid modules (2.1.0)

Ported from the MIT-public HaleHound-CYD v3.5.5 source snapshot
(`halehound-re/v355-beautified`) and reimplemented on RHODIUM's NimBLE and
portal engines for the AWOK Dual C5. RFID is excluded by request; CC1101
SubGHz, NRF24 2.4 GHz, Jam Detect SubGHz/2.4 GHz and Radio Test need external
hardware the Dual C5 does not have.

### Attacks → Wi-Fi Classic → Karma Attack (`karmaattack.ino`)
Hops the 2.4 GHz channels sniffing directed probe requests, building an SSID
pool with probe counts and probing clients. Tapping a probed SSID stops
collection and raises an open rogue AP + captive portal with that SSID via
`beginEvilPortalForSsid()` (portal engine, `portal_creds.csv`). Active test;
authorized targets / consented participants only.

### Attacks → BLE Exploits
Requires the `gatt-audit` NimBLE profile on C5 screen boards for the two BLE
Central flows; the two broadcasters need the Broadcaster role (legacy
advertising). Both show a "not available on this build" screen on the headless
bridge and observer-only profiles.

| Tool | Tab | What it does |
| --- | --- | --- |
| WhisperPair | `whisperpair.ino` | Scans Fast Pair advertisers (service data `0xFE2C`), probes the Fast Pair GATT service for the KBP characteristic `fe2c1234-8366-4814-8eb0-01de32100bea`, runs four KBP request strategies (`RAW_KBP`, `WITH_SEEKER`, `RETROACTIVE`, `EXTENDED`), writes an account key (`fe2c1236-…`), reads model ID (`fe2c1233-…`), passkey/additional-data presence and firmware revision (`0x180A/0x2A26`). Two-page report + Save → `/awokxdag/whisperpair_<mac>.txt`. |
| Airoha RACE | `airoharace.ino` | Scans named BLE audio devices, probes the Airoha RACE service (`5052494D-…`) or Sony variant (`dc405470-…`) for TX/RX characteristics, then sends RACE commands SDK version `0x0301`, BD_ADDR `0x0CD5`, build version `0x1E08` and link keys `0x0CC0`. Two-page report + Save → `/awokxdag/airoha_race_<mac>.txt`. |
| AirTag Replay | `airtagreplay.ino` | Passive scan captures Apple Find My adverts (company `0x004C`, type `0x12` in any manufacturer-data entry) with MAC + payload; select a capture and replay it with the exact MAC and payload at a 2 s cadence. |
| Phantom Flood | `phantomflood.ino` | Broadcasts Apple Find My OF adverts with fresh random 28-byte public keys (status byte maintained/full battery, hint byte), one every cycle. |

Telemetry lines on USB serial: `$WHISPERPAIR,SCAN|PROBE|RESULT,…`,
`$AIROHARACE,SCAN|PROBE|RESULT,…`, `$AIRTAG,TAG,…`, `$KARMA,SSID|ATTACK,…`.
Bridge/control opcodes: 77 Karma Attack, 78 WhisperPair, 79 Airoha RACE,
80 AirTag Replay, 81 Phantom Flood.

### BLE Spam additions (`bleattack.ino`)
Ninth profile **Samsung Buds** (Samsung EasySetup payload: company `0x0075`,
10-byte fixed header, 20 device IDs with `0x01` separator, 10-byte tail). The
Sour Apple action-type table was extended to 14 values and the Apple proximity
model table to 21 model IDs from HaleHound v3.5.5.

### Not included from HaleHound v3.5.5
- RFID (Card Scanner / Reader / Clone / Key Brute Force / Emulate) — excluded
  by request; also needs a PN532 reader.
- 2.4 GHz NRF24 (Scanner, Spectrum, Sniffer, MouseJack, WLAN Jammer, Proto Kill,
  BLE Jammer), SubGHz CC1101 (Replay, Brute Force, Jammer, Spectrum, Saved
  Profile, Tesla, .Sub Read), Jam Detect SubGHz/2.4 GHz/Full Spectrum, Radio
  Test — external radios not present on the Dual C5.
- IoT Recon, Station Scanner, Flock You, WiFi Guardian, BLE Scanner/Sniffer,
  BLE Beacon, EAPOL Capture, Captive Portal, Wardriving — already covered by
  RHODIUM tools (Network Tools, Clients, Cameras, Deauth/Beacon/Advanced Watch,
  BLE Scan/Intel, BLE Spoof, Harvester, Evil Portal, Wardrive).
