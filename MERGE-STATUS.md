# Merge status — AxD base + ESP32Marauder + HaleHound-CYD features

_Updated 2026-12-31: feature modules and integration written and compiling._

Repo: `/home/OliverTwist/awokxdag` · branch `main` · HEAD `ea4ca75` (AxD v1.7.9) ·
target board: **AWOK Dual C5 Touch** (`dual-c5-touch`; build toolchain at
`/home/OliverTwist/esp32/arduino`, config `~/.arduino15/arduino-cli.yaml`).

## Task

Combine the features of `AWOK559/ESP32Marauder` and `JesseCHale/HaleHound-CYD` into
`dagnazty/awokxdag` as the base firmware, for the AWOK Dual C5 (ESP32-C5, 8 MB,
two chips: touch/screen + bridge).

## Working tree (uncommitted)

### New files
| File | State |
|---|---|
| `AWOKxDAG/bleattack.ino` | BLE proximity-spam tester: 8 profiles (Sour Apple, Apple Juice, SwiftPair, Samsung, Fast Pair, Flipper, Spam All, FindMy Spoof); gated on `AWOK_BLE_ATTACK_SUPPORTED` (needs Broadcaster role, no extended advertising, not `AWOK_HEADLESS`). Added `bleAttackName/Detail/ModeCount` accessors for the Attacks menu. |
| `AWOKxDAG/wifiattacks.ino` | Wi-Fi Advanced active tests: SAE Commit Flood (mbedtls P-256), Bad Msg EAPOL (WPA2/WPA3 variant), Assoc Sleep, CSA Beacon, Quiet Beacon. Targets `selectedWifi`; uses `confirmActiveTest`, `stopActiveTools`, `ensureWifiStation`, `kWifiAttackBurstMs` timing. |
| `AWOKxDAG/droneid.ino` | Passive BLE Remote ID (ASTM F3411): service data UUID `0xFFFA` + app code `0x0D`; decodes Basic ID, Location/Vector, Self-ID, System, Operator ID and Message Packs; `$DRONEID` telemetry + `/awokxdag/drone_remote_id.csv`. |
| `AWOKxDAG/blebeacon.ino` | Passive iBeacon / Eddystone (UID/URL/TLM/eID) / Apple Find My analyzer; `$BLEBEACON` telemetry + `/awokxdag/ble_beacons.csv`. |
| `MERGE-STATUS.md` | This file (untracked working note). |

### Modified files
| File | Change |
|---|---|
| `AWOKxDAG/awok_common.h` | mbedtls includes; timing/CSV constants; module hit/record/entry structs; `View::kBleAttack / kWifiAttack / kDroneId / kBleBeacon`; prototypes for all four modules, name accessors (+`wifiAttackHasTarget`), Attacks menu functions. |
| `AWOKxDAG/link_protocol.h` | `kSourceDroneId = 12`, `kSourceBleBeacon = 13`. |
| `scripts/build_firmware.py` | NimBLE role flags split (`DISABLE_PERIPHERAL`, `DISABLE_BROADCASTER`); `gatt-audit` profile now disables only Peripheral so Broadcaster stays enabled for BLE spam. `observer` unchanged (all roles disabled except observer). |
| `AWOKxDAG/AWOKxDAG.ino` | Active flags (`bleAttackActive`, `wifiAttackActive`, `droneIdActive`, `bleBeaconActive`) + CSV status flags; grouped **Attacks** menu (Wi-Fi Classic / Wi-Fi Advanced / BLE Spam) with paging, `openAttacksMenu`, `handleAttacksTouch`, `launchAttackItem`; Recon Bluetooth category additions **Drone Remote ID** + **BLE Beacons** (BLE group 3 → 5 items, 2 pages) and `launchReconItem` dispatch; `loop()` update calls for the four modules. |
| `AWOKxDAG/input.ino` | Touch dispatch for the four new Views (Attacks row handler now calls `handleAttacksTouch`); `toolBlocksSerialShortcuts` and `stopActiveTools` include the new tools; serial shortcuts `a` (Attacks menu), `o` (Drone Remote ID), `v` (BLE Beacons). |
| `README.md`, `CHANGELOG.md` | Feature docs, menu map, serial commands, SD table, Unreleased changelog entry. |

## Build checks (2026-12-31, `--compile-only`)

| Board | Result | Flash | RAM |
|---|---|---|---|
| `dual-c5-touch` | **OK** | 70 % (2,367,397 B) | 47 % (154,484 B) |
| `dual-c5-mini` | **OK** | 70 % (2,355,031 B) | 43 % (142,164 B) |
| `dual-c5-bridge` | **OK** | 64 % (2,163,285 B) | 39 % (129,280 B) |
| `pancake-c5` (observer / no Broadcaster branch) | **OK** | 70 % (2,350,795 B) | 46 % (153,324 B) |

Stock baseline at HEAD was 69 % flash / 47 % RAM on `dual-c5-touch`.
`cardputer-v11` could not be compiled in this environment (missing
`M5Cardputer.h` library — pre-existing, unrelated to this merge).

## Flashed / hardware validation (2026-12-31)

Both chips on the AWOK Dual C5 were flashed with the merged build
(`build = ea4ca75607d3_089dd34e6647`, hash verified by esptool):

- **Bridge chip** (MAC `…10:8c`, orange/Flipper port): `dual-c5-bridge` flashed
  first; health reply confirms `board=Dual C5 Bridge ... firmware=1.7.9`.
- **Screen/touch chip** (MAC `…10:70`, white/Screen port): `dual-c5-touch`
  flashed after swapping the cable; boot log clean, health reply confirms
  `board=Dual C5 Touch ... firmware=1.7.9`, SD mounted.
- **Serial smoke test on the Screen chip**: `o` started/stopped Drone Remote ID
  and wrote `/awokxdag/drone_remote_id.csv` (0 rows at the time); `v`
  started/stopped BLE Beacons, decoded 4 live Find My beacons and wrote
  `/awokxdag/ble_beacons.csv` (4 rows); `a` opened the new Attacks menu.
- **Bridge opcode smoke test** (`$CMD` on the Screen chip, build
  `e8cd31334efe` / commit `e8cd313`): `72`/`255` Drone Remote ID started/stopped
  and wrote CSV; `73`/`255` BLE Beacons decoded 5 live Find My beacons and wrote
  CSV; `74`/`255` BLE Spam (Sour Apple) started and sent 24 advertisements;
  `75` reported "no target AP selected" without transmitting. The Screen chip
  runs `e8cd31334efe`; the bridge chip still runs `ea4ca75607d3` (the matching
  `dual-c5-bridge` package for `e8cd31334efe` is built in
  `build/dual-c5-bridge-1.7.9/`, ready for the next cable swap).
- **Committed and pushed**: private GitHub repo
  `https://github.com/0l1v3rTW15t/awokxdag` (`origin`), upstream
  `dagnazty/awokxdag` kept as `upstream`. Commits `9a9b94e`, `28833b5`
  (MERGE-STATUS), `e8cd313` (bridge opcodes + control page), plus a docs commit.
- Interactive touch tests of the Attacks groups (BLE Spam, Wi-Fi Advanced) and
  Drone Remote ID with live drones are still for on-device testing.

## Not done yet

- On-device touch/menu testing of the new active tools (BLE Spam profiles,
  Wi-Fi Advanced modes) and Drone Remote ID with real aircraft traffic.
- Reflash the bridge chip with the `e8cd313` `dual-c5-bridge` package (needs
  cable swap to orange port) so bridge-target opcodes 72–75 work locally there.

## Reference sources / notes

- Marauder reference checkout: `/home/OliverTwist/esp32/refs/ESP32Marauder`.
- HaleHound-CYD was reviewed upstream only; AxD already has
  `docs/cyd-halehound-port.md`.
- Design notes from the interrupted session:
  `/home/OliverTwist/.local/share/opencode/opencode.db`
  (session `ses_d36abf536ffetDj0Qi6qKGqm64`).
- Hardware: CP2102 Dual C5 attached to WSL as `/dev/ttyUSB0` via usbipd;
  Screen port = white (`…10:70`), Flipper/bridge = orange (`…10:8c`); both
  currently run stock AxD v1.7.9.
