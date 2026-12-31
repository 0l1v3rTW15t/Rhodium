# Merge status — RHODIUM v2.1.0 (AxD base + ESP32Marauder + HaleHound-CYD v3.5.5 hybrid)

_Updated 2026-12-31: v2.1.0 hybrid port of HaleHound-CYD v3.5.5 public source
(RFID excluded) adds Karma Attack, BLE Exploits (WhisperPair, Airoha RACE,
AirTag Replay, Phantom Flood), and HaleHound BLE Spam payloads._

Repo: `/home/OliverTwist/awokxdag` · branch `main` · target board: **AWOK Dual
C5 Touch** (`dual-c5-touch`; toolchain at `/home/OliverTwist/esp32/arduino`,
config `~/.arduino15/arduino-cli.yaml`).

## v2.1.0 HaleHound v3.5.5 hybrid modules

Source reference: `/home/OliverTwist/Rhodium/halehound-re/v355-beautified`
(HaleHound-CYD v3.5.5 MIT snapshot, 66 files / 80,028 lines). Naming rule:
RFID excluded by request; CC1101 SubGHz, NRF24 2.4 GHz, Jam Detect
SubGHz/2.4 GHz, Radio Test and other external-radio features excluded because
the Dual C5 has no CC1101/NRF24/PN532 hardware. Everything RHODIUM already
covered (Wi-Fi scan/deauth/portal/beacon/harvester/probe/cameras/clients,
BLE scan/spam/beacon/intel/tracker/cameras, GPS/wardrive, monitor tools) stays
in its existing RHODIUM implementation.

| Module | Tab | Menu | Gating |
|---|---|---|---|
| Karma Attack | `AWOKxDAG/karmaattack.ino` | Attacks → Wi-Fi Classic (5th) | Wi-Fi promiscuous + portal engine |
| WhisperPair (CVE-2025-36911) | `AWOKxDAG/whisperpair.ino` | Attacks → BLE Exploits | `AWOK_GATT_AUDIT` (BLE Central, C5 screen boards) |
| Airoha RACE (CVE-2025-20700/1/2) | `AWOKxDAG/airoharace.ino` | Attacks → BLE Exploits | `AWOK_GATT_AUDIT` (BLE Central, C5 screen boards) |
| AirTag Replay | `AWOKxDAG/airtagreplay.ino` | Attacks → BLE Exploits | NimBLE Broadcaster, `!EXT_ADV`, `!AWOK_HEADLESS` |
| Phantom Flood | `AWOKxDAG/phantomflood.ino` | Attacks → BLE Exploits | NimBLE Broadcaster, `!EXT_ADV`, `!AWOK_HEADLESS` |

Also:
- `bleattack.ino` — **Samsung Buds** 9th BLE Spam profile (HaleHound Samsung
  EasySetup payload), extended Sour Apple action-type table (14 types) and
  Apple proximity model table (21 models).
- `portal.ino` — `beginEvilPortalForSsid()` factored out so Karma Attack reuses
  the portal AP/credential engine after its own confirm.
- New bridge/control opcodes **77–81** (`kAxdCmdKarmaAttack`, `kAxdCmdWhisperPair`,
  `kAxdCmdAirohaRace`, `kAxdCmdAirTagReplay`, `kAxdCmdPhantomFlood`), serial
  shortcuts **e/x/y/z/q**, View IDs **64–68**; control page buttons + labels;
  telemetry `$WHISPERPAIR`, `$AIROHARACE`, `$AIRTAG`, `$KARMA`.
- Loot files: `/awokxdag/whisperpair_<mac>.txt`, `/awokxdag/airoha_race_<mac>.txt`.

### v2.1.0 build checks (compile-only)

| Board | Result | Flash | RAM |
|---|---|---|---|
| `dual-c5-touch` | **OK** | 75 % (2,530,819 B) | 48 % (159,356 B) |
| `dual-c5-mini` | **OK** | 72 % (2,412,859 B) | 44 % (147,028 B) |
| `dual-c5-bridge` | **OK** | 65 % (2,174,717 B) | 40 % (131,424 B) |
| `pancake-c5` | **OK** | 74 % (2,478,521 B) | 47 % (155,788 B) |
| `cyd-2432s028` | **OK** | 66 % (2,106,536 B) | 35 % (115,020 B) |

v2.0.0 baseline was 74 % flash / 47 % RAM on `dual-c5-touch`.

### v2.1.0 hardware validation (AWOK Dual C5 Screen chip)

- Packaged `dual-c5-touch` 2.1.0 (merged image hash verified by esptool) and
  `dual-c5-bridge` 2.1.0 into `build/dual-c5-touch-2.1.0/` and
  `build/dual-c5-bridge-2.1.0/`. The Screen chip (white port, MAC
  `10:bd:a3:f9:10:70`) was flashed with build `48b1f4f150c0_62d3e31112e3`;
  boot log clean through `[memory] ready`, SD mounted, health reply reports
  `RHODIUM 2.1.0`. The bridge chip was not re-flashed in this pass (cable on the
  Screen port); its 2.1.0 package is ready in `build/dual-c5-bridge-2.1.0/`.
- After the Angler→Rhodium rename, the Screen chip was rebuilt and re-flashed
  with `dual-c5-touch` 2.1.0 build `48b1f4f150c0_a14638d92a6c`; boot log reports
  `RHODIUM starting` / `[firmware] RHODIUM 2.1.0`, SD mounted, health reply
  `firmware=2.1.0`. Mini/T-Dongle splash headers were regenerated from the new
  `RHODIUM` wordmark artwork (`assets/rhodium_boot_*`).
- Flipper/bridge chip (orange port, MAC `10:bd:a3:f9:10:8c`) flashed with
  `dual-c5-bridge` 2.1.0 build `48b1f4f150c0_a14638d92a6c`; esptool hash
  verified, boot log reports `RHODIUM starting`, `Dual C5 Bridge`,
  `[bridge] BLE GATT server up ('Rhodium-Bridge')`, and health reply
  `board=Dual C5 Bridge firmware=2.1.0`.
- USB serial smoke tests on the Screen chip:
  - `x` WhisperPair scan (6 s) ran cleanly, printed `$WHISPERPAIR,SCAN,0`
    (no Fast Pair advertisers nearby), `h` stopped it.
  - `y` Airoha RACE scan (6 s) ran cleanly, printed `$AIROHARACE,SCAN,0`
    (no named BLE devices nearby), `h` stopped it.
  - `z` AirTag Replay capture scan matched the live Find My adverts that
    BLE Beacons (`v`) also decoded: captured 5 unique `0x004C/0x12` tags with
    `$AIRTAG,TAG,...` telemetry; `h` stopped it.
  - `q` Phantom Flood broadcast 40 Find My OF adverts in ~3 s with no NimBLE
    errors after adding `adv->clearData()` per cycle; `h` stopped it.
  - `$CMD,74,8` started the new Samsung Buds BLE Spam profile; `h` stopped it.
  - `e` Karma Attack collection started/stopped cleanly (0 probes in the room).
- Fixes made during hardware smoke testing: NimBLE advertising data must be
  cleared (`adv->clearData()`) before re-applying connectable/discoverable
  modes each cycle or `setDiscoverableMode()` overflows the saved 31-byte
  advertisement (applied to `bleattack`, `blespoof`, `phantomflood`,
  `airtagreplay`). AirTag Replay now loops over all manufacturer-data entries
  and accepts any Find My `0x12` advert length (rebuilding the raw AD length
  byte from the captured length).

## v2.0.0 additions on top of the merge

- **More Marauder / HaleHound features**: Wi-Fi Advanced gained **Probe Flood**
  (mode 5) and **Auth Flood** (mode 6); the Attacks menu gained a **Broadcast**
  category with **`blespoof.ino`** — RID Spoof (BLE), iBeacon Broadcast,
  Eddystone-URL/UID/TLM — exposed as bridge opcode **76** (`kAxdCmdBleSpoof`,
  arg 0–4), view 63, and control-page buttons.
- **Boot splash**: Touch boot screen now uses a 240×240 full-colour RGB565
  logo (`assets/boot_screen_source.png`, generated by
  `scripts/gen_boot_screen.py`) centred on the 240×320 panel; Mini splash
  remains the compact 1-bit RHODIUM art.
- **RHODIUM branding / green-purple theme**: product name `RHODIUM`, version
  `2.0.0`, palette (black bg, `#00FF66` green text, `#A855F7` purple borders,
  `#160A24` dark-purple panels, `#FBBF24` warn, `#FF4D6D` bad), Touch colour
  boot splash + Mini splash and
  T-Dongle logo generated by `scripts/gen_brand_art.py`, updated About page,
  status/screentest strings, WiGLE `appRelease=Rhodium`, BLE name
  `Rhodium-Bridge`, website/control-page palette and logo/favicons.
- Docs updated: `README.md`, `CHANGELOG.md` (`2.0.0`), `docs/merged-features.md`.
- Verified: `dual-c5-touch` 71 % flash / 47 % RAM, `dual-c5-mini` 70/43,
  `dual-c5-bridge` 64/39, `pancake-c5` 70/46; website `npm test` 8/8 pass.
- **Hardware validation (2026-12-31)**: flashed `dual-c5-touch` v2.0.0
  (`build=405d7f9f42b1_86eba3f32bac`) to the Screen chip (white port, MAC
  `…10:70`); boot log reports `RHODIUM starting` / `RHODIUM 2.0.0`, SD mounted,
  ESP-NOW link up. `$CMD,76,1` started iBeacon BLE Spoof (17 adverts) and
  `$CMD,255,0` stopped it cleanly with audit log entries. The bridge chip
  (orange port, MAC `…10:8c`) was then flashed with `build/dual-c5-bridge-2.0.0`
  (build `53fed0c678a2_86eba3f32bac`); boot log reports `RHODIUM 2.0.0`,
  `Dual C5 Bridge`, and BLE GATT server up as `Rhodium-Bridge`. The Screen chip
  was later re-flashed with build `a423d9305f57_4c7bedb8db2b` (240×240 colour
  logo boot splash), then `e946d11ad41e_edb7dc41782c` (green text / purple
  borders / black background UI theme); boot log clean through `[memory] ready`.

## Original merge notes (first pass)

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
  `https://github.com/0l1v3rTW15t/Rhodium` (`origin`), upstream
  `dagnazty/awokxdag` kept as `upstream`. Commits `9a9b94e`, `28833b5`
  (MERGE-STATUS), `e8cd313` (bridge opcodes + control page), plus a docs commit.
- Interactive touch tests of the Attacks groups (BLE Spam, Wi-Fi Advanced) and
  Drone Remote ID with live drones are still for on-device testing.

## Not done yet

- On-device touch/menu testing of the new active tools (BLE Spam profiles,
  BLE Spoof broadcasters, Wi-Fi Advanced modes) and Drone Remote ID with real
  aircraft traffic.
- Eyeball the new boot splash/theme on the physical screen (both chips are
  flashed with v2.0.0).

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
