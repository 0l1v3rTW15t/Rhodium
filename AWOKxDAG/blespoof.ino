// AWOKxDAG — BLE beacon / Remote ID broadcast tester (compiled as part of the sketch)
//
// Active BLE legacy-advertising broadcaster for authorized RF testing:
//   0 RID Spoof (BLE) — ASTM F3411 Open Drone ID service data (UUID 0xFFFA,
//     app code 0x0D): rotates Basic ID, Location/Vector, Self-ID, System and
//     Operator ID messages so a BLE Remote ID scanner (such as the on-device
//     Drone Remote ID tool) sees a complete test aircraft.
//   1 iBeacon Broadcast — Apple iBeacon manufacturer data (0x004C, type 0x02 0x15)
//   2 Eddystone-URL    — https://example.com
//   3 Eddystone-UID    — fixed namespace / instance
//   4 Eddystone-TLM    — battery / temperature / advertisement counters
//
// Needs the NimBLE Broadcaster role with legacy advertising; unavailable on the
// headless bridge because its BLE radio hosts the phone GATT link.

#if (CONFIG_BT_NIMBLE_ROLE_BROADCASTER && !CONFIG_BT_NIMBLE_EXT_ADV && \
     !defined(AWOK_HEADLESS))
#define AWOK_BLE_SPOOF_SUPPORTED 1
#else
#define AWOK_BLE_SPOOF_SUPPORTED 0
#endif

const char* const kBleSpoofNames[] = {
    "RID Spoof (BLE)", "iBeacon Broadcast", "Eddystone-URL",
    "Eddystone-UID", "Eddystone-TLM"};
const char* const kBleSpoofDetails[] = {
    "Broadcast ASTM F3411 Remote ID", "Apple iBeacon advertiser",
    "Eddystone URL beacon", "Eddystone UID beacon",
    "Eddystone TLM telemetry"};
constexpr int kBleSpoofModeCount =
    static_cast<int>(sizeof(kBleSpoofNames) / sizeof(kBleSpoofNames[0]));

int bleSpoofModeCount() { return kBleSpoofModeCount; }
const char* bleSpoofName(int mode) {
  if (mode < 0 || mode >= kBleSpoofModeCount) return "BLE Spoof";
  return kBleSpoofNames[mode];
}
const char* bleSpoofDetail(int mode) {
  if (mode < 0 || mode >= kBleSpoofModeCount) return "";
  return kBleSpoofDetails[mode];
}

int bleSpoofMode = 0;
uint32_t bleSpoofFramesSent = 0;
uint32_t bleSpoofFailures = 0;
uint32_t bleSpoofStartMs = 0;
uint32_t bleSpoofLastCycleMs = 0;
uint32_t bleSpoofLastDrawMs = 0;
uint32_t bleSpoofCycle = 0;
uint8_t bleSpoofAddr[6] = {0};

#if AWOK_BLE_SPOOF_SUPPORTED

void bleSpoofWriteU16Le(uint8_t* out, uint16_t value) {
  out[0] = static_cast<uint8_t>(value & 0xFF);
  out[1] = static_cast<uint8_t>(value >> 8);
}

void bleSpoofWriteU32Le(uint8_t* out, uint32_t value) {
  for (int i = 0; i < 4; ++i)
    out[i] = static_cast<uint8_t>((value >> (8 * i)) & 0xFF);
}

void bleSpoofWriteU32Be(uint8_t* out, uint32_t value) {
  for (int i = 0; i < 4; ++i)
    out[i] = static_cast<uint8_t>((value >> (24 - 8 * i)) & 0xFF);
}

void bleSpoofWriteU16Be(uint8_t* out, uint16_t value) {
  out[0] = static_cast<uint8_t>(value >> 8);
  out[1] = static_cast<uint8_t>(value & 0xFF);
}

void bleSpoofCopyPadded(char* destination, size_t size, const char* text) {
  size_t len = strlen(text);
  if (len > size) len = size;
  memcpy(destination, text, len);
  if (len < size) memset(destination + len, 0, size - len);
}

// 25-byte Open Drone ID message for RID Spoof cycle index.
void bleSpoofBuildRidMessage(uint8_t* message, uint8_t messageIndex,
                             uint32_t cycle) {
  memset(message, 0, 25);
  int32_t latitudeE7 = 377749000;
  int32_t longitudeE7 = -1224194000;
  float altitudeM = 120.0f;
  if (gpsHasFix()) {
    latitudeE7 = static_cast<int32_t>(gps.location.lat() * 10000000.0);
    longitudeE7 = static_cast<int32_t>(gps.location.lng() * 10000000.0);
    if (gps.altitude.isValid()) altitudeM = gps.altitude.meters();
  }
  const uint16_t altitudeRaw = static_cast<uint16_t>(
      constrain((altitudeM + 1000.0f) / 0.5f, 0.0f, 65535.0f));
  switch (messageIndex % 5) {
    case 0:  // Basic ID: version 2, serial ID type, multirotor UA type
      message[0] = 0x02;
      message[1] = 0x12;
      bleSpoofCopyPadded(reinterpret_cast<char*>(message + 2), 20,
                         "RHODIUM-RID-0001");
      break;
    case 1:  // Location / Vector: airborne, height above ground, eastbound
      message[0] = 0x12;
      message[1] = 0x24;
      message[2] = 90;  // direction 90 deg
      message[3] = 8;   // horizontal speed 2 m/s (0.25 m/s steps)
      message[4] = 0;   // vertical speed
      bleSpoofWriteU32Le(message + 5, static_cast<uint32_t>(latitudeE7));
      bleSpoofWriteU32Le(message + 9, static_cast<uint32_t>(longitudeE7));
      bleSpoofWriteU16Le(message + 13, altitudeRaw);
      bleSpoofWriteU16Le(message + 15, altitudeRaw);
      bleSpoofWriteU16Le(message + 17, altitudeRaw);
      message[19] = 0x44;  // horizontal/vertical accuracy
      message[20] = 0x2A;  // speed accuracy
      bleSpoofWriteU16Le(message + 21, static_cast<uint16_t>((millis() / 100) % 10000));
      break;
    case 2:  // Self-ID
      message[0] = 0x32;
      bleSpoofCopyPadded(reinterpret_cast<char*>(message + 2), 23,
                         "RHODIUM RID TEST DRONE");
      break;
    case 3:  // System: operator location (takeoff)
      message[0] = 0x42;
      bleSpoofWriteU32Le(message + 2, static_cast<uint32_t>(latitudeE7));
      bleSpoofWriteU32Le(message + 6, static_cast<uint32_t>(longitudeE7));
      bleSpoofWriteU16Le(message + 18, altitudeRaw);
      bleSpoofWriteU32Le(message + 20, cycle);
      break;
    default:  // Operator ID
      message[0] = 0x52;
      bleSpoofCopyPadded(reinterpret_cast<char*>(message + 2), 20,
                         "RHODIUM-OPERATOR");
      break;
  }
}

size_t buildBleSpoofAdv(int mode, uint32_t cycle, uint8_t* out) {
  memset(out, 0, 31);
  switch (mode) {
    case 0: {  // RID Spoof: 31-byte service-data AD (fits legacy payload max)
      out[0] = 0x1E;  // 30 content bytes: type+UUID+app+counter+message
      out[1] = 0x16;  // Service Data - 16-bit UUID
      out[2] = 0xFA;  // 0xFFFA little-endian
      out[3] = 0xFF;
      out[4] = 0x0D;  // Open Drone ID BLE application code
      out[5] = static_cast<uint8_t>(cycle & 0xFF);
      bleSpoofBuildRidMessage(out + 6, static_cast<uint8_t>(cycle % 5), cycle);
      return 31;
    }
    case 1: {  // iBeacon
      static const uint8_t kUuid[16] = {
          0xE2, 0xC5, 0x6D, 0xB5, 0xDF, 0xFB, 0x48, 0xD2,
          0xB0, 0x60, 0xD0, 0xF5, 0xA7, 0x10, 0x96, 0xE0};
      out[0] = 0x1A;  // 26 content bytes
      out[1] = 0xFF;  // Manufacturer Specific Data
      out[2] = 0x4C;  // Apple 0x004C little-endian
      out[3] = 0x00;
      out[4] = 0x02;  // iBeacon type
      out[5] = 0x15;  // remaining data length (21)
      memcpy(out + 6, kUuid, sizeof(kUuid));
      out[22] = 0x00;
      out[23] = 0x01;  // major 1
      out[24] = 0x00;
      out[25] = 0x01;  // minor 1
      out[26] = 0xC5;  // measured TX power -59 dBm
      return 27;
    }
    case 2: {  // Eddystone-URL: https://example.com
      out[0] = 0x0E;  // 14 content bytes
      out[1] = 0x16;  // Service Data
      out[2] = 0xAA;  // 0xFEAA little-endian
      out[3] = 0xFE;
      out[4] = 0x10;  // Eddystone URL frame
      out[5] = 0xEA;  // TX power -22 dBm
      out[6] = 0x03;  // scheme: https://
      memcpy(out + 7, "example", 7);
      out[14] = 0x07;  // expansion: .com
      return 15;
    }
    case 3: {  // Eddystone-UID
      out[0] = 0x17;  // 23 content bytes
      out[1] = 0x16;
      out[2] = 0xAA;
      out[3] = 0xFE;
      out[4] = 0x00;  // Eddystone UID frame
      out[5] = 0xEC;  // TX power -20 dBm
      for (int i = 0; i < 10; ++i) out[6 + i] = static_cast<uint8_t>(0x21 + i);
      for (int i = 0; i < 6; ++i) out[16 + i] = static_cast<uint8_t>(0x51 + i);
      out[22] = 0x00;  // RFU
      out[23] = 0x00;
      return 24;
    }
    default: {  // Eddystone-TLM
      out[0] = 0x11;  // 17 content bytes
      out[1] = 0x16;
      out[2] = 0xAA;
      out[3] = 0xFE;
      out[4] = 0x20;  // Eddystone TLM frame
      out[5] = 0x00;  // TLM version 0
      bleSpoofWriteU16Be(out + 6, 3000);  // battery 3000 mV
      bleSpoofWriteU16Be(out + 8, 0x1680);  // 22.5 C (8.8 fixed point)
      bleSpoofWriteU32Be(out + 10, 1000 + cycle);  // advertisement count
      bleSpoofWriteU32Be(out + 14, 500);           // seconds count
      return 18;
    }
  }
}

void emitBleSpoofAdvertisement() {
  uint8_t raw[31];
  const size_t len = buildBleSpoofAdv(bleSpoofMode, bleSpoofCycle, raw);
  if (len == 0) return;

  NimBLEAdvertising* adv = NimBLEDevice::getAdvertising();
  if (!adv) return;
  if (adv->isAdvertising()) adv->stop();
  adv->clearData();
  adv->setConnectableMode(BLE_GAP_CONN_MODE_NON);
  adv->setDiscoverableMode(BLE_GAP_DISC_MODE_NON);
  adv->setMinInterval(0x20);
  adv->setMaxInterval(0x20);
  NimBLEAdvertisementData data;
  if (!data.addData(raw, len)) {
    ++bleSpoofFailures;
    return;
  }
  if (!adv->setAdvertisementData(data)) {
    ++bleSpoofFailures;
    return;
  }
  if (adv->start(0)) {
    ++bleSpoofFramesSent;
  } else {
    ++bleSpoofFailures;
  }
}
#endif  // AWOK_BLE_SPOOF_SUPPORTED

void drawBleSpoof() {
  currentView = View::kBleSpoof;
  display.fillScreen(kBackground);
#if !AWOK_BLE_SPOOF_SUPPORTED
  drawHeader("BLE SPOOF", "not available on this build");
  display.setTextSize(1);
  display.setTextColor(kWarn, kBackground);
  display.setCursor(scaleX(8), scaleY(64));
  display.print("BLE spoofers are disabled here.");
  display.setTextColor(kMuted, kBackground);
  display.setCursor(scaleX(8), scaleY(84));
#ifdef AWOK_HEADLESS
  display.print("Bridge BLE hosts the phone link.");
  display.setCursor(scaleX(8), scaleY(98));
  display.print("Use the screen unit for BLE spoof.");
#else
  display.print("NimBLE broadcaster role is off.");
  display.setCursor(scaleX(8), scaleY(98));
  display.print("Rebuild with broadcaster enabled.");
#endif
  drawConfirmBanner();
  drawFooter("Back", "Home");
  return;
#else
  const int mode = (bleSpoofMode >= 0 && bleSpoofMode < kBleSpoofModeCount)
                       ? bleSpoofMode
                       : 0;
  drawHeader("BLE SPOOF", String(kBleSpoofNames[mode]) + " | authorized use");
  display.setTextSize(2);
  display.setTextColor(bleSpoofActive ? kBad : kMuted, kBackground);
  display.setCursor(scaleX(6), scaleY(52));
  display.print(bleSpoofActive ? "BROADCASTING" : "IDLE");

  display.setTextSize(1);
  display.setTextColor(kForeground, kBackground);
  display.setCursor(scaleX(6), scaleY(90));
  display.printf("Adverts sent: %lu",
                 static_cast<unsigned long>(bleSpoofFramesSent));
  display.setCursor(scaleX(6), scaleY(104));
  display.print("Mode: ");
  display.print(kBleSpoofNames[mode]);
  display.setCursor(scaleX(6), scaleY(118));
  display.printf("Failures: %lu",
                 static_cast<unsigned long>(bleSpoofFailures));
  display.setTextColor(kMuted, kBackground);
  display.setCursor(scaleX(6), scaleY(132));
  display.printf("Interval: %lu ms | 31 B max",
                 static_cast<unsigned long>(kBleSpoofCycleMs));

  display.drawFastHLine(scaleX(6), scaleY(148), scaleX(228), kPanel);
  display.setTextColor(kBad, kBackground);
  display.setCursor(scaleX(6), scaleY(158));
  display.print("Authorized testing only.");
  display.setTextColor(kMuted, kBackground);
  display.setCursor(scaleX(6), scaleY(176));
  display.print("Broadcasts a spoofed legacy");
  display.setCursor(scaleX(6), scaleY(188));
  display.print("advertisement with a stable");
  display.setCursor(scaleX(6), scaleY(200));
  display.print("random address. RID Spoof rotates");
  display.setCursor(scaleX(6), scaleY(212));
  display.print("the five Open Drone ID messages.");
  display.setCursor(scaleX(6), scaleY(224));
  display.print("Use only where transmitting is legal.");
  drawConfirmBanner();
  drawFooter("Back", bleSpoofActive ? "Stop" : "Start");
#endif
}

void startBleSpoofMode(int mode) {
  if (mode < 0 || mode >= kBleSpoofModeCount) return;
  bleSpoofMode = mode;
#if !AWOK_BLE_SPOOF_SUPPORTED
  bleSpoofActive = false;
  Serial.println("[blespoof] unsupported on this build");
  drawBleSpoof();
  return;
#else
  if (!confirmActiveTest(kBleSpoofNames[mode])) {
    bleSpoofActive = false;
    drawBleSpoof();
    return;
  }
  if (!stopActiveTools()) return;
  if (!ensureBleReady(false)) {
    bleSpoofActive = false;
    drawBleSpoof();
    return;
  }
  for (int i = 0; i < 6; ++i) bleSpoofAddr[i] = static_cast<uint8_t>(esp_random() & 0xFF);
  bleSpoofAddr[0] = static_cast<uint8_t>((bleSpoofAddr[0] & 0xFE) | 0x02);
  bleSpoofAddr[5] = static_cast<uint8_t>((bleSpoofAddr[5] & 0x3F) | 0xC0);
  NimBLEDevice::setOwnAddr(bleSpoofAddr);
  NimBLEDevice::setOwnAddrType(BLE_OWN_ADDR_RANDOM);

  bleSpoofStartMs = millis();
  bleSpoofLastCycleMs = 0;
  bleSpoofLastDrawMs = millis();
  bleSpoofFramesSent = 0;
  bleSpoofFailures = 0;
  bleSpoofCycle = 0;
  signalMonitorActive = false;
  bleSpoofActive = true;
  recordFirmwareAudit("active_test", "ble_spoof_start", "success",
                      String("mode=") + kBleSpoofNames[mode]);
  Serial.printf("[blespoof] started mode=%s\n", kBleSpoofNames[mode]);
  drawBleSpoof();
  emitBleSpoofAdvertisement();
  bleSpoofLastCycleMs = millis();
#endif
}

void stopBleSpoof() {
  if (!bleSpoofActive) return;
  bleSpoofActive = false;
#if AWOK_BLE_SPOOF_SUPPORTED
  if (NimBLEDevice::isInitialized()) {
    NimBLEAdvertising* adv = NimBLEDevice::getAdvertising();
    if (adv) {
      adv->stop();
      adv->clearData();
    }
  }
#endif
  recordFirmwareAudit("active_test", "ble_spoof_stop", "success",
                      String("mode=") +
                          kBleSpoofNames[(bleSpoofMode >= 0 &&
                                          bleSpoofMode < kBleSpoofModeCount)
                                             ? bleSpoofMode
                                             : 0] +
                          "; frames=" + String(bleSpoofFramesSent));
  Serial.printf("[blespoof] stopped; %lu advert(s)\n",
                static_cast<unsigned long>(bleSpoofFramesSent));
#if AWOK_BLE_SPOOF_SUPPORTED
  releaseBleMemory();
#endif
}

void updateBleSpoof() {
  if (!bleSpoofActive || currentView != View::kBleSpoof) return;
#if AWOK_BLE_SPOOF_SUPPORTED
  const uint32_t now = millis();
  if (now - bleSpoofLastCycleMs >= kBleSpoofCycleMs) {
    bleSpoofLastCycleMs = now;
    ++bleSpoofCycle;
    emitBleSpoofAdvertisement();
  }
  if (now - bleSpoofLastDrawMs >= kBleSpoofRedrawMs) {
    bleSpoofLastDrawMs = now;
    drawBleSpoof();
  }
#endif
}
