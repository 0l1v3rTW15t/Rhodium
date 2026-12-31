// AWOKxDAG — passive BLE beacon analyzer (compiled as part of the sketch)
//
// Continuous passive BLE scan that decodes the common beacon families:
//   - Apple iBeacon (manufacturer 0x004C, type 0x02 0x15)
//   - Eddystone UID / URL / TLM / eID (service data UUID 0xFEAA)
//   - Apple Find My / offline finding (manufacturer 0x004C, type 0x12)
// Passive: never transmits.

constexpr uint8_t kBleBeaconIBEACON = 0;
constexpr uint8_t kBleBeaconEddystoneUid = 1;
constexpr uint8_t kBleBeaconEddystoneUrl = 2;
constexpr uint8_t kBleBeaconEddystoneTlm = 3;
constexpr uint8_t kBleBeaconEddystoneEid = 4;
constexpr uint8_t kBleBeaconFindMy = 5;

ToolBuffer<BleBeaconEntry, kMaxBleBeacons> bleBeaconEntries;
int bleBeaconCount = 0;
ToolQueue<BleBeaconHit, kBleBeaconHitQueueSlots> bleBeaconHitQueue;
uint32_t bleBeaconStartMs = 0;
uint32_t lastBleBeaconDrawMs = 0;

const char* bleBeaconKindName(uint8_t kind) {
  switch (kind) {
    case kBleBeaconIBEACON: return "iBeacon";
    case kBleBeaconEddystoneUid: return "Eddystone-UID";
    case kBleBeaconEddystoneUrl: return "Eddystone-URL";
    case kBleBeaconEddystoneTlm: return "Eddystone-TLM";
    case kBleBeaconEddystoneEid: return "Eddystone-eID";
    case kBleBeaconFindMy: return "Find My";
    default: return "Beacon";
  }
}

uint16_t beaconReadU16Be(const uint8_t* bytes) {
  return (static_cast<uint16_t>(bytes[0]) << 8) |
         static_cast<uint16_t>(bytes[1]);
}

uint32_t beaconReadU32Be(const uint8_t* bytes) {
  return (static_cast<uint32_t>(bytes[0]) << 24) |
         (static_cast<uint32_t>(bytes[1]) << 16) |
         (static_cast<uint32_t>(bytes[2]) << 8) |
         static_cast<uint32_t>(bytes[3]);
}

void beaconBytesToHex(const uint8_t* bytes, size_t length, char* out,
                      size_t outSize) {
  static const char kHex[] = "0123456789ABCDEF";
  if (outSize == 0) return;
  size_t pos = 0;
  for (size_t i = 0; i < length && pos + 2 < outSize; ++i) {
    out[pos++] = kHex[bytes[i] >> 4];
    out[pos++] = kHex[bytes[i] & 0x0F];
  }
  out[pos] = 0;
}

// Decode a queued advertisement payload into kind / id / detail.
bool bleBeaconDecodeHit(const BleBeaconHit& hit, uint8_t& kind, char* id,
                        size_t idSize, char* detail, size_t detailSize) {
  id[0] = 0;
  detail[0] = 0;
  if (hit.source == 0) {
    // Manufacturer data starts with the 2-byte company id (little-endian).
    if (hit.len < 5 || hit.data[0] != 0x4C || hit.data[1] != 0x00)
      return false;
    if (hit.len >= 25 && hit.data[2] == 0x02 && hit.data[3] == 0x15) {
      // iBeacon: type 0x02, length 0x15, UUID(16), major(2), minor(2), tx(1)
      kind = kBleBeaconIBEACON;
      const uint8_t* u = hit.data + 4;
      snprintf(id, idSize,
               "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-"
               "%02X%02X%02X%02X%02X%02X",
               u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7], u[8], u[9],
               u[10], u[11], u[12], u[13], u[14], u[15]);
      const uint16_t major = beaconReadU16Be(hit.data + 20);
      const uint16_t minor = beaconReadU16Be(hit.data + 22);
      const int txPower = static_cast<int8_t>(hit.data[24]);
      snprintf(detail, detailSize, "maj %u min %u tx %d dBm",
               static_cast<unsigned>(major), static_cast<unsigned>(minor),
               txPower);
      return true;
    }
    if (hit.data[2] == 0x12) {
      // Apple Find My / offline finding: type 0x12, length, status, key...
      kind = kBleBeaconFindMy;
      snprintf(id, idSize, "status 0x%02X", hit.data[4]);
      if (hit.len >= 11) {
        char keyHex[13];
        beaconBytesToHex(hit.data + 5, 6, keyHex, sizeof(keyHex));
        snprintf(detail, detailSize, "key %s", keyHex);
      } else {
        snprintf(detail, detailSize, "offline finding");
      }
      return true;
    }
    return false;
  }

  // Eddystone service data (UUID 0xFEAA stripped, so data[0] is the frame type).
  if (hit.len < 1) return false;
  switch (hit.data[0]) {
    case 0x00: {  // UID: type, txPower, namespace(10), instance(6), RFU(2)
      if (hit.len < 20) return false;
      kind = kBleBeaconEddystoneUid;
      char nsHex[21];
      char instHex[13];
      beaconBytesToHex(hit.data + 2, 10, nsHex, sizeof(nsHex));
      beaconBytesToHex(hit.data + 12, 6, instHex, sizeof(instHex));
      snprintf(id, idSize, "%s/%s", nsHex, instHex);
      snprintf(detail, detailSize, "tx %d dBm",
               static_cast<int>(static_cast<int8_t>(hit.data[1])));
      return true;
    }
    case 0x10: {  // URL: type, txPower, scheme prefix, encoded URL
      if (hit.len < 3) return false;
      static const char* const kPrefixes[] = {"http://www.", "https://www.",
                                              "http://", "https://"};
      static const char* const kExpansions[] = {
          ".org/", ".com/", ".edu/", ".net/", ".info/", ".biz/", ".gov/",
          ".com",  ".org",  ".edu",  ".net",  ".info",  ".biz",  ".gov"};
      if (hit.data[2] > 3) return false;
      kind = kBleBeaconEddystoneUrl;
      size_t pos = 0;
      const char* prefix = kPrefixes[hit.data[2]];
      size_t plen = strlen(prefix);
      if (plen > idSize - 1) plen = idSize - 1;
      memcpy(id, prefix, plen);
      pos = plen;
      for (int i = 3; i < hit.len && pos + 1 < idSize; ++i) {
        const uint8_t ch = hit.data[i];
        const char* piece = nullptr;
        if (ch < 14) {
          piece = kExpansions[ch];
        } else if (ch >= 0x21 && ch <= 0x7E) {
          id[pos++] = static_cast<char>(ch);
          continue;
        } else {
          continue;
        }
        size_t pieceLen = strlen(piece);
        if (pos + pieceLen >= idSize) pieceLen = idSize - 1 - pos;
        memcpy(id + pos, piece, pieceLen);
        pos += pieceLen;
      }
      id[pos] = 0;
      snprintf(detail, detailSize, "tx %d dBm",
               static_cast<int>(static_cast<int8_t>(hit.data[1])));
      return true;
    }
    case 0x20: {  // TLM: type, version, battery, temp, adv count, sec count
      if (hit.len < 14) return false;
      kind = kBleBeaconEddystoneTlm;
      const uint16_t batteryMv = beaconReadU16Be(hit.data + 2);
      const int16_t tempRaw = static_cast<int16_t>(beaconReadU16Be(hit.data + 4));
      const float tempC = tempRaw / 256.0f;
      const uint32_t advCount = beaconReadU32Be(hit.data + 6);
      snprintf(id, idSize, "v%u", static_cast<unsigned>(hit.data[1]));
      snprintf(detail, detailSize, "%umV %.1fC adv %lu",
               static_cast<unsigned>(batteryMv),
               static_cast<double>(tempC),
               static_cast<unsigned long>(advCount));
      return true;
    }
    case 0x30: {  // eID: type, txPower, eID(8)
      if (hit.len < 10) return false;
      kind = kBleBeaconEddystoneEid;
      beaconBytesToHex(hit.data + 2, 8, id, idSize);
      snprintf(detail, detailSize, "tx %d dBm",
               static_cast<int>(static_cast<int8_t>(hit.data[1])));
      return true;
    }
    default:
      return false;
  }
}

class BleBeaconCallbacks : public NimBLEScanCallbacks {
 public:
  void onResult(const NimBLEAdvertisedDevice* device) override {
    const uint32_t generation = bleBeaconHitQueue.generation();
    if (!generation) return;
    const std::string addrStr = device->getAddress().toString();
    for (uint8_t i = 0; i < device->getManufacturerDataCount(); ++i) {
      const std::string mfg = device->getManufacturerData(i);
      if (mfg.length() < 5 || static_cast<uint8_t>(mfg[0]) != 0x4C ||
          static_cast<uint8_t>(mfg[1]) != 0x00)
        continue;
      const uint8_t type = static_cast<uint8_t>(mfg[2]);
      if (type != 0x02 && type != 0x12) continue;
      BleBeaconHit hit;
      const int n = min(static_cast<int>(addrStr.length()),
                        static_cast<int>(sizeof(hit.addr)) - 1);
      memcpy(hit.addr, addrStr.c_str(), n);
      hit.addr[n] = 0;
      hit.rssi = static_cast<int8_t>(device->getRSSI());
      hit.source = 0;
      hit.len = static_cast<uint8_t>(min(mfg.length(), sizeof(hit.data)));
      memcpy(hit.data, mfg.data(), hit.len);
      bleBeaconHitQueue.push(hit, generation);
    }
    for (uint8_t i = 0; i < device->getServiceDataCount(); ++i) {
      if (device->getServiceDataUUID(i) !=
          NimBLEUUID(static_cast<uint16_t>(0xFEAA)))
        continue;
      const std::string sdata = device->getServiceData(i);
      if (sdata.length() < 1) continue;
      BleBeaconHit hit;
      const int n = min(static_cast<int>(addrStr.length()),
                        static_cast<int>(sizeof(hit.addr)) - 1);
      memcpy(hit.addr, addrStr.c_str(), n);
      hit.addr[n] = 0;
      hit.rssi = static_cast<int8_t>(device->getRSSI());
      hit.source = 1;
      hit.len = static_cast<uint8_t>(min(sdata.length(), sizeof(hit.data)));
      memcpy(hit.data, sdata.data(), hit.len);
      bleBeaconHitQueue.push(hit, generation);
    }
  }
};

BleBeaconCallbacks bleBeaconCallbacks;

int beaconIndexOf(const char* addr, uint8_t kind, const char* id) {
  for (int i = 0; i < bleBeaconCount; ++i) {
    if (bleBeaconEntries[i].kind == kind &&
        strcmp(bleBeaconEntries[i].addr, addr) == 0 &&
        strcmp(bleBeaconEntries[i].id, id) == 0)
      return i;
  }
  return -1;
}

void bleBeaconEmitTelemetry(const BleBeaconEntry& entry) {
  char telem[180];
  snprintf(telem, sizeof(telem), "$BLEBEACON,%s,%s,%d,%s,%s", entry.addr,
           bleBeaconKindName(entry.kind), static_cast<int>(entry.rssi),
           entry.id, entry.detail);
  Serial.println(telem);
#ifdef AWOK_HEADLESS
  bridgeNotifyResult(kSourceBleBeacon, reinterpret_cast<const uint8_t*>(telem),
                     strlen(telem));
#endif
}

void mergeBleBeaconHit(const BleBeaconHit& hit) {
  uint8_t kind = 0;
  char id[44];
  char detail[48];
  if (!bleBeaconDecodeHit(hit, kind, id, sizeof(id), detail, sizeof(detail)))
    return;

  int index = beaconIndexOf(hit.addr, kind, id);
  const uint32_t now = millis();
  if (index < 0) {
    if (bleBeaconCount >= kMaxBleBeacons) return;
    index = bleBeaconCount++;
    bleBeaconEntries[index] = BleBeaconEntry();
    bleBeaconEntries[index].firstSeenMs = now;
    bleBeaconEntries[index].kind = kind;
    strncpy(bleBeaconEntries[index].addr, hit.addr,
            sizeof(bleBeaconEntries[index].addr) - 1);
    strncpy(bleBeaconEntries[index].id, id,
            sizeof(bleBeaconEntries[index].id) - 1);
  }
  BleBeaconEntry& entry = bleBeaconEntries[index];
  strncpy(entry.addr, hit.addr, sizeof(entry.addr) - 1);
  entry.addr[sizeof(entry.addr) - 1] = 0;
  strncpy(entry.detail, detail, sizeof(entry.detail) - 1);
  entry.detail[sizeof(entry.detail) - 1] = 0;
  entry.rssi = hit.rssi;
  entry.lastSeenMs = now;
  ++entry.sightings;
  if (entry.sightings == 1 || now - entry.lastTelemetryMs >= 1000) {
    entry.lastTelemetryMs = now;
    bleBeaconEmitTelemetry(entry);
  }
}

void sortBleBeacons() {
  for (int i = 0; i < bleBeaconCount - 1; ++i) {
    for (int j = i + 1; j < bleBeaconCount; ++j) {
      if (bleBeaconEntries[j].rssi > bleBeaconEntries[i].rssi) {
        BleBeaconEntry temporary = bleBeaconEntries[i];
        bleBeaconEntries[i] = bleBeaconEntries[j];
        bleBeaconEntries[j] = temporary;
      }
    }
  }
}

bool exportBleBeaconToSd() {
  if (!bleBeaconEntries) return lastBleBeaconCsvOk;
  if (!ensureSdCard()) return false;
  const String temporaryPath = String(kBleBeaconCsvPath) + ".tmp";
  SD.remove(temporaryPath.c_str());
  File file = SD.open(temporaryPath.c_str(), FILE_WRITE);
  if (!file) {
    sdReady = false;
    return false;
  }
  file.println(
      "uptime_ms,address,kind,rssi,identifier,details,first_seen_ms,"
      "last_seen_ms,sightings,gps_latitude,gps_longitude,gps_altitude_m");
  const uint32_t uptime = millis();
  const String location = gpsCsvFields();
  for (int i = 0; i < bleBeaconCount; ++i) {
    const BleBeaconEntry& entry = bleBeaconEntries[i];
    file.print(uptime);
    file.print(',');
    file.print(csvField(String(entry.addr)));
    file.print(',');
    file.print(bleBeaconKindName(entry.kind));
    file.print(',');
    file.print(static_cast<int>(entry.rssi));
    file.print(',');
    file.print(csvField(String(entry.id)));
    file.print(',');
    file.print(csvField(String(entry.detail)));
    file.print(',');
    file.print(entry.firstSeenMs);
    file.print(',');
    file.print(entry.lastSeenMs);
    file.print(',');
    file.print(entry.sightings);
    file.println(location);
  }
  file.flush();
  const bool ok = file.getWriteError() == 0;
  file.close();
  if (!ok) {
    SD.remove(temporaryPath.c_str());
    return false;
  }
  SD.remove(kBleBeaconCsvPath);
  if (!SD.rename(temporaryPath.c_str(), kBleBeaconCsvPath)) return false;
  Serial.printf("[blebeacon] wrote %d row(s) to %s\n", bleBeaconCount,
                kBleBeaconCsvPath);
  return true;
}

void drawBleBeacon() {
  currentView = View::kBleBeacon;
  display.fillScreen(kBackground);
  sortBleBeacons();
  drawHeader("BLE BEACONS",
             String(bleBeaconCount) + " beacon(s)" +
                 reconResultPageLabel(bleBeaconCount));
  const int startIdx = reconResultPage * kMenuPerPage;
  const int rows = min(kMenuPerPage, bleBeaconCount - startIdx);
  for (int i = 0; i < rows; ++i) {
    const BleBeaconEntry& entry = bleBeaconEntries[startIdx + i];
    const String title =
        String(bleBeaconKindName(entry.kind)) + " " +
        (entry.id[0] ? String(entry.id) : String(entry.addr));
    char det[64];
    snprintf(det, sizeof(det), "%d dBm  %s", static_cast<int>(entry.rssi),
             entry.detail[0] ? entry.detail : entry.addr);
    drawMenuCard(kMenuFirstY + i * kMenuRowPitch, title, det, kAccent);
  }
  if (bleBeaconCount == 0) {
    display.setTextColor(kMuted, kBackground);
    display.setCursor(scaleX(20), scaleY(145));
    display.print("Scanning for BLE beacons...");
  }
  drawReconResultFooter("Back", lastBleBeaconCsvOk ? "Saved" : "Save",
                        bleBeaconCount);
}

void startBleBeaconScan() {
  if (!stopActiveTools()) return;
  if (!ensureBleReady(false)) return;
  if (!bleBeaconEntries.allocate() || !bleBeaconHitQueue.begin()) {
    bleBeaconHitQueue.release();
    bleBeaconEntries.release();
    releaseBleMemory();
    showToolMemoryError("BLE Beacons");
    return;
  }
  bleBeaconCount = 0;
  reconResultPage = 0;
  bleBeaconStartMs = millis();
  lastBleBeaconDrawMs = 0;
  lastBleBeaconCsvOk = false;
  signalMonitorActive = false;

  NimBLEScan* scan = NimBLEDevice::getScan();
  configureBleScan(scan, &bleBeaconCallbacks, false, 80, 80, 0);
  if (!scan->start(0, false, true)) {
    bleBeaconHitQueue.release();
    bleBeaconEntries.release();
    releaseBleMemory();
    showRadioError("BLE scan could not start");
    return;
  }

  bleBeaconActive = true;
  Serial.println("[blebeacon] BLE beacon analyzer started");
  drawBleBeacon();
}

void stopBleBeacon() {
  if (!bleBeaconActive) return;
  bleBeaconActive = false;
  bleBeaconHitQueue.pause();
  NimBLEScan* scan = NimBLEDevice::getScan();
  scan->stop();
  scan->clearResults();
  releaseBleMemory();
  BleBeaconHit hit;
  while (bleBeaconHitQueue.pop(hit)) mergeBleBeaconHit(hit);
  lastBleBeaconCsvOk = exportBleBeaconToSd();
  Serial.printf("[blebeacon] stopped; %d beacon(s)\n", bleBeaconCount);
  bleBeaconHitQueue.release();
  bleBeaconEntries.release();
  bleBeaconCount = 0;
  logMemory("BLE Beacons buffers released");
}

void updateBleBeacon() {
  if (!bleBeaconActive || currentView != View::kBleBeacon) return;
  BleBeaconHit hit;
  while (bleBeaconHitQueue.pop(hit)) mergeBleBeaconHit(hit);
  const uint32_t now = millis();
  if (now - lastBleBeaconDrawMs >= kBleBeaconRedrawMs) {
    lastBleBeaconDrawMs = now;
    drawBleBeacon();
  }
}
