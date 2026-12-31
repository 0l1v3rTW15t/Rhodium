// AWOKxDAG — passive Drone Remote ID (ASTM F3411) BLE scanner
// (compiled as part of the sketch; see awok_common.h)
//
// Continuous passive BLE scan. ASTM F3411 Bluetooth 4 (legacy) advertisements
// use service data UUID 0xFFFA; after the UUID comes the Open Drone ID
// application code (0x0D), a message counter, then one or more 25-byte ODID
// messages (or a Message Pack). NimBLE returns service data with the UUID
// stripped, so the payload starts at the application code.
// Passive: never transmits.

constexpr uint8_t kDroneIdAppCode = 0x0D;
constexpr uint8_t kDroneIdMessageSize = 25;

ToolBuffer<DroneIdEntry, kMaxDroneIds> droneIdEntries;
int droneIdCount = 0;
ToolQueue<DroneIdHit, kDroneIdHitQueueSlots> droneIdHitQueue;
uint32_t droneIdStartMs = 0;
uint32_t lastDroneIdDrawMs = 0;

uint16_t droneReadU16Le(const uint8_t* bytes) {
  return static_cast<uint16_t>(bytes[0]) |
         static_cast<uint16_t>(bytes[1] << 8);
}

uint32_t droneReadU32Le(const uint8_t* bytes) {
  return static_cast<uint32_t>(bytes[0]) |
         (static_cast<uint32_t>(bytes[1]) << 8) |
         (static_cast<uint32_t>(bytes[2]) << 16) |
         (static_cast<uint32_t>(bytes[3]) << 24);
}

int32_t droneReadI32Le(const uint8_t* bytes) {
  return static_cast<int32_t>(droneReadU32Le(bytes));
}

void droneCopyText(char* destination, size_t destinationSize,
                   const uint8_t* source, size_t sourceSize) {
  if (destinationSize == 0) return;
  const size_t copyLength = sourceSize < destinationSize - 1
                                ? sourceSize
                                : destinationSize - 1;
  size_t length = 0;
  while (length < copyLength && source[length] != 0) ++length;
  memcpy(destination, source, length);
  destination[length] = 0;
}

bool droneIdCoordinatesValid(int32_t latitudeE7, int32_t longitudeE7) {
  if (latitudeE7 < -900000000 || latitudeE7 > 900000000 ||
      longitudeE7 < -1800000000 || longitudeE7 > 1800000000)
    return false;
  return latitudeE7 != 0 || longitudeE7 != 0;
}

bool droneIdDecodeMessage(const uint8_t* message, size_t length,
                          DroneIdRecord& record) {
  if (!message || length < kDroneIdMessageSize) return false;
  const uint8_t type = message[0] >> 4;
  switch (type) {
    case 0:  // Basic ID
      record.idType = message[1] >> 4;
      record.uaType = message[1] & 0x0F;
      droneCopyText(record.uasId, sizeof(record.uasId), message + 2, 20);
      record.hasUasId = record.uasId[0] != 0;
      record.messageMask |= 0x01;
      return true;
    case 1: {  // Location / Vector
      record.operationalStatus = message[1] >> 4;
      const bool highSpeed = (message[1] & 0x01) != 0;
      const bool westDirection = (message[1] & 0x02) != 0;
      record.heightIsAboveGround = (message[1] & 0x04) != 0;
      record.directionDeg = static_cast<uint16_t>(message[2]) +
                            (westDirection ? 180U : 0U);
      record.horizontalSpeedMps =
          highSpeed ? static_cast<float>(message[3]) * 0.75f + 63.75f
                    : static_cast<float>(message[3]) * 0.25f;
      record.verticalSpeedMps = static_cast<int8_t>(message[4]) * 0.5f;
      record.latitudeE7 = droneReadI32Le(message + 5);
      record.longitudeE7 = droneReadI32Le(message + 9);
      record.altitudePressureM =
          droneReadU16Le(message + 13) * 0.5f - 1000.0f;
      record.altitudeGeoM = droneReadU16Le(message + 15) * 0.5f - 1000.0f;
      record.heightM = droneReadU16Le(message + 17) * 0.5f - 1000.0f;
      record.locationTimestampDeciseconds = droneReadU16Le(message + 21);
      record.hasLocation =
          droneIdCoordinatesValid(record.latitudeE7, record.longitudeE7);
      record.messageMask |= 0x02;
      return true;
    }
    case 3:  // Self-ID
      droneCopyText(record.description, sizeof(record.description), message + 2,
                    23);
      record.hasDescription = record.description[0] != 0;
      record.messageMask |= 0x04;
      return true;
    case 4: {  // System
      record.operatorLatitudeE7 = droneReadI32Le(message + 2);
      record.operatorLongitudeE7 = droneReadI32Le(message + 6);
      record.hasOperatorLocation = droneIdCoordinatesValid(
          record.operatorLatitudeE7, record.operatorLongitudeE7);
      record.messageMask |= 0x08;
      return true;
    }
    case 5:  // Operator ID
      droneCopyText(record.operatorId, sizeof(record.operatorId), message + 2,
                    20);
      record.hasOperatorId = record.operatorId[0] != 0;
      record.messageMask |= 0x10;
      return true;
    default:
      return false;
  }
}

bool droneIdDecodePayload(const uint8_t* payload, size_t length,
                          DroneIdRecord& record) {
  if (length == 0) return false;
  const uint8_t type = payload[0] >> 4;
  if (type != 15) return droneIdDecodeMessage(payload, length, record);
  if (length < 3 || payload[1] != kDroneIdMessageSize || payload[2] == 0)
    return false;
  const size_t required =
      3 + static_cast<size_t>(payload[2]) * kDroneIdMessageSize;
  if (required > length) return false;
  bool decoded = false;
  for (uint8_t i = 0; i < payload[2]; ++i) {
    decoded |= droneIdDecodeMessage(
        payload + 3 + static_cast<size_t>(i) * kDroneIdMessageSize,
        kDroneIdMessageSize, record);
  }
  return decoded;
}

class DroneIdCallbacks : public NimBLEScanCallbacks {
 public:
  void onResult(const NimBLEAdvertisedDevice* device) override {
    const uint32_t generation = droneIdHitQueue.generation();
    if (!generation) return;
    for (int i = 0; i < device->getServiceDataCount(); ++i) {
      if (device->getServiceDataUUID(i) !=
          NimBLEUUID(static_cast<uint16_t>(0xFFFA)))
        continue;
      const std::string sdata = device->getServiceData(i);
      if (sdata.length() < 2) continue;
      DroneIdHit hit;
      const std::string addrStr = device->getAddress().toString();
      const int n = min(static_cast<int>(addrStr.length()),
                        static_cast<int>(sizeof(hit.addr)) - 1);
      memcpy(hit.addr, addrStr.c_str(), n);
      hit.addr[n] = 0;
      hit.rssi = static_cast<int8_t>(device->getRSSI());
      hit.len = static_cast<uint8_t>(
          min(sdata.length(), sizeof(hit.data)));
      memcpy(hit.data, sdata.data(), hit.len);
      droneIdHitQueue.push(hit, generation);
    }
  }
};

DroneIdCallbacks droneIdCallbacks;

int droneIdIndexOfAddr(const char* addr) {
  for (int i = 0; i < droneIdCount; ++i) {
    if (strcmp(droneIdEntries[i].addr, addr) == 0) return i;
  }
  return -1;
}

int droneIdIndexOfUasId(const char* uasId) {
  for (int i = 0; i < droneIdCount; ++i) {
    if (droneIdEntries[i].hasUasId &&
        strcmp(droneIdEntries[i].uasId, uasId) == 0)
      return i;
  }
  return -1;
}

void droneIdEmitTelemetry(const DroneIdEntry& entry) {
  char telem[200];
  snprintf(telem, sizeof(telem),
           "$DRONEID,%s,%s,%s,%d,%.7f,%.7f,%.1f,%.1f,%.1f,%u,%s",
           entry.addr, entry.uasId, entry.operatorId,
           static_cast<int>(entry.rssi), entry.latitudeE7 / 10000000.0,
           entry.longitudeE7 / 10000000.0,
           static_cast<double>(entry.altitudeGeoM),
           static_cast<double>(entry.heightM),
           static_cast<double>(entry.horizontalSpeedMps),
           static_cast<unsigned>(entry.directionDeg), entry.description);
  Serial.println(telem);
#ifdef AWOK_HEADLESS
  bridgeNotifyResult(kSourceDroneId, reinterpret_cast<const uint8_t*>(telem),
                     strlen(telem));
#endif
}

void mergeDroneIdHit(const DroneIdHit& hit) {
  if (hit.len < 2 || hit.data[0] != kDroneIdAppCode) return;
  DroneIdRecord record = {};
  if (!droneIdDecodePayload(hit.data + 2, hit.len - 2, record)) return;

  int index = droneIdIndexOfAddr(hit.addr);
  if (record.hasUasId) {
    const int uasIndex = droneIdIndexOfUasId(record.uasId);
    if (uasIndex >= 0) index = uasIndex;
  }
  const uint32_t now = millis();
  if (index < 0) {
    if (droneIdCount >= kMaxDroneIds) return;
    index = droneIdCount++;
    droneIdEntries[index] = DroneIdEntry();
    droneIdEntries[index].firstSeenMs = now;
  }
  DroneIdEntry& entry = droneIdEntries[index];
  strncpy(entry.addr, hit.addr, sizeof(entry.addr) - 1);
  entry.addr[sizeof(entry.addr) - 1] = 0;
  entry.rssi = hit.rssi;
  entry.lastSeenMs = now;
  ++entry.sightings;
  entry.messageMask |= record.messageMask;

  if (record.messageMask & 0x01) {
    entry.idType = record.idType;
    entry.uaType = record.uaType;
    if (record.hasUasId) {
      strncpy(entry.uasId, record.uasId, sizeof(entry.uasId) - 1);
      entry.uasId[sizeof(entry.uasId) - 1] = 0;
      entry.hasUasId = true;
    }
  }
  if (record.messageMask & 0x02) {
    entry.operationalStatus = record.operationalStatus;
    entry.heightIsAboveGround = record.heightIsAboveGround;
    entry.directionDeg = record.directionDeg;
    entry.horizontalSpeedMps = record.horizontalSpeedMps;
    entry.verticalSpeedMps = record.verticalSpeedMps;
    entry.latitudeE7 = record.latitudeE7;
    entry.longitudeE7 = record.longitudeE7;
    entry.altitudePressureM = record.altitudePressureM;
    entry.altitudeGeoM = record.altitudeGeoM;
    entry.heightM = record.heightM;
    entry.hasLocation = record.hasLocation;
  }
  if (record.messageMask & 0x04) {
    strncpy(entry.description, record.description,
            sizeof(entry.description) - 1);
    entry.description[sizeof(entry.description) - 1] = 0;
    entry.hasDescription = record.hasDescription;
  }
  if (record.messageMask & 0x08) {
    entry.operatorLatitudeE7 = record.operatorLatitudeE7;
    entry.operatorLongitudeE7 = record.operatorLongitudeE7;
    entry.hasOperatorLocation = record.hasOperatorLocation;
  }
  if (record.messageMask & 0x10) {
    strncpy(entry.operatorId, record.operatorId,
            sizeof(entry.operatorId) - 1);
    entry.operatorId[sizeof(entry.operatorId) - 1] = 0;
    entry.hasOperatorId = record.hasOperatorId;
  }

  if (entry.sightings == 1 || now - entry.lastTelemetryMs >= 1000) {
    entry.lastTelemetryMs = now;
    droneIdEmitTelemetry(entry);
  }
}

void sortDroneIds() {
  for (int i = 0; i < droneIdCount - 1; ++i) {
    for (int j = i + 1; j < droneIdCount; ++j) {
      if (droneIdEntries[j].rssi > droneIdEntries[i].rssi) {
        DroneIdEntry temporary = droneIdEntries[i];
        droneIdEntries[i] = droneIdEntries[j];
        droneIdEntries[j] = temporary;
      }
    }
  }
}

bool exportDroneIdToSd() {
  if (!droneIdEntries) return lastDroneIdCsvOk;
  if (!ensureSdCard()) return false;
  const String temporaryPath = String(kDroneIdCsvPath) + ".tmp";
  SD.remove(temporaryPath.c_str());
  File file = SD.open(temporaryPath.c_str(), FILE_WRITE);
  if (!file) {
    sdReady = false;
    return false;
  }
  file.println(
      "uptime_ms,address,uas_id,operator_id,description,id_type,ua_type,"
      "operational_status,rssi,latitude,longitude,altitude_geo_m,"
      "altitude_pressure_m,height_m,horizontal_speed_mps,"
      "vertical_speed_mps,direction_deg,operator_latitude,"
      "operator_longitude,first_seen_ms,last_seen_ms,sightings,"
      "gps_latitude,gps_longitude,gps_altitude_m");
  const uint32_t uptime = millis();
  const String location = gpsCsvFields();
  for (int i = 0; i < droneIdCount; ++i) {
    const DroneIdEntry& entry = droneIdEntries[i];
    file.print(uptime);
    file.print(',');
    file.print(csvField(String(entry.addr)));
    file.print(',');
    file.print(csvField(String(entry.uasId)));
    file.print(',');
    file.print(csvField(String(entry.operatorId)));
    file.print(',');
    file.print(csvField(String(entry.description)));
    file.print(',');
    file.print(entry.idType);
    file.print(',');
    file.print(entry.uaType);
    file.print(',');
    file.print(entry.operationalStatus);
    file.print(',');
    file.print(static_cast<int>(entry.rssi));
    file.print(',');
    file.print(entry.latitudeE7 / 10000000.0, 7);
    file.print(',');
    file.print(entry.longitudeE7 / 10000000.0, 7);
    file.print(',');
    file.print(entry.altitudeGeoM, 1);
    file.print(',');
    file.print(entry.altitudePressureM, 1);
    file.print(',');
    file.print(entry.heightM, 1);
    file.print(',');
    file.print(entry.horizontalSpeedMps, 2);
    file.print(',');
    file.print(entry.verticalSpeedMps, 2);
    file.print(',');
    file.print(entry.directionDeg);
    file.print(',');
    file.print(entry.operatorLatitudeE7 / 10000000.0, 7);
    file.print(',');
    file.print(entry.operatorLongitudeE7 / 10000000.0, 7);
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
  SD.remove(kDroneIdCsvPath);
  if (!SD.rename(temporaryPath.c_str(), kDroneIdCsvPath)) return false;
  Serial.printf("[droneid] wrote %d row(s) to %s\n", droneIdCount,
                kDroneIdCsvPath);
  return true;
}

void drawDroneId() {
  currentView = View::kDroneId;
  display.fillScreen(kBackground);
  sortDroneIds();
  drawHeader("DRONE REMOTE ID",
             String(droneIdCount) + " drone(s)" +
                 reconResultPageLabel(droneIdCount));
  const int startIdx = reconResultPage * kMenuPerPage;
  const int rows = min(kMenuPerPage, droneIdCount - startIdx);
  for (int i = 0; i < rows; ++i) {
    const DroneIdEntry& entry = droneIdEntries[startIdx + i];
    const String title = entry.hasUasId ? String("UAS ") + entry.uasId
                                        : String("Drone ") + entry.addr;
    char det[64];
    if (entry.hasLocation) {
      snprintf(det, sizeof(det), "%d dBm  %.4f,%.4f",
               static_cast<int>(entry.rssi),
               entry.latitudeE7 / 10000000.0,
               entry.longitudeE7 / 10000000.0);
    } else {
      snprintf(det, sizeof(det), "%d dBm  no location",
               static_cast<int>(entry.rssi));
    }
    drawMenuCard(kMenuFirstY + i * kMenuRowPitch, title, det, kAccent);
  }
  if (droneIdCount == 0) {
    display.setTextColor(kMuted, kBackground);
    display.setCursor(scaleX(20), scaleY(145));
    display.print("Scanning for Open Drone ID...");
  }
  drawReconResultFooter("Back", lastDroneIdCsvOk ? "Saved" : "Save",
                        droneIdCount);
}

void startDroneIdScan() {
  if (!stopActiveTools()) return;
  if (!ensureBleReady(false)) return;
  if (!droneIdEntries.allocate() || !droneIdHitQueue.begin()) {
    droneIdHitQueue.release();
    droneIdEntries.release();
    releaseBleMemory();
    showToolMemoryError("Drone Remote ID");
    return;
  }
  droneIdCount = 0;
  reconResultPage = 0;
  droneIdStartMs = millis();
  lastDroneIdDrawMs = 0;
  lastDroneIdCsvOk = false;
  signalMonitorActive = false;

  NimBLEScan* scan = NimBLEDevice::getScan();
  configureBleScan(scan, &droneIdCallbacks, false, 80, 80, 0);
  if (!scan->start(0, false, true)) {
    droneIdHitQueue.release();
    droneIdEntries.release();
    releaseBleMemory();
    showRadioError("BLE scan could not start");
    return;
  }

  droneIdActive = true;
  Serial.println("[droneid] BLE Remote ID scanner started");
  drawDroneId();
}

void stopDroneId() {
  if (!droneIdActive) return;
  droneIdActive = false;
  droneIdHitQueue.pause();
  NimBLEScan* scan = NimBLEDevice::getScan();
  scan->stop();
  scan->clearResults();
  releaseBleMemory();
  DroneIdHit hit;
  while (droneIdHitQueue.pop(hit)) mergeDroneIdHit(hit);
  lastDroneIdCsvOk = exportDroneIdToSd();
  Serial.printf("[droneid] stopped; %d drone(s)\n", droneIdCount);
  droneIdHitQueue.release();
  droneIdEntries.release();
  droneIdCount = 0;
  logMemory("Drone ID buffers released");
}

void updateDroneId() {
  if (!droneIdActive || currentView != View::kDroneId) return;
  DroneIdHit hit;
  while (droneIdHitQueue.pop(hit)) mergeDroneIdHit(hit);
  const uint32_t now = millis();
  if (now - lastDroneIdDrawMs >= kDroneIdRedrawMs) {
    lastDroneIdDrawMs = now;
    drawDroneId();
  }
}
