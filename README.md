# wazuh-threat-hunting-TH-RW-01
Dokumentasi Threat Hunting dan Recovery Decision (GO/NO-GO) menggunakan Wazuh SIEM, SSH/journalctl, dan OSINT (TH-RW-01 Live).

# TH-RW-01 Live: Threat Hunting & Recovery Decision (Wazuh)

Dokumentasi latihan **Threat Hunting** dan penentuan keputusan **Recovery (GO/NO-GO)** menggunakan **Wazuh SIEM**, forensik manual melalui **SSH (`journalctl`)**, serta analisis **OSINT**.

> **Disclaimer:** Seluruh data dan log pada latihan ini merupakan skenario simulasi (`exercise=simulation`). File konfigurasi VPN, kredensial, dan sertifikat laboratorium sengaja tidak disertakan dalam repositori ini.

## 📌 Informasi Latihan
- **Run ID:** `THRWLIVE20261219T181906Z`
- **Jendela Waktu (Discover):** `2026-12-19 18:19:00 – 18:21:00 UTC` (`2026-12-20 01:19:00 – 01:21:00 WIB`)
- **Sumber Log:** `journald` Linux yang dikirim melalui Wazuh Agent (`event.dataset: "th-rw-live"`)
- **Tools:** SSH, `journalctl`, Wazuh Dashboard (Discover / DQL), OSINT, MITRE ATT&CK

## 🎯 Skenario
Tim Incident Response (IR) melaporkan adanya anomali perubahan file dan tindakan *containment* pada salah satu VM. Investigasi dilakukan terhadap tiga host (`client-01`, `client-02`, `client-03`) untuk:
1. Memastikan gejala awal dan batas waktu *containment*.
2. Memvalidasi sesi *share*, otorisasi tiket, serta kesiapan *restore point*.
3. Memeriksa asal koneksi dan celah cakupan sensor (*visibility gap*).
4. Menyusun hipotesis keluarga ransomware & memutuskan status layanan (**GO / NO-GO**).

## 🔍 Langkah Investigasi

### 1. Forensik Manual via SSH
Pemeriksaan dilakukan langsung pada masing-masing VM menggunakan `journalctl` berdasarkan `RUN=THRWLIVE20261219T181906Z`.

- **Client 01 (Gejala Awal & Containment)**
  - Memeriksa event `file_`, `artifact_`, `business_`, `encryption_`, `host_`, dan `isolation_`.
  - Mencatat waktu `host_isolated` dalam format `short-iso-precise` sebagai batas waktu pengujian aktivitas pasca-containment.
- **Client 02 (Sesi Share, Izin & Restore)**
  - Membandingkan `scheduled_read` (akun, IP yang diizinkan, tiket) dengan aktivitas pada log `share_`.
  - Mengevaluasi status job, hasil uji integritas, dan cakupan uji pada setiap *restore point*.
- **Client 03 (Asal Koneksi & Cakupan Sensor)**
  - Memeriksa `sensor_`, `network_`, `asset_ip_binding_verified`, serta status layanan `wazuh-agent` (`systemctl`, `ps`, `ss`).

### 2. OSINT & Hipotesis
- Mencari indikator nama catatan dan ekstensi file dari `artifact_name_observed` di sumber publik resmi (`fbi.gov`, `cisa.gov`).
- Menyusun dua hipotesis:
  1. Dugaan keluarga ransomware beserta tingkat keyakinannya (*confidence level*).
  2. Dugaan aktivitas tulis di luar izin pasca-containment (diuji terhadap kemungkinan job backup yang sah).

### 3. Validasi di Wazuh Discover (DQL)
Menggunakan tenant `th-lab` dan data view `wazuh-events-v5-system-activity`:

- **Q1 — Baseline & Sumber Ingest**
  ```text
  event.dataset: "th-rw-live" AND message: "THRWLIVE20261219T181906Z" AND wazuh.protocol.location: "journald"
