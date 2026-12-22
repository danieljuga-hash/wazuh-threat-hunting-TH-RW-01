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

  #### Temuan Client 01 (`172.23.2.61`)

<img width="1907" height="726" alt="image" src="https://github.com/user-attachments/assets/9a458750-01d1-4ab8-b0ec-18124e0ffe6d" />


- **Gejala awal (`L01`):** Terdeteksi `writes_observed=37` pada share `finance` (`2026-12-19 18:19:06.760459 UTC`).
- **Artefak & dampak (`L02`, `L03`, `L06`):** Ditemukan file `invoice-104.csv.akira` beserta catatan `akira_readme.txt`. File gagal dibuka dan dampak enkripsi terkonfirmasi pada sampel (`simulated-sample-validation`).
- **Batas containment (`L07`, `L18`):** Host diisolasi pukul `2026-12-19 18:19:10.122360 UTC` (`control=tabletop-only`), lalu dicek ulang dengan hasil `outcome=isolated` pada `18:19:16.433089 UTC`.

  #### Temuan Client 02 (`172.23.2.63`)

<img width="1917" height="852" alt="Screenshot 2026-12-22 213549" src="https://github.com/user-attachments/assets/df3b761d-cb8f-482b-aa04-9619e6d9df6f" />


- **Otorisasi terjadwal (`L08`):** Akun `svc_archive` dengan tiket `CRQ-LIVE-08` hanya diizinkan melakukan `read-only` dari IP `172.23.2.63` (`2026-12-19 18:19:10.659275 UTC`).
- **Anomali sesi & aktivitas tulis pasca-containment (`L10`, `L11`, `L12`, `L15`):**
  - Sesi `S-LIVE-72` dibuka oleh `svc_archive` dari IP yang **tidak sesuai izin** yaitu `172.23.2.64` menuju `172.23.2.63` pukul `18:19:11.844302 UTC` (`L10`).
  - Terdeteksi `write_ops=23` ke share `restore-staging` pukul `18:19:12.432540 UTC` (`L11`) dan dinyatakan **tidak diizinkan** (`write_not_authorized`) karena melewati batas tiket `CRQ-LIVE-08` (`L12`).
  - Saat *handover*, sesi `S-LIVE-72` masih berstatus `still-open` (`L15`, `18:19:14.687384 UTC`). Seluruh aktivitas ini terjadi **setelah** `host_isolated` Client 01 (`18:19:10.122360 UTC`).
- **Evaluasi Restore Point (`L04`, `L14`, `L16`):**
  - **`RP-LIVE-A`:** Status job selesai (`copy-completed`, `L04`), namun uji integritas **gagal** (`manifest-hash-mismatch`, `L14`).
  - **`RP-LIVE-B`:** Hasil uji hanya lolos sebagian sampel (`sample-only-pass`, `L16`), sehingga belum memenuhi syarat validasi penuh.

  #### Temuan Client 03 (`172.23.2.64`)

<img width="1907" height="782" alt="Screenshot 2026-12-22 215416" src="https://github.com/user-attachments/assets/4fd88494-5a48-49fa-a27a-98a3f041fbd3" />


- **Status sensor & agent (`L05`, `L13`):**
  - Saat pemeriksaan langsung, layanan `wazuh-agent` berstatus **`active`**.
  - `sensor_heartbeat` tercatat pukul `2026-12-19 18:19:09.012054 UTC` (`assessment=coverage-baseline`, `L05`).
  - Terdeteksi **`sensor_coverage_gap`** pukul `18:19:13.541556 UTC` (`asset=client-03`, `coverage=partial`, `L13`), sehingga belum seluruh aktivitas bisa dikaitkan langsung dengan proses tertentu tanpa bukti tambahan.
- **Aktivitas jaringan & pengikatan IP (`L09`, `L17`):**
  - **`network_service_discovery_observed` (`L09`, `18:19:11.203161 UTC`):** Terdeteksi aktivitas *service discovery* dari `origin=172.23.2.64` ke 3 tujuan (`distinct_destinations=3`, `distinct_services=5`) dengan status **`approved_scan=false`**.
  - **`asset_ip_binding_verified` (`L17`, `18:19:15.838078 UTC`):** IP `172.23.2.64` terverifikasi cocok dengan aset `client-03` (`result=inventory-and-lease-match`). Ini mengonfirmasi bahwa sesi tulis tanpa izin `S-LIVE-72` di Client 02 berasal dari host ini.
- **Status proses & koneksi aktif:** `ps` dan `ss` hanya menunjukkan kondisi VM saat pemeriksaan (hanya koneksi SSH aktif dari `10.11.0.156:57076` ke `172.23.2.64:22`).

### 2. OSINT & Hipotesis
- Mencari indikator nama catatan dan ekstensi file dari `artifact_name_observed` di sumber publik resmi (`fbi.gov`, `cisa.gov`).
- Menyusun dua hipotesis:
  1. Dugaan keluarga ransomware beserta tingkat keyakinannya (*confidence level*).
  2. Dugaan aktivitas tulis di luar izin pasca-containment (diuji terhadap kemungkinan job backup yang sah).

### 3. Validasi di Wazuh Discover (DQL)
Menggunakan tenant `th-lab` dan data view `wazuh-events-v5-system-activity`:

**Q1 — Baseline & Sumber Ingest**
```text
  event.dataset: "th-rw-live" AND message: "THRWLIVE20261219T181906Z" AND wazuh.protocol.location: "journald"
```
<img width="1917" height="862" alt="Screenshot 2026-12-22 222047" src="https://github.com/user-attachments/assets/e39cd984-54a1-4c3b-b0a4-5b4474101c9a" />

## Ringkasan Temuan & Keputusan Recovery

| Host | Event ID | Temuan Utama | Implikasi |
| :--- | :--- | :--- | :--- |
| **Client 01** (`172.23.2.61`) | `L01`, `L02`, `L03`, `L06`, `L07`, `L18` | `writes_observed=37` di share `finance`, file `invoice-104.csv.akira` dan catatan `akira_readme.txt` gagal dibuka, dampak enkripsi terkonfirmasi (`simulated-sample-validation`). Isolasi tercatat pukul `18:19:10 UTC` (`control=tabletop-only`), cek ulang berstatus `outcome=isolated`. | Indikator mengarah ke dugaan ransomware Akira; waktu `18:19:10 UTC` menjadi batas uji aktivitas pasca-containment. |
| **Client 02** (`172.23.2.63`) | `L04`, `L08`, `L10`, `L11`, `L12`, `L14`, `L15`, `L16` | Tiket `CRQ-LIVE-08` hanya mengizinkan `svc_archive` (`read-only`) dari `172.23.2.63`. Sesi `S-LIVE-72` justru dibuka dari `172.23.2.64` dengan `write_ops=23` ke `restore-staging` (`write_not_authorized`) dan masih `still-open` saat handover. `RP-LIVE-A` gagal hash (`manifest-hash-mismatch`), `RP-LIVE-B` baru lolos sampel (`sample-only-pass`). | Aktivitas tulis ilegal terjadi **setelah** isolasi Client 01 dan belum ada *restore point* yang lolos validasi penuh. |
| **Client 03** (`172.23.2.64`) | `L05`, `L09`, `L13`, `L17` | Terdeteksi *service discovery* (`distinct_destinations=3`, `distinct_services=5`, `approved_scan=false`) dari `172.23.2.64`. Pengikatan IP terverifikasi milik `client-03` (`inventory-and-lease-match`), namun cakupan sensor masih sebagian (`represented_coverage=partial`). | Sumber aktivitas tulis ilegal di Client 02 berasal dari host ini, dan masih ada *visibility gap* pada telemetri. |

### Keputusan Akhir Handover IR: **NO-GO**

Layanan **belum layak dipulihkan (`NO-GO`)** berdasarkan tiga bukti utama:
1. **Aktivitas pasca-containment masih terbuka:** Sesi tulis tanpa izin `S-LIVE-72` dari `client-03` (`172.23.2.64`) ke share `restore-staging` di `client-02` masih berstatus `still-open` saat handover (`L15`).
2. **Integritas backup belum terjamin:** `RP-LIVE-A` gagal verifikasi (`manifest-hash-mismatch`, `L14`) dan `RP-LIVE-B` baru lolos uji sebagian sampel (`sample-only-pass`, `L16`).
3. **Cakupan sensor belum penuh:** `client-03` masih memiliki `represented_coverage=partial` (`L13`), sehingga risiko pergerakan lateral belum bisa sepenuhnya dieliminasi.

### Langkah Rekomendasi Sebelum Recovery
1. Tutup paksa sesi `S-LIVE-72` dan isolasi `client-03` (`172.23.2.64`) dari jaringan.
2. Rotasi kredensial akun `svc_archive` dan batasi izin akses hanya sesuai tiket `CRQ-LIVE-08`.
3. Lakukan validasi integritas penuh pada `RP-LIVE-B` di lingkungan terisolasi sebelum menentukan *restore point* yang aman.
4. Perbaiki cakupan sensor pada `client-03` agar seluruh proses dan koneksi jaringan tercatat penuh di Wazuh.

[Lihat data mentah hasil ekspor Wazuh (CSV)](./opensearch_export_2026-12-22.csv)
