# RAT Flea Cortex — real PCAP decode-and-validate report

> Copyright 2026 Sudheer Kumar. Licensed under Apache-2.0 (see LICENSE).

**Source corpus:** conduitscope tests/real_captures (Apache-2.0; github.com/jkobierczynski/conduitscope) — decoded locally, not redistributed  
**What this is:** each row is a REAL capture decoded to RAT Flea Cortex normalized telemetry and run through the engine. This records metadata (sha256, protocol, decode status, detections) only — **no packet payloads and no captures are stored in this repository** (see `samples/PROVENANCE.md`).

**Totals:** 57 captures · 53 decoded to app-layer · 17063 packets · 5377 RAT Flea Cortex events · 171 detections.

| Capture | sha256 (16) | status | pkts | events | protocol(s) | fclass | detections |
|---|---|---|---|---|---|---|---|
| bacnet/ICS-OT-Network-001-bacnet-excerpt.pcap | `8b31cb1cf8ec345a` | decoded | 54 | 54 | bacnet | - | CTX-BASE-02 |
| dnp3/dnp3_malformed.pcap | `6a7cf45527b7e7bd` | decoded | 198 | 198 | dnp3 | read,write | CTX-BASE-01 CTX-BASE-02 CTX-DNFC-4 CTX-FC-03 |
| dnp3/dnp3_read.pcap | `66f460ea8d274085` | decoded | 8 | 8 | dnp3 | read | CTX-BASE-01 CTX-BASE-02 |
| dnp3/dnp3_read_request.pcap | `765717637e8c2105` | decoded | 13 | 11 | dnp3 | - | CTX-BASE-02 |
| dnp3/dnp3_request_link.pcap | `a4e05d73098577f5` | decoded | 10 | 10 | dnp3 | - | CTX-BASE-02 |
| dnp3/dnp3_request_link_status.pcap | `5ec72214afd7fecb` | decoded | 8 | 8 | dnp3 | - | CTX-BASE-02 |
| dnp3/dnp3_select_operate.pcap | `9cc5c193218d78af` | decoded | 12 | 12 | dnp3 | write | CTX-BASE-01 CTX-BASE-02 CTX-DNFC-4 CTX-FC-03 |
| dnp3/dnp3_select_operate_request.pcap | `e35329534d279384` | decoded | 10 | 10 | dnp3 | - | CTX-BASE-02 |
| dnp3/dnp3_test_data_part1.pcap | `71779cac342a37b4` | decoded | 181 | 181 | dnp3 | admin,config,read,write | CTX-BASE-01 CTX-BASE-02 CTX-DNFC-13 CTX-DNFC-14 CTX-DNFC-18 CTX-DNFC-2 CTX-DNFC-21 CTX-FC-02 CTX-FC-03 CTX-FC-05 |
| dnp3/dnp3_test_data_part2.pcap | `cb7de30363a64f1a` | decoded | 33 | 33 | dnp3 | read,write | CTX-BASE-01 CTX-BASE-02 CTX-FC-03 |
| dnp3/dnp3_write.pcap | `b8aeabece2584bb6` | decoded | 8 | 8 | dnp3 | write | CTX-BASE-01 CTX-BASE-02 CTX-DNFC-2 CTX-FC-03 |
| dnp3/dnp3_write_request.pcap | `bf0f24c2b8586c5e` | decoded | 11 | 11 | dnp3 | - | CTX-BASE-02 |
| enip/enip_list_identity.pcap | `0ba6c01fde28912e` | decoded | 11 | 11 | enipcip | - | CTX-BASE-02 |
| enip/ethernetip_cip_explicit_messaging.pcap | `0b9566e6be1cf73a` | decoded | 450 | 450 | enipcip | - | CTX-BASE-02 |
| ethercat/ICS-Ethercat-001.pcap | `c2c5699ebed47a57` | decoded | 986 | 600 | EtherCAT | - | CTX-BASE-02 |
| goose/goose_demo_full_fields.pcap | `41cb05f4c7843b88` | decoded | 1 | 1 | goose | monitor | CTX-BASE-01 CTX-BASE-02 |
| goose/goose_ge_f650_retransmissions.pcap | `746619df546905fe` | decoded | 8 | 8 | goose | monitor | CTX-BASE-01 CTX-BASE-02 |
| goose/sample_file_goose.pcap | `7d0ab6ea4580e337` | decoded | 451 | 451 | goose | monitor | CTX-BASE-01 CTX-BASE-02 |
| goose/sample_file_mms_and_goose.pcap | `50e405f9dbca335d` | decoded | 301 | 67 | goose,mms | monitor,read | CTX-BASE-01 CTX-BASE-02 |
| hartip/hart_ip.pcapng | `dda914bff86358ca` | decoded | 116 | 42 | HART-IP | - | CTX-BASE-02 |
| iec104/iec104_090813_diverse.pcap | `07b9a0879dc83e42` | decoded | 173 | 172 | iec104 | recon,write | CTX-104FC-100 CTX-104FC-45 CTX-104FC-46 CTX-104FC-50 CTX-BASE-01 CTX-BASE-02 CTX-FC-03 CTX-FC-06 CTX-SEQ-01 |
| iec104/iec104_test_dissect.pcap | `292c18a8765db3b1` | decoded | 147 | 147 | iec104 | config,recon,write | CTX-104FC-100 CTX-104FC-103 CTX-104FC-45 CTX-104FC-46 CTX-BASE-01 CTX-BASE-02 CTX-FC-03 CTX-FC-05 CTX-FC-06 CTX-SEQ-01 |
| iec104/iec104_wireshark_wiki.pcap | `a78aa971adc51e54` | decoded | 105 | 105 | iec104 | recon,write | CTX-104FC-100 CTX-104FC-45 CTX-104FC-46 CTX-104FC-50 CTX-BASE-01 CTX-BASE-02 CTX-FC-03 CTX-FC-06 CTX-SEQ-01 |
| iec104/industroyer2_station1.pcap | `8cc8fdf76bc45aad` | decoded | 140 | 140 | iec104 | recon,write | CTX-104FC-100 CTX-104FC-46 CTX-BASE-01 CTX-BASE-02 CTX-FC-03 CTX-FC-06 CTX-SEQ-01 |
| iec104/industroyer2_station2.pcap | `85657cddf5cb5d7d` | decoded | 86 | 86 | iec104 | recon,write | CTX-104FC-100 CTX-104FC-46 CTX-BASE-01 CTX-BASE-02 CTX-FC-03 CTX-FC-06 CTX-SEQ-01 |
| iec104/industroyer2_station3.pcap | `71f960c63ecbaa90` | decoded | 324 | 324 | iec104 | recon,write | CTX-104FC-100 CTX-104FC-45 CTX-104FC-46 CTX-BASE-01 CTX-BASE-02 CTX-FC-03 CTX-FC-06 CTX-SEQ-01 |
| igmp/plant1_igmp_only.pcap | `c90c11df099441e1` | no_app_pdu | 12 | 0 | - | - | - |
| mms/iec61850_read.pcap | `81ac83a1ec8a4091` | decoded | 20 | 7 | mms | read | CTX-BASE-01 CTX-BASE-02 |
| mms/libiec61850_loopback_capture.pcap | `c9254177f2683545` | decoded | 224 | 133 | mms | read | CTX-BASE-01 CTX-BASE-02 |
| mms/mms-cancelRequest.pcap | `db11493d82456b9c` | decoded | 20 | 1 | mms | - | CTX-BASE-02 |
| mms/mms-takeControl.pcap | `54a4255c7674b7d2` | decoded | 24 | 3 | mms | - | CTX-BASE-02 |
| modbus/modbus_read_holding_registers.pcap | `9e055a2d15a8e447` | decoded | 102 | 102 | modbus | read | CTX-BASE-01 CTX-BASE-02 CTX-WIN-01 |
| modbus/modbus_test_data_part1.pcap | `94942b3d01481071` | decoded | 118 | 118 | modbus | diagnostic,read,recon,write | CTX-BASE-01 CTX-BASE-02 CTX-FC-03 CTX-FC-06 CTX-MBFC-43 CTX-SEQ-01 |
| modbus/modbus_test_data_part2.pcap | `f7cca627fe9b740b` | decoded | 350 | 350 | modbus | admin,diagnostic,read,recon,write | CTX-BASE-01 CTX-BASE-02 CTX-FC-02 CTX-FC-03 CTX-FC-06 CTX-MBFC-15 CTX-MBFC-16 CTX-MBFC-21 CTX-MBFC-22 CTX-MBFC-23 CTX-MBFC-43 CTX-MBFC-90 CTX-SEQ-01 CTX-SEQ-02 CTX-WIN-01 |
| mqtt/mqtt_packets.pcapng | `7bb9aa875518bae6` | decoded | 19 | 19 | MQTT | - | CTX-BASE-02 |
| mqtt/mqtt_packets_RedHat61_tcpdump.pcap | `040c984f7a4bdaad` | no_app_pdu | 2 | 0 | - | - | - |
| mqtt/mqtt_packets_tcpdump.pcap | `784098a83341dc40` | decoded | 19 | 19 | MQTT | - | CTX-BASE-02 |
| opcua/opc-ua-ap-method-wireshark-freeze.pcap | `2a7bc18fc97829db` | no_app_pdu | 90 | 0 | - | - | - |
| profinet/profinet_change_ip_using_dcp.pcap | `aaba0d1492ca2cae` | decoded | 6 | 4 | profinet | - | CTX-BASE-02 |
| profinet/profinet_rt_identify_requests.pcap | `55ceb6e5c1ca1490` | decoded | 14 | 14 | profinet | - | CTX-BASE-02 |
| s7comm/s7comm_1200_hmi.pcap | `b38ccaf183673619` | decoded | 79 | 39 | mms | read | CTX-BASE-01 CTX-BASE-02 |
| s7comm/s7comm_1200_uploading_ob1_tiav12.pcap | `73e4b36469447e0f` | decoded | 149 | 90 | mms | read | CTX-BASE-01 CTX-BASE-02 |
| s7comm/s7comm_1200sym_real_polling.pcap | `17387ad65b1682e4` | decoded | 40 | 24 | s7comm | read | CTX-BASE-01 CTX-BASE-02 |
| s7comm/s7comm_download_db1_with_password_request.pcap | `5aaed04c0d443c2e` | decoded | 82 | 32 | mms,s7comm | admin,program | CTX-B-03 CTX-BASE-01 CTX-BASE-02 CTX-BL-03 CTX-FC-01 CTX-FC-02 CTX-P-01 CTX-P-02 |
| s7comm/s7comm_downloading_block_db1.pcap | `48725bd1af7b7788` | decoded | 93 | 54 | mms,s7comm | admin,program | CTX-B-03 CTX-BASE-01 CTX-BASE-02 CTX-BL-03 CTX-FC-01 CTX-FC-02 CTX-P-01 CTX-P-02 |
| s7comm/s7comm_plus_1511_db3_var1_hmi.pcap | `0d2ad8fafb482340` | decoded | 49 | 25 | mms | read | CTX-BASE-01 CTX-BASE-02 |
| s7comm/s7comm_plus_1511_opc_request_all_types.pcap | `19a7da2fa329aabf` | decoded | 67 | 30 | mms | read | CTX-BASE-01 CTX-BASE-02 |
| s7comm/s7comm_program_blocklist_onlineview.pcap | `b2e7014362630b80` | decoded | 140 | 80 | mms,s7comm | - | CTX-BASE-02 |
| s7comm/s7comm_reading_plc_status.pcap | `e71f81b471bd67da` | decoded | 240 | 146 | mms,s7comm | - | CTX-BASE-02 |
| s7comm/s7comm_reading_setting_plc_time.pcap | `d74c1eca1f2039da` | decoded | 55 | 28 | mms,s7comm | - | CTX-BASE-02 |
| s7comm/s7comm_varservice_cyclicdata_1s.pcap | `a5d778c725c34313` | decoded | 571 | 202 | mms,s7comm | read | CTX-BASE-01 CTX-BASE-02 |
| s7comm/s7comm_varservice_libnodavedemo.pcap | `a1ff275c087fafbf` | decoded | 31 | 18 | mms,s7comm | read,write | CTX-BASE-01 CTX-BASE-02 CTX-FC-03 |
| s7comm/s7comm_varservice_libnodavedemo_bench.pcap | `bdbacb1b09c621f2` | decoded | 10171 | 588 | mms,s7comm | read,write | CTX-BASE-01 CTX-BASE-02 CTX-FC-03 |
| s7comm/s7comm_varservice_read_db1dbd0.pcap | `0e9583b7e3d9df9f` | decoded | 38 | 19 | mms,s7comm | read | CTX-BASE-01 CTX-BASE-02 |
| s7comm/s7comm_vat_mb100_mw200_md300_m400.pcap | `d63d475d3a83e9ce` | decoded | 50 | 17 | mms,s7comm | - | CTX-BASE-02 |
| stp/plant1_stp_only.pcap | `647aca2eb9aee17b` | no_app_pdu | 42 | 0 | - | - | - |
| stp/sample_file_mms_and_goose.pcap | `50e405f9dbca335d` | decoded | 301 | 67 | goose,mms | monitor,read | CTX-BASE-01 CTX-BASE-02 |
