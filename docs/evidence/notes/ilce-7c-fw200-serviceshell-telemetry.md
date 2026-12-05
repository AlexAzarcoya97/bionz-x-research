# ILCE-7C (FW 2.00) Read-Only `serviceshell` Telemetry

Date: 2026-12-05
Target: Stock Sony ILCE-7C, Firmware `2.00` (`code=0032852226`)
Method: Read-only `pmca` Senser `serviceshell` (`setTerminalEnable(True)`, zero flash writes)

## Key Findings

1. **Kernel**: `Linux (none) 3.0.27_nl-rt106+ #1 SMP PREEMPT RT Mon Nov 15 03:46:31 JST 2021 armv7l GNU/Linux`
2. **Mounts & `/etc/ld.so.preload` root cause**:
   - `/` (`/dev/nflasha7`) and `/usr` (`/dev/nflasha15`) are `ext2 (ro)`.
   - `/tmp` and `/etc` (`/dev/nflasha10`) and `/setting` (`/dev/nflasha2`) are `vfat (rw, ..., fmask=0022, dmask=0022, posix_attr)`.
   - `lib/ld-2.11.2.so` supports `/etc/ld.so.preload`, but Senser `writeFile` creates files as `0644` (`fmask=0022`, no `+x`) and `im.elf` / `launch_shell.el` start before/around VFAT mounts.
3. **FW 2.00 `/proc/kallsyms` USB gadgetcore addresses** (differs from FW 2.03 in `ilce_7c.py`):
   - `602bc7e0 T usb_gadgetcore_register_driver` (vs `0x602BCAAC` in FW 2.03)
   - `602bca2c t usb_gadgetcore_ioctl` (vs `0x602BCCF8` in FW 2.03)
4. **Live `/proc/iomem`, `/proc/udm/input`, `/proc/osal/`**:
   - Full ADC / GPIO / FRONT(CA) / VGRIP keyconfig table captured from `/proc/udm/input`.
   - `/proc/osal/` exposes `minfo`, `uipc`, `ulogio`.

## Raw Capture

```text
===PS==='; ps; echo '===ETC==='; ls -la /etc; echo '===IO


MEM==='; cat /proc/iomem; echo '===UDM==='; ls -la /proc/udm 2>/dev/null; cat /p


roc/udm/input 2>/dev/null; echo '===OSAL==='; ls -la /proc/osal 2>/dev/null; ech


o '===KSYMS==='; grep -E 'usb_gadgetcore|usb_gcw|setup_req|make_config_desc' /pr


oc/kallsyms 2>/dev/null; echo DONE_$((100+23))

===PS===

 PID TTY          TIME CMD

   1 ?        00:00:00 launch_shell.el

   2 ?        00:00:00 kthreadd

   3 ?        00:00:00 irq/254-rstreq

   4 ?        00:00:07 ksoftirqd/0

   5 ?        00:00:00 kworker/0:0

   7 ?        00:00:00 posixcputmr/0

   8 ?        00:00:00 migration/0

   9 ?        00:00:00 kipid_wq/0

  10 ?        00:00:00 posixcputmr/1

  15 ?        00:00:00 posixcputmr/2

  20 ?        00:00:00 posixcputmr/3

  25 ?        00:00:00 khelper

  27 ?        00:00:00 irq/237-PCIe_CO

  28 ?        00:00:00 irq/239-PCIe_OT

  29 ?        00:00:00 irq/245-PCIe_CO

  30 ?        00:00:00 irq/247-PCIe_OT

  31 ?        00:00:00 sync_supers

  32 ?        00:00:00 bdi-default

  33 ?        00:00:00 kblockd

  35 ?        00:00:00 errind

  37 ?        00:00:00 irq/146-pmn

  38 ?        00:00:00 irq/147-pmn

  39 ?        00:00:00 irq/148-pmn

  40 ?        00:00:00 irq/149-pmn

  41 ?        00:00:00 irq/255-L2

  42 ?        00:00:00 rmond

  43 ?        00:00:00 kswapd0

  44 ?        00:00:00 fsnotify_mark

  45 ?        00:00:00 crypto

  63 ?        00:00:00 irq/230-fusb_us

  64 ?        00:00:00 irq/231-fusb_us

  65 ?        00:00:00 kworker/0:1

  66 ?        00:00:00 binder

  67 ?        00:00:00 irq/229-dwc3

  69 ?        00:00:00 irq/189-xdmac0

  70 ?        00:00:00 irq/190-xdmac1

  71 ?        00:00:00 irq/191-xdmac2

  72 ?        00:00:00 irq/192-xdmac3

  73 ?        00:00:00 irq/193-xdmac4

  75 ?        00:00:00 irq/195-xdmac6

  76 ?        00:00:00 irq/196-xdmac7

  78 ?        00:00:00 irq/171-ldec

  80 ?        00:00:00 irq/227-emmc0

  81 ?        00:00:02 kalnflasha

  82 ?        00:00:00 kalnflashaB0

  83 ?        00:00:00 kalnflashaB1

  84 ?        00:00:00 kworker/u:1

  93 ?        00:00:00 uipc_dumper

  95 ?        00:00:01 UTIMER0

  96 ?        00:00:01 UTIMER1

  97 ?        00:00:01 UTIMER2

  98 ?        00:00:01 UTIMER3

 108 ?        00:00:05 i2c_uipc

 109 ?        00:00:00 i2c_uipc_ch1

 111 ?        00:00:00 evq(sircs)

 112 ?        00:00:00 irq/198-sircs

 113 ?        00:00:00 irq/197-sircs_o

 117 ?        00:00:00 UsbPortMonitor

 120 ?        00:00:00 memmgr

 122 ?        00:00:00 UPM_TSK_NML

 123 ?        00:00:00 UPM_TSK_HIGH

 124 ?        00:00:00 UPM_DFS

 125 ?        00:00:00 UPM_TMO

 128 ?        00:00:00 irq/126-nfc_rsr

 129 ?        00:00:00 irq/127-nfc_rsr

 131 ?        00:00:00 irq/76-dmpgles2

 136 ?        00:00:00 RMCMND-UIPC

 142 ?        00:00:00 irq/119-dm330_a

 143 ?        00:00:00 irq/115-dm330_0

 144 ?        00:00:00 irq/116-dm330_1

 145 ?        00:00:00 irq/117-dm330_2

 146 ?        00:00:00 irq/118-dm330_3

 148 ?        00:00:00 EXTERNAL_CODEC_

 150 ?        00:00:00 flush-252:0

 154 ?        00:00:00 bootin.elf

 159 ?        00:00:00 ash

 162 ?        00:02:12 im.elf

 319 ?        00:00:00 irq/194-xdmac5

 347 ?        00:00:00 hdmi_state

 359 ?        00:00:00 cec_state

 642 ?        00:00:00 kworker/u:2

 667 ?        00:00:02 ULOGIO_LOGREC

 668 ?        00:00:02 ULOGIO_LOGREC

 670 ?        00:00:00 RMCMND-UIPC

 734 ?        00:00:00 bdev_mmca

1363 ?        00:00:00 liro-kliro_1

1364 ?        00:00:00 liro-kliro_8

1365 ?        00:00:00 liro-kliro_3

1366 ?        00:00:00 liro-kliro_9

1367 ?        00:00:00 liro-kliro_2

1368 ?        00:00:00 liro-kliro_4

1369 ?        00:00:00 liro-kliro_140

1370 ?        00:00:00 liro-kliro_5

1371 ?        00:00:00 liro-kliro_6

1372 ?        00:00:00 liro-kliro_10

1373 ?        00:00:00 liro-kliro_11

1374 ?        00:00:00 liro-kliro_12

1375 ?        00:00:00 liro-kliro_13

1376 ?        00:00:00 liro-kliro_17

1377 ?        00:00:00 liro-kliro_19

1378 ?        00:00:00 liro-kliro_20

1379 ?        00:00:00 liro-kliro_21

1380 ?        00:00:00 liro-kliro_22

1381 ?        00:00:00 liro-kliro_23

1382 ?        00:00:00 liro-kliro_24

1383 ?        00:00:00 liro-kliro_25

1384 ?        00:00:00 liro-kliro_26

1385 ?        00:00:00 liro-kliro_27

1386 ?        00:00:00 liro-kliro_28

1387 ?        00:00:00 liro-kliro_30

1388 ?        00:00:00 liro-kliro_31

1389 ?        00:00:00 liro-kliro_32

1390 ?        00:00:00 liro-kliro_33

1391 ?        00:00:00 liro-kliro_35

1392 ?        00:00:00 liro-kliro_36

1393 ?        00:00:00 liro-kliro_37

1394 ?        00:00:00 liro-kliro_38

1395 ?        00:00:00 liro-kliro_39

1396 ?        00:00:00 liro-kliro_40

1397 ?        00:00:00 liro-kliro_41

1398 ?        00:00:00 liro-kliro_42

1399 ?        00:00:00 liro-kliro_43

1400 ?        00:00:00 liro-kliro_44

1401 ?        00:00:00 liro-kliro_45

1402 ?        00:00:00 liro-kliro_46

1403 ?        00:00:00 liro-kliro_47

1404 ?        00:00:00 liro-kliro_50

1405 ?        00:00:00 liro-kliro_51

1406 ?        00:00:00 liro-kliro_52

1407 ?        00:00:00 liro-kliro_57

1408 ?        00:00:00 liro-kliro_55

1409 ?        00:00:00 liro-kliro_60

1410 ?        00:00:00 liro-kliro_7

1411 ?        00:00:00 liro-kliro_62

1412 ?        00:00:00 liro-kliro_63

1413 ?        00:00:00 liro-kliro_56

1414 ?        00:00:00 liro-kliro_124

1415 ?        00:00:00 liro-kliro_125

1416 ?        00:00:00 liro-kliro_126

1417 ?        00:00:00 liro-kliro_127

1418 ?        00:00:00 liro-kliro_128

1419 ?        00:00:00 liro-kliro_129

1420 ?        00:00:00 liro-kliro_130

1421 ?        00:00:00 liro-kliro_65

1422 ?        00:00:03 liro-kliro_66

1423 ?        00:00:00 liro-kliro_67

1424 ?        00:00:00 liro-kliro_100

1425 ?        00:00:00 liro-kliro_101

1426 ?        00:00:00 liro-kliro_68

1427 ?        00:00:00 liro-kliro_69

1428 ?        00:00:00 liro-kliro_70

1429 ?        00:00:00 liro-kliro_71

1430 ?        00:00:00 liro-kliro_72

1431 ?        00:00:00 liro-kliro_73

1432 ?        00:00:00 liro-kliro_74

1433 ?        00:00:00 liro-kliro_75

1434 ?        00:00:00 liro-kliro_76

1435 ?        00:00:00 liro-kliro_77

1436 ?        00:00:00 liro-kliro_78

1437 ?        00:00:01 liro-kliro_79

1438 ?        00:00:00 liro-kliro_80

1439 ?        00:00:00 liro-kliro_81

1440 ?        00:00:00 liro-kliro_82

1441 ?        00:00:00 liro-kliro_84

1442 ?        00:00:00 liro-kliro_85

1443 ?        00:00:00 liro-kliro_83

1444 ?        00:00:00 liro-kliro_86

1445 ?        00:00:00 liro-kliro_90

1446 ?        00:00:00 liro-kliro_91

1447 ?        00:00:00 liro-kliro_92

1448 ?        00:00:00 liro-kliro_110

1449 ?        00:00:00 liro-kliro_94

1450 ?        00:00:00 liro-kliro_95

1451 ?        00:00:00 liro-kliro_96

1452 ?        00:00:00 liro-kliro_97

1453 ?        00:00:00 liro-kliro_98

1454 ?        00:00:00 liro-kliro_99

1455 ?        00:00:00 liro-kliro_105

1456 ?        00:00:00 liro-kliro_111

1457 ?        00:00:00 liro-kliro_112

1458 ?        00:00:00 liro-kliro_107

1459 ?        00:00:00 liro-kliro_108

1460 ?        00:00:00 liro-kliro_109

1461 ?        00:00:00 liro-kliro_106

1462 ?        00:00:00 liro-kliro_114

1463 ?        00:00:00 liro-kliro_102

1464 ?        00:00:00 liro-kliro_103

1465 ?        00:00:00 liro-kliro_113

1466 ?        00:00:00 liro-kliro_115

1467 ?        00:00:00 liro-kliro_116

1468 ?        00:00:00 liro-kliro_118

1469 ?        00:00:00 liro-kliro_119

1470 ?        00:00:00 liro-kliro_120

1471 ?        00:00:00 liro-kliro_121

1472 ?        00:00:00 liro-kliro_122

1473 ?        00:00:01 liro-kliro_123

1474 ?        00:00:00 liro-kliro_87

1475 ?        00:00:00 liro-kliro_88

1476 ?        00:00:00 liro-kliro_89

1477 ?        00:00:00 liro-kliro_93

1478 ?        00:00:00 liro-kliro_104

1479 ?        00:00:00 liro-kliro_117

1480 ?        00:00:00 liro-kliro_192

1481 ?        00:00:00 liro-kliro_193

1482 ?        00:00:00 liro-kliro_197

1483 ?        00:00:00 liro-kliro_143

1484 ?        00:00:00 liro-kliro_198

1485 ?        00:00:00 liro-kliro_199

1486 ?        00:00:00 liro-kliro_200

1487 ?        00:00:00 liro-kliro_201

1488 ?        00:00:00 liro-kliro_16

1489 ?        00:00:00 liro-kliro_202

1490 ?        00:00:00 liro-kliro_203

1491 ?        00:00:00 liro-kliro_204

1492 ?        00:00:00 liro-kliro_15

1493 ?        00:00:00 liro-kliro_14

1494 ?        00:00:00 liro-kliro_48

1495 ?        00:00:00 liro-kliro_49

1496 ?        00:00:00 liro-kliro_131

1497 ?        00:00:00 liro-kliro_132

1498 ?        00:00:00 liro-kliro_133

1499 ?        00:00:00 liro-kliro_134

1500 ?        00:00:00 liro-kliro_61

1501 ?        00:00:00 liro-kliro_54

1502 ?        00:00:00 liro-kliro_139

1513 ?        00:00:00 migration/1

1514 ?        00:00:00 kworker/1:1

1515 ?        00:00:00 ksoftirqd/1

1516 ?        00:00:00 kipid_wq/1

1517 ?        00:00:00 migration/2

1518 ?        00:00:00 kworker/2:1

1519 ?        00:00:00 ksoftirqd/2

1520 ?        00:00:00 kipid_wq/2

1521 ?        00:00:00 migration/3

1522 ?        00:00:00 kworker/3:1

1523 ?        00:00:00 ksoftirqd/3

1524 ?        00:00:00 kipid_wq/3

1525 ?        00:00:00 nfc_rsrc_event_

1526 ?        00:00:00 irq/206-ms

1528 ?        00:00:00 irq/244-pciehp

1529 ?        00:00:00 hdmi_inter_req_

1530 ?        00:00:00 hdmi_workqueue

1533 ?        00:00:00 KIKILOG_MAIN

1586 ?        00:00:00 KIKILOG_NOTIFY

1587 ?        00:00:00 irq/240-mmc-pci

1593 ?        00:00:00 kworker/3:0

1594 ?        00:00:00 kworker/2:0

1595 ?        00:00:00 kworker/1:0

1652 ?        00:00:00 usbgtertx

1653 ?        00:00:00 ash

1655 ?        00:00:00 ps

===ETC===

drwxr-xr-x    3 0        0            16384 Jan  1 00:02 .

drwxr-xr-x   26 0        0             1024 Nov 14  2021 ..

-rw-r--r--    1 0        0                0 Jan  1  2011 config.spec

drwxr-xr-x    2 0        0            16384 Jan  1  2011 images

-rw-r--r--    1 0        0          1957888 Jan  1 00:09 kikilog.dat

lrwxrwxrwx    1 0        0               14 Jan  1  2011 mtab -> ../proc/mounts

-rw-r--r--    1 0        0              261 Jan  1  2011 nsswitch.conf

-rw-r--r--    1 0        0             2859 Jan  1  2011 protocols

-rw-r--r--    1 0        0               23 Jan  1  1980 resolv.conf

-rw-r--r--    1 0        0            19666 Jan  1  2011 services

-rwxr-xr-x    1 0        0              617 Jan  1  2011 toprc

===IOMEM===

00000000-3fffffff : System RAM

  00108000-00495023 : Kernel text

  004c4000-005271f3 : Kernel data

80000000-8fffffff : System RAM

c0000000-e7ffffff : PCIe0 non-prefetchable

e8000000-efffffff : PCIe1 non-prefetchable

  e8000000-e81fffff : PCI Bus 0000:81

    e8000000-e8000fff : 0000:81:00.0

      e8000000-e8000fff : mmc-pci

    e8001000-e80017ff : 0000:81:00.0

      e8001000-e80017ff : mmc-pci

f0200000-f02fffff : dwc3.0

  f020c100-f02fffff : dwc3.0

f2000000-f2000fff : uart0

  f2000000-f2000fff : cxd900x0-uart

f2003000-f2003fff : uart3

  f2003000-f2003fff : cxd900x0-uart

===UDM===

dr-xr-xr-x    2 0        0                0 Jan  1 00:10 .

dr-xr-xr-x  266 0        0                0 Jan  1 00:00 ..

-r--r--r--    1 0        0                0 Jan  1 00:10 cec

-r--r--r--    1 0        0                0 Jan  1 00:10 devices

-r--r--r--    1 0        0                0 Jan  1 00:10 dma330

-r--r--r--    1 0        0                0 Jan  1 00:10 dmac

-r--r--r--    1 0        0                0 Jan  1 00:10 dmm_extents

-r--r--r--    1 0        0                0 Jan  1 00:10 dmm_global_que

-r--r--r--    1 0        0                0 Jan  1 00:10 dmm_info

-r--r--r--    1 0        0                0 Jan  1 00:10 dmm_local_que

-r--r--r--    1 0        0                0 Jan  1 00:10 dmm_log

-r--r--r--    1 0        0                0 Jan  1 00:10 dmm_powersave

-r--r--r--    1 0        0                0 Jan  1 00:10 dmm_reserve

-r--r--r--    1 0        0                0 Jan  1 00:10 dmm_rule

-r--r--r--    1 0        0                0 Jan  1 00:10 dmm_timer

-r--r--r--    1 0        0                0 Jan  1 00:10 dmm_units

-r--r--r--    1 0        0                0 Jan  1 00:10 dmm_units2

-r--r--r--    1 0        0                0 Jan  1 00:10 drivers

-r--r--r--    1 0        0                0 Jan  1 00:10 fusb

-r--r--r--    1 0        0                0 Jan  1 00:10 gpio

-r--r--r--    1 0        0                0 Jan  1 00:10 hdmi

-r--r--r--    1 0        0                0 Jan  1 00:10 indctr

-r--r--r--    1 0        0                0 Jan  1 00:10 input

-r--r--r--    1 0        0                0 Jan  1 00:10 kikilog_combilog

-r--r--r--    1 0        0                0 Jan  1 00:10 kikilog_evr

-r--r--r--    1 0        0                0 Jan  1 00:10 kikilog_ulog

-r--r--r--    1 0        0                0 Jan  1 00:10 ldec

-r--r--r--    1 0        0                0 Jan  1 00:10 ma_memspace_info

-r--r--r--    1 0        0                0 Jan  1 00:10 sircs

-r--r--r--    1 0        0                0 Jan  1 00:10 udate

-r--r--r--    1 0        0                0 Jan  1 00:10 upm_bootmode

-r--r--r--    1 0        0                0 Jan  1 00:10 usb_buspwr

-r--r--r--    1 0        0                0 Jan  1 00:10 usb_darwin

-r--r--r--    1 0        0                0 Jan  1 00:10 usb_portMonitor

-r--r--r--    1 0        0                0 Jan  1 00:10 utimer

*** ADC KeyConfig ***

ID: 0-1  port: c-0    0/ 5b 10[ms] 1[jif] H2 key:7095-1  ext:0000

ID: 0-1  port: c-0  1b8/257 10[ms] 1[jif] H2 key: 1f8-1  ext:0000

ID: 0-1  port: f-0    0/ 5b 10[ms] 1[jif] H2 key: 1ac-1  ext:0000

ID: 0-1  port: f-0   5c/111 10[ms] 1[jif] H2 key:   3-1  ext:0000

ID: 0-1  port: f-0  112/1b7 10[ms] 1[jif] H2 key:  15-1  ext:0000

ID: 0-1  port: f-0  1b8/257 10[ms] 1[jif] H2 key:  30-1  ext:0000

ID: 0-1  port: f-0  258/304 10[ms] 1[jif] H2 key: 1af-1  ext:0000

ID: 0-1  port:10-0    0/ 5b 10[ms] 1[jif] H4 key:7025-3  adc ref:0110

ID: 0-1  port:10-0   5c/111 10[ms] 1[jif] H4 key:7025-1  adc ref:0110

ID: 0-1  port:10-0  112/1b7 10[ms] 1[jif] H4 key:7025-14  adc ref:0110

ID: 0-1  port:10-0  1b8/257 10[ms] 1[jif] H4 key:7025-13  adc ref:0110

ID: 0-1  port:10-0  258/304 10[ms] 1[jif] H4 key:7025-7  adc ref:0110

ID: 0-1  port:11-0    0/ 5b 10[ms] 1[jif] H4 key:7025-15  adc ref:0110

ID: 0-1  port:11-0   5c/111 10[ms] 1[jif] H4 key:7025-a  adc ref:0110

ID: 0-1  port:11-0  112/1b7 10[ms] 1[jif] H4 key:7025-6  adc ref:0110

ID: 0-1  port:11-0  1b8/257 10[ms] 1[jif] H4 key:7025-4  adc ref:0110

ID: 0-1  port:11-0  258/304 10[ms] 1[jif] H4 key:7025-5  adc ref:0110

ID: 0-1  port:12-0    0/ 3a 10[ms] 1[jif] H4 key:70d2-9  adc ref:011a

ID: 0-1  port:12-0   3b/ ae 10[ms] 1[jif] H4 key:70d2-8  adc ref:011a

ID: 0-1  port:12-0   af/121 10[ms] 1[jif] H4 key:70d2-7  adc ref:011a

ID: 0-1  port:12-0  122/193 10[ms] 1[jif] H4 key:70d2-6  adc ref:011a

ID: 0-1  port:12-0  194/204 10[ms] 1[jif] H4 key:70d2-5  adc ref:011a

ID: 0-1  port:12-0  205/274 10[ms] 1[jif] H4 key:70d2-4  adc ref:011a

ID: 0-1  port:12-0  275/2e4 10[ms] 1[jif] H4 key:70d2-3  adc ref:011a

ID: 0-1  port:12-0  2e5/355 10[ms] 1[jif] H4 key:70d2-2  adc ref:011a

ID: 0-1  port:12-0  356/3c5 10[ms] 1[jif] H4 key:70d2-1  adc ref:011a

ID: 0-1  port:12-0  3c6/3ff 10[ms] 1[jif] H4 key:70d2-0  adc ref:011a

ID: 0-1  port:13-0    0/ 3a 10[ms] 1[jif] H4 key:70d3-8009  adc ref:0124

ID: 0-1  port:13-0   3b/ ae 10[ms] 1[jif] H4 key:70d3-8008  adc ref:0124

ID: 0-1  port:13-0   af/121 10[ms] 1[jif] H4 key:70d3-8007  adc ref:0124

ID: 0-1  port:13-0  122/193 10[ms] 1[jif] H4 key:70d3-8006  adc ref:0124

ID: 0-1  port:13-0  194/204 10[ms] 1[jif] H4 key:70d3-8005  adc ref:0124

ID: 0-1  port:13-0  205/274 10[ms] 1[jif] H4 key:70d3-8004  adc ref:0124

ID: 0-1  port:13-0  275/2e4 10[ms] 1[jif] H4 key:70d3-8003  adc ref:0124

ID: 0-1  port:13-0  2e5/355 10[ms] 1[jif] H4 key:70d3-8002  adc ref:0124

ID: 0-1  port:13-0  356/3c5 10[ms] 1[jif] H4 key:70d3-8001  adc ref:0124

ID: 0-1  port:13-0  3c6/3ff 10[ms] 1[jif] H4 key:70d3-0  adc ref:0124

*** GPIO KeyConfig ***

ID: 0-2  port: 0-7    0/  0 10[ms] 1[jif] L60 key:70ff-8  gpio ref:0207

ID: 0-2  port: 0-7    0/  0 10[ms] 1[jif] L15 key:7101-1  ext:0000

ID: 0-2  port: 0-10   0/  0 10[ms] 1[jif] L2 key: 1f0-1  ext:0000

ID: 0-2  port: 2-18   0/  0 10[ms] 1[jif] L60 key:70ff-1  gpio ref:0207

ID: 0-2  port: 2-18   0/  0 10[ms] 1[jif] L15 key:7103-1  ext:0000

ID: 0-2  port: 2-19   0/  0 10[ms] 1[jif] L60 key:70ff-4  gpio ref:0207

ID: 0-2  port: 2-19   0/  0 10[ms] 1[jif] L1 key:7104-1  ext:0000

ID: 0-2  port: 2-23   0/  0 10[ms] 1[jif] L60 key:70ff-2  gpio ref:0207

ID: 0-2  port: 2-23   0/  0 10[ms] 1[jif] L15 key:7102-1  ext:0000

ID: 0-2  port: 5-4    0/  0 10[ms] 1[jif] L4 key:  4b-1  ext:0000

ID: 0-2  port: 5-4    0/  0 10[ms] 1[jif] H4 key:  4c-1  ext:0000

ID: 0-2  port: 9-16   0/  0 10[ms] 1[jif] H4 key:  47-1  ext:0000

ID: 0-2  port: 9-16   0/  0 10[ms] 1[jif] L4 key:  4d-1  ext:0000

*** FRONT(CA) KeyConfig ***

ID: 0-4  port:6000-0    0/  0 10[ms] 1[jif] L1 key:   2-1  ext:0000

ID: 0-4  port:6000-1    0/  0 10[ms] 1[jif] H1 key: 1f7-1  ext:0000

ID: 0-4  port:6000-2    0/  0 10[ms] 1[jif] H1 key: 1ab-1  ext:0000

ID: 0-4  port:6000-5    0/  0 10[ms] 1[jif] H1 key:70d5-1  ext:0000

ID: 0-4  port:6000-9    0/  0 10[ms] 1[jif] L1 key:7094-1  ext:0000

ID: 0-4  port:6000-10   0/  0 10[ms] 1[jif] L1 key:70f2-1  ext:0000

*** VGRIP KeyConfig ***

ID: 0-7  port:a000-0    0/  0 10[ms] 1[jif] L1 key:70c2-1  ext:0000

ID: 0-7  port:a000-5    0/  0 10[ms] 1[jif] L1 key:70ed-1  ext:0000

ID: 0-7  port:a000-6    0/  0 10[ms] 1[jif] L1 key:70dd-1  ext:0000

ID: 0-7  port:a000-8    0/  0 10[ms] 1[jif] L3 key:70f9-1000  gpio ref:0707

ID: 0-7  port:a000-9    0/  0 10[ms] 1[jif] L3 key:70f9-100  gpio ref:0707

ID: 0-7  port:a000-10   0/  0 10[ms] 1[jif] L3 key:70f9-200  gpio ref:0707

ID: 0-7  port:a000-11   0/  0 10[ms] 1[jif] L3 key:70f9-400  gpio ref:0707

ID: 0-7  port:a000-12   0/  0 10[ms] 1[jif] L3 key:70f9-800  gpio ref:0707

===OSAL===

dr-xr-xr-x    2 0        0                0 Jan  1 00:10 .

dr-xr-xr-x  266 0        0                0 Jan  1 00:00 ..

-r--------    1 0        0                0 Jan  1 00:10 minfo

-rw-------    1 0        0                0 Jan  1 00:10 uipc

-rw-------    1 0        0                0 Jan  1 00:10 ulogio

===KSYMS===

602bc39c T usb_gadgetcore_is_ep_alive

602bc3c4 T usb_gadgetcore_ep_align_maybe

602bc454 t usb_gadgetcore_release

602bc730 T usb_gadgetcore_unregister_driver

602bc7e0 T usb_gadgetcore_register_driver

602bc914 T usb_gadgetcore_stop_other_driver

602bc9fc t usb_gadgetcore_open

602bca2c t usb_gadgetcore_ioctl

602b
```
