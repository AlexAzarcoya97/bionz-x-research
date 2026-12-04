// The camera's card in the app: its previews in the gallery, a tap that
// opens the editor, a hold for the download sheet, "Download all files"
// with Pause, Resume and Cancel, and the plain lines for a camera off,
// a WiFiSync without a card catalog, a failed step or file.
import 'dart:typed_data';

import 'package:bionz_look_lab/main.dart';
import 'package:bionz_look_lab/models/card_models.dart';
import 'package:bionz_look_lab/models/sync_models.dart';
import 'package:bionz_look_lab/screens/snapseed_editor_screen.dart';
import 'package:bionz_look_lab/ui/sync_mode_widgets.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/modes_fakes.dart';

Future<void> _pump(WidgetTester tester, ModesSyncBridge bridge) async {
  // The searching dot (camera out of reach) breathes forever: hold it still.
  tester.platformDispatcher.accessibilityFeaturesTestValue =
      const FakeAccessibilityFeatures(disableAnimations: true);
  addTearDown(tester.platformDispatcher.clearAccessibilityFeaturesTestValue);
  tester.view.physicalSize = const Size(393, 852) * 2;
  tester.view.devicePixelRatio = 2;
  addTearDown(tester.view.reset);
  await tester.pumpWidget(
    BionzLookLabApp(bridge: bridge, initialLanguage: 'en'),
  );
  await tester.pumpAndSettle();
}

Future<void> _gallery(WidgetTester tester) async {
  await tester.tap(find.byTooltip('Gallery'));
  await tester.pumpAndSettle();
}

Finder _photo(int n) => find.byKey(ValueKey('card:100MSDCF/DSC0$n'));

/// The owner's camera test of 04/12: a WiFiSync without a catalog, and the
/// card list a catalog build left on the phone. Only what its queue lists
/// can be downloaded; the rest says why, never "downloading" for ever.
List<CardFile> _noCatalogCard() => [
  cardFile(1850, 'ARW', baseline: false, queued: true),
  cardFile(1849, 'ARW'),
  cardFile(1848, 'JPG', preview: false),
  cardFile(1847, 'ARW', queued: true),
  cardFile(1847, 'JPG'),
  cardFile(1844, 'ARW', downloaded: true),
];

void _expectAsked(
  ModesSyncBridge bridge,
  List<String> keys, {
  required bool urgent,
}) {
  expect(bridge.asked, hasLength(1));
  expect(bridge.asked.single.$1, keys);
  expect(bridge.asked.single.$2, urgent);
}

Future<void> _show(WidgetTester tester, Finder f) async {
  await tester.ensureVisible(f);
  await tester.pumpAndSettle();
}

void main() {
  testWidgets('the card shows as previews, each marked, the editing hint '
      'and one download action', (tester) async {
    final semantics = tester.ensureSemantics();
    final bridge = ModesSyncBridge();
    await _pump(tester, bridge);
    await _gallery(tester);
    expect(find.text('ON YOUR CAMERA · 9'), findsOneWidget);
    expect(
      find.text('Tap a photo to edit it. Hold it to download it.'),
      findsOneWidget,
    );
    expect(find.text('Download all files'), findsOneWidget);
    expect(
      find.text('Getting previews from the camera: 3 left'),
      findsOneWidget,
    );
    expect(find.bySemanticsLabel('DSC01850, on the camera'), findsOneWidget);
    // The phone's photos stay in their own grid, downloaded ones too.
    await tester.scrollUntilVisible(
      find.text('ON THE PHONE · 3'),
      300,
      scrollable: find.byType(Scrollable).first,
    );
    expect(find.text('ON THE PHONE · 3'), findsOneWidget);
    expect(bridge.asked, isEmpty, reason: 'nothing downloads by itself');
    semantics.dispose();
  });

  testWidgets('a tap opens the editor on the preview, nothing downloads', (
    tester,
  ) async {
    final bridge = ModesSyncBridge();
    await _pump(tester, bridge);
    await _gallery(tester);
    await tester.tap(_photo(1850));
    await tester.pumpAndSettle();
    expect(find.byType(SnapseedEditorScreen), findsOneWidget);
    expect(bridge.asked, isEmpty);

    // Export from the preview: its full file is asked for, on its own.
    await tester.tap(find.text('Export'));
    await tester.pumpAndSettle();
    _expectAsked(bridge, ['100MSDCF/DSC01850.ARW'], urgent: true);
    expect(
      find.text(
        'Getting the full photo from the camera. '
        'The export starts as soon as it arrives.',
      ),
      findsOneWidget,
    );
  });

  testWidgets('a JPEG-only photo: its JPEG is asked for as the editor opens', (
    tester,
  ) async {
    final bridge = ModesSyncBridge();
    await _pump(tester, bridge);
    await _gallery(tester);
    expect(find.text('SMALL PREVIEW'), findsOneWidget);
    await tester.tap(_photo(1848));
    await tester.pumpAndSettle();
    _expectAsked(bridge, ['100MSDCF/DSC01848.JPG'], urgent: true);
    expect(find.byType(SnapseedEditorScreen), findsOneWidget);
  });

  testWidgets('a hold: Edit, then the JPEG, the RAW or both with sizes', (
    tester,
  ) async {
    final bridge = ModesSyncBridge();
    await _pump(tester, bridge);
    await _gallery(tester);
    await tester.longPress(_photo(1850));
    await tester.pumpAndSettle();
    expect(find.text('Edit'), findsOneWidget);
    expect(find.text('Download the JPEG'), findsOneWidget);
    expect(find.text('Download the RAW'), findsOneWidget);
    // 33 MB at 2.7 MB/s: about 13 s.
    expect(find.text('33 MB · less than a minute'), findsOneWidget);
    await tester.tap(find.text('Download both'));
    await tester.pumpAndSettle();
    _expectAsked(bridge, [
      '100MSDCF/DSC01850.ARW',
      '100MSDCF/DSC01850.JPG',
    ], urgent: true);
    expect(find.text('Downloading 2 files.'), findsOneWidget);
  });

  testWidgets('camera off: the line to turn it on, the request is kept', (
    tester,
  ) async {
    final bridge = ModesSyncBridge(snapshot: modesSnapshot(connected: false));
    await _pump(tester, bridge);
    await _gallery(tester);
    await _show(tester, _photo(1845));
    await tester.longPress(_photo(1845));
    await tester.pumpAndSettle();
    expect(
      find.text('Turn your camera back on to see it full size or download it.'),
      findsOneWidget,
    );
    await tester.tap(find.text('Download the photo'));
    await tester.pumpAndSettle();
    expect(
      find.text('It will download when your camera is back on.'),
      findsOneWidget,
    );
  });

  testWidgets('"Download all files": size, time and RAW or JPEG first', (
    tester,
  ) async {
    final bridge = ModesSyncBridge();
    await _pump(tester, bridge);
    await _gallery(tester);
    await tester.tap(find.byKey(const ValueKey('cardDownloadAll')));
    await tester.pumpAndSettle();
    expect(bridge.asked, isEmpty, reason: 'never without the second tap');
    // Every photo not on the phone, the one already asked for left out.
    expect(find.text('Download 5 photos?'), findsOneWidget);
    // 108 MB at 2.7 MB/s.
    expect(find.text('108 MB in all, less than a minute.'), findsOneWidget);
    await tester.tap(find.text('RAW').last);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Download'));
    await tester.pumpAndSettle();
    final (keys, urgent) = bridge.asked.single;
    expect(urgent, isFalse);
    expect(keys, [
      '100MSDCF/DSC01850.ARW',
      '100MSDCF/DSC01848.JPG',
      '100MSDCF/DSC01847.ARW',
      '100MSDCF/DSC01846.JPG',
      '100MSDCF/DSC01845.ARW',
    ]);
  });

  testWidgets('downloads: Pause, Resume and Cancel', (tester) async {
    final bridge = ModesSyncBridge(snapshot: modesSnapshot(downloading: true));
    await _pump(tester, bridge);
    await _gallery(tester);
    expect(find.text('Downloading files: 3 of 9'), findsOneWidget);
    expect(find.byKey(const ValueKey('cardDownloadAll')), findsNothing);
    await tester.tap(find.byKey(const ValueKey('downloadsPause')));
    await tester.pumpAndSettle();
    expect(bridge.pauses, [true]);

    bridge.emit(modesSnapshot(downloading: true, paused: true));
    await tester.pumpAndSettle();
    expect(find.text('Paused: 3 of 9 files'), findsOneWidget);
    expect(
      find.text('Full files wait. Previews still arrive.'),
      findsOneWidget,
    );
    expect(find.text('Resume'), findsOneWidget);
    await tester.tap(find.byKey(const ValueKey('downloadsPause')));
    await tester.pumpAndSettle();
    expect(bridge.pauses, [true, false]);

    await tester.tap(find.byKey(const ValueKey('downloadsCancel')));
    await tester.pumpAndSettle();
    expect(bridge.cancels, 1);
    expect(
      find.text('Stopped. The files already downloaded stay on your phone.'),
      findsOneWidget,
    );
  });

  testWidgets('files asked for that come through the camera\'s queue: the '
      'same bar, with Pause and Cancel', (tester) async {
    // The owner's test of 01/12: 91 files asked for, served by the camera's
    // queue (its live pass), the 62nd arriving. The bar followed the card's
    // downloads only, so nothing could stop them.
    final bridge = ModesSyncBridge(
      snapshot: modesSnapshot(
        live: const LiveSession(
          filesDone: 62,
          filesTotal: 91,
          bytesDone: 62 * 24 * mb,
          bytesRemaining: 29 * 24 * mb,
        ),
        activeFile: '_DSC0579.ARW',
        progress: 0.61,
        queueLen: 329,
        cardSync: const CardSyncProgress(
          filesDone: 62,
          filesLeft: 29,
          bytesDone: 62 * 24 * mb,
          bytesLeft: 29 * 24 * mb,
        ),
      ),
    );
    await _pump(tester, bridge);
    for (final tab in ['Home', 'Gallery']) {
      if (tab == 'Gallery') await _gallery(tester);
      final title = find.text('Downloading files: 62 of 91');
      await _show(tester, title);
      expect(title, findsOneWidget, reason: tab);
      expect(find.byKey(const ValueKey('downloadsPause')), findsOneWidget);
      expect(find.byKey(const ValueKey('downloadsCancel')), findsOneWidget);
      expect(find.text('Receiving _DSC0579.ARW'), findsOneWidget);
    }
    await _show(tester, find.byKey(const ValueKey('downloadsCancel')));
    await tester.tap(find.byKey(const ValueKey('downloadsCancel')));
    await tester.pumpAndSettle();
    expect(bridge.cancels, 1);
  });

  testWidgets('the camera card says what moves, never the camera\'s queue', (
    tester,
  ) async {
    // Previews only, 329 photos in the camera's queue.
    final bridge = ModesSyncBridge(snapshot: modesSnapshot(queueLen: 329));
    await _pump(tester, bridge);
    expect(find.text('Connected · getting previews'), findsOneWidget);
    expect(find.text('Connected · receiving 329 photos'), findsNothing);
    expect(find.text('329 files waiting on the camera'), findsNothing);

    // Files asked for, one arriving.
    bridge.emit(
      modesSnapshot(
        queueLen: 329,
        activeFile: '_DSC0579.ARW',
        progress: 0.61,
        cardSync: const CardSyncProgress(filesDone: 62, filesLeft: 29),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('Connected · downloading 29 files'), findsOneWidget);

    // Nothing to do.
    bridge.emit(
      modesSnapshot(queueLen: 329, cardSync: const CardSyncProgress()),
    );
    await tester.pumpAndSettle();
    expect(find.text('Connected'), findsOneWidget);
    expect(find.text('329 files waiting on the camera'), findsNothing);
  });

  testWidgets('while the card is read: the photos found, then the previews '
      'out of the card\'s photos', (tester) async {
    // The owner's test of 01/12: the gallery grew (90, then 140...) with
    // nothing saying the card was still being read.
    final bridge = ModesSyncBridge(
      snapshot: modesSnapshot(
        queueLen: 329,
        cardSync: const CardSyncProgress(reading: true, found: 140),
      ),
    );
    await _pump(tester, bridge);
    expect(find.text('Connected · reading the card'), findsOneWidget);
    await _gallery(tester);
    expect(
      find.text('Reading the card in your camera: 140 photos found'),
      findsOneWidget,
    );

    bridge.emit(
      modesSnapshot(
        cardSync: const CardSyncProgress(previewsLeft: 80, previewsTotal: 140),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.byKey(const ValueKey('cardReading')), findsNothing);
    expect(find.text('Loading previews · 60 of 140'), findsOneWidget);
  });

  testWidgets('a step that failed with the camera connected: the error, '
      'not "waiting for the camera"', (tester) async {
    final bridge = ModesSyncBridge(
      snapshot: modesSnapshot(
        lastError: '/cfile/102MSDCF/_DSC0620.ARW HTTP 404',
        failed: ['_DSC0620.ARW'],
      ),
    );
    await _pump(tester, bridge);
    await _gallery(tester);
    expect(find.text('Waiting for the camera'), findsNothing);
    expect(find.text('Syncing from the camera'), findsOneWidget);
    expect(
      find.text(
        'Something failed: /cfile/102MSDCF/_DSC0620.ARW HTTP 404. '
        'The app tries again.',
      ),
      findsOneWidget,
    );
    expect(
      find.text(
        'Could not download: _DSC0620.ARW. Hold the photo to try again.',
      ),
      findsOneWidget,
    );
  });

  Finder sessionLine(String text) => find.descendant(
    of: find.byKey(const ValueKey('sessionLine')),
    matching: find.text(text),
  );

  testWidgets('"Syncing" only while something moves, else what it waits for', (
    tester,
  ) async {
    final now = DateTime.now().millisecondsSinceEpoch;
    final bridge = ModesSyncBridge(
      snapshot: modesSnapshot(downloading: true, movedAtMs: now - 1000),
    );
    await _pump(tester, bridge);
    await _gallery(tester);
    expect(sessionLine('Syncing from the camera'), findsOneWidget);

    // Files wait, nothing moved for a minute: no "syncing".
    bridge.emit(modesSnapshot(downloading: true, movedAtMs: now - 60000));
    await tester.pumpAndSettle();
    expect(sessionLine('Syncing from the camera'), findsNothing);
    expect(sessionLine('Waiting for the camera'), findsOneWidget);

    // Paused with nothing coming: it says so.
    bridge.emit(
      modesSnapshot(downloading: true, paused: true, movedAtMs: now - 60000),
    );
    await tester.pumpAndSettle();
    expect(sessionLine('Paused'), findsOneWidget);

    // Nothing moved yet in this sync.
    bridge.emit(modesSnapshot(downloading: true, movedAtMs: 0));
    await tester.pumpAndSettle();
    expect(sessionLine('Waiting for the camera'), findsOneWidget);
  });

  testWidgets('the line turns by itself when nothing more comes', (
    tester,
  ) async {
    final bridge = ModesSyncBridge(
      snapshot: modesSnapshot(
        downloading: true,
        movedAtMs: DateTime.now().millisecondsSinceEpoch - 9000,
      ),
    );
    await _pump(tester, bridge);
    await _gallery(tester);
    expect(sessionLine('Syncing from the camera'), findsOneWidget);

    // No new snapshot: 10 s after the last move, the line turns.
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 1300)),
    );
    await tester.pump(const Duration(seconds: 2));
    expect(sessionLine('Waiting for the camera'), findsOneWidget);
  });

  /// The owner's camera test of 04/12: photos found on the phone (no
  /// preview fetched for them) showed "On phone" with a blank tile when
  /// their copy was older than the photos the app lists.
  testWidgets('a photo found on the phone shows its phone copy, and opens', (
    tester,
  ) async {
    final bridge = _ThumbBridge(
      card: [
        cardFile(1850, 'ARW', baseline: false),
        cardFile(
          1830,
          'ARW',
          preview: false,
          downloaded: true,
          phoneName: 'DSC01830.ARW',
        ),
      ],
    );
    await _pump(tester, bridge);
    await _gallery(tester);
    await _show(tester, _photo(1830));
    expect(bridge.thumbs, contains('DSC01830.ARW'));
    expect(tester.widget<CardTile>(_photo(1830)).bytes, isNotNull);
    await tester.tap(_photo(1830));
    await tester.pumpAndSettle();
    expect(find.byType(SnapseedEditorScreen), findsOneWidget);
    expect(bridge.asked, isEmpty, reason: 'on the phone: nothing to fetch');
  });

  /// The owner's camera test of 04/12: photos deleted on the camera while
  /// it synced stayed in the gallery. A pull at the top looks at the camera
  /// again; the photos it no longer has leave "on the camera".
  testWidgets('a pull looks at the camera again, deleted photos leave', (
    tester,
  ) async {
    final bridge = _PullBridge(
      snapshot: modesSnapshot(catalog: false),
      card: _noCatalogCard(),
    );
    bridge.after = [
      for (final f in _noCatalogCard())
        if (f.name != 'DSC01850.ARW') f,
    ];
    await _pump(tester, bridge);
    await _gallery(tester);
    expect(_photo(1850), findsOneWidget);
    await tester.fling(
      find.byType(CustomScrollView).first,
      const Offset(0, 400),
      1000,
    );
    await tester.pumpAndSettle();
    expect(bridge.pulls, 1);
    expect(find.text('1 photo is no longer on the camera.'), findsOneWidget);
    expect(_photo(1850), findsNothing);
    expect(_photo(1847), findsOneWidget);
    expect(bridge.asked, isEmpty, reason: 'nothing downloaded, nothing sent');
  });

  testWidgets('a pull with the camera away says so and asks nothing', (
    tester,
  ) async {
    final bridge = _PullBridge(snapshot: modesSnapshot(connected: false));
    await _pump(tester, bridge);
    await _gallery(tester);
    await tester.fling(
      find.byType(CustomScrollView).first,
      const Offset(0, 400),
      1000,
    );
    await tester.pumpAndSettle();
    expect(bridge.pulls, 0);
    expect(
      find.text(
        'The camera is not connected yet. The app keeps looking for it.',
      ),
      findsOneWidget,
    );
  });

  testWidgets('a WiFiSync without a catalog is said in one plain line', (
    tester,
  ) async {
    await _pump(
      tester,
      ModesSyncBridge(snapshot: modesSnapshot(catalog: false), card: const []),
    );
    await _gallery(tester);
    expect(
      find.text(
        'This WiFiSync has no card catalog: you get a preview of each photo '
        'it sends, and the full file when you ask.',
      ),
      findsOneWidget,
    );
    expect(find.byKey(const ValueKey('cardNeedsCatalog')), findsNothing);
    // Its queue's previews show as the card's (no "N new photos arriving").
    expect(
      find.text('Getting previews from the camera: 3 left'),
      findsOneWidget,
    );
  });

  testWidgets('without a catalog, Download only for what the queue lists', (
    tester,
  ) async {
    final bridge = ModesSyncBridge(
      snapshot: modesSnapshot(catalog: false),
      card: _noCatalogCard(),
    );
    await _pump(tester, bridge);
    await _gallery(tester);
    expect(
      find.text(
        "This WiFiSync can't send photos from the card list. "
        'It needs the version with the card catalog.',
      ),
      findsOneWidget,
    );

    // A photo of the old list: no download, the line instead.
    await tester.longPress(_photo(1849));
    await tester.pumpAndSettle();
    expect(find.text('Download the photo'), findsNothing);
    expect(
      find.descendant(
        of: find.byType(CardPhotoSheet),
        matching: find.byKey(const ValueKey('cardNeedsCatalog')),
      ),
      findsOneWidget,
    );
    await tester.tapAt(const Offset(20, 20));
    await tester.pumpAndSettle();

    // A pair whose RAW the queue lists: the RAW only.
    await _show(tester, _photo(1847));
    await tester.longPress(_photo(1847));
    await tester.pumpAndSettle();
    expect(find.text('Download the RAW'), findsNothing);
    expect(find.text('Download the photo'), findsOneWidget);
    expect(find.byKey(const ValueKey('cardNeedsCatalog')), findsOneWidget);
    await tester.tap(find.text('Download the photo'));
    await tester.pumpAndSettle();
    _expectAsked(bridge, ['100MSDCF/DSC01847.ARW'], urgent: true);
  });

  testWidgets('without a catalog, "Download all files" takes the queue only', (
    tester,
  ) async {
    final bridge = ModesSyncBridge(
      snapshot: modesSnapshot(catalog: false),
      card: _noCatalogCard(),
    );
    await _pump(tester, bridge);
    await _gallery(tester);
    await tester.tap(find.byKey(const ValueKey('cardDownloadAll')));
    await tester.pumpAndSettle();
    expect(find.text('Download 2 photos?'), findsOneWidget);
    await tester.tap(find.text('Download'));
    await tester.pumpAndSettle();
    final (keys, urgent) = bridge.asked.single;
    expect(urgent, isFalse);
    expect(keys, ['100MSDCF/DSC01850.ARW', '100MSDCF/DSC01847.ARW']);
  });

  testWidgets(
    'without a catalog, a tap on a JPEG it cannot send asks nothing',
    (tester) async {
      final bridge = ModesSyncBridge(
        snapshot: modesSnapshot(catalog: false),
        card: _noCatalogCard(),
      );
      await _pump(tester, bridge);
      await _gallery(tester);
      await _show(tester, _photo(1848));
      await tester.tap(_photo(1848));
      await tester.pumpAndSettle();
      expect(bridge.asked, isEmpty);
      // Its sheet says why.
      expect(
        find.descendant(
          of: find.byType(CardPhotoSheet),
          matching: find.byKey(const ValueKey('cardNeedsCatalog')),
        ),
        findsOneWidget,
      );
    },
  );

  testWidgets('without a catalog, files asked for show the bar with Pause', (
    tester,
  ) async {
    final bridge = ModesSyncBridge(
      snapshot: modesSnapshot(catalog: false, downloading: true, queueLen: 179),
      card: _noCatalogCard(),
    );
    await _pump(tester, bridge);
    await _gallery(tester);
    expect(find.text('Downloading files: 3 of 9'), findsOneWidget);
    expect(find.byKey(const ValueKey('downloadsPause')), findsOneWidget);
    expect(find.textContaining('179'), findsNothing);
  });

  testWidgets('no sync setting to understand, no setup question', (
    tester,
  ) async {
    await _pump(tester, ModesSyncBridge());
    await tester.tap(find.byTooltip('Settings'));
    await tester.pumpAndSettle();
    expect(find.text('What the phone gets'), findsNothing);
    expect(find.text('Space for previews'), findsNothing);
  });
}

/// Records the phone thumbnails the gallery asks for.
class _ThumbBridge extends ModesSyncBridge {
  _ThumbBridge({super.card});

  final List<String> thumbs = [];

  @override
  Future<Uint8List?> loadPhotoThumbnail(String dcfName) {
    thumbs.add(dcfName);
    return super.loadPhotoThumbnail(dcfName);
  }
}

/// "Sync now" from a pull: the camera is looked at again, and [after] is
/// the card it then has.
class _PullBridge extends ModesSyncBridge {
  _PullBridge({super.snapshot, super.card});

  int pulls = 0;
  List<CardFile>? after;

  @override
  Future<void> syncNow() async {
    pulls++;
    final now = after;
    final gone = now == null ? 0 : card.length - now.length;
    if (now != null) card = now;
    emit(modesSnapshot(catalog: false, cardCheckedAtMs: 1, cardGone: gone));
  }
}
