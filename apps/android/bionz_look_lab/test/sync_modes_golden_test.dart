// Golden screenshots of the camera's card in the app, for design review:
// its previews in the gallery, the hold sheet, "Download all files" with
// Pause and Cancel, the editor on a preview, and the plain lines (camera
// off, waiting for the camera, failed step). Synthetic photos only
// (test/assets/sample_photos, TEST ASSET). macOS only, like the others.
//
// Regenerate:  flutter test --update-goldens test/sync_modes_golden_test.dart
@Tags(['golden'])
library;

import 'dart:convert';
import 'dart:io';

import 'package:bionz_look_lab/main.dart';
import 'package:bionz_look_lab/models/card_models.dart';
import 'package:bionz_look_lab/models/sync_models.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/local_images_guard.dart';
import 'support/modes_fakes.dart';

final _skip = !Platform.isMacOS;

class _Window {
  const _Window(this.name, this.size, this.dpr, this.top, this.bottom);

  final String name;
  final Size size;
  final double dpr;
  final double top;
  final double bottom;
}

const _phone = _Window('phone', Size(393, 852), 2.0, 28, 18);
const _landscape = _Window('landscape', Size(932, 704), 1.25, 24, 16);

Future<void> _loadFonts() async {
  final manifest = json.decode(
    await rootBundle.loadString('FontManifest.json'),
  ) as List<dynamic>;
  for (final entry in manifest.cast<Map<String, dynamic>>()) {
    final loader = FontLoader(entry['family'] as String);
    for (final font in (entry['fonts'] as List).cast<Map<String, dynamic>>()) {
      loader.addFont(rootBundle.load(font['asset'] as String));
    }
    await loader.load();
  }
}

Future<void> _settleImages(WidgetTester tester) async {
  for (var pass = 0; pass < 3; pass++) {
    await tester.runAsync(() async {
      for (final e in find.byType(Image).evaluate()) {
        await precacheImage((e.widget as Image).image, e, onError: (_, _) {});
      }
      await Future<void>.delayed(const Duration(milliseconds: 60));
    });
    await tester.pumpAndSettle();
  }
}

void _window(WidgetTester tester, _Window w) {
  // The searching dot breathes forever; capture it still.
  tester.platformDispatcher.accessibilityFeaturesTestValue =
      const FakeAccessibilityFeatures(disableAnimations: true);
  addTearDown(tester.platformDispatcher.clearAccessibilityFeaturesTestValue);
  tester.view.physicalSize = w.size * w.dpr;
  tester.view.devicePixelRatio = w.dpr;
  tester.view.padding = FakeViewPadding(
    top: w.top * w.dpr,
    bottom: w.bottom * w.dpr,
  );
  tester.view.viewPadding = FakeViewPadding(
    top: w.top * w.dpr,
    bottom: w.bottom * w.dpr,
  );
  addTearDown(tester.view.reset);
}

Future<void> _pumpApp(
  WidgetTester tester,
  _Window w,
  ModesSyncBridge bridge, {
  String language = 'en',
}) async {
  _window(tester, w);
  await tester.pumpWidget(
    BionzLookLabApp(bridge: bridge, initialLanguage: language),
  );
  await tester.pumpAndSettle();
  await _settleImages(tester);
}

Future<void> _tab(WidgetTester tester, String tooltip) async {
  await tester.tap(find.byTooltip(tooltip));
  await tester.pumpAndSettle();
  await _settleImages(tester);
}

Future<void> _holdPhoto(WidgetTester tester, int n) async {
  final tile = find.byKey(ValueKey('card:100MSDCF/DSC0$n'));
  await tester.ensureVisible(tile);
  await tester.pumpAndSettle();
  await tester.longPress(tile);
  await tester.pumpAndSettle();
  await _settleImages(tester);
}

Future<void> _expect(_Window w, String name) => expectLater(
  find.byType(BionzLookLabApp),
  matchesGoldenFile('goldens/${w.name}/$name.png'),
);

typedef _Scene = Future<void> Function(WidgetTester tester, String lang);

/// Tooltips in each language.
const _words = {
  'en': {'gallery': 'Gallery'},
  'fr': {'gallery': 'Galerie'},
};

Future<void> _galleryOf(WidgetTester t, String lang) =>
    _tab(t, _words[lang]!['gallery']!);

final _scenes = <String, (ModesSyncBridge Function(), _Scene)>{
  // The card as previews: marks, the editing hint, one download action.
  'modes_gallery': (ModesSyncBridge.new, _galleryOf),
  // "Download all files" on its way, with Pause and Cancel.
  'modes_gallery_downloading': (
    () => ModesSyncBridge(snapshot: modesSnapshot(downloading: true)),
    _galleryOf,
  ),
  'modes_gallery_paused': (
    () => ModesSyncBridge(
      snapshot: modesSnapshot(downloading: true, paused: true),
    ),
    _galleryOf,
  ),
  // Files asked for, nothing moved for a minute: no "syncing", the line
  // says the sync waits for the camera.
  'modes_gallery_waiting': (
    () => ModesSyncBridge(
      snapshot: modesSnapshot(
        downloading: true,
        movedAtMs: DateTime.now().millisecondsSinceEpoch - 60000,
      ),
    ),
    _galleryOf,
  ),
  // A step that failed with the camera connected, and a file set aside.
  'modes_gallery_error': (
    () => ModesSyncBridge(
      snapshot: modesSnapshot(
        lastError: '/cfile/102MSDCF/_DSC0620.ARW HTTP 404',
        failed: ['_DSC0620.ARW'],
      ),
    ),
    _galleryOf,
  ),
  // The card's list still being read: the photos found so far.
  'modes_gallery_reading': (
    () => ModesSyncBridge(
      snapshot: modesSnapshot(
        queueLen: 329,
        cardSync: const CardSyncProgress(reading: true, found: 140),
      ),
    ),
    _galleryOf,
  ),
  // Files asked for that come through the camera's queue (the owner's
  // test of 01/12): the same bar, with Pause and Cancel.
  'modes_gallery_queue_downloads': (
    () => ModesSyncBridge(snapshot: _queueDownloads()),
    _galleryOf,
  ),
  // Home's camera card: what moves, never the camera's queue (329 here).
  'modes_home_queue_downloads': (
    () => ModesSyncBridge(snapshot: _queueDownloads()),
    (t, lang) async {},
  ),
  // A RAW+JPEG pair held: Edit, then the JPEG, the RAW or both.
  'modes_photo_sheet': (
    ModesSyncBridge.new,
    (t, lang) async {
      await _galleryOf(t, lang);
      await _holdPhoto(t, 1850);
    },
  ),
  // A JPEG: the camera has only its small EXIF thumbnail, shown as it is.
  'modes_photo_sheet_small': (
    ModesSyncBridge.new,
    (t, lang) async {
      await _galleryOf(t, lang);
      await _holdPhoto(t, 1848);
    },
  ),
  // The camera is off: the kept preview, and the line to turn it back on.
  'modes_photo_sheet_camera_off': (
    () => ModesSyncBridge(snapshot: modesSnapshot(connected: false)),
    (t, lang) async {
      await _galleryOf(t, lang);
      await _holdPhoto(t, 1847);
    },
  ),
  // "Download all files": how many, how big, how long, RAW or JPEG.
  'modes_batch_sheet': (
    ModesSyncBridge.new,
    (t, lang) async {
      await _galleryOf(t, lang);
      await t.tap(find.byKey(const ValueKey('cardDownloadAll')));
      await t.pumpAndSettle();
    },
  ),
  // A tap: the editor opens at once on the camera's preview.
  'modes_editor_preview': (
    ModesSyncBridge.new,
    (t, lang) async {
      await _galleryOf(t, lang);
      await t.tap(find.byKey(const ValueKey('card:100MSDCF/DSC01850')));
      await t.pumpAndSettle();
      await _settleImages(t);
    },
  ),
};

/// 91 files asked for, served by the camera's queue, the 62nd arriving.
SyncSnapshot _queueDownloads() => modesSnapshot(
  live: const LiveSession(filesDone: 62, filesTotal: 91),
  activeFile: '_DSC0579.ARW',
  progress: 0.61,
  queueLen: 329,
  cardSync: const CardSyncProgress(
    filesDone: 62,
    filesLeft: 29,
    bytesDone: 62 * 24 * mb,
    bytesLeft: 29 * 24 * mb,
    previewsLeft: 4,
    previewsTotal: 9,
  ),
);

const _french = {
  'modes_gallery',
  'modes_gallery_reading',
  'modes_gallery_queue_downloads',
  'modes_home_queue_downloads',
  'modes_gallery_downloading',
  'modes_gallery_paused',
  'modes_photo_sheet_camera_off',
  'modes_batch_sheet',
};

void main() {
  if (!committedGoldensMayRun()) return;
  setUpAll(_loadFonts);

  for (final MapEntry(key: name, value: (bridge, scene)) in _scenes.entries) {
    testWidgets('phone $name', skip: _skip, (tester) async {
      await _pumpApp(tester, _phone, bridge());
      await scene(tester, 'en');
      await _expect(_phone, name);
    });
    if (_french.contains(name)) {
      testWidgets('phone fr_$name', skip: _skip, (tester) async {
        await _pumpApp(tester, _phone, bridge(), language: 'fr');
        await scene(tester, 'fr');
        await _expect(_phone, 'fr_$name');
      });
    }
  }

  testWidgets('landscape modes_gallery', skip: _skip, (tester) async {
    await _pumpApp(tester, _landscape, ModesSyncBridge());
    await _tab(tester, 'Gallery');
    await _expect(_landscape, 'modes_gallery');
  });
}
