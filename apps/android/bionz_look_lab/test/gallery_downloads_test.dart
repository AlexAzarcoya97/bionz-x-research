// The gallery's Downloads sheet with "Files at once" (a developer setting,
// hidden in a normal build), the French words of the gallery, and the
// setting kept at 1 by a build without it.
import 'package:bionz_look_lab/main.dart';
import 'package:bionz_look_lab/models/card_models.dart';
import 'package:bionz_look_lab/models/sync_models.dart';
import 'package:bionz_look_lab/ui/camera_status.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/modes_fakes.dart';

Future<void> _pump(
  WidgetTester tester,
  ModesSyncBridge bridge, {
  String language = 'en',
  bool filesAtOnce = false,
}) async {
  tester.platformDispatcher.accessibilityFeaturesTestValue =
      const FakeAccessibilityFeatures(disableAnimations: true);
  addTearDown(tester.platformDispatcher.clearAccessibilityFeaturesTestValue);
  tester.view.physicalSize = const Size(393, 852) * 2;
  tester.view.devicePixelRatio = 2;
  addTearDown(tester.view.reset);
  await tester.pumpWidget(
    BionzLookLabApp(
      bridge: bridge,
      initialLanguage: language,
      filesAtOnceSetting: filesAtOnce,
    ),
  );
  await tester.pumpAndSettle();
}

Future<void> _openDownloads(WidgetTester tester, String gallery) async {
  await tester.tap(find.byTooltip(gallery));
  await tester.pumpAndSettle();
  await tester.tap(find.byKey(const ValueKey('downloadsButton')));
  await tester.pumpAndSettle();
}

/// Three files arriving at once ("Files at once": 3).
List<InflightFile> threeArriving() => [
  arriving1849(),
  const InflightFile(
    folder: '100MSDCF',
    name: 'DSC01850.ARW',
    sizeBytes: 24 * mb,
    receivedBytes: 7 * mb,
  ),
  const InflightFile(
    folder: '100MSDCF',
    name: 'DSC01845.ARW',
    sizeBytes: 24 * mb,
    receivedBytes: 2 * mb,
  ),
];

void main() {
  setUpAll(() => labClock = () => DateTime(2025, 11, 29, 18));
  tearDownAll(() => labClock = DateTime.now);

  testWidgets('Files at once: 1 by default, 3 chosen and saved', (
    tester,
  ) async {
    final bridge = ModesSyncBridge(
      snapshot: modesSnapshot(downloading: true, inflight: [arriving1849()]),
      card: downloadingCard(),
    );
    await _pump(tester, bridge, filesAtOnce: true);
    await _openDownloads(tester, 'Gallery');
    expect(find.text('Files at once'), findsOneWidget);
    expect(
      find.text('On trial: faster only if the camera keeps up.'),
      findsOneWidget,
    );
    expect(find.text('The file in progress finishes first.'), findsOneWidget);
    await tester.tap(find.byKey(const ValueKey('filesAtOnce:3')));
    await tester.pumpAndSettle();
    expect(bridge.saved.last.filesAtOnce, 3);
    expect(bridge.config.filesAtOnce, 3);
  });

  testWidgets('three at once: three files in progress, and all of them '
      'finish before a pause', (tester) async {
    final bridge = ModesSyncBridge(
      snapshot: modesSnapshot(
        downloading: true,
        paused: true,
        inflight: threeArriving(),
      ),
      card: downloadingCard(),
    )..config = const SyncConfig(filesAtOnce: 3);
    await _pump(tester, bridge, filesAtOnce: true);
    await tester.tap(find.byTooltip('Gallery'));
    await tester.pumpAndSettle();
    expect(find.text('Connected to a6400 · 3 files arriving'), findsOneWidget);
    await tester.tap(find.byKey(const ValueKey('downloadsButton')));
    await tester.pumpAndSettle();
    expect(find.text('DOWNLOADING · 3'), findsOneWidget);
    expect(find.text('Finishes, then pauses'), findsNWidgets(3));
    expect(find.text('The files in progress finish first.'), findsOneWidget);
    expect(find.text('WAITING · 4'), findsOneWidget);
  });

  testWidgets('a build without the setting keeps 1 and shows nothing', (
    tester,
  ) async {
    final bridge = ModesSyncBridge(
      snapshot: modesSnapshot(downloading: true, inflight: [arriving1849()]),
      card: downloadingCard(),
    )..config = const SyncConfig(filesAtOnce: 5);
    await _pump(tester, bridge);
    expect(bridge.saved.last.filesAtOnce, 1);
    await _openDownloads(tester, 'Gallery');
    expect(find.text('Files at once'), findsNothing);
  });

  testWidgets('the gallery in French', (tester) async {
    await _pump(tester, ModesSyncBridge(), language: 'fr');
    await tester.tap(find.byTooltip('Galerie'));
    await tester.pumpAndSettle();
    expect(find.text('9 photos · 3 sur le téléphone'), findsOneWidget);
    expect(find.text("Connecté à l'a6400 · aperçus en cours"), findsOneWidget);
    expect(find.text('5 pas encore sur le téléphone'), findsOneWidget);
    expect(find.text('Tout télécharger'), findsOneWidget);
    expect(find.text('Pas sur le téléphone'), findsOneWidget);
    expect(find.text('En attente'), findsOneWidget, reason: 'the legend');
    expect(find.text("AUJOURD'HUI · 4"), findsOneWidget);

    await tester.tap(find.byKey(const ValueKey('downloadsButton')));
    await tester.pumpAndSettle();
    expect(find.text('Téléchargements'), findsWidgets);
    expect(
      find.text('Rien en cours. Les nouvelles photos arrivent en aperçu.'),
      findsNothing,
      reason: 'DSC01849 waits',
    );
    expect(find.text('EN ATTENTE · 1'), findsOneWidget);
  });

  testWidgets('the photo sheet in French', (tester) async {
    await _pump(tester, ModesSyncBridge(), language: 'fr');
    await tester.tap(find.byTooltip('Galerie'));
    await tester.pumpAndSettle();
    await tester.longPress(
      find.byKey(const ValueKey('card:100MSDCF/DSC01850')),
    );
    await tester.pumpAndSettle();
    expect(
      find.descendant(
        of: find.byKey(const ValueKey('cardPhotoSheet')),
        matching: find.text('Aperçu'),
      ),
      findsOneWidget,
    );
    expect(
      find.text("Le fichier complet est encore sur l'appareil."),
      findsOneWidget,
    );
    expect(find.text('Fichier à télécharger'), findsOneWidget);
    expect(find.text('Les deux · 33 Mo'), findsOneWidget);
    expect(
      find.text("Moins d'une minute. Passe avant les fichiers en attente."),
      findsOneWidget,
    );
    expect(find.text('Retoucher'), findsOneWidget);
    expect(find.text('Télécharger'), findsOneWidget);
  });
}
