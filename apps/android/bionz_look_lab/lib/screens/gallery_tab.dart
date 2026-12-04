import 'dart:typed_data';

import 'package:flutter/material.dart';

import '../l10n/l10n.dart';
import '../models/card_models.dart';
import '../models/sync_models.dart';
import '../ui/camera_status.dart';
import '../ui/lab_icons.dart';
import '../ui/lab_widgets.dart';
import '../ui/photo_widgets.dart';
import '../ui/sync_mode_widgets.dart';
import '../ui/sync_widgets.dart';
import '../ui/tokens.dart';

/// Gallery: every synced photo as a contact sheet, square frames with their
/// frame numbers. The number of columns follows the width (about 120 dp a
/// frame, at least three). Files still on the camera get their own group on
/// top while they arrive (live gallery). With a camera that has a catalog,
/// the card's photos come first as previews, each marked on the camera or
/// on the phone: a tap opens the editor, a long press the download sheet,
/// and one button downloads all the files.
class GalleryTab extends StatelessWidget {
  const GalleryTab({
    super.key,
    required this.snapshot,
    required this.files,
    required this.totalCount,
    required this.history,
    required this.currentCameraId,
    required this.cameraFilter,
    required this.onSelectCamera,
    required this.gradedNames,
    required this.thumbFor,
    required this.onOpenPhoto,
    required this.onPhotoActions,
    required this.onStartService,
    required this.onSyncNow,
    this.cameraItems = const [],
    this.onCameraItemTap,
    this.onCameraItemLongPress,
    this.cardCameraId,
    this.cardPhotos = const [],
    this.cardFilter = const CardFilter(),
    this.onCardFilter,
    this.cardThumbFor,
    this.onCardPhotoTap,
    this.onCardPhotoLongPress,
    this.onDownloadCardPhotos,
    this.downloads,
    this.onRefresh,
  });

  /// A pull at the top: the camera is looked at again (photos deleted on
  /// it leave "on the camera"); the spinner stays until the future ends.
  final Future<void> Function()? onRefresh;

  /// The camera whose card [cardPhotos] are.
  final String? cardCameraId;

  /// The card's photos, newest first (empty: no catalog, the gallery as before).
  final List<CardPhoto> cardPhotos;
  final CardFilter cardFilter;
  final ValueChanged<CardFilter>? onCardFilter;
  final Uint8List? Function(CardPhoto)? cardThumbFor;

  /// Opens the editor on the photo.
  final ValueChanged<CardPhoto>? onCardPhotoTap;

  /// The photo's sheet: edit, or download its JPEG, RAW or both.
  final ValueChanged<CardPhoto>? onCardPhotoLongPress;

  /// "Download all files": the photos shown that are not on the phone.
  final ValueChanged<List<CardPhoto>>? onDownloadCardPhotos;

  /// Pause / Resume and Cancel of those downloads.
  final DownloadControls? downloads;

  final SyncSnapshot snapshot;
  final List<SyncedFile> files;
  final List<CameraQueueItem> cameraItems;
  final ValueChanged<CameraQueueItem>? onCameraItemTap;
  final ValueChanged<CameraQueueItem>? onCameraItemLongPress;
  final int totalCount;
  final List<CameraHistory> history;
  final String? currentCameraId;

  /// null: the current camera; '*': every camera; otherwise a camera id.
  final String? cameraFilter;
  final ValueChanged<String?> onSelectCamera;
  final Set<String> gradedNames;
  final ThumbLookup thumbFor;
  final ValueChanged<SyncedFile> onOpenPhoto;
  final ValueChanged<SyncedFile> onPhotoActions;
  final VoidCallback onStartService;
  final VoidCallback onSyncNow;

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final shownId = cameraFilter == '*'
        ? null
        : (cameraFilter ?? currentCameraId);
    return LayoutBuilder(
      builder: (ctx, c) {
        final width = c.maxWidth.clamp(0.0, 1100.0);
        final side = (c.maxWidth - width) / 2 + Space.gutter;
        final columns = ((width - 2 * Space.gutter) / 120).floor().clamp(3, 8);
        final grid = SliverGridDelegateWithFixedCrossAxisCount(
          crossAxisCount: columns,
          crossAxisSpacing: 5,
          mainAxisSpacing: Space.sm,
          childAspectRatio: 0.86,
        );
        Widget label(String text) => SliverPadding(
          padding: EdgeInsets.fromLTRB(side, 0, side, Space.sm),
          sliver: SliverToBoxAdapter(child: DividerLabel(text)),
        );
        // A photo that landed before older ones takes its tile's place.
        final inPlace = photosInPlace(cameraItems, files);
        final placed = inPlace.values.toSet();
        // The card's photos already show, marked "on the phone".
        // The phone's photos stay in their own grid, downloaded ones too.
        final listed = files
            .where((f) => !placed.contains(f))
            .toList(growable: false);
        final shownCard = cardFilter.apply(cardPhotos);
        // "Download all files": every photo of the card not on the phone,
        // whatever the filters show; with a camera without a catalog, what
        // its queue lists.
        final queueOnly = snapshot.queueOnly;
        final toDownload = cardPhotos
            .map((p) => p.sendable(queueOnly: queueOnly))
            .where((p) => p.filesFor(CardPick.both).isNotEmpty && !p.requested)
            .toList(growable: false);
        Widget photo(SyncedFile f) => PhotoTile(
          key: ValueKey(f.dcfName),
          heroTag: photoHeroTag(f.dcfName),
          file: f,
          bytes: thumbFor(f.dcfName),
          graded: gradedNames.contains(f.dcfName),
          aspectRatio: 1,
          caption: fileStem(f.dcfName),
          onTap: () => onOpenPhoto(f),
          onLongPress: () => onPhotoActions(f),
        );
        final view = CustomScrollView(
          // A pull works even when the photos fill less than the screen.
          physics: onRefresh == null
              ? null
              : const AlwaysScrollableScrollPhysics(),
          slivers: [
            SliverPadding(
              padding: EdgeInsets.fromLTRB(side, Space.sm, side, Space.md),
              sliver: SliverToBoxAdapter(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(l.galleryTitle, style: LabType.headline),
                    const SizedBox(height: Space.xxs),
                    Text(
                      '$totalCount synced · DCIM/BionzLookLab · long press a frame for actions',
                      style: LabType.caption.copyWith(
                        fontFeatures: LabType.tabular,
                      ),
                    ),
                    if (history.length > 1) ...[
                      const SizedBox(height: Space.sm),
                      SizedBox(
                        height: 32,
                        child: ListView(
                          scrollDirection: Axis.horizontal,
                          clipBehavior: Clip.none,
                          children: [
                            for (final h in history) ...[
                              LabChip(
                                label: h.cameraId == currentCameraId
                                    ? l.chipThisCamera(h.count)
                                    : l.chipCamera(h.cameraId, h.count),
                                selected:
                                    cameraFilter != '*' &&
                                    shownId == h.cameraId,
                                onTap: () => onSelectCamera(
                                  h.cameraId == currentCameraId
                                      ? null
                                      : h.cameraId,
                                ),
                              ),
                              const SizedBox(width: 6),
                            ],
                            LabChip(
                              label: l.chipAllCameras(
                                history.fold<int>(0, (n, h) => n + h.count),
                              ),
                              selected: cameraFilter == '*',
                              onTap: () => onSelectCamera('*'),
                            ),
                          ],
                        ),
                      ),
                    ],
                    const SizedBox(height: Space.sm),
                    SyncActivity(
                      snapshot: snapshot,
                      onStartService: onStartService,
                      downloads: downloads,
                    ),
                    if (queueOnly) ...[
                      const SizedBox(height: Space.xs),
                      Text(
                        l.cardNoCatalog,
                        key: const ValueKey('cardNoCatalog'),
                        style: LabType.caption,
                      ),
                      // Photos of a card list kept from a WiFiSync with
                      // a catalog, which this one cannot send.
                      if (cardPhotos.any((p) => p.outOfQueue)) ...[
                        const SizedBox(height: Space.xs),
                        Text(
                          l.cardNeedsCatalog,
                          key: const ValueKey('cardNeedsCatalog'),
                          style: LabType.caption,
                        ),
                      ],
                    ],
                    if (cardPhotos.isNotEmpty && onCardFilter != null) ...[
                      const SizedBox(height: Space.sm),
                      CardFilterBar(
                        filter: cardFilter,
                        days: CardFilter.daysOf(cardPhotos),
                        protectionKnown: CardFilter.protectionKnown(cardPhotos),
                        onChanged: onCardFilter!,
                      ),
                    ],
                  ],
                ),
              ),
            ),
            if (cameraItems.isNotEmpty) ...[
              label(l.liveOnCamera(snapshot.live.waitingBeside(cameraItems))),
              SliverPadding(
                padding: EdgeInsets.fromLTRB(side, 0, side, Space.md),
                sliver: SliverGrid(
                  gridDelegate: grid,
                  delegate: SliverChildBuilderDelegate(
                    childCount: cameraItems.length,
                    (ctx, idx) {
                      final item = cameraItems[idx];
                      if (inPlace[item.key] case final f?) return photo(f);
                      return CameraTile(
                        key: ValueKey('camera:${item.key}'),
                        item: item,
                        bytes: item.hasPreview ? thumbFor(item.thumbKey) : null,
                        aspectRatio: 1,
                        caption: fileStem(item.dcfName),
                        onTap: () => onCameraItemTap?.call(item),
                        onLongPress: () => onCameraItemLongPress?.call(item),
                      );
                    },
                  ),
                ),
              ),
              if (files.isNotEmpty && cardPhotos.isEmpty)
                label(l.liveOnPhone(totalCount)),
            ],
            if (cardPhotos.isNotEmpty) ...[
              label(l.cardOnCamera(shownCard.length)),
              SliverPadding(
                padding: EdgeInsets.fromLTRB(side, 0, side, Space.sm),
                sliver: SliverToBoxAdapter(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      // Editing is one tap away: say so where the photos are.
                      Row(
                        children: [
                          const LabIcon(
                            LabGlyph.sliders,
                            size: 16,
                            color: LabColors.inkSoft,
                          ),
                          const SizedBox(width: Space.xs),
                          Expanded(
                            child: Text(
                              l.cardHint,
                              key: const ValueKey('cardHint'),
                              style: LabType.caption,
                            ),
                          ),
                        ],
                      ),
                      // One action, confirmed in a sheet first (never on
                      // its own); hidden while files are on their way.
                      if (toDownload.isNotEmpty &&
                          onDownloadCardPhotos != null &&
                          !snapshot.cardSync.downloading)
                        Align(
                          alignment: Alignment.centerLeft,
                          child: TextButton.icon(
                            key: const ValueKey('cardDownloadAll'),
                            onPressed: () => onDownloadCardPhotos!(toDownload),
                            icon: const LabIcon(LabGlyph.download, size: 16),
                            label: Text(l.downloadAll),
                          ),
                        ),
                    ],
                  ),
                ),
              ),
              if (shownCard.isEmpty)
                SliverPadding(
                  padding: EdgeInsets.fromLTRB(side, 0, side, Space.md),
                  sliver: SliverToBoxAdapter(
                    child: Text(l.cardNoMatch, style: LabType.caption),
                  ),
                )
              else
                SliverPadding(
                  padding: EdgeInsets.fromLTRB(side, 0, side, Space.md),
                  sliver: SliverGrid(
                    gridDelegate: grid,
                    delegate: SliverChildBuilderDelegate(
                      childCount: shownCard.length,
                      (ctx, idx) {
                        final p = shownCard[idx];
                        return CardTile(
                          key: ValueKey('card:${p.key}'),
                          photo: p,
                          bytes: cardThumbFor?.call(p),
                          caption: p.stem,
                          onTap: () => onCardPhotoTap?.call(p),
                          onLongPress: () => onCardPhotoLongPress?.call(p),
                        );
                      },
                    ),
                  ),
                ),
              if (listed.isNotEmpty) label(l.liveOnPhone(totalCount)),
            ],
            if (files.isEmpty && cameraItems.isEmpty && cardPhotos.isEmpty)
              SliverPadding(
                padding: EdgeInsets.symmetric(horizontal: side),
                sliver: SliverToBoxAdapter(
                  child: MaxWidth(
                    child: EmptyPhotosState(
                      hint: l.emptyHintGallery,
                      serviceRunning: snapshot.serviceRunning,
                      syncBusy: snapshot.syncNowBusy,
                      onStartService: onStartService,
                      onSyncNow: onSyncNow,
                    ),
                  ),
                ),
              )
            else if (files.isNotEmpty)
              SliverPadding(
                padding: EdgeInsets.fromLTRB(side, 0, side, Space.xl),
                sliver: SliverGrid(
                  gridDelegate: grid,
                  delegate: SliverChildBuilderDelegate(
                    childCount: listed.length,
                    (ctx, idx) => photo(listed[idx]),
                  ),
                ),
              ),
          ],
        );
        final refresh = onRefresh;
        if (refresh == null) return view;
        return RefreshIndicator(
          key: const ValueKey('galleryRefresh'),
          onRefresh: refresh,
          child: view,
        );
      },
    );
  }
}
