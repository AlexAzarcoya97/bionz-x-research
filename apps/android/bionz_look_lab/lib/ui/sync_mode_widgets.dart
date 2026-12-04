import 'dart:typed_data';

import 'package:flutter/material.dart';

import '../l10n/l10n.dart';
import '../models/card_models.dart';
import 'lab_icons.dart';
import 'lab_widgets.dart';
import 'photo_widgets.dart';
import 'tokens.dart';

/// What the buttons of "Download all files" do while it runs.
class DownloadControls {
  const DownloadControls({required this.onPauseResume, required this.onCancel});

  final VoidCallback onPauseResume;
  final VoidCallback onCancel;
}

/// The full files on their way: how many, how much is left, and Pause /
/// Resume and Cancel (the file arriving now always finishes).
class DownloadsPanel extends StatelessWidget {
  const DownloadsPanel({
    super.key,
    required this.progress,
    required this.paused,
    required this.bytesPerSec,
    this.controls,
  });

  final CardSyncProgress progress;
  final bool paused;
  final double bytesPerSec;
  final DownloadControls? controls;

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final p = progress;
    final total = p.filesDone + p.filesLeft;
    final all = p.bytesDone + p.bytesLeft;
    final rate = p.rateBytesPerSec > 0 ? p.rateBytesPerSec : bytesPerSec;
    final left = LabFormat.bytes(context, p.bytesLeft);
    final eta = rate > 0 && p.bytesLeft > 0
        ? Duration(seconds: (p.bytesLeft / rate).ceil())
        : null;
    final code = LabType.code.copyWith(fontSize: 11, color: LabColors.ink);
    return Column(
      key: const ValueKey('downloadsPanel'),
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(
          paused
              ? l.dlPausedTitle(p.filesDone, total)
              : l.dlTitle(p.filesDone, total),
          style: LabType.label.copyWith(
            fontSize: 13,
            color: paused ? LabColors.warning : LabColors.ink,
          ),
        ),
        const SizedBox(height: Space.xs),
        LinearProgressIndicator(
          value: all > 0 ? p.bytesDone / all : 0,
          minHeight: 4,
        ),
        const SizedBox(height: 6),
        Text(
          eta == null || paused
              ? l.liveRemaining(left)
              : l.liveRemainingEta(left, LabFormat.eta(context, eta)),
          style: code,
        ),
        if (paused) ...[
          const SizedBox(height: 4),
          Text(
            l.dlPausedNote,
            key: const ValueKey('downloadsPausedNote'),
            style: LabType.caption,
          ),
        ],
        if (controls case final c?) ...[
          const SizedBox(height: Space.xs),
          DownloadButtons(paused: paused, controls: c),
        ],
      ],
    );
  }
}

/// Cancel, and Pause or Resume, of the full files on their way.
class DownloadButtons extends StatelessWidget {
  const DownloadButtons({
    super.key,
    required this.paused,
    required this.controls,
  });

  final bool paused;
  final DownloadControls controls;

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    return Row(
      mainAxisAlignment: MainAxisAlignment.end,
      children: [
        TextButton(
          key: const ValueKey('downloadsCancel'),
          onPressed: controls.onCancel,
          child: Text(l.dlCancel),
        ),
        const SizedBox(width: Space.xs),
        OutlinedButton(
          key: const ValueKey('downloadsPause'),
          onPressed: controls.onPauseResume,
          style: OutlinedButton.styleFrom(
            visualDensity: VisualDensity.compact,
            padding: const EdgeInsets.symmetric(horizontal: Space.md),
          ),
          child: Text(paused ? l.dlResume : l.dlPause),
        ),
      ],
    );
  }
}

/// A photo of the camera's card: its preview (or the phone's copy), and
/// where it is: on the camera, or on the phone. Tapping it opens the editor.
class CardTile extends StatelessWidget {
  const CardTile({
    super.key,
    required this.photo,
    required this.bytes,
    required this.onTap,
    this.onLongPress,
    this.caption,
  });

  final CardPhoto photo;
  final Uint8List? bytes;
  final VoidCallback onTap;
  final VoidCallback? onLongPress;
  final String? caption;

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final onPhone = photo.onPhone;
    final kinds = [
      if (photo.raw != null) 'RAW',
      if (photo.jpeg != null) 'JPEG',
    ].join('+');
    final frame = Stack(
      fit: StackFit.expand,
      children: [
        if (bytes != null)
          PhotoThumb(
            bytes: bytes,
            // A JPEG's EXIF thumbnail is about 160x120: shown as it is.
            fit: photo.smallPreview ? BoxFit.scaleDown : BoxFit.cover,
          )
        else
          const ColoredBox(
            color: LabColors.sunken,
            child: Center(
              child: LabIcon(LabGlyph.camera, size: 22, color: LabColors.muted),
            ),
          ),
        Positioned(
          left: 5,
          bottom: 5,
          child: LabBadge(
            onPhone ? l.badgeOnPhone : l.badgeOnCamera,
            background: onPhone ? LabColors.live : const Color(0xE6FFFFFF),
            color: onPhone ? LabColors.onAccent : LabColors.inkSoft,
          ),
        ),
        if (kinds.isNotEmpty)
          Positioned(right: 5, top: 5, child: LabBadge(kinds, fontSize: 8.5)),
        if (photo.requested)
          Positioned(
            left: 5,
            top: 5,
            child: LabBadge(l.liveTileNext, color: LabColors.live),
          )
        else if (photo.smallPreview && bytes != null)
          Positioned(
            left: 5,
            top: 5,
            child: LabBadge(
              l.badgeSmallPreview,
              color: LabColors.warning,
              fontSize: 8.5,
            ),
          ),
      ],
    );
    return Semantics(
      button: true,
      excludeSemantics: true,
      label: onPhone
          ? l.cardTileOnPhone(photo.stem)
          : l.liveTileOnCamera(photo.stem),
      child: GestureDetector(
        onTap: onTap,
        onLongPress: onLongPress,
        behavior: HitTestBehavior.opaque,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          mainAxisSize: MainAxisSize.min,
          children: [
            AspectRatio(aspectRatio: 1, child: frame),
            if (caption != null) ...[
              const SizedBox(height: 5),
              Text(
                caption!,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: LabType.code.copyWith(
                  fontSize: 10.5,
                  color: LabColors.muted,
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }
}

/// The gallery's filters for the card: not on the phone yet, RAW or JPEG,
/// protected (when the camera says), and a day.
class CardFilterBar extends StatelessWidget {
  const CardFilterBar({
    super.key,
    required this.filter,
    required this.days,
    required this.protectionKnown,
    required this.onChanged,
  });

  final CardFilter filter;
  final List<DateTime> days;
  final bool protectionKnown;
  final ValueChanged<CardFilter> onChanged;

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final f = filter;
    Widget chip(String label, bool selected, CardFilter next) => Padding(
      padding: const EdgeInsets.only(right: 6),
      child: LabChip(
        label: label,
        selected: selected,
        onTap: () => onChanged(next),
      ),
    );
    // A few chips: all built, scrolled sideways when they do not fit.
    Widget row(List<Widget> chips) => SingleChildScrollView(
      scrollDirection: Axis.horizontal,
      clipBehavior: Clip.none,
      child: Row(children: chips),
    );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        row([
          chip(l.filterAll, f.isEmpty, const CardFilter()),
          chip(
            l.filterNotOnPhone,
            f.notOnPhone,
            f.copyWith(notOnPhone: !f.notOnPhone),
          ),
          chip(
            l.filterRaw,
            f.kind == CardKind.raw,
            f.copyWith(
              kind: f.kind == CardKind.raw ? CardKind.all : CardKind.raw,
            ),
          ),
          chip(
            l.filterJpeg,
            f.kind == CardKind.jpeg,
            f.copyWith(
              kind: f.kind == CardKind.jpeg ? CardKind.all : CardKind.jpeg,
            ),
          ),
          if (protectionKnown)
            chip(
              l.filterProtected,
              f.protectedOnly,
              f.copyWith(protectedOnly: !f.protectedOnly),
            ),
        ]),
        if (days.length > 1) ...[
          const SizedBox(height: 6),
          row([
            chip(l.filterAllDays, f.day == null, f.copyWith(clearDay: true)),
            for (final d in days)
              chip(
                MaterialLocalizations.of(context).formatShortMonthDay(d),
                f.day == d,
                f.day == d ? f.copyWith(clearDay: true) : f.copyWith(day: d),
              ),
          ]),
        ],
      ],
    );
  }
}

/// Size, and time at the measured speed when known: "33 MB · about 1 min".
String estimateText(BuildContext context, TransferEstimate e) {
  final size = LabFormat.bytes(context, e.bytes);
  final d = e.duration;
  return d == null
      ? size
      : context.l10n.cardSizeEta(size, LabFormat.eta(context, d));
}

/// A photo of the card, held: its preview, Edit, and the files to download
/// (the JPEG, the RAW or both for a pair) with their size and time. With
/// the camera off, a line says to turn it back on; with a camera without a
/// catalog, only the files its queue lists can be downloaded, and a photo
/// it does not list says why.
class CardPhotoSheet extends StatelessWidget {
  const CardPhotoSheet({
    super.key,
    required this.photo,
    required this.preview,
    required this.cameraReachable,
    required this.bytesPerSec,
    required this.onDownload,
    this.onEdit,
    this.queueOnly = false,
  });

  final CardPhoto photo;
  final Future<Uint8List?> preview;
  final bool cameraReachable;
  final double bytesPerSec;
  final ValueChanged<CardPick> onDownload;

  /// Connected to a camera without a catalog ([SyncSnapshot.queueOnly]).
  final bool queueOnly;

  /// Opens the editor; null when there is nothing to open yet.
  final VoidCallback? onEdit;

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final date = photo.time;
    final sendable = photo.sendable(queueOnly: queueOnly);
    Widget option(CardPick pick, String title) {
      final e = TransferEstimate.of(sendable.filesFor(pick), bytesPerSec);
      return Padding(
        padding: const EdgeInsets.only(top: Space.xs),
        child: SheetOption(
          glyph: LabGlyph.download,
          title: title,
          detail: estimateText(context, e),
          onTap: () => onDownload(pick),
        ),
      );
    }

    final downloads = <Widget>[
      if (sendable.isPair) ...[
        if (sendable.filesFor(CardPick.jpeg).isNotEmpty)
          option(CardPick.jpeg, l.cardDownloadJpeg),
        if (sendable.filesFor(CardPick.raw).isNotEmpty)
          option(CardPick.raw, l.cardDownloadRaw),
        if (sendable.filesFor(CardPick.both).length > 1)
          option(CardPick.both, l.cardDownloadBoth),
      ] else if (sendable.filesFor(CardPick.both).isNotEmpty)
        option(CardPick.both, l.cardDownloadPhoto),
    ];
    return Padding(
      padding: const EdgeInsets.all(Space.md),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          AspectRatio(
            aspectRatio: 3 / 2,
            child: FutureBuilder<Uint8List?>(
              future: preview,
              builder: (ctx, snap) => PhotoThumb(
                bytes: snap.data,
                fit: photo.smallPreview ? BoxFit.scaleDown : BoxFit.cover,
              ),
            ),
          ),
          if (photo.smallPreview && !photo.allOnPhone) ...[
            const SizedBox(height: Space.xs),
            Text(
              l.cardSmallPreview,
              key: const ValueKey('cardSmallPreview'),
              style: LabType.caption,
            ),
          ],
          const SizedBox(height: Space.sm),
          Text(
            photo.stem,
            style: LabType.code.copyWith(
              fontSize: 14,
              color: LabColors.ink,
              fontWeight: FontWeight.w700,
            ),
          ),
          const SizedBox(height: 3),
          Text(
            [
              for (final f in photo.files)
                '${f.isRaw ? 'RAW' : 'JPEG'} ${LabFormat.bytes(context, f.sizeBytes)}',
              if (date != null)
                MaterialLocalizations.of(context).formatMediumDate(date),
            ].join(' · '),
            style: LabType.caption.copyWith(fontFeatures: LabType.tabular),
          ),
          if (!cameraReachable && !photo.allOnPhone) ...[
            const SizedBox(height: Space.sm),
            Text(
              l.cardCameraOff,
              key: const ValueKey('cardCameraOff'),
              style: LabType.caption.copyWith(
                color: LabColors.warning,
                fontWeight: FontWeight.w600,
              ),
            ),
          ],
          if (queueOnly && photo.outOfQueue) ...[
            const SizedBox(height: Space.sm),
            Text(
              l.cardNeedsCatalog,
              key: const ValueKey('cardNeedsCatalog'),
              style: LabType.caption.copyWith(
                color: LabColors.warning,
                fontWeight: FontWeight.w600,
              ),
            ),
          ],
          if (photo.requested) ...[
            const SizedBox(height: Space.sm),
            Text(l.cardAsked, style: LabType.caption),
          ],
          if (photo.onPhone) ...[
            const SizedBox(height: Space.sm),
            Text(l.cardOnPhone, style: LabType.caption),
          ],
          if (onEdit case final edit?)
            Padding(
              padding: const EdgeInsets.only(top: Space.sm),
              child: SheetOption(
                glyph: LabGlyph.sliders,
                title: l.cardEdit,
                onTap: edit,
              ),
            ),
          ...downloads,
        ],
      ),
    );
  }
}

/// "Download all files": how many, how big, how long, and for RAW+JPEG
/// photos which files, before anything moves. Pops with the pick, or null.
class BatchDownloadSheet extends StatefulWidget {
  const BatchDownloadSheet({
    super.key,
    required this.photos,
    required this.bytesPerSec,
  });

  final List<CardPhoto> photos;
  final double bytesPerSec;

  @override
  State<BatchDownloadSheet> createState() => _BatchDownloadSheetState();
}

class _BatchDownloadSheetState extends State<BatchDownloadSheet> {
  CardPick _pick = CardPick.both;

  List<CardFile> get _files => [
    for (final p in widget.photos) ...p.filesFor(_pick),
  ];

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final files = _files;
    final photos = widget.photos.where((p) => p.filesFor(_pick).isNotEmpty);
    final e = TransferEstimate.of(files, widget.bytesPerSec);
    final size = LabFormat.bytes(context, e.bytes);
    final d = e.duration;
    final hasPairs = widget.photos.any((p) => p.isPair);
    return Padding(
      padding: const EdgeInsets.all(Space.md),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(l.batchTitle(photos.length), style: LabType.heading),
          const SizedBox(height: Space.xs),
          Text(
            d == null
                ? l.batchBodyNoSpeed(size)
                : l.batchBody(size, LabFormat.eta(context, d)),
            key: const ValueKey('batchEstimate'),
            style: LabType.body,
          ),
          const SizedBox(height: Space.xs),
          Text(l.batchNote, style: LabType.caption),
          if (hasPairs) ...[
            const SizedBox(height: Space.md),
            Eyebrow(l.batchPairs),
            const SizedBox(height: Space.xs),
            Wrap(
              spacing: 6,
              children: [
                for (final (pick, label) in [
                  (CardPick.raw, l.filterRaw),
                  (CardPick.jpeg, l.filterJpeg),
                  (CardPick.both, l.pickBoth),
                ])
                  LabChip(
                    label: label,
                    selected: _pick == pick,
                    onTap: () => setState(() => _pick = pick),
                  ),
              ],
            ),
          ],
          const SizedBox(height: Space.md),
          Row(
            mainAxisAlignment: MainAxisAlignment.end,
            children: [
              TextButton(
                onPressed: () => Navigator.of(context).pop(),
                child: Text(l.cancel),
              ),
              const SizedBox(width: Space.xs),
              FilledButton(
                onPressed: files.isEmpty
                    ? null
                    : () => Navigator.of(context).pop(_pick),
                child: Text(l.batchAction),
              ),
            ],
          ),
        ],
      ),
    );
  }
}
