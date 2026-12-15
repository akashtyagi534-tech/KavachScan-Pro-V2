import 'package:flutter/material.dart';

import 'ota_updater.dart';
import 'theme.dart';

export 'ota_updater.dart';

/// v4.7.0 — Zero-GitHub in-app updater + server-driven UI helpers.
///
/// The actual APK download / SHA-256 verification / Android Package Installer
/// launch lives in [OtaUpdaterService] and the native `com.kavachscan/updater`
/// MethodChannel. These widgets keep the command centre in sync with live
/// backend `dynamic_action_cards` without shipping a new APK.

Color _hexColor(String value, Color fallback) {
  final raw = value.replaceAll('#', '').trim();
  if (raw.length != 6) return fallback;
  final parsed = int.tryParse(raw, radix: 16);
  if (parsed == null) return fallback;
  return Color(0xFF000000 | parsed);
}

IconData _iconFor(String name) {
  switch (name) {
    case 'bolt':
      return Icons.bolt_rounded;
    case 'sensors':
      return Icons.sensors_rounded;
    case 'pdf':
      return Icons.picture_as_pdf_rounded;
    case 'build':
      return Icons.build_circle_rounded;
    case 'sync':
      return Icons.sync_rounded;
    case 'wallet':
      return Icons.account_balance_wallet_rounded;
    default:
      return Icons.auto_awesome_rounded;
  }
}

/// Compact header badge: shows LIVE sync state and a pulsing UPDATE chip.
class LiveSyncBadge extends StatelessWidget {
  final OtaState ota;
  final bool checking;
  final VoidCallback? onTap;

  const LiveSyncBadge({
    super.key,
    required this.ota,
    this.checking = false,
    this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    final hasUpdate = ota.updateAvailable;
    final accent = hasUpdate ? kElectricEmerald : kCyberCyan;
    return GestureDetector(
      onTap: onTap,
      child: Container(
        height: 34,
        margin: const EdgeInsets.only(right: 8),
        padding: const EdgeInsets.symmetric(horizontal: 9),
        decoration: BoxDecoration(
          borderRadius: BorderRadius.circular(17),
          color: accent.withOpacity(0.12),
          border: Border.all(color: accent.withOpacity(0.75), width: 1.2),
        ),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            if (checking)
              SizedBox(
                width: 13,
                height: 13,
                child: CircularProgressIndicator(
                  strokeWidth: 1.8,
                  color: accent,
                ),
              )
            else
              Icon(
                hasUpdate ? Icons.system_update_rounded : Icons.sync_rounded,
                size: 14,
                color: accent,
              ),
            const SizedBox(width: 5),
            Text(
              hasUpdate ? 'UPDATE' : 'LIVE',
              style: TextStyle(
                fontSize: 9.5,
                fontWeight: FontWeight.w900,
                letterSpacing: 0.7,
                color: accent,
              ),
            ),
            const SizedBox(width: 3),
            Text(
              'v${ota.latestVersion}',
              style: const TextStyle(fontSize: 9, color: Colors.white60),
            ),
          ],
        ),
      ),
    );
  }
}

/// Horizontal server-driven action cards. Future backend releases can add or
/// reorder cards by updating `/api/app/live-config` — no APK rebuild needed.
class DynamicActionCardsStrip extends StatelessWidget {
  final List<dynamic> cards;
  final void Function(Map<String, dynamic> card) onAction;

  const DynamicActionCardsStrip({
    super.key,
    required this.cards,
    required this.onAction,
  });

  @override
  Widget build(BuildContext context) {
    final visible = cards
        .whereType<Map>()
        .map((e) => Map<String, dynamic>.from(e))
        .where((e) => e['enabled'] != false)
        .toList();
    if (visible.isEmpty) return const SizedBox.shrink();

    return SizedBox(
      height: 94,
      child: ListView.separated(
        scrollDirection: Axis.horizontal,
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 4),
        itemCount: visible.length,
        separatorBuilder: (_, __) => const SizedBox(width: 9),
        itemBuilder: (context, index) {
          final card = visible[index];
          final accent = _hexColor(
            (card['color'] ?? '').toString(),
            kElectricEmerald,
          );
          return GestureDetector(
            onTap: () => onAction(card),
            child: Container(
              width: 238,
              padding: const EdgeInsets.all(11),
              decoration: BoxDecoration(
                borderRadius: BorderRadius.circular(14),
                color: kGlassSurface,
                border: Border.all(color: accent.withOpacity(0.55)),
                boxShadow: [
                  BoxShadow(
                    color: accent.withOpacity(0.08),
                    blurRadius: 14,
                    offset: const Offset(0, 4),
                  ),
                ],
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      Icon(
                        _iconFor((card['icon'] ?? '').toString()),
                        size: 16,
                        color: accent,
                      ),
                      const SizedBox(width: 5),
                      Expanded(
                        child: Text(
                          (card['title'] ?? 'Action').toString(),
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            color: accent,
                            fontSize: 11.5,
                            fontWeight: FontWeight.w900,
                          ),
                        ),
                      ),
                      const Icon(
                        Icons.chevron_right_rounded,
                        size: 15,
                        color: Colors.white38,
                      ),
                    ],
                  ),
                  const SizedBox(height: 5),
                  Expanded(
                    child: Text(
                      (card['subtitle'] ?? '').toString(),
                      maxLines: 3,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        color: Colors.white70,
                        fontSize: 9.8,
                        height: 1.25,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          );
        },
      ),
    );
  }
}

/// Optional compact module strip for server-pushed live modules.
class LiveModuleStrip extends StatelessWidget {
  final List<dynamic> modules;

  const LiveModuleStrip({super.key, required this.modules});

  @override
  Widget build(BuildContext context) {
    final visible = modules.whereType<Map>().toList();
    if (visible.isEmpty) return const SizedBox.shrink();
    return Padding(
      padding: const EdgeInsets.fromLTRB(16, 2, 16, 6),
      child: Wrap(
        spacing: 6,
        runSpacing: 6,
        children: visible
            .map(
              (m) => Container(
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                decoration: BoxDecoration(
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(color: kElectricEmerald.withOpacity(0.45)),
                  color: kElectricEmerald.withOpacity(0.07),
                ),
                child: Text(
                  '● ${(m['name'] ?? m['id'] ?? 'module')}',
                  style: const TextStyle(
                    fontSize: 8.8,
                    color: kElectricEmerald,
                    fontWeight: FontWeight.w700,
                  ),
                ),
              ),
            )
            .toList(),
      ),
    );
  }
}
