import 'dart:convert';
import 'dart:io';
import 'package:crypto/crypto.dart';
import 'package:dio/dio.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;
import 'package:open_filex/open_filex.dart';
import 'package:package_info_plus/package_info_plus.dart';
import 'package:path_provider/path_provider.dart';

import 'theme.dart';

const MethodChannel _updaterChannel = MethodChannel("com.kavachscan/updater");

class OtaState {
  final String currentVersion;
  final String latestVersion;
  final String apkUrl;
  final String releaseNotes;
  final bool updateAvailable;
  final List<dynamic> dynamicRules;
  final String syncedAt;
  final String apkSha256;
  final String changelog;
  final List<dynamic> dynamicActionCards;
  final List<dynamic> dynamicModules;
  final Map<String, dynamic> featureFlags;

  const OtaState({
    this.currentVersion = '7.1.1',
    this.latestVersion = '7.1.1',
    this.apkUrl = '',
    this.releaseNotes = '',
    this.updateAvailable = false,
    this.dynamicRules = const [],
    this.syncedAt = '',
    this.apkSha256 = '',
    this.changelog = '',
    this.dynamicActionCards = const [],
    this.dynamicModules = const [],
    this.featureFlags = const {},
  });
}

int compareSemver(String a, String b) {
  List<int> parse(String s) => s
      .replaceAll(RegExp(r'[^0-9.]'), '')
      .split('.')
      .where((e) => e.isNotEmpty)
      .map((e) => int.tryParse(e) ?? 0)
      .toList();
  final pa = parse(a);
  final pb = parse(b);
  for (int i = 0; i < 3; i++) {
    final va = i < pa.length ? pa[i] : 0;
    final vb = i < pb.length ? pb[i] : 0;
    if (va != vb) return va.compareTo(vb);
  }
  return 0;
}

Future<void> _downloadAndInstallClientApk({
  required String apkUrl,
  String sha256Expected = '',
  required void Function(double progress, String status) onProgress,
}) async {
  onProgress(0.0, "Downloading APK update...");
  final dir = await getTemporaryDirectory();
  final savePath = "${dir.path}/kavachscan_ota_update.apk";
  await Dio().download(
    apkUrl,
    savePath,
    onReceiveProgress: (received, total) {
      if (total > 0) {
        onProgress(received / total, "Downloading APK (${((received / total) * 100).round()}%)...");
      }
    },
  );
  if (sha256Expected.trim().isNotEmpty) {
    onProgress(1.0, "Verifying SHA-256 integrity...");
    final bytes = await File(savePath).readAsBytes();
    final digest = sha256.convert(bytes).toString().toLowerCase();
    if (digest != sha256Expected.trim().toLowerCase()) {
      try {
        await File(savePath).delete();
      } catch (_) {}
      throw Exception("APK checksum mismatch — update blocked for safety");
    }
  }
  onProgress(1.0, "Launching Android Installer...");
  try {
    final ok = await _updaterChannel.invokeMethod<bool>(
      "installApk",
      {"filePath": savePath},
    );
    if (ok == true) return;
  } catch (_) {}
  await OpenFilex.open(
    savePath,
    type: 'application/vnd.android.package-archive',
  );
}

class OtaUpdaterService {
  static Future<OtaState> syncAndCheck({
    required String apiBase,
    required bool isAdminApp,
  }) async {
    String curVer = '7.1.1';
    try {
      final info = await PackageInfo.fromPlatform();
      if (info.version.isNotEmpty) curVer = info.version;
    } catch (_) {}

    List<dynamic> rules = [];
    List<dynamic> actionCards = [];
    List<dynamic> modules = [];
    Map<String, dynamic> flags = {};
    String syncedAt = '';
    String latestVer = curVer;
    String apkUrl = '';
    String apkSha = '';
    String notes = '';
    String changelog = '';

    // 1. Read cached live config first for instant startup
    try {
      final dir = await getApplicationDocumentsDirectory();
      final cacheFile = File("${dir.path}/kavach_live_config.json");
      if (await cacheFile.exists()) {
        final cached = jsonDecode(await cacheFile.readAsString());
        rules = (cached["dynamic_rules"] as List<dynamic>?) ?? [];
        actionCards = (cached["dynamic_action_cards"] as List<dynamic>?) ?? [];
        modules = (cached["dynamic_modules"] as List<dynamic>?) ?? [];
        flags = (cached["feature_flags"] is Map)
            ? Map<String, dynamic>.from(cached["feature_flags"] as Map)
            : {};
        syncedAt = (cached["synced_at"] ?? "").toString();
      }
    } catch (_) {}

    // 2. Sync live config + release metadata from backend (/api/app/live-config)
    try {
      final cfgRes = await http
          .get(Uri.parse("$apiBase/api/app/live-config"))
          .timeout(const Duration(seconds: 8));
      if (cfgRes.statusCode == 200) {
        final cfg = jsonDecode(cfgRes.body) as Map<String, dynamic>;
        rules = (cfg["dynamic_rules"] as List<dynamic>?) ?? rules;
        actionCards =
            (cfg["dynamic_action_cards"] as List<dynamic>?) ?? actionCards;
        modules = (cfg["dynamic_modules"] as List<dynamic>?) ?? modules;
        if (cfg["feature_flags"] is Map) {
          flags = Map<String, dynamic>.from(cfg["feature_flags"] as Map);
        }
        syncedAt = (cfg["synced_at"] ?? "").toString();
        if ((cfg["latest_version"] ?? "").toString().isNotEmpty) {
          latestVer = cfg["latest_version"].toString();
        }
        apkUrl = (isAdminApp
                ? (cfg["admin_apk_url"] ?? "")
                : (cfg["client_apk_url"] ?? ""))
            .toString();
        apkSha = (isAdminApp
                ? (cfg["admin_apk_sha256"] ?? "")
                : (cfg["client_apk_sha256"] ?? ""))
            .toString();
        notes = (cfg["release_notes"] ?? "").toString();
        changelog = (cfg["changelog"] ?? notes).toString();
        final dir = await getApplicationDocumentsDirectory();
        await File("${dir.path}/kavach_live_config.json")
            .writeAsString(cfgRes.body);
      }
    } catch (_) {}

    // 3. Fallback to /api/app/latest-release only if needed
    if (apkUrl.isEmpty) {
      try {
        final relRes = await http
            .get(Uri.parse("$apiBase/api/app/latest-release"))
            .timeout(const Duration(seconds: 8));
        if (relRes.statusCode == 200) {
          final rel = jsonDecode(relRes.body) as Map<String, dynamic>;
          latestVer = (rel["latest_version"] ?? latestVer).toString();
          apkUrl = (isAdminApp
                  ? (rel["admin_apk_url"] ?? "")
                  : (rel["client_apk_url"] ?? ""))
              .toString();
          apkSha = (isAdminApp
                  ? (rel["admin_apk_sha256"] ?? "")
                  : (rel["client_apk_sha256"] ?? ""))
              .toString();
          notes = (rel["release_notes"] ?? notes).toString();
          changelog = (rel["changelog"] ?? notes).toString();
        }
      } catch (_) {}
    }

    final hasUpdate =
        compareSemver(latestVer, curVer) > 0 && apkUrl.isNotEmpty;

    return OtaState(
      currentVersion: curVer,
      latestVersion: latestVer,
      apkUrl: apkUrl,
      releaseNotes: notes,
      updateAvailable: hasUpdate,
      dynamicRules: rules,
      syncedAt: syncedAt,
      apkSha256: apkSha,
      changelog: changelog,
      dynamicActionCards: actionCards,
      dynamicModules: modules,
      featureFlags: flags,
    );
  }
}

Future<void> showKavachOtaUpdateDialog(BuildContext context, OtaState ota) async {
  if (!ota.updateAvailable || ota.apkUrl.isEmpty) return;
  bool downloading = false;
  double progress = 0.0;
  String? statusText;
  bool started = false;

  await showDialog<void>(
    context: context,
    barrierDismissible: !downloading,
    builder: (ctx) => StatefulBuilder(
      builder: (ctx, setDlgState) => AlertDialog(
        backgroundColor: const Color(0xFF0A1424),
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(20),
          side: const BorderSide(color: kElectricEmerald, width: 1.4),
        ),
        title: Row(
          children: [
            const Icon(Icons.system_update_rounded, color: kElectricEmerald),
            const SizedBox(width: 8),
            Expanded(
              child: Text(
                "Update Available (v${ota.latestVersion})",
                style: const TextStyle(
                  fontSize: 16,
                  fontWeight: FontWeight.w900,
                  color: kElectricEmerald,
                ),
              ),
            ),
          ],
        ),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              "Installed: v${ota.currentVersion}  ->  Latest: v${ota.latestVersion}",
              style: const TextStyle(fontSize: 12, color: kCyberCyan, fontWeight: FontWeight.w700),
            ),
            if (ota.releaseNotes.isNotEmpty) ...[
              const SizedBox(height: 8),
              Text(
                ota.releaseNotes,
                maxLines: 4,
                overflow: TextOverflow.ellipsis,
                style: const TextStyle(fontSize: 12, color: Colors.white70),
              ),
            ],
            if (downloading || statusText != null) ...[
              const SizedBox(height: 12),
              ClipRRect(
                borderRadius: BorderRadius.circular(8),
                child: LinearProgressIndicator(
                  value: downloading ? progress : null,
                  minHeight: 8,
                  backgroundColor: Colors.white12,
                  color: kCyberCyan,
                ),
              ),
              const SizedBox(height: 6),
              Text(
                "${(progress * 100).round()}% • ${statusText ?? ''}",
                style: const TextStyle(fontSize: 11.5, color: kCyberCyan),
              ),
            ],
          ],
        ),
        actions: [
          TextButton(
            onPressed: downloading ? null : () => Navigator.pop(ctx),
            child: const Text("Later", style: TextStyle(color: Colors.white60)),
          ),
          FilledButton.icon(
            style: FilledButton.styleFrom(
              backgroundColor: kElectricEmerald,
              foregroundColor: Colors.black,
            ),
            onPressed: (downloading || started)
                ? null
                : () async {
                    started = true;
                    setDlgState(() {
                      downloading = true;
                      progress = 0.0;
                      statusText = "Starting APK download...";
                    });
                    try {
                      await _downloadAndInstallClientApk(
                        apkUrl: ota.apkUrl,
                        sha256Expected: ota.apkSha256,
                        onProgress: (p, msg) {
                          if (!ctx.mounted) return;
                          setDlgState(() {
                            progress = p;
                            statusText = msg;
                          });
                        },
                      );
                    } catch (e) {
                      if (ctx.mounted) {
                        setDlgState(() => statusText = "Update failed: $e");
                      }
                    } finally {
                      started = false;
                      if (ctx.mounted) setDlgState(() => downloading = false);
                    }
                  },
            icon: const Icon(Icons.download_for_offline_rounded, size: 17),
            label: Text(
              downloading ? "Installing..." : "Install Now",
              style: const TextStyle(fontWeight: FontWeight.w800),
            ),
          ),
        ],
      ),
    ),
  );
}

class OtaUpdateBanner extends StatefulWidget {
  final OtaState ota;
  final VoidCallback? onManualCheck;

  const OtaUpdateBanner({
    super.key,
    required this.ota,
    this.onManualCheck,
  });

  @override
  State<OtaUpdateBanner> createState() => _OtaUpdateBannerState();
}

class _OtaUpdateBannerState extends State<OtaUpdateBanner> {
  bool downloading = false;
  double progress = 0.0;
  String? statusText;

  Future<void> _downloadAndInstall() async {
    if (widget.ota.apkUrl.isEmpty) return;
    setState(() {
      downloading = true;
      progress = 0.0;
      statusText = "Downloading APK update...";
    });
    try {
      await _downloadAndInstallClientApk(
        apkUrl: widget.ota.apkUrl,
        sha256Expected: widget.ota.apkSha256,
        onProgress: (p, msg) {
          if (!mounted) return;
          setState(() {
            progress = p;
            statusText = msg;
          });
        },
      );
    } catch (e) {
      if (mounted) {
        setState(() => statusText = "Update download failed: $e");
      }
    } finally {
      if (mounted) setState(() => downloading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    if (!widget.ota.updateAvailable && statusText == null) {
      return const SizedBox.shrink();
    }
    return Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: FrostedGlassCard(
        padding: const EdgeInsets.all(14),
        borderColor: kElectricEmerald,
        bottomGlowColor: kElectricEmerald.withOpacity(0.28),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                const Icon(Icons.system_update_rounded,
                    color: kElectricEmerald, size: 22),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    "🚀 Update Available — Install Now (v${widget.ota.latestVersion})",
                    style: const TextStyle(
                      fontWeight: FontWeight.w800,
                      fontSize: 13.5,
                      color: kElectricEmerald,
                    ),
                  ),
                ),
                Text(
                  "Current v${widget.ota.currentVersion}",
                  style: const TextStyle(fontSize: 10.5, color: Colors.white60),
                ),
              ],
            ),
            if (widget.ota.releaseNotes.isNotEmpty) ...[
              const SizedBox(height: 4),
              Text(
                widget.ota.releaseNotes,
                maxLines: 2,
                overflow: TextOverflow.ellipsis,
                style: const TextStyle(fontSize: 11.5, color: Colors.white70),
              ),
            ],
            if (downloading) ...[
              const SizedBox(height: 8),
              ClipRRect(
                borderRadius: BorderRadius.circular(8),
                child: LinearProgressIndicator(
                  value: progress,
                  minHeight: 7,
                  backgroundColor: Colors.white12,
                  color: kCyberCyan,
                ),
              ),
              const SizedBox(height: 4),
              Text(
                "${(progress * 100).round()}% • ${statusText ?? ''}",
                style: const TextStyle(fontSize: 11, color: kCyberCyan),
              ),
            ] else ...[
              const SizedBox(height: 8),
              SizedBox(
                width: double.infinity,
                child: FilledButton.icon(
                  style: FilledButton.styleFrom(
                    backgroundColor: kElectricEmerald,
                    foregroundColor: Colors.black,
                  ),
                  onPressed: _downloadAndInstall,
                  icon: const Icon(Icons.download_for_offline_rounded, size: 18),
                  label: const Text(
                    "Update Available — Install Now",
                    style: TextStyle(fontWeight: FontWeight.w800),
                  ),
                ),
              ),
            ],
            if (!downloading && statusText != null) ...[
              const SizedBox(height: 4),
              Text(statusText!,
                  style: const TextStyle(fontSize: 11, color: kCyberCyan)),
            ],
          ],
        ),
      ),
    );
  }
}
