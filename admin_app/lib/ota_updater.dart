import 'dart:convert';
import 'dart:io';
import 'dart:ui' show ImageFilter;
import 'package:dio/dio.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;
import 'package:open_filex/open_filex.dart';
import 'package:package_info_plus/package_info_plus.dart';
import 'package:path_provider/path_provider.dart';

const MethodChannel _adminUpdaterChannel =
    MethodChannel("com.kavachscan/updater");

class AdminOtaState {
  final String currentVersion;
  final String latestVersion;
  final String apkUrl;
  final String releaseNotes;
  final bool updateAvailable;
  final int dynamicRulesCount;

  const AdminOtaState({
    this.currentVersion = '4.4.0',
    this.latestVersion = '4.4.0',
    this.apkUrl = '',
    this.releaseNotes = '',
    this.updateAvailable = false,
    this.dynamicRulesCount = 0,
  });
}

int _compareAdminSemver(String a, String b) {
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

Future<void> _downloadAndInstallAdminApk({
  required String apkUrl,
  required void Function(double progress, String status) onProgress,
}) async {
  onProgress(0.0, "Downloading Admin APK...");
  final dir = await getApplicationDocumentsDirectory();
  final savePath = "${dir.path}/kavachscan_admin_ota.apk";
  await Dio().download(
    apkUrl,
    savePath,
    onReceiveProgress: (r, t) {
      if (t > 0) {
        onProgress(r / t, "Downloading (${((r / t) * 100).round()}%)...");
      }
    },
  );
  onProgress(1.0, "Launching Android Installer...");
  try {
    final ok = await _adminUpdaterChannel.invokeMethod<bool>(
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

class AdminOtaService {
  static Future<AdminOtaState> syncAndCheck(String apiBase) async {
    String curVer = '4.4.0';
    try {
      final info = await PackageInfo.fromPlatform();
      if (info.version.isNotEmpty) curVer = info.version;
    } catch (_) {}

    int rulesCount = 0;
    String latestVer = curVer;
    String apkUrl = '';
    String notes = '';

    try {
      final cfgRes = await http
          .get(Uri.parse("$apiBase/api/app/live-config"))
          .timeout(const Duration(seconds: 8));
      if (cfgRes.statusCode == 200) {
        final cfg = jsonDecode(cfgRes.body) as Map<String, dynamic>;
        rulesCount = ((cfg["dynamic_rules"] as List<dynamic>?) ?? []).length;
        if ((cfg["latest_version"] ?? "").toString().isNotEmpty) {
          latestVer = cfg["latest_version"].toString();
        }
        apkUrl = (cfg["admin_apk_url"] ?? "").toString();
        notes = (cfg["release_notes"] ?? "").toString();
        final dir = await getApplicationDocumentsDirectory();
        await File("${dir.path}/kavach_admin_live_config.json")
            .writeAsString(cfgRes.body);
      }
    } catch (_) {}

    if (apkUrl.isEmpty) {
      try {
        final relRes = await http
            .get(Uri.parse("$apiBase/api/app/latest-release"))
            .timeout(const Duration(seconds: 8));
        if (relRes.statusCode == 200) {
          final rel = jsonDecode(relRes.body) as Map<String, dynamic>;
          latestVer = (rel["latest_version"] ?? latestVer).toString();
          apkUrl = (rel["admin_apk_url"] ?? "").toString();
          notes = (rel["release_notes"] ?? notes).toString();
        }
      } catch (_) {}
    }

    return AdminOtaState(
      currentVersion: curVer,
      latestVersion: latestVer,
      apkUrl: apkUrl,
      releaseNotes: notes,
      updateAvailable:
          _compareAdminSemver(latestVer, curVer) > 0 && apkUrl.isNotEmpty,
      dynamicRulesCount: rulesCount,
    );
  }
}

Future<void> showAdminOtaUpdateDialog(
    BuildContext context, AdminOtaState ota) async {
  if (!ota.updateAvailable || ota.apkUrl.isEmpty) return;
  bool downloading = false;
  double progress = 0.0;
  String? statusText;

  await showDialog<void>(
    context: context,
    barrierDismissible: !downloading,
    builder: (ctx) => StatefulBuilder(
      builder: (ctx, setDlgState) => AlertDialog(
        backgroundColor: const Color(0xFF0A1424),
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(20),
          side: const BorderSide(color: Color(0xFF00F5A0), width: 1.4),
        ),
        title: Row(
          children: [
            const Icon(Icons.system_update_rounded, color: Color(0xFF00F5A0)),
            const SizedBox(width: 8),
            Expanded(
              child: Text(
                "Update Available (v${ota.latestVersion})",
                style: const TextStyle(
                  fontSize: 16,
                  fontWeight: FontWeight.w900,
                  color: Color(0xFF00F5A0),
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
              style: const TextStyle(
                fontSize: 12,
                color: Color(0xFF00D9F5),
                fontWeight: FontWeight.w700,
              ),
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
              LinearProgressIndicator(
                value: downloading ? progress : null,
                color: const Color(0xFF00D9F5),
              ),
              const SizedBox(height: 6),
              Text(
                "${(progress * 100).round()}% • ${statusText ?? ''}",
                style: const TextStyle(fontSize: 11.5, color: Color(0xFF00D9F5)),
              ),
            ],
          ],
        ),
        actions: [
          TextButton(
            onPressed: downloading ? null : () => Navigator.pop(ctx),
            child: const Text("Later", style: TextStyle(color: Colors.white60)),
          ),
          FilledButton(
            style: FilledButton.styleFrom(
              backgroundColor: const Color(0xFF00F5A0),
              foregroundColor: Colors.black,
            ),
            onPressed: downloading
                ? null
                : () async {
                    setDlgState(() {
                      downloading = true;
                      progress = 0.0;
                      statusText = "Starting APK download...";
                    });
                    try {
                      await _downloadAndInstallAdminApk(
                        apkUrl: ota.apkUrl,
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
                        setDlgState(() => statusText = "Download error: $e");
                      }
                    } finally {
                      if (ctx.mounted) setDlgState(() => downloading = false);
                    }
                  },
            child: Text(
              downloading ? "Installing..." : "Install Now",
              style: const TextStyle(fontWeight: FontWeight.w800),
            ),
          ),
        ],
      ),
    ),
  );
}

class AdminOtaBanner extends StatefulWidget {
  final AdminOtaState ota;
  const AdminOtaBanner({super.key, required this.ota});

  @override
  State<AdminOtaBanner> createState() => _AdminOtaBannerState();
}

class _AdminOtaBannerState extends State<AdminOtaBanner> {
  bool downloading = false;
  double progress = 0.0;
  String? statusText;

  Future<void> _installUpdate() async {
    if (widget.ota.apkUrl.isEmpty) return;
    setState(() {
      downloading = true;
      progress = 0.0;
      statusText = "Downloading Admin APK...";
    });
    try {
      await _downloadAndInstallAdminApk(
        apkUrl: widget.ota.apkUrl,
        onProgress: (p, msg) {
          if (!mounted) return;
          setState(() {
            progress = p;
            statusText = msg;
          });
        },
      );
    } catch (e) {
      if (mounted) setState(() => statusText = "Download error: $e");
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
      padding: const EdgeInsets.fromLTRB(14, 10, 14, 4),
      child: ClipRRect(
        borderRadius: BorderRadius.circular(18),
        child: BackdropFilter(
          filter: ImageFilter.blur(sigmaX: 12, sigmaY: 12),
          child: Container(
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              borderRadius: BorderRadius.circular(18),
              color: const Color(0x2800F5A0),
              border: Border.all(color: const Color(0xFF00F5A0)),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  "🚀 Update Available — Install Now (v${widget.ota.latestVersion}) — Current v${widget.ota.currentVersion}",
                  style: const TextStyle(
                    fontWeight: FontWeight.w800,
                    fontSize: 12.5,
                    color: Color(0xFF00F5A0),
                  ),
                ),
                const SizedBox(height: 6),
                if (downloading) ...[
                  LinearProgressIndicator(
                    value: progress,
                    color: const Color(0xFF00D9F5),
                  ),
                  const SizedBox(height: 4),
                  Text("${(progress * 100).round()}% • ${statusText ?? ''}",
                      style: const TextStyle(fontSize: 11)),
                ] else
                  SizedBox(
                    width: double.infinity,
                    child: FilledButton(
                      style: FilledButton.styleFrom(
                        backgroundColor: const Color(0xFF00F5A0),
                        foregroundColor: Colors.black,
                      ),
                      onPressed: _installUpdate,
                      child: const Text(
                        "Update Available — Install Now",
                        style: TextStyle(fontWeight: FontWeight.w800),
                      ),
                    ),
                  ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
