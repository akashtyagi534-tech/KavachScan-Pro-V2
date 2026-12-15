import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;
import 'package:open_filex/open_filex.dart';
import 'package:path_provider/path_provider.dart';

import 'api_tamper_screen.dart';
import 'theme.dart';

/// v4.5.0 One-Click Deep Audit Agent screen.
///
/// Sends any authorized website (or uploaded APK/OBB/ZIP) to the backend agent,
/// then shows the AI-brained summary and the masked exposed-keys count.
/// Purely additive: no existing screen or state is modified.
class OneClickDeepAgentScreen extends StatefulWidget {
  final String apiBase;
  final String initialTarget;
  final bool isHindi;
  final bool unifiedMode;

  const OneClickDeepAgentScreen({
    super.key,
    required this.apiBase,
    this.initialTarget = '',
    this.isHindi = true,
    this.unifiedMode = false,
  });

  @override
  State<OneClickDeepAgentScreen> createState() =>
      _OneClickDeepAgentScreenState();
}

class _OneClickDeepAgentScreenState extends State<OneClickDeepAgentScreen> {
  final targetCtrl = TextEditingController();
  bool scanning = false;
  String? errorMsg;
  Map<String, dynamic>? report;

  // v4.6.0 additions
  bool pdfLoading = false;
  bool patchLoading = false;
  bool watchtowerAdded = false;
  Map<String, dynamic>? healPatch;

  // v4.7.0 unified audit progress
  Timer? _stageTimer;
  int unifiedStage = 0;
  bool unifiedScan = false;

  @override
  void initState() {
    super.initState();
    targetCtrl.text = widget.initialTarget;
  }

  @override
  void dispose() {
    _stageTimer?.cancel();
    targetCtrl.dispose();
    super.dispose();
  }

  Map<String, dynamic> _userPayload() => {
        "user_name": "Kavach Auditor",
        "user_mobile": "9876543210",
        "user_email": "user@kavachscan.pro",
        "authorized": true,
      };

  Future<void> scanWebsite() async {
    final target = targetCtrl.text.trim();
    if (target.isEmpty) {
      setState(() => errorMsg =
          widget.isHindi ? 'Website URL daalein' : 'Enter a website URL');
      return;
    }
    FocusScope.of(context).unfocus();
    setState(() {
      scanning = true;
      errorMsg = null;
      report = null;
      unifiedStage = 0;
    });
    try {
      final body = <String, dynamic>{
        "target": target,
        ..._userPayload(),
      };
      final res = await http
          .post(
            Uri.parse('${widget.apiBase}/api/scan/one-click-deep'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode(body),
          )
          .timeout(const Duration(seconds: 180));
      final data = jsonDecode(res.body) as Map<String, dynamic>;
      if (res.statusCode >= 400) {
        throw Exception(data['detail'] ?? 'HTTP ${res.statusCode}');
      }
      if (!mounted) return;
      setState(() => report = data);
    } catch (e) {
      if (!mounted) return;
      setState(() => errorMsg = e.toString().replaceAll('Exception: ', ''));
    } finally {
      if (mounted) setState(() => scanning = false);
    }
  }

  Future<void> scanFile() async {
    final picked = await FilePicker.platform.pickFiles(
      type: FileType.custom,
      allowedExtensions: ['apk', 'obb', 'zip', 'aab'],
      withData: true,
    );
    if (picked == null || picked.files.isEmpty) return;
    final pickedFile = picked.files.first;
    Uint8List? bytes = pickedFile.bytes;
    if (bytes == null) {
      if (pickedFile.path == null) return;
      bytes = await PlatformFileReader.read(pickedFile.path!);
    }

    setState(() {
      scanning = true;
      errorMsg = null;
      report = null;
      unifiedStage = 0;
      targetCtrl.text = pickedFile.name;
    });
    try {
      final req = http.MultipartRequest(
        'POST',
        Uri.parse('${widget.apiBase}/api/scan/one-click-deep-file'),
      );
      _userPayload().forEach((k, v) => req.fields[k] = '$v');
      req.files.add(http.MultipartFile.fromBytes(
        'file',
        bytes,
        filename: pickedFile.name,
      ));
      final streamed = await req.send().timeout(const Duration(seconds: 240));
      final res = await http.Response.fromStream(streamed);
      final data = jsonDecode(res.body) as Map<String, dynamic>;
      if (res.statusCode >= 400) {
        throw Exception(data['detail'] ?? 'HTTP ${res.statusCode}');
      }
      if (!mounted) return;
      setState(() => report = data);
    } catch (e) {
      if (!mounted) return;
      setState(() => errorMsg = e.toString().replaceAll('Exception: ', ''));
    } finally {
      if (mounted) setState(() => scanning = false);
    }
  }

  // ==========================================================================
  // v4.7.0 — 1-Click Unified (APK + Server + Wallet) flow
  // ==========================================================================
  void _startUnifiedStages() {
    _stageTimer?.cancel();
    setState(() {
      unifiedStage = 1;
      unifiedScan = true;
    });
    _stageTimer = Timer.periodic(const Duration(seconds: 3), (timer) {
      if (!mounted || !unifiedScan) {
        timer.cancel();
        return;
      }
      setState(() {
        if (unifiedStage < 3) unifiedStage += 1;
      });
    });
  }

  void _finishUnifiedStages() {
    _stageTimer?.cancel();
    _stageTimer = null;
    if (!mounted) return;
    setState(() {
      unifiedStage = 4;
      unifiedScan = false;
    });
  }

  Future<void> runUnifiedAudit() async {
    FocusScope.of(context).unfocus();
    await showModalBottomSheet<void>(
      context: context,
      backgroundColor: kMidnightNavy,
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(top: Radius.circular(20)),
      ),
      builder: (ctx) => SafeArea(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            const SizedBox(height: 10),
            Container(
              width: 42,
              height: 4,
              decoration: BoxDecoration(
                color: Colors.white24,
                borderRadius: BorderRadius.circular(4),
              ),
            ),
            const SizedBox(height: 8),
            const ListTile(
              title: Text(
                '1-Click Full Audit',
                style: TextStyle(
                  color: kElectricEmerald,
                  fontWeight: FontWeight.w900,
                ),
              ),
              subtitle: Text(
                'APK + auto server discovery + wallet/game-logic check',
                style: TextStyle(color: Colors.white60, fontSize: 11.5),
              ),
            ),
            ListTile(
              leading: const Icon(Icons.upload_file_rounded,
                  color: kCyberCyan),
              title: const Text('APK / OBB / ZIP chuno'),
              subtitle: const Text(
                'Manifest, DEX, secrets aur embedded backend URLs',
                style: TextStyle(color: Colors.white54, fontSize: 11),
              ),
              onTap: () {
                Navigator.pop(ctx);
                _pickUnifiedFile();
              },
            ),
            ListTile(
              leading:
                  const Icon(Icons.language_rounded, color: kElectricEmerald),
              title: const Text('Website / API URL scan karo'),
              subtitle: Text(
                targetCtrl.text.trim().isEmpty
                    ? 'Upar URL field me public URL daalein'
                    : targetCtrl.text.trim(),
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: const TextStyle(color: Colors.white54, fontSize: 11),
              ),
              onTap: () {
                Navigator.pop(ctx);
                _runUnifiedUrl();
              },
            ),
            const SizedBox(height: 8),
          ],
        ),
      ),
    );
  }

  Future<void> _runUnifiedUrl() async {
    final target = targetCtrl.text.trim();
    if (target.isEmpty) {
      setState(() => errorMsg = widget.isHindi
          ? 'Website URL daalein ya APK upload karein'
          : 'Enter a website URL or upload an APK');
      return;
    }
    await _sendUnified(targetUrl: target);
  }

  Future<void> _pickUnifiedFile() async {
    final picked = await FilePicker.platform.pickFiles(
      type: FileType.custom,
      allowedExtensions: ['apk', 'obb', 'zip', 'aab'],
      withData: true,
    );
    if (picked == null || picked.files.isEmpty) return;
    final pickedFile = picked.files.first;
    Uint8List? bytes = pickedFile.bytes;
    if (bytes == null) {
      if (pickedFile.path == null) return;
      bytes = await PlatformFileReader.read(pickedFile.path!);
    }
    targetCtrl.text = pickedFile.name;
    await _sendUnified(bytes: bytes, filename: pickedFile.name);
  }

  Future<void> _sendUnified({
    Uint8List? bytes,
    String filename = '',
    String targetUrl = '',
  }) async {
    setState(() {
      scanning = true;
      errorMsg = null;
      report = null;
      watchtowerAdded = false;
      healPatch = null;
    });
    _startUnifiedStages();
    try {
      final req = http.MultipartRequest(
        'POST',
        Uri.parse('${widget.apiBase}/api/scan/one-click-unified'),
      );
      _userPayload().forEach((k, v) => req.fields[k] = '$v');
      if (targetUrl.isNotEmpty) req.fields['target_url'] = targetUrl;
      if (bytes != null) {
        req.files.add(http.MultipartFile.fromBytes(
          'file',
          bytes,
          filename: filename,
        ));
      }
      final streamed = await req.send().timeout(const Duration(seconds: 300));
      final res = await http.Response.fromStream(streamed);
      final data = jsonDecode(res.body) as Map<String, dynamic>;
      if (res.statusCode >= 400) {
        throw Exception(data['detail'] ?? 'HTTP ${res.statusCode}');
      }
      if (!mounted) return;
      setState(() => report = data);
    } catch (e) {
      if (!mounted) return;
      setState(() => errorMsg = e.toString().replaceAll('Exception: ', ''));
    } finally {
      if (mounted) {
        setState(() => scanning = false);
        _finishUnifiedStages();
      }
    }
  }

  Map<String, dynamic> _mapOf(dynamic value) {
    if (value is Map<String, dynamic>) return value;
    if (value is Map) return Map<String, dynamic>.from(value);
    return <String, dynamic>{};
  }

  List<dynamic> _listOf(dynamic value) => value is List ? value : const [];

  Widget _unifiedStageIndicator() {
    const labels = [
      'APK & Manifest Scan',
      'Auto-Extract Backend Server URLs',
      'Live Server & Wallet/API Security Check',
      'Generate Unified Report',
    ];
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        borderRadius: BorderRadius.circular(14),
        color: kGlassSurface,
        border: Border.all(
          color: (unifiedStage >= 4 ? kElectricEmerald : kCyberCyan)
              .withOpacity(0.55),
        ),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(
                unifiedStage >= 4
                    ? Icons.verified_rounded
                    : Icons.bolt_rounded,
                size: 15,
                color: unifiedStage >= 4 ? kElectricEmerald : kCyberCyan,
              ),
              const SizedBox(width: 6),
              Text(
                widget.isHindi
                    ? 'Unified Audit Progress'
                    : 'Unified Audit Progress',
                style: TextStyle(
                  color: unifiedStage >= 4 ? kElectricEmerald : kCyberCyan,
                  fontSize: 11.5,
                  fontWeight: FontWeight.w900,
                ),
              ),
            ],
          ),
          const SizedBox(height: 7),
          for (int i = 0; i < labels.length; i++) ...[
            Builder(
              builder: (_) {
                final done = unifiedStage > i + 1 || unifiedStage >= 4;
                final active = unifiedStage == i + 1;
                return Row(
                  children: [
                    Icon(
                      done
                          ? Icons.check_circle_rounded
                          : (active
                              ? Icons.radio_button_checked_rounded
                              : Icons.radio_button_unchecked_rounded),
                      size: 13,
                      color: done
                          ? kElectricEmerald
                          : (active ? kCyberCyan : Colors.white30),
                    ),
                    const SizedBox(width: 6),
                    Expanded(
                      child: Text(
                        '${i + 1}. ${labels[i]}',
                        style: TextStyle(
                          fontSize: 10.5,
                          color: done
                              ? Colors.white70
                              : (active ? Colors.white : Colors.white38),
                          fontWeight:
                              active ? FontWeight.w800 : FontWeight.w500,
                        ),
                      ),
                    ),
                    if (active)
                      const SizedBox(
                        width: 10,
                        height: 10,
                        child: CircularProgressIndicator(
                          strokeWidth: 1.4,
                          color: kCyberCyan,
                        ),
                      ),
                  ],
                );
              },
            ),
            if (i != labels.length - 1) const SizedBox(height: 5),
          ],
        ],
      ),
    );
  }

  Widget _unifiedResultCards() {
    final data = report;
    if (data == null) return const SizedBox.shrink();
    final app = _mapOf(data['app_security_status']);
    final server = _mapOf(data['server_security_status']);
    final wallet = _mapOf(data['wallet_security_status']);
    final origins = _listOf(data['discovered_backend_origins']);
    final walletRisk = (wallet['risk'] ?? 'UNKNOWN').toString();
    final walletRiskHigh = walletRisk == 'HIGH' || walletRisk == 'MEDIUM-HIGH';

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _card(
          title: widget.isHindi ? 'App Security Status' : 'App Security Status',
          accent: kElectricEmerald,
          children: [
            if (app['applicable'] == true) ...[
              Text(
                'Score ${app['score'] ?? '--'}/100  •  Grade ${app['grade'] ?? '-'}',
                style: const TextStyle(
                  color: kElectricEmerald,
                  fontSize: 16,
                  fontWeight: FontWeight.w900,
                ),
              ),
              Text(
                '${app['filename'] ?? ''}',
                style: const TextStyle(color: Colors.white70, fontSize: 11),
              ),
              if ((app['sha256'] ?? '').toString().isNotEmpty)
                Text(
                  'SHA-256: ${app['sha256']}',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style:
                      const TextStyle(color: Colors.white38, fontSize: 9.5),
                ),
              const SizedBox(height: 4),
              Text(
                widget.isHindi
                    ? '${app['app_risk_hi'] ?? ''}'
                    : '${app['app_risk_en'] ?? ''}',
                style: const TextStyle(color: Colors.white70, fontSize: 11),
              ),
              ..._listOf(app['top_risks']).take(4).map(
                    (r) => Padding(
                      padding: const EdgeInsets.only(top: 3),
                      child: Text(
                        '• $r',
                        style: const TextStyle(
                            color: Colors.white54, fontSize: 10.5),
                      ),
                    ),
                  ),
            ] else
              Text(
                widget.isHindi
                    ? 'URL-only audit — APK stage skip hua.'
                    : 'URL-only audit — APK stage skipped.',
                style: const TextStyle(color: Colors.white54, fontSize: 11.5),
              ),
          ],
        ),
        const SizedBox(height: 10),
        _card(
          title: widget.isHindi
              ? 'Live Server Security Status'
              : 'Live Server Security Status',
          accent: kCyberCyan,
          children: [
            if (server['applicable'] == true) ...[
              Text(
                'Score ${server['score'] ?? '--'}/100  •  Grade ${server['grade'] ?? '-'}  •  ${server['exposed_keys_count'] ?? 0} exposed keys',
                style: const TextStyle(
                  color: kCyberCyan,
                  fontSize: 14,
                  fontWeight: FontWeight.w900,
                ),
              ),
              const SizedBox(height: 4),
              Text(
                widget.isHindi
                    ? '${server['server_risk_hi'] ?? ''}'
                    : '${server['server_risk_en'] ?? ''}',
                style: const TextStyle(color: Colors.white70, fontSize: 11),
              ),
              ...origins.take(4).map((o) {
                final m = _mapOf(o);
                return Padding(
                  padding: const EdgeInsets.only(top: 3),
                  child: Text(
                    '• ${m['origin'] ?? '-'}  (${m['cleartext_available'] == true ? 'HTTP+HTTPS' : 'HTTPS'})',
                    style: const TextStyle(
                        color: Colors.white54, fontSize: 10.5),
                  ),
                );
              }),
            ] else
              Text(
                widget.isHindi
                    ? 'Koi public backend origin auto-discover nahi hua.'
                    : 'No public backend origin was auto-discovered.',
                style: const TextStyle(color: Colors.white54, fontSize: 11.5),
              ),
          ],
        ),
        const SizedBox(height: 10),
        _card(
          title: widget.isHindi
              ? 'Wallet / Withdrawal & Game Logic Risk'
              : 'Wallet / Withdrawal & Game Logic Risk',
          accent: walletRiskHigh ? kAlertCrimson : kAlertOrange,
          children: [
            Text(
              walletRisk,
              style: TextStyle(
                color: walletRiskHigh ? kAlertCrimson : kAlertOrange,
                fontSize: 20,
                fontWeight: FontWeight.w900,
              ),
            ),
            const SizedBox(height: 3),
            Text(
              widget.isHindi
                  ? '${wallet['verdict_hi'] ?? ''}'
                  : '${wallet['verdict_en'] ?? ''}',
              style: const TextStyle(color: Colors.white70, fontSize: 11.5),
            ),
            if (_listOf(wallet['triggered_checks']).isNotEmpty) ...[
              const SizedBox(height: 6),
              Text(
                'Triggered: ${_listOf(wallet['triggered_checks']).join(', ')}',
                style:
                    const TextStyle(color: kCyberCyan, fontSize: 10),
              ),
            ],
            ..._listOf(wallet['money_flow_endpoints']).take(5).map((e) {
              final m = _mapOf(e);
              return Padding(
                padding: const EdgeInsets.only(top: 3),
                child: Text(
                  '• ${m['path'] ?? '-'}  HTTP ${m['status'] ?? '-'}',
                  style: const TextStyle(
                      color: Colors.white54, fontSize: 10.5),
                ),
              );
            }),
          ],
        ),
        const SizedBox(height: 12),
      ],
    );
  }

  /// POST /api/scan/auto-heal — fetch copy-paste fixes for one finding.
  Future<void> fetchHealPatch(Map<String, dynamic> finding) async {
    setState(() {
      patchLoading = true;
      healPatch = null;
    });
    try {
      final res = await http
          .post(
            Uri.parse('${widget.apiBase}/api/scan/auto-heal'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({
              'title': finding['title_en'] ?? finding['title'] ?? '',
              'category': finding['category'] ?? '',
              'exact_location': finding['exact_location'] ?? '',
              'extracted_evidence': finding['masked_preview'] ?? finding['extracted_evidence'] ?? '',
            }),
          )
          .timeout(const Duration(seconds: 90));
      final data = jsonDecode(res.body) as Map<String, dynamic>;
      if (res.statusCode >= 400) {
        throw Exception(data['detail'] ?? 'HTTP ${res.statusCode}');
      }
      final patch = data['patch'];
      if (!mounted) return;
      setState(() => healPatch = patch is Map<String, dynamic> ? patch : <String, dynamic>{});
    } catch (e) {
      if (!mounted) return;
      setState(() => errorMsg = e.toString().replaceAll('Exception: ', ''));
    } finally {
      if (mounted) setState(() => patchLoading = false);
    }
  }

  /// GET /api/report/pdf/{scan_id} — save and open the boardroom PDF.
  Future<void> downloadPdf() async {
    final scanId = report?['scan_id'];
    if (scanId == null) {
      setState(() => errorMsg = 'Scan ID available nahi hai');
      return;
    }
    setState(() => pdfLoading = true);
    try {
      final res = await http
          .get(Uri.parse('${widget.apiBase}/api/report/pdf/$scanId'))
          .timeout(const Duration(seconds: 90));
      if (res.statusCode >= 400) {
        throw Exception('PDF HTTP ${res.statusCode}');
      }
      final dir = await getApplicationDocumentsDirectory();
      final path = '${dir.path}/kavachscan-report-$scanId.pdf';
      await File(path).writeAsBytes(res.bodyBytes);
      await OpenFilex.open(path);
    } catch (e) {
      if (!mounted) return;
      setState(() => errorMsg = e.toString().replaceAll('Exception: ', ''));
    } finally {
      if (mounted) setState(() => pdfLoading = false);
    }
  }

  /// v4.8.0 — pre-fill the tamper PoC with the backend origin from this scan.
  String _tamperPrefillTarget() {
    for (final item in _listOf(report?['discovered_backend_origins'])) {
      final m = _mapOf(item);
      final origin = (m['origin'] ?? m['url'] ?? '').toString();
      if (origin.startsWith('http')) return origin;
    }
    final target = (report?['target_name'] ?? targetCtrl.text).toString().trim();
    return target.startsWith('http') ? target : '';
  }

  void _openTamperPoc() {
    Navigator.push(
      context,
      MaterialPageRoute(
        builder: (_) => ApiTamperScreen(
          apiBase: widget.apiBase,
          isHindi: widget.isHindi,
          initialTargetUrl: _tamperPrefillTarget(),
        ),
      ),
    );
  }

  /// v4.9.1 — server-provided zero-typing tamper config.
  Widget _autoTamperCard() {
    final raw = report?['auto_fill_tamper_config'];
    if (raw is! Map) return const SizedBox.shrink();
    final cfg = Map<String, dynamic>.from(raw);
    final transaction = (cfg['suggested_transaction_url'] ?? cfg['primary_origin'] ?? '').toString();
    if (transaction.isEmpty) return const SizedBox.shrink();
    final payload = cfg['suggested_payload'];
    final precheckHit = cfg['precheck_risk_detected'] == true;
    return _card(
      title: '⚡ Auto-Tamper Ready (₹10 → ₹500)',
      accent: kAlertOrange,
      children: [
        Text(
          transaction,
          maxLines: 2,
          overflow: TextOverflow.ellipsis,
          style: const TextStyle(color: Colors.white70, fontSize: 11),
        ),
        const SizedBox(height: 4),
        Text(
          precheckHit
              ? 'Safe pre-check: payment/balance route exposed'
              : 'Endpoint, method & payload scan se auto-detect hue',
          style: TextStyle(
            color: precheckHit ? kAlertCrimson : Colors.white38,
            fontSize: 10,
          ),
        ),
        const SizedBox(height: 8),
        SizedBox(
          width: double.infinity,
          child: ElevatedButton.icon(
            onPressed: () => Navigator.push(
              context,
              MaterialPageRoute(
                builder: (_) => ApiTamperScreen(
                  apiBase: widget.apiBase,
                  isHindi: widget.isHindi,
                  initialTargetUrl: transaction,
                  initialBalanceUrl: (cfg['suggested_balance_url'] ?? '').toString(),
                  initialPayload: payload is Map ? Map<String, dynamic>.from(payload) : null,
                  initialMethod: (cfg['suggested_method'] ?? 'POST').toString(),
                ),
              ),
            ),
            icon: const Icon(Icons.bolt_rounded, size: 16),
            label: const Text(
              'Open Auto-Filled Tamper',
              style: TextStyle(fontSize: 11.5, fontWeight: FontWeight.w900),
            ),
            style: ElevatedButton.styleFrom(
              backgroundColor: kAlertOrange,
              foregroundColor: kObsidianBg,
            ),
          ),
        ),
      ],
    );
  }

  /// POST /api/watchtower/add — 24/7 monitoring for this target.
  Future<void> addToWatchtower() async {
    final origins = _listOf(report?['discovered_backend_origins']);
    String target = report?['target_name']?.toString() ?? targetCtrl.text.trim();
    if (origins.isNotEmpty) {
      final first = _mapOf(origins.first);
      final origin = (first['origin'] ?? '').toString();
      if (origin.startsWith('http')) target = origin;
    }
    if (!target.startsWith('http')) {
      setState(() => errorMsg = widget.isHindi
          ? 'Watchtower ke liye public server URL chahiye (APK file monitor nahi hoti).'
          : 'Watchtower needs a public server URL (APK files cannot be monitored).');
      return;
    }
    try {
      final res = await http
          .post(
            Uri.parse('${widget.apiBase}/api/watchtower/add'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({
              'target_url': target.toString(),
              'user_mobile': '9876543210',
              'interval_hours': 24,
            }),
          )
          .timeout(const Duration(seconds: 60));
      if (res.statusCode >= 400) {
        throw Exception('Watchtower HTTP ${res.statusCode}');
      }
      if (!mounted) return;
      setState(() => watchtowerAdded = true);
    } catch (e) {
      if (!mounted) return;
      setState(() => errorMsg = e.toString().replaceAll('Exception: ', ''));
    }
  }

  void _copy(String label, String value) {
    Clipboard.setData(ClipboardData(text: value));
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text('$label copied')),
    );
  }

  List<dynamic> _list(String key) {
    final v = report?[key];
    return v is List ? v : const [];
  }

  Map<String, dynamic> _ai() {
    final v = report?['ai_summary'];
    return v is Map<String, dynamic> ? v : <String, dynamic>{};
  }

  @override
  Widget build(BuildContext context) {
    final ai = _ai();
    final exposed = _list('exposed_keys');

    return Scaffold(
      backgroundColor: kObsidianBg,
      appBar: AppBar(
        title: const Text('One-Click Deep AI Agent'),
        backgroundColor: kMidnightNavy,
        iconTheme: const IconThemeData(color: kElectricEmerald),
      ),
      body: SingleChildScrollView(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(
              widget.isHindi
                  ? 'Website ya APK do — agent andar jake sab check karega.'
                  : 'Give a website or APK — the agent crawls inside and checks everything.',
              style: const TextStyle(color: Colors.white70, fontSize: 13),
            ),
            const SizedBox(height: 12),
            ElevatedButton(
              onPressed: scanning ? null : runUnifiedAudit,
              style: ElevatedButton.styleFrom(
                backgroundColor: kElectricEmerald,
                foregroundColor: kObsidianBg,
                padding:
                    const EdgeInsets.symmetric(horizontal: 12, vertical: 14),
                shape: RoundedRectangleBorder(
                  borderRadius: BorderRadius.circular(14),
                ),
              ),
              child: Row(
                mainAxisAlignment: MainAxisAlignment.center,
                children: [
                  const Icon(Icons.bolt_rounded, size: 20),
                  const SizedBox(width: 7),
                  Flexible(
                    child: Text(
                      widget.isHindi
                          ? '⚡ 1-Click Full Audit (App + Server + Wallet Check)'
                          : '⚡ 1-Click Full Audit (App + Server + Wallet Check)',
                      textAlign: TextAlign.center,
                      style: const TextStyle(
                        fontSize: 12.5,
                        fontWeight: FontWeight.w900,
                      ),
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 5),
            Center(
              child: Text(
                widget.isHindi
                    ? 'APK chuno ya URL daalo — dono ek hi run me scan honge.'
                    : 'Pick an APK or enter a URL — both run in one audit.',
                style: const TextStyle(color: Colors.white38, fontSize: 10),
              ),
            ),
            const SizedBox(height: 10),
            TextField(
              controller: targetCtrl,
              style: const TextStyle(color: Colors.white),
              decoration: InputDecoration(
                labelText: widget.isHindi ? 'Website / GitHub URL' : 'Website / GitHub URL',
                hintText: 'https://example.com',
                labelStyle: const TextStyle(color: kElectricEmerald),
                enabledBorder: const OutlineInputBorder(
                  borderSide: BorderSide(color: kGlassBorder),
                ),
                focusedBorder: const OutlineInputBorder(
                  borderSide: BorderSide(color: kElectricEmerald),
                ),
              ),
            ),
            const SizedBox(height: 12),
            Row(
              children: [
                Expanded(
                  child: ElevatedButton.icon(
                    onPressed: scanning ? null : scanWebsite,
                    icon: const Icon(Icons.psychology_alt_rounded),
                    label: Text(scanning
                        ? (widget.isHindi ? 'Scan chal raha hai...' : 'Scanning...')
                        : (widget.isHindi ? 'AI Deep Scan' : 'AI Deep Scan')),
                    style: ElevatedButton.styleFrom(
                      backgroundColor: kElectricEmerald,
                      foregroundColor: kObsidianBg,
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: OutlinedButton.icon(
                    onPressed: scanning ? null : scanFile,
                    icon: const Icon(Icons.upload_file_rounded),
                    label: Text(widget.isHindi ? 'APK/OBB Upload' : 'APK/OBB Upload'),
                    style: OutlinedButton.styleFrom(
                      foregroundColor: kCyberCyan,
                      side: const BorderSide(color: kCyberCyan),
                    ),
                  ),
                ),
              ],
            ),
            if (errorMsg != null) ...[
              const SizedBox(height: 10),
              Text(errorMsg!,
                  style: const TextStyle(color: kAlertCrimson, fontSize: 12)),
            ],
            if (unifiedScan || unifiedStage > 0) ...[
              const SizedBox(height: 12),
              _unifiedStageIndicator(),
            ],
            if (report != null) ...[
              const SizedBox(height: 18),
              if (report?['unified_chain_audit'] == true) ...[
                _unifiedResultCards(),
              ],
              _autoTamperCard(),
              const SizedBox(height: 12),
              _card(
                title: widget.isHindi ? 'AI Summary' : 'AI Summary',
                accent: kCyberCyan,
                children: [
                  Text(
                    '${ai['headline_hi'] ?? ''}',
                    style: const TextStyle(
                        color: Colors.white, fontWeight: FontWeight.w800, fontSize: 15),
                  ),
                  const SizedBox(height: 6),
                  Text(
                    '${widget.isHindi ? (ai['summary_hi'] ?? ai['overall_verdict_hi'] ?? ai['wallet_risk_hi'] ?? ai['summary_en'] ?? '') : (ai['summary_en'] ?? ai['overall_verdict_en'] ?? ai['wallet_risk_en'] ?? ai['summary_hi'] ?? '')}',
                    style: const TextStyle(color: Colors.white70, fontSize: 12.5),
                  ),
                  const SizedBox(height: 6),
                  Text(
                    'Engine: ${ai['engine'] ?? '-'}',
                    style: const TextStyle(color: kElectricEmerald, fontSize: 11),
                  ),
                ],
              ),
              const SizedBox(height: 12),
              _card(
                title: widget.isHindi
                    ? 'Exposed Keys (masked)'
                    : 'Exposed Keys (masked)',
                accent: kAlertCrimson,
                children: [
                  Text(
                    '${report?['exposed_keys_count'] ?? exposed.length}',
                    style: const TextStyle(
                        color: kAlertCrimson, fontSize: 28, fontWeight: FontWeight.w900),
                  ),
                  ...exposed.take(8).map((e) {
                    final m = e is Map ? e : <String, dynamic>{};
                    return Padding(
                      padding: const EdgeInsets.symmetric(vertical: 3),
                      child: Text(
                        '• ${m['secret_type'] ?? '-'}  ${m['masked_preview'] ?? ''}',
                        style: const TextStyle(color: Colors.white70, fontSize: 11.5),
                      ),
                    );
                  }),
                  if (exposed.isEmpty)
                    Text(widget.isHindi
                        ? 'Koi key expose nahi mili.'
                        : 'No exposed keys detected.',
                        style: const TextStyle(color: kElectricEmerald, fontSize: 12)),
                ],
              ),
              const SizedBox(height: 12),
              _card(
                title: widget.isHindi ? 'Top Priorities' : 'Top Priorities',
                accent: kAlertOrange,
                children: _list('findings').take(5).map((f) {
                  final m = f is Map<String, dynamic> ? f : <String, dynamic>{};
                  return Row(
                    children: [
                      Expanded(
                        child: Text(
                          '${m['severity'] ?? ''} • ${m['title_en'] ?? ''}',
                          style: const TextStyle(color: Colors.white70, fontSize: 12),
                        ),
                      ),
                      IconButton(
                        icon: const Icon(Icons.build_circle_rounded,
                            size: 18, color: kElectricEmerald),
                        tooltip: 'Auto-Heal Patch',
                        onPressed: patchLoading ? null : () => fetchHealPatch(m),
                      ),
                    ],
                  );
                }).toList(),
              ),
              const SizedBox(height: 12),
              Text(
                'Score: ${report?['security_score'] ?? '--'}/100  •  Findings: ${_list('findings').length}',
                style: const TextStyle(color: kElectricEmerald, fontSize: 13),
              ),
              const SizedBox(height: 10),
              Row(
                children: [
                  Expanded(
                    child: ElevatedButton.icon(
                      onPressed: pdfLoading ? null : downloadPdf,
                      icon: const Icon(Icons.picture_as_pdf_rounded, size: 16),
                      label: Text(
                        pdfLoading
                            ? 'PDF ban raha...'
                            : (report?['unified_chain_audit'] == true
                                ? 'Download Unified PDF'
                                : 'Download Executive PDF'),
                      ),
                      style: ElevatedButton.styleFrom(
                        backgroundColor: kElectricEmerald,
                        foregroundColor: kObsidianBg,
                      ),
                    ),
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: OutlinedButton.icon(
                      onPressed: watchtowerAdded ? null : addToWatchtower,
                      icon: Icon(watchtowerAdded ? Icons.verified_rounded : Icons.sensors_rounded,
                          size: 16),
                      label: Text(watchtowerAdded ? '24/7 Watch ON' : '24/7 Watchtower'),
                      style: OutlinedButton.styleFrom(
                        foregroundColor: watchtowerAdded ? kElectricEmerald : kCyberCyan,
                        side: BorderSide(
                            color: watchtowerAdded ? kElectricEmerald : kCyberCyan),
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 8),
              SizedBox(
                width: double.infinity,
                child: ElevatedButton.icon(
                  onPressed: _openTamperPoc,
                  icon: const Icon(Icons.account_balance_wallet_rounded, size: 17),
                  label: const Text(
                    '🧪 Token Tampering & ₹10 → ₹500 PoC',
                    style: TextStyle(fontWeight: FontWeight.w800, fontSize: 12.5),
                  ),
                  style: ElevatedButton.styleFrom(
                    backgroundColor: kAlertOrange,
                    foregroundColor: kObsidianBg,
                  ),
                ),
              ),
              if (patchLoading)
                const Padding(
                  padding: EdgeInsets.only(top: 10),
                  child: Text('AI patch ban raha hai...',
                      style: TextStyle(color: kCyberCyan, fontSize: 11)),
                ),
              if (healPatch != null)
                _card(
                  title: 'Auto-Heal Patch (${healPatch?['engine'] ?? 'offline'})',
                  accent: kElectricEmerald,
                  children: [
                    for (final entry in (healPatch ?? <String, dynamic>{}).entries)
                      if (entry.value is String && entry.key != 'note') ...[
                        Text(entry.key,
                            style: const TextStyle(
                                color: kCyberCyan,
                                fontSize: 11,
                                fontWeight: FontWeight.w800)),
                        SelectableText(
                          entry.value.toString(),
                          style: const TextStyle(
                              color: Colors.white70,
                              fontSize: 10.5,
                              fontFamily: 'monospace'),
                        ),
                        TextButton.icon(
                          onPressed: () => _copy(entry.key, entry.value.toString()),
                          icon: const Icon(Icons.copy_rounded, size: 13),
                          label: const Text('Copy'),
                        ),
                      ],
                    if ((healPatch?['env_sanitization'] is List))
                      ...(healPatch!['env_sanitization'] as List).map(
                        (s) => Text('- ${s.toString()}',
                            style: const TextStyle(
                                color: Colors.white70, fontSize: 10.5)),
                      ),
                  ],
                ),
            ],
          ],
        ),
      ),
    );
  }

  Widget _card({
    required String title,
    required Color accent,
    required List<Widget> children,
  }) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        borderRadius: BorderRadius.circular(16),
        color: kGlassSurface,
        border: Border.all(color: accent.withOpacity(0.6)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(title,
              style: TextStyle(
                  color: accent, fontWeight: FontWeight.w800, fontSize: 13)),
          const SizedBox(height: 8),
          ...children,
        ],
      ),
    );
  }
}

/// Tiny helper that reads a picked file path when bytes are not provided.
class PlatformFileReader {
  static Future<Uint8List> read(String path) async {
    final f = await File(path).readAsBytes();
    return Uint8List.fromList(f);
  }
}
