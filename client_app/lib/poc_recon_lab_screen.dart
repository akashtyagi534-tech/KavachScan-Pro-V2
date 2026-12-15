import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;
import 'package:share_plus/share_plus.dart';

import 'theme.dart';
import 'ultra_widgets.dart';

class LiveHackerPocLabScreen extends StatefulWidget {
  final String apiBase;
  final String initialTargetUrl;
  final String initialTool;
  final bool autoRunInitialTool;
  final Uint8List? initialApkBytes;
  final String? initialApkName;
  final void Function(String question)? onAskVoiceCopilot;
  final void Function(Map<String, dynamic> finding)? onAddFindingToPdf;
  final Future<Map<String, dynamic>?> Function()? onPickInstalledApk;

  const LiveHackerPocLabScreen({
    super.key,
    required this.apiBase,
    this.initialTargetUrl = '',
    this.initialTool = 'origin',
    this.autoRunInitialTool = false,
    this.initialApkBytes,
    this.initialApkName,
    this.onAskVoiceCopilot,
    this.onAddFindingToPdf,
    this.onPickInstalledApk,
  });

  @override
  State<LiveHackerPocLabScreen> createState() => _LiveHackerPocLabScreenState();
}

class _LiveHackerPocLabScreenState extends State<LiveHackerPocLabScreen> {
  String _selectedTool = 'origin';
  late final TextEditingController _urlCtrl;
  final TextEditingController _jwtCtrl = TextEditingController();
  final TextEditingController _repeaterHeadersCtrl = TextEditingController(
    text:
        "Origin: https://untrusted-audit-check.example\nUser-Agent: KavachScan-BurpRepeater/4.3",
  );
  String _repeaterMethod = 'GET';
  bool _simCleartext = false;
  bool _simMissingPinning = false;
  bool _running = false;
  String? _error;
  Map<String, dynamic>? _toolResult;
  bool _clickjackOverlayVisible = true;
  bool _addedToPdf = false;
  Uint8List? _apkBytes;
  String? _apkName;

  static const _tools = [
    {'id': 'origin', 'label': 'Origin IP Map', 'icon': Icons.dns_rounded},
    {'id': 'jwt', 'label': 'JWT Auditor', 'icon': Icons.key_rounded},
    {'id': 'clickjack', 'label': 'Clickjack Visual', 'icon': Icons.layers_rounded},
    {'id': 'paths', 'label': 'Sensitive Paths', 'icon': Icons.folder_off_rounded},
    {'id': 'email', 'label': 'Email Spoof', 'icon': Icons.mark_email_unread_rounded},
    {'id': 'apk', 'label': 'APK X-Ray Map', 'icon': Icons.android_rounded},
    {'id': 'repeater', 'label': 'Burp Repeater', 'icon': Icons.swap_horiz_rounded},
    {'id': 'mitm', 'label': 'MITM / Proxy Lab', 'icon': Icons.wifi_tethering_rounded},
    {'id': 'blueprint', 'label': 'Admin Prompt (EOF)', 'icon': Icons.auto_awesome_rounded},
  ];

  @override
  void initState() {
    super.initState();
    _selectedTool =
        widget.initialTool.trim().isNotEmpty ? widget.initialTool.trim() : 'origin';
    _urlCtrl = TextEditingController(
      text: widget.initialTargetUrl.trim().isNotEmpty
          ? widget.initialTargetUrl.trim()
          : 'https://example.com',
    );
    _apkBytes = widget.initialApkBytes;
    _apkName = widget.initialApkName;
    if (widget.autoRunInitialTool &&
        (_selectedTool == 'blueprint' || _selectedTool == 'apk') &&
        _apkBytes != null &&
        _apkBytes!.isNotEmpty) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) _runSelectedTool();
      });
    }
  }

  @override
  void dispose() {
    _urlCtrl.dispose();
    _jwtCtrl.dispose();
    _repeaterHeadersCtrl.dispose();
    super.dispose();
  }

  void _applyRepeaterPreset(String preset) {
    HapticFeedback.selectionClick();
    final cur = _urlCtrl.text.trim().isNotEmpty
        ? _urlCtrl.text.trim()
        : 'https://example.com';
    setState(() {
      if (preset == 'cors') {
        _repeaterMethod = 'GET';
        _urlCtrl.text = cur.replaceFirst(RegExp(r'^http://'), 'https://');
        _repeaterHeadersCtrl.text =
            "Origin: https://untrusted-audit-check.example\nUser-Agent: KavachScan-BurpRepeater/4.3";
      } else if (preset == 'host') {
        _repeaterMethod = 'GET';
        _urlCtrl.text = cur.replaceFirst(RegExp(r'^http://'), 'https://');
        _repeaterHeadersCtrl.text =
            "X-Forwarded-Host: attacker-poison-check.example\nUser-Agent: KavachScan-BurpRepeater/4.3";
      } else if (preset == 'headers') {
        _repeaterMethod = 'HEAD';
        _urlCtrl.text = cur.replaceFirst(RegExp(r'^http://'), 'https://');
        _repeaterHeadersCtrl.text = "User-Agent: KavachScan-BurpRepeater/4.3";
      } else if (preset == 'downgrade') {
        _repeaterMethod = 'GET';
        if (cur.startsWith('https://')) {
          _urlCtrl.text = cur.replaceFirst('https://', 'http://');
        } else if (!cur.startsWith('http://')) {
          _urlCtrl.text = 'http://$cur';
        }
        _repeaterHeadersCtrl.text = "User-Agent: KavachScan-BurpRepeater/4.3";
      }
      _error = null;
    });
  }

  Map<String, String> _parseRepeaterHeaders() {
    final hdrs = <String, String>{};
    for (final line in _repeaterHeadersCtrl.text.split('\n')) {
      final t = line.trim();
      if (t.isEmpty || !t.contains(':')) continue;
      final idx = t.indexOf(':');
      final k = t.substring(0, idx).trim();
      final v = t.substring(idx + 1).trim();
      if (k.isNotEmpty) hdrs[k] = v;
    }
    return hdrs;
  }

  void _snack(String msg) {
    if (!mounted) return;
    ScaffoldMessenger.of(context)
      ..hideCurrentSnackBar()
      ..showSnackBar(SnackBar(
        content: Text(msg, style: const TextStyle(color: Colors.white)),
        backgroundColor: const Color(0xFF0A1424),
        behavior: SnackBarBehavior.floating,
      ));
  }

  void _loadDemoJwt() {
    final hdr = base64Url
        .encode(utf8.encode(jsonEncode({"alg": "none", "typ": "JWT"})))
        .replaceAll('=', '');
    final pay = base64Url
        .encode(utf8.encode(jsonEncode({"sub": "user_1042", "role": "user", "demo": true})))
        .replaceAll('=', '');
    setState(() {
      _jwtCtrl.text = "$hdr.$pay.";
      _error = null;
    });
  }

  Future<void> _pickLocalApk() async {
    try {
      final picked = await FilePicker.platform.pickFiles(
        type: FileType.any,
        withData: true,
      );
      if (picked == null || picked.files.isEmpty) return;
      final f = picked.files.first;
      Uint8List? bytes = f.bytes;
      if (bytes == null && f.path != null) {
        bytes = await File(f.path!).readAsBytes();
      }
      if (bytes == null) return;
      setState(() {
        _apkBytes = bytes;
        _apkName = f.name;
        _error = null;
      });
    } catch (e) {
      setState(() => _error = "File pick failed: $e");
    }
  }

  Future<void> _runSelectedTool() async {
    HapticFeedback.mediumImpact();
    setState(() {
      _running = true;
      _error = null;
      _addedToPdf = false;
      _toolResult = null;
    });

    try {
      if (_selectedTool == 'apk' || _selectedTool == 'blueprint') {
        if (_apkBytes == null || _apkBytes!.isEmpty) {
          setState(() {
            _running = false;
            _error = "Please pick an .APK file or installed app first.";
          });
          return;
        }
        final ep = _selectedTool == 'blueprint'
            ? "/api/poc/generate-admin-prompt"
            : "/api/poc/apk-xray-strings";
        final req = http.MultipartRequest(
          "POST",
          Uri.parse("${widget.apiBase}$ep"),
        );
        req.files.add(http.MultipartFile.fromBytes(
          "file",
          _apkBytes!,
          filename: _apkName ?? "target.apk",
        ));
        final streamed = await req.send().timeout(const Duration(seconds: 25));
        final res = await http.Response.fromStream(streamed);
        final decoded = jsonDecode(res.body) as Map<String, dynamic>;
        if (res.statusCode != 200) {
          throw Exception(decoded["detail"] ?? "HTTP ${res.statusCode}");
        }
        if (mounted) {
          setState(() {
            _toolResult = decoded;
            _running = false;
          });
        }
        return;
      }

      late final String endpoint;
      late final Map<String, dynamic> payload;
      if (_selectedTool == 'origin') {
        endpoint = "/api/poc/origin-ip-mapper";
        payload = {"url": _urlCtrl.text.trim()};
      } else if (_selectedTool == 'jwt') {
        if (_jwtCtrl.text.trim().isEmpty) {
          _loadDemoJwt();
        }
        endpoint = "/api/poc/jwt-auditor";
        payload = {"token": _jwtCtrl.text.trim()};
      } else if (_selectedTool == 'clickjack') {
        endpoint = "/api/poc/clickjack-check";
        payload = {"url": _urlCtrl.text.trim()};
      } else if (_selectedTool == 'paths') {
        endpoint = "/api/poc/sensitive-paths";
        payload = {"url": _urlCtrl.text.trim()};
      } else if (_selectedTool == 'repeater') {
        endpoint = "/api/poc/http-repeater";
        payload = {
          "url": _urlCtrl.text.trim(),
          "method": _repeaterMethod,
          "headers": _parseRepeaterHeaders(),
        };
      } else if (_selectedTool == 'mitm') {
        endpoint = "/api/poc/mitm-intercept-check";
        payload = {
          "url": _urlCtrl.text.trim(),
          "uses_cleartext": _simCleartext,
          "missing_pinning": _simMissingPinning,
          "apk_name": _apkName ?? "",
        };
      } else {
        endpoint = "/api/poc/email-spoof-check";
        payload = {"domain": _urlCtrl.text.trim()};
      }

      final res = await http
          .post(
            Uri.parse("${widget.apiBase}$endpoint"),
            headers: {"Content-Type": "application/json"},
            body: jsonEncode(payload),
          )
          .timeout(const Duration(seconds: 20));
      final decoded = jsonDecode(res.body) as Map<String, dynamic>;
      if (res.statusCode != 200) {
        throw Exception(decoded["detail"] ?? "HTTP ${res.statusCode}");
      }
      if (mounted) {
        setState(() {
          _toolResult = decoded;
          _running = false;
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _running = false;
          _error = "$e";
        });
      }
    }
  }

  Color _sevColor(String sev) {
    final s = sev.toUpperCase();
    if (s == 'CRITICAL') return kAlertCrimson;
    if (s == 'HIGH') return kAlertOrange;
    if (s == 'MEDIUM') return const Color(0xFFFACC15);
    if (s == 'SAFE' || s == 'INFO') return kElectricEmerald;
    return kCyberCyan;
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: kObsidianBg,
      appBar: AppBar(
        backgroundColor: const Color(0xFF0A1424),
        title: const Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              "Live Hacker-View PoC Lab",
              style: TextStyle(
                fontSize: 16,
                fontWeight: FontWeight.w900,
                color: kCyberCyan,
              ),
            ),
            Text(
              "Client Demo Mode • 9 Read-Only PoC, MITM & Admin EOF Tools",
              style: TextStyle(fontSize: 11, color: Colors.white60),
            ),
          ],
        ),
      ),
      body: ListView(
        padding: const EdgeInsets.all(14),
        children: [
          SingleChildScrollView(
            scrollDirection: Axis.horizontal,
            child: Row(
              children: _tools.map((t) {
                final id = t['id'] as String;
                final active = _selectedTool == id;
                return Padding(
                  padding: const EdgeInsets.only(right: 8),
                  child: ChoiceChip(
                    selected: active,
                    selectedColor: kCyberCyan.withOpacity(0.22),
                    backgroundColor: const Color(0xFF0D1726),
                    side: BorderSide(
                      color: active ? kCyberCyan : Colors.white12,
                    ),
                    avatar: Icon(
                      t['icon'] as IconData,
                      size: 16,
                      color: active ? kCyberCyan : Colors.white60,
                    ),
                    label: Text(
                      t['label'] as String,
                      style: TextStyle(
                        fontSize: 12,
                        fontWeight: active ? FontWeight.w800 : FontWeight.w500,
                        color: active ? kCyberCyan : Colors.white70,
                      ),
                    ),
                    onSelected: (_) => setState(() {
                      _selectedTool = id;
                      _toolResult = null;
                      _error = null;
                      _addedToPdf = false;
                    }),
                  ),
                );
              }).toList(),
            ),
          ),
          const SizedBox(height: 12),

          FrostedGlassCard(
            padding: const EdgeInsets.all(14),
            borderColor: kCyberCyan.withOpacity(0.55),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                if (_selectedTool == 'jwt') ...[
                  Row(
                    mainAxisAlignment: MainAxisAlignment.spaceBetween,
                    children: [
                      const Text(
                        "Paste JWT Token (eyJ...)",
                        style: TextStyle(
                          fontWeight: FontWeight.w800,
                          fontSize: 13,
                          color: kElectricEmerald,
                        ),
                      ),
                      TextButton(
                        onPressed: _loadDemoJwt,
                        child: const Text(
                          "Load Sample Weak JWT",
                          style: TextStyle(color: kCyberCyan, fontSize: 11.5),
                        ),
                      ),
                    ],
                  ),
                  TextField(
                    controller: _jwtCtrl,
                    maxLines: 3,
                    style: const TextStyle(fontFamily: 'monospace', fontSize: 11.5),
                    decoration: InputDecoration(
                      hintText: "eyJhbGciOi...",
                      filled: true,
                      fillColor: const Color(0xFF050B14),
                      border: OutlineInputBorder(
                        borderRadius: BorderRadius.circular(12),
                      ),
                    ),
                  ),
                ] else if (_selectedTool == 'apk' || _selectedTool == 'blueprint') ...[
                  Text(
                    _apkName != null
                        ? "Selected APK: $_apkName (${((_apkBytes?.length ?? 0) / (1024 * 1024)).toStringAsFixed(2)} MB)"
                        : (_selectedTool == 'blueprint'
                            ? "Select .APK file or Installed App to synthesize a cat << 'EOF' Admin Panel Prompt"
                            : "Select .APK file or pick an installed app to extract Endpoints & Keys"),
                    style: const TextStyle(fontSize: 12.5, fontWeight: FontWeight.w700),
                  ),
                  const SizedBox(height: 8),
                  Row(
                    children: [
                      Expanded(
                        child: OutlinedButton.icon(
                          style: OutlinedButton.styleFrom(
                            foregroundColor: kCyberCyan,
                            side: const BorderSide(color: kCyberCyan),
                          ),
                          onPressed: _pickLocalApk,
                          icon: const Icon(Icons.folder_open_rounded, size: 17),
                          label: const Text("Pick .APK File"),
                        ),
                      ),
                      if (widget.onPickInstalledApk != null) ...[
                        const SizedBox(width: 8),
                        Expanded(
                          child: OutlinedButton.icon(
                            style: OutlinedButton.styleFrom(
                              foregroundColor: kElectricEmerald,
                              side: const BorderSide(color: kElectricEmerald),
                            ),
                            onPressed: () async {
                              final picked = await widget.onPickInstalledApk!.call();
                              if (picked != null && mounted) {
                                setState(() {
                                  _apkBytes = picked["bytes"] as Uint8List?;
                                  _apkName = picked["name"] as String?;
                                  _error = null;
                                });
                              }
                            },
                            icon: const Icon(Icons.apps_rounded, size: 17),
                            label: const Text("Installed App"),
                          ),
                        ),
                      ],
                    ],
                  ),
                ] else if (_selectedTool == 'repeater') ...[
                  const Text(
                    "Burp HTTP Repeater (Read-Only Wire Inspector)",
                    style: TextStyle(
                      fontWeight: FontWeight.w800,
                      fontSize: 12.5,
                      color: kElectricEmerald,
                    ),
                  ),
                  const SizedBox(height: 6),
                  SingleChildScrollView(
                    scrollDirection: Axis.horizontal,
                    child: Row(
                      children: [
                        for (final p in const [
                          ['cors', 'Check CORS Reflection'],
                          ['host', 'Test Host Header'],
                          ['headers', 'Inspect Raw Headers'],
                          ['downgrade', 'Check HTTP Downgrade'],
                        ])
                          Padding(
                            padding: const EdgeInsets.only(right: 6),
                            child: ActionChip(
                              backgroundColor: const Color(0xFF0A1424),
                              side: BorderSide(color: kCyberCyan.withOpacity(0.55)),
                              label: Text(
                                p[1],
                                style: const TextStyle(
                                    fontSize: 11,
                                    fontWeight: FontWeight.w700,
                                    color: kCyberCyan),
                              ),
                              onPressed: () => _applyRepeaterPreset(p[0]),
                            ),
                          ),
                      ],
                    ),
                  ),
                  const SizedBox(height: 8),
                  Row(
                    children: ['GET', 'HEAD', 'OPTIONS'].map((m) {
                      final active = _repeaterMethod == m;
                      return Padding(
                        padding: const EdgeInsets.only(right: 8),
                        child: ChoiceChip(
                          selected: active,
                          selectedColor: kElectricEmerald.withOpacity(0.22),
                          backgroundColor: const Color(0xFF050B14),
                          side: BorderSide(
                            color: active ? kElectricEmerald : Colors.white12,
                          ),
                          label: Text(
                            m,
                            style: TextStyle(
                              fontSize: 11.5,
                              fontWeight: FontWeight.w800,
                              color: active ? kElectricEmerald : Colors.white70,
                            ),
                          ),
                          onSelected: (_) => setState(() => _repeaterMethod = m),
                        ),
                      );
                    }).toList(),
                  ),
                  const SizedBox(height: 8),
                  TextField(
                    controller: _urlCtrl,
                    style: const TextStyle(fontSize: 13),
                    decoration: InputDecoration(
                      hintText: "https://example.com",
                      prefixIcon: const Icon(Icons.language_rounded, color: kCyberCyan),
                      filled: true,
                      fillColor: const Color(0xFF050B14),
                      border: OutlineInputBorder(
                        borderRadius: BorderRadius.circular(12),
                      ),
                    ),
                  ),
                  const SizedBox(height: 8),
                  TextField(
                    controller: _repeaterHeadersCtrl,
                    maxLines: 3,
                    style: const TextStyle(fontFamily: 'monospace', fontSize: 11.5),
                    decoration: InputDecoration(
                      labelText: "Custom Request Headers (Key: Value)",
                      labelStyle: const TextStyle(fontSize: 11.5, color: Colors.white70),
                      filled: true,
                      fillColor: const Color(0xFF050B14),
                      border: OutlineInputBorder(
                        borderRadius: BorderRadius.circular(12),
                      ),
                    ),
                  ),
                ] else if (_selectedTool == 'mitm') ...[
                  const Text(
                    "mitmproxy / SSL Pinning Live Simulator",
                    style: TextStyle(
                      fontWeight: FontWeight.w800,
                      fontSize: 12.5,
                      color: kElectricEmerald,
                    ),
                  ),
                  const SizedBox(height: 6),
                  TextField(
                    controller: _urlCtrl,
                    style: const TextStyle(fontSize: 13),
                    decoration: InputDecoration(
                      hintText: "https://example.com (optional if APK only)",
                      prefixIcon: const Icon(Icons.wifi_tethering_rounded, color: kCyberCyan),
                      filled: true,
                      fillColor: const Color(0xFF050B14),
                      border: OutlineInputBorder(
                        borderRadius: BorderRadius.circular(12),
                      ),
                    ),
                  ),
                  const SizedBox(height: 4),
                  SwitchListTile.adaptive(
                    dense: true,
                    contentPadding: EdgeInsets.zero,
                    activeColor: kAlertOrange,
                    title: const Text(
                      "Simulate APK usesCleartextTraffic=true",
                      style: TextStyle(fontSize: 12, color: Colors.white70),
                    ),
                    value: _simCleartext,
                    onChanged: (v) => setState(() => _simCleartext = v),
                  ),
                  SwitchListTile.adaptive(
                    dense: true,
                    contentPadding: EdgeInsets.zero,
                    activeColor: kAlertOrange,
                    title: const Text(
                      "Simulate APK Missing SSL Pinning",
                      style: TextStyle(fontSize: 12, color: Colors.white70),
                    ),
                    value: _simMissingPinning,
                    onChanged: (v) => setState(() => _simMissingPinning = v),
                  ),
                ] else ...[
                  Text(
                    _selectedTool == 'email'
                        ? "Target Domain or Website URL (SPF + _dmarc DNS-over-HTTPS)"
                        : "Target Public Website URL (Read-Only Probe)",
                    style: const TextStyle(
                      fontWeight: FontWeight.w800,
                      fontSize: 12.5,
                      color: kElectricEmerald,
                    ),
                  ),
                  const SizedBox(height: 6),
                  TextField(
                    controller: _urlCtrl,
                    style: const TextStyle(fontSize: 13.5),
                    decoration: InputDecoration(
                      hintText: "https://example.com",
                      prefixIcon: const Icon(Icons.language_rounded, color: kCyberCyan),
                      filled: true,
                      fillColor: const Color(0xFF050B14),
                      border: OutlineInputBorder(
                        borderRadius: BorderRadius.circular(12),
                      ),
                    ),
                  ),
                ],
                const SizedBox(height: 10),
                SizedBox(
                  width: double.infinity,
                  child: FilledButton.icon(
                    style: FilledButton.styleFrom(
                      backgroundColor: kElectricEmerald,
                      foregroundColor: Colors.black,
                      padding: const EdgeInsets.symmetric(vertical: 12),
                    ),
                    onPressed: _running ? null : _runSelectedTool,
                    icon: _running
                        ? const SizedBox(
                            width: 16,
                            height: 16,
                            child: CircularProgressIndicator(
                              strokeWidth: 2,
                              color: Colors.black,
                            ),
                          )
                        : const Icon(Icons.play_arrow_rounded),
                    label: Text(
                      _running
                          ? "Running Read-Only PoC Check..."
                          : (_selectedTool == 'repeater'
                              ? "Send & Intercept (1-Click)"
                              : (_selectedTool == 'mitm'
                                  ? "Run MITM & Proxy Check"
                                  : (_selectedTool == 'blueprint'
                                      ? "Generate Admin Panel EOF Prompt"
                                      : "Run Live Hacker-View Check"))),
                      style: const TextStyle(fontWeight: FontWeight.w900),
                    ),
                  ),
                ),
              ],
            ),
          ),

          if (_error != null) ...[
            const SizedBox(height: 12),
            FrostedGlassCard(
              padding: const EdgeInsets.all(12),
              borderColor: kAlertCrimson,
              child: Text(_error!, style: const TextStyle(color: Color(0xFFFCA5A5), fontSize: 12.5)),
            ),
          ],

          if (_toolResult != null) ...[
            const SizedBox(height: 12),
            _buildResultSection(_toolResult!),
          ],
        ],
      ),
    );
  }

  Widget _buildResultSection(Map<String, dynamic> res) {
    final sev = (res["severity"] ?? "Info").toString();
    final sevClr = _sevColor(sev);
    final entryPt = (res["exact_entry_point"] ?? "").toString();
    final pdfFinding = res["pdf_finding"] is Map
        ? Map<String, dynamic>.from(res["pdf_finding"] as Map)
        : null;
    final extractedEv = (res["extracted_evidence"] ??
            pdfFinding?["extracted_evidence"] ??
            pdfFinding?["live_proof_preview"] ??
            "")
        .toString();
    final exactFile = (res["exact_file_location"] ??
            pdfFinding?["exact_file_location"] ??
            entryPt)
        .toString();
    final howSecure = (res["how_to_secure_hinglish"] ?? "").toString();
    final fixPatch = (res["fix_patch"] ?? "").toString();

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        FrostedGlassCard(
          padding: const EdgeInsets.all(14),
          borderColor: sevClr,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  Container(
                    padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 3),
                    decoration: BoxDecoration(
                      color: sevClr.withOpacity(0.18),
                      borderRadius: BorderRadius.circular(8),
                      border: Border.all(color: sevClr),
                    ),
                    child: Text(
                      sev.toUpperCase(),
                      style: TextStyle(color: sevClr, fontSize: 11, fontWeight: FontWeight.w900),
                    ),
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      (res["title"] ?? "PoC Result").toString(),
                      style: const TextStyle(fontSize: 14.5, fontWeight: FontWeight.w900),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 8),
              Text(
                (res["summary"] ?? "").toString(),
                style: const TextStyle(fontSize: 12.5, color: Colors.white70),
              ),
              const SizedBox(height: 10),
              _buildToolSpecificBody(res),
            ],
          ),
        ),
        const SizedBox(height: 10),

        // Exact Entry Point Card
        FrostedGlassCard(
          padding: const EdgeInsets.all(12),
          borderColor: kAlertOrange.withOpacity(0.7),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text(
                "Exact Entry Point (Kahan Se Kamzori Mili)",
                style: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w900,
                  color: kAlertOrange,
                ),
              ),
              const SizedBox(height: 4),
              SelectableText(
                entryPt,
                style: const TextStyle(fontFamily: 'monospace', fontSize: 11.5, color: Colors.white),
              ),
              if (exactFile.isNotEmpty) ...[
                const SizedBox(height: 5),
                SelectableText(
                  "Exact File / Location: $exactFile",
                  style: const TextStyle(fontFamily: 'monospace', fontSize: 10.5, color: kCyberCyan),
                ),
              ],
              if (extractedEv.isNotEmpty) ...[
                const SizedBox(height: 4),
                SelectableText(
                  "Extracted Evidence: $extractedEv",
                  style: const TextStyle(fontFamily: 'monospace', fontSize: 10.5, color: Color(0xFFFDE68A)),
                ),
              ],
            ],
          ),
        ),
        const SizedBox(height: 10),

        // How to Secure + 1-Tap Copy Fix Code Card
        FrostedGlassCard(
          padding: const EdgeInsets.all(12),
          borderColor: kElectricEmerald,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  const Expanded(
                    child: Text(
                      "Is Jagah Ko Kaise Save Karein",
                      style: TextStyle(
                        fontSize: 12.5,
                        fontWeight: FontWeight.w900,
                        color: kElectricEmerald,
                      ),
                    ),
                  ),
                  TextButton.icon(
                    onPressed: () {
                      Clipboard.setData(ClipboardData(text: fixPatch));
                      _snack("Fix Code Copied ✅");
                    },
                    icon: const Icon(Icons.copy_rounded, size: 15, color: kElectricEmerald),
                    label: const Text(
                      "1-Tap Copy Fix",
                      style: TextStyle(color: kElectricEmerald, fontWeight: FontWeight.w800, fontSize: 11.5),
                    ),
                  ),
                ],
              ),
              Text(
                howSecure,
                style: const TextStyle(fontSize: 12, color: Colors.white70, height: 1.35),
              ),
              if (fixPatch.isNotEmpty) ...[
                const SizedBox(height: 8),
                Container(
                  width: double.infinity,
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: const Color(0xFF04070C),
                    borderRadius: BorderRadius.circular(10),
                    border: Border.all(color: Colors.white12),
                  ),
                  child: SelectableText(
                    fixPatch,
                    style: const TextStyle(
                      fontFamily: 'monospace',
                      fontSize: 11,
                      color: kElectricEmerald,
                    ),
                  ),
                ),
              ],
              const SizedBox(height: 10),
              Row(
                children: [
                  Expanded(
                    child: OutlinedButton.icon(
                      style: OutlinedButton.styleFrom(
                        foregroundColor: kCyberCyan,
                        side: const BorderSide(color: kCyberCyan),
                      ),
                      onPressed: () {
                        final title = (res["title"] ?? "PoC Finding").toString();
                        widget.onAskVoiceCopilot?.call(
                          "$title check mein '$entryPt' mila hai. Iska exact risk aur fix Hinglish mein explain karo.",
                        );
                        Navigator.pop(context);
                      },
                      icon: const Icon(Icons.volume_up_rounded, size: 17),
                      label: const Text("Ask Hinglish Voice Copilot", style: TextStyle(fontSize: 11.5)),
                    ),
                  ),
                  if (pdfFinding != null && widget.onAddFindingToPdf != null) ...[
                    const SizedBox(width: 8),
                    Expanded(
                      child: FilledButton.icon(
                        style: FilledButton.styleFrom(
                          backgroundColor: _addedToPdf ? Colors.white24 : kElectricEmerald,
                          foregroundColor: Colors.black,
                        ),
                        onPressed: _addedToPdf
                            ? null
                            : () {
                                widget.onAddFindingToPdf!(pdfFinding);
                                setState(() => _addedToPdf = true);
                                _snack("Added to Full Audit PDF Report ✅");
                              },
                        icon: Icon(
                          _addedToPdf ? Icons.check_circle_rounded : Icons.picture_as_pdf_rounded,
                          size: 16,
                        ),
                        label: Text(
                          _addedToPdf ? "Added to PDF" : "Add to Full Audit PDF",
                          style: const TextStyle(fontSize: 11.5, fontWeight: FontWeight.w800),
                        ),
                      ),
                    ),
                  ],
                ],
              ),
            ],
          ),
        ),
      ],
    );
  }

  Widget _buildToolSpecificBody(Map<String, dynamic> res) {
    final id = (res["tool_id"] ?? "").toString();

    if (id == 'origin_ip_mapper') {
      final subs = (res["subdomains_checked"] as List<dynamic>?) ?? [];
      return Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            "Root IP: ${res['root_ip']}  •  CDN/WAF: ${res['cdn_detected']}",
            style: const TextStyle(fontFamily: 'monospace', fontSize: 11.5, color: kCyberCyan),
          ),
          const SizedBox(height: 6),
          ...subs.take(10).map((s) {
            final m = Map<String, dynamic>.from(s as Map);
            final leak = m["potential_origin_leak"] == true;
            return Padding(
              padding: const EdgeInsets.only(bottom: 4),
              child: Text(
                "${leak ? '🔴 DIRECT ORIGIN' : '•'} ${m['subdomain']} -> ${m['resolved_ip']} ${m['behind_cdn'] == true ? '(CDN)' : ''}",
                style: TextStyle(
                  fontFamily: 'monospace',
                  fontSize: 11,
                  color: leak ? const Color(0xFFFCA5A5) : Colors.white70,
                ),
              ),
            );
          }),
        ],
      );
    }

    if (id == 'jwt_auditor') {
      final issues = (res["issues"] as List<dynamic>?) ?? [];
      final preview = res["conceptual_preview"] is Map
          ? Map<String, dynamic>.from(res["conceptual_preview"] as Map)
          : const {};
      return Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            "Header: ${jsonEncode(res['header'] ?? {})}",
            style: const TextStyle(fontFamily: 'monospace', fontSize: 11, color: kCyberCyan),
          ),
          const SizedBox(height: 4),
          Text(
            "Payload: ${jsonEncode(res['payload'] ?? {})}",
            style: const TextStyle(fontFamily: 'monospace', fontSize: 11, color: Color(0xFFFDE68A)),
          ),
          if (preview.isNotEmpty) ...[
            const SizedBox(height: 6),
            Text(
              "Audit Preview -> Role=${preview['observed_role_claim']} | Signature=${preview['signature_status']}",
              style: const TextStyle(fontSize: 11.5, color: kAlertOrange, fontWeight: FontWeight.w700),
            ),
          ],
          ...issues.map((i) => Padding(
                padding: const EdgeInsets.only(top: 3),
                child: Text("• $i", style: const TextStyle(fontSize: 11.5, color: Color(0xFFFCA5A5))),
              )),
        ],
      );
    }

    if (id == 'clickjack_check') {
      final clickjackable = res["clickjackable"] == true;
      return Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            "X-Frame-Options: ${res['x_frame_options']}  •  frame-ancestors: ${res['csp_frame_ancestors']}",
            style: const TextStyle(fontFamily: 'monospace', fontSize: 11, color: kCyberCyan),
          ),
          if (clickjackable) ...[
            const SizedBox(height: 10),
            Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                const Text(
                  "Clickjacking Overlay Simulation (UI Redress Demo)",
                  style: TextStyle(fontSize: 11.5, fontWeight: FontWeight.w800, color: kAlertOrange),
                ),
                Switch(
                  value: _clickjackOverlayVisible,
                  activeColor: kAlertOrange,
                  onChanged: (v) => setState(() => _clickjackOverlayVisible = v),
                ),
              ],
            ),
            Container(
              height: 118,
              width: double.infinity,
              decoration: BoxDecoration(
                color: const Color(0xFF04070C),
                borderRadius: BorderRadius.circular(12),
                border: Border.all(color: Colors.white24),
              ),
              child: Stack(
                alignment: Alignment.center,
                children: [
                  Column(
                    mainAxisAlignment: MainAxisAlignment.center,
                    children: [
                      Text(
                        "Embedded Target Frame: ${res['target_url']}",
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(fontSize: 10, color: Colors.white54),
                      ),
                      const SizedBox(height: 8),
                      Container(
                        padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 8),
                        decoration: BoxDecoration(
                          color: Colors.redAccent.withOpacity(0.85),
                          borderRadius: BorderRadius.circular(8),
                        ),
                        child: const Text(
                          "Confirm Sensitive Action",
                          style: TextStyle(color: Colors.white, fontWeight: FontWeight.w800, fontSize: 12),
                        ),
                      ),
                    ],
                  ),
                  if (_clickjackOverlayVisible)
                    Container(
                      padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 10),
                      decoration: BoxDecoration(
                        color: kCyberCyan.withOpacity(0.82),
                        borderRadius: BorderRadius.circular(10),
                        border: Border.all(color: Colors.white),
                      ),
                      child: const Text(
                        "Decoy Top Button (Overlay Layer)",
                        style: TextStyle(color: Colors.black, fontWeight: FontWeight.w900, fontSize: 12.5),
                      ),
                    ),
                ],
              ),
            ),
          ],
        ],
      );
    }

    if (id == 'sensitive_paths') {
      final items = (res["paths"] as List<dynamic>?) ?? [];
      return Column(
        children: items.map((item) {
          final m = Map<String, dynamic>.from(item as Map);
          final exposed = m["exposed"] == true;
          return Container(
            margin: const EdgeInsets.only(bottom: 6),
            padding: const EdgeInsets.all(8),
            decoration: BoxDecoration(
              color: const Color(0xFF050B14),
              borderRadius: BorderRadius.circular(8),
              border: Border.all(color: exposed ? kAlertCrimson : Colors.white12),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Expanded(
                      child: Text(
                        "${m['path']}",
                        style: const TextStyle(fontFamily: 'monospace', fontWeight: FontWeight.w800, fontSize: 11.5),
                      ),
                    ),
                    Text(
                      "${m['status_badge']}",
                      style: TextStyle(
                        fontSize: 10.5,
                        fontWeight: FontWeight.w900,
                        color: exposed ? kAlertCrimson : kElectricEmerald,
                      ),
                    ),
                  ],
                ),
                if (exposed && (m["preview"] ?? "").toString().isNotEmpty) ...[
                  const SizedBox(height: 3),
                  Text(
                    "${m['preview']}",
                    style: const TextStyle(fontFamily: 'monospace', fontSize: 10, color: Color(0xFFFDE68A)),
                  ),
                ],
              ],
            ),
          );
        }).toList(),
      );
    }

    if (id == 'email_spoof_check') {
      return Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            "Domain: ${res['domain']}  •  DMARC Policy: ${res['dmarc_policy']}",
            style: const TextStyle(fontFamily: 'monospace', fontSize: 11.5, color: kCyberCyan),
          ),
          const SizedBox(height: 4),
          Text("SPF TXT: ${res['spf_record']}", style: const TextStyle(fontFamily: 'monospace', fontSize: 10.5, color: Colors.white70)),
          const SizedBox(height: 3),
          Text("_dmarc TXT: ${res['dmarc_record']}", style: const TextStyle(fontFamily: 'monospace', fontSize: 10.5, color: Colors.white70)),
        ],
      );
    }

    if (id == 'apk_xray_strings') {
      final urls = (res["urls"] as List<dynamic>?) ?? [];
      final clouds = (res["cloud_endpoints"] as List<dynamic>?) ?? [];
      final comps = (res["exported_components"] as List<dynamic>?) ?? [];
      final secrets = (res["masked_secrets"] as List<dynamic>?) ?? [];
      return Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            "URLs: ${urls.length}  •  Cloud: ${clouds.length}  •  Manifest Flags: ${comps.join(', ')}  •  Secrets: ${secrets.length}",
            style: const TextStyle(fontSize: 11.5, color: kCyberCyan, fontWeight: FontWeight.w700),
          ),
          ...secrets.take(4).map((s) {
            final sm = Map<String, dynamic>.from(s as Map);
            return Text("🔑 ${sm['title']}: ${sm['masked']}", style: const TextStyle(fontFamily: 'monospace', fontSize: 10.5, color: kAlertOrange));
          }),
          ...urls.take(6).map((u) => Text("🌐 $u", style: const TextStyle(fontFamily: 'monospace', fontSize: 10.5, color: Colors.white70))),
        ],
      );
    }

    if (id == 'http_repeater') {
      final obs = (res["observations"] as List<dynamic>?) ?? [];
      final rawReq = (res["raw_request"] ?? "").toString();
      final rawRes = (res["raw_response"] ?? "").toString();
      final sc = res["status_code"] ?? 0;
      final ms = res["latency_ms"] ?? 0;
      return Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Wrap(
            spacing: 8,
            runSpacing: 6,
            children: [
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                decoration: BoxDecoration(
                  color: kCyberCyan.withOpacity(0.15),
                  borderRadius: BorderRadius.circular(8),
                  border: Border.all(color: kCyberCyan.withOpacity(0.6)),
                ),
                child: Text(
                  "HTTP $sc • $ms ms",
                  style: const TextStyle(
                      fontFamily: 'monospace',
                      fontSize: 11,
                      fontWeight: FontWeight.w900,
                      color: kCyberCyan),
                ),
              ),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                decoration: BoxDecoration(
                  color: Colors.white10,
                  borderRadius: BorderRadius.circular(8),
                ),
                child: Text(
                  "IP: ${res['resolved_ip'] ?? ''}",
                  style: const TextStyle(fontFamily: 'monospace', fontSize: 10.5, color: Colors.white70),
                ),
              ),
            ],
          ),
          if (obs.isNotEmpty) ...[
            const SizedBox(height: 8),
            const Text(
              "Live Wire Observations:",
              style: TextStyle(fontSize: 11.5, fontWeight: FontWeight.w800, color: kAlertOrange),
            ),
            const SizedBox(height: 4),
            ...obs.map((o) {
              final m = Map<String, dynamic>.from(o as Map);
              final oClr = _sevColor((m["severity"] ?? "Info").toString());
              return Container(
                width: double.infinity,
                margin: const EdgeInsets.only(bottom: 5),
                padding: const EdgeInsets.all(8),
                decoration: BoxDecoration(
                  color: oClr.withOpacity(0.1),
                  borderRadius: BorderRadius.circular(8),
                  border: Border.all(color: oClr.withOpacity(0.55)),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      "[${m['severity']}] ${m['title']}",
                      style: TextStyle(fontSize: 11, fontWeight: FontWeight.w800, color: oClr),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      "${m['detail']}",
                      style: const TextStyle(fontSize: 10.5, color: Colors.white70),
                    ),
                  ],
                ),
              );
            }),
          ],
          const SizedBox(height: 8),
          Row(
            children: [
              const Expanded(
                child: Text(
                  "RAW REQUEST (BURP WIRE)",
                  style: TextStyle(fontSize: 10.5, fontWeight: FontWeight.w900, color: kElectricEmerald),
                ),
              ),
              TextButton.icon(
                onPressed: () {
                  Clipboard.setData(ClipboardData(text: rawReq));
                  _snack("Raw Request Copied ✅");
                },
                icon: const Icon(Icons.copy, size: 13, color: kCyberCyan),
                label: const Text("Copy", style: TextStyle(fontSize: 10.5, color: kCyberCyan)),
              ),
            ],
          ),
          Container(
            width: double.infinity,
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              color: const Color(0xFF04070C),
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: Colors.white12),
            ),
            child: SelectableText(
              rawReq,
              style: const TextStyle(fontFamily: 'monospace', fontSize: 10.5, color: kElectricEmerald),
            ),
          ),
          const SizedBox(height: 8),
          Row(
            children: [
              const Expanded(
                child: Text(
                  "RAW RESPONSE (HEADERS + REDACTED BODY)",
                  style: TextStyle(fontSize: 10.5, fontWeight: FontWeight.w900, color: kCyberCyan),
                ),
              ),
              TextButton.icon(
                onPressed: () {
                  Clipboard.setData(ClipboardData(text: rawRes));
                  _snack("Raw Response Copied ✅");
                },
                icon: const Icon(Icons.copy, size: 13, color: kCyberCyan),
                label: const Text("Copy", style: TextStyle(fontSize: 10.5, color: kCyberCyan)),
              ),
            ],
          ),
          Container(
            width: double.infinity,
            constraints: const BoxConstraints(maxHeight: 240),
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              color: const Color(0xFF04070C),
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: Colors.white12),
            ),
            child: SingleChildScrollView(
              child: SelectableText(
                rawRes,
                style: const TextStyle(fontFamily: 'monospace', fontSize: 10.5, color: Color(0xFFFDE68A)),
              ),
            ),
          ),
        ],
      );
    }

    if (id == 'mitm_intercept_check') {
      final interceptable = res["interceptable"] == true;
      final riskBadge = (res["risk_badge"] ?? "TLS CHECK").toString();
      final tls = res["tls_cert"] is Map
          ? Map<String, dynamic>.from(res["tls_cert"] as Map)
          : const <String, dynamic>{};
      final nodes = res["pipeline_nodes"] is Map
          ? Map<String, dynamic>.from(res["pipeline_nodes"] as Map)
          : const <String, dynamic>{};
      final mitmCmd = (res["mitm_command"] ?? "").toString();
      final mitmScript = (res["mitm_script"] ?? "").toString();
      final Color pipeColor = res["uses_cleartext"] == true
          ? kAlertCrimson
          : (interceptable ? kAlertOrange : kElectricEmerald);

      return Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Container(
            width: double.infinity,
            padding: const EdgeInsets.all(11),
            decoration: BoxDecoration(
              color: const Color(0xFF04070C),
              borderRadius: BorderRadius.circular(12),
              border: Border.all(color: pipeColor.withOpacity(0.75)),
            ),
            child: Column(
              children: [
                Text(
                  riskBadge,
                  textAlign: TextAlign.center,
                  style: TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w900,
                      color: pipeColor),
                ),
                const SizedBox(height: 10),
                Row(
                  children: [
                    Expanded(
                      child: Container(
                        padding: const EdgeInsets.all(7),
                        decoration: BoxDecoration(
                          color: Colors.white10,
                          borderRadius: BorderRadius.circular(8),
                        ),
                        child: Column(
                          children: [
                            const Icon(Icons.phone_android_rounded, size: 18, color: kCyberCyan),
                            const SizedBox(height: 3),
                            const Text("Client App", style: TextStyle(fontSize: 10, fontWeight: FontWeight.w800)),
                            Text(
                              "${nodes['client_state'] ?? ''}",
                              textAlign: TextAlign.center,
                              style: const TextStyle(fontSize: 9, color: Colors.white70),
                            ),
                          ],
                        ),
                      ),
                    ),
                    Padding(
                      padding: const EdgeInsets.symmetric(horizontal: 4),
                      child: Icon(Icons.arrow_forward_rounded, size: 16, color: pipeColor),
                    ),
                    Expanded(
                      child: Container(
                        padding: const EdgeInsets.all(7),
                        decoration: BoxDecoration(
                          color: pipeColor.withOpacity(0.16),
                          borderRadius: BorderRadius.circular(8),
                          border: Border.all(color: pipeColor),
                        ),
                        child: Column(
                          children: [
                            Icon(
                              interceptable ? Icons.wifi_tethering_error_rounded : Icons.verified_user_rounded,
                              size: 18,
                              color: pipeColor,
                            ),
                            const SizedBox(height: 3),
                            const Text("Wi-Fi / Proxy", style: TextStyle(fontSize: 10, fontWeight: FontWeight.w800)),
                            Text(
                              interceptable ? "MITM EXPOSED" : "TLS PINNED",
                              textAlign: TextAlign.center,
                              style: TextStyle(fontSize: 9, fontWeight: FontWeight.w900, color: pipeColor),
                            ),
                          ],
                        ),
                      ),
                    ),
                    Padding(
                      padding: const EdgeInsets.symmetric(horizontal: 4),
                      child: Icon(Icons.arrow_forward_rounded, size: 16, color: pipeColor),
                    ),
                    Expanded(
                      child: Container(
                        padding: const EdgeInsets.all(7),
                        decoration: BoxDecoration(
                          color: Colors.white10,
                          borderRadius: BorderRadius.circular(8),
                        ),
                        child: Column(
                          children: [
                            const Icon(Icons.dns_rounded, size: 18, color: kElectricEmerald),
                            const SizedBox(height: 3),
                            const Text("Server", style: TextStyle(fontSize: 10, fontWeight: FontWeight.w800)),
                            Text(
                              "${nodes['server_state'] ?? ''}",
                              textAlign: TextAlign.center,
                              style: const TextStyle(fontSize: 9, color: Colors.white70),
                            ),
                          ],
                        ),
                      ),
                    ),
                  ],
                ),
              ],
            ),
          ),
          const SizedBox(height: 8),
          Text(
            "HTTP->HTTPS Redirect: ${res['http_redirects_to_https']} (HTTP ${res['http_status']})  •  HSTS: ${res['hsts_header']}\n"
            "TLS: ${tls['tls_version'] ?? 'N/A'}  •  Issuer: ${tls['issuer'] ?? 'N/A'}  •  Expiry: ${tls['not_after'] ?? 'N/A'}",
            style: const TextStyle(fontFamily: 'monospace', fontSize: 10.5, color: kCyberCyan),
          ),
          const SizedBox(height: 8),
          Row(
            children: [
              Expanded(
                child: OutlinedButton.icon(
                  style: OutlinedButton.styleFrom(
                    foregroundColor: kCyberCyan,
                    side: const BorderSide(color: kCyberCyan),
                  ),
                  onPressed: () {
                    Clipboard.setData(ClipboardData(text: mitmCmd));
                    _snack("mitmdump Command Copied ✅");
                  },
                  icon: const Icon(Icons.terminal_rounded, size: 14),
                  label: const Text("Copy mitmdump Cmd", style: TextStyle(fontSize: 10.5)),
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: OutlinedButton.icon(
                  style: OutlinedButton.styleFrom(
                    foregroundColor: kElectricEmerald,
                    side: const BorderSide(color: kElectricEmerald),
                  ),
                  onPressed: () {
                    Clipboard.setData(ClipboardData(text: mitmScript));
                    _snack("inspect_api.py Addon Copied ✅");
                  },
                  icon: const Icon(Icons.code_rounded, size: 14),
                  label: const Text("Copy inspect_api.py", style: TextStyle(fontSize: 10.5)),
                ),
              ),
            ],
          ),
          const SizedBox(height: 6),
          Container(
            width: double.infinity,
            padding: const EdgeInsets.all(9),
            decoration: BoxDecoration(
              color: const Color(0xFF04070C),
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: Colors.white12),
            ),
            child: SelectableText(
              "# $mitmCmd\n\n$mitmScript",
              style: const TextStyle(fontFamily: 'monospace', fontSize: 10, color: Color(0xFFFDE68A)),
            ),
          ),
        ],
      );
    }

    if (id == 'admin_blueprint_gen') {
      final pkg = (res["package_name"] ?? "com.app.mobile").toString();
      final ver = (res["app_version"] ?? "1.0.0").toString();
      final stack = (res["detected_stack"] as List<dynamic>?) ?? [];
      final services = (res["backend_services"] as List<dynamic>?) ?? [];
      final eps = (res["extracted_endpoints"] as List<dynamic>?) ?? [];
      final modules = (res["inferred_modules"] as List<dynamic>?) ?? [];
      final eofPrompt = (res["eof_master_prompt"] ?? "").toString();

      return Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Wrap(
            spacing: 6,
            runSpacing: 6,
            children: [
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                decoration: BoxDecoration(
                  color: kElectricEmerald.withOpacity(0.16),
                  borderRadius: BorderRadius.circular(8),
                  border: Border.all(color: kElectricEmerald),
                ),
                child: Text(
                  "$pkg (v$ver)",
                  style: const TextStyle(
                      fontFamily: 'monospace',
                      fontSize: 11,
                      fontWeight: FontWeight.w900,
                      color: kElectricEmerald),
                ),
              ),
              ...stack.map((s) => Container(
                    padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                    decoration: BoxDecoration(
                      color: kCyberCyan.withOpacity(0.12),
                      borderRadius: BorderRadius.circular(8),
                      border: Border.all(color: kCyberCyan.withOpacity(0.6)),
                    ),
                    child: Text(
                      s.toString(),
                      style: const TextStyle(fontSize: 10.5, color: kCyberCyan, fontWeight: FontWeight.w700),
                    ),
                  )),
            ],
          ),
          if (services.isNotEmpty) ...[
            const SizedBox(height: 8),
            Text(
              "Backend Services: ${services.join(' • ')}",
              style: const TextStyle(fontSize: 11.5, color: Color(0xFFFDE68A), fontWeight: FontWeight.w700),
            ),
          ],
          if (eps.isNotEmpty) ...[
            const SizedBox(height: 8),
            Text(
              "Extracted Routes (${eps.length}):",
              style: const TextStyle(fontSize: 11.5, fontWeight: FontWeight.w800, color: kCyberCyan),
            ),
            const SizedBox(height: 4),
            ...eps.take(10).map((e) => Text(
                  "• $e",
                  style: const TextStyle(fontFamily: 'monospace', fontSize: 10.5, color: Colors.white70),
                )),
          ],
          if (modules.isNotEmpty) ...[
            const SizedBox(height: 8),
            Text(
              "Inferred Admin Modules (${modules.length}):",
              style: const TextStyle(fontSize: 11.5, fontWeight: FontWeight.w800, color: kElectricEmerald),
            ),
            const SizedBox(height: 4),
            ...modules.map((rawM) {
              final m = Map<String, dynamic>.from(rawM as Map);
              return Container(
                width: double.infinity,
                margin: const EdgeInsets.only(bottom: 5),
                padding: const EdgeInsets.all(8),
                decoration: BoxDecoration(
                  color: const Color(0xFF050B14),
                  borderRadius: BorderRadius.circular(8),
                  border: Border.all(color: Colors.white12),
                ),
                child: Text(
                  "• ${m['module']} — ${(m['fields'] as List<dynamic>? ?? []).take(6).join(', ')}",
                  style: const TextStyle(fontSize: 10.5, color: Colors.white70),
                ),
              );
            }),
          ],
          const SizedBox(height: 8),
          Row(
            children: [
              Expanded(
                child: FilledButton.icon(
                  style: FilledButton.styleFrom(
                    backgroundColor: kElectricEmerald,
                    foregroundColor: Colors.black,
                  ),
                  onPressed: () {
                    Clipboard.setData(ClipboardData(text: eofPrompt));
                    _snack("EOF Admin Prompt Copied ✅");
                  },
                  icon: const Icon(Icons.copy_all_rounded, size: 16),
                  label: const Text("Copy EOF Prompt", style: TextStyle(fontSize: 11.5, fontWeight: FontWeight.w900)),
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: OutlinedButton.icon(
                  style: OutlinedButton.styleFrom(
                    foregroundColor: kCyberCyan,
                    side: const BorderSide(color: kCyberCyan),
                  ),
                  onPressed: () async {
                    await Share.share(
                      eofPrompt,
                      subject: "Admin Panel Prompt (EOF) - $pkg",
                    );
                  },
                  icon: const Icon(Icons.share_rounded, size: 16),
                  label: const Text("Share / AI Studio", style: TextStyle(fontSize: 11.5, fontWeight: FontWeight.w800)),
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          Container(
            width: double.infinity,
            constraints: const BoxConstraints(maxHeight: 260),
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              color: const Color(0xFF04070C),
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: kElectricEmerald.withOpacity(0.45)),
            ),
            child: SingleChildScrollView(
              child: SelectableText(
                eofPrompt,
                style: const TextStyle(fontFamily: 'monospace', fontSize: 10, color: Color(0xFFFDE68A)),
              ),
            ),
          ),
        ],
      );
    }

    return const SizedBox.shrink();
  }
}
