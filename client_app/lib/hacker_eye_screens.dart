import 'dart:convert';
import 'dart:io';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;
import 'package:path_provider/path_provider.dart';
import 'package:share_plus/share_plus.dart';
import 'package:url_launcher/url_launcher.dart';
import 'package:webview_flutter/webview_flutter.dart';

import 'theme.dart';

// ============================================================================
// 1. HACKER-EYE DEEP CRAWLER & ATTACK-PATH SIMULATOR (HackerEntryMapScreen)
// ============================================================================
class HackerEntryMapScreen extends StatefulWidget {
  final String apiBase;
  final String initialUrl;
  final Map<String, String> authHeaders;
  final Map<String, dynamic> user;
  final String agencyName;
  final String agencyContact;
  final Map<String, dynamic>? currentApkResult;
  final String? initialBearerJwt;
  final int? initialMode;
  final String? initialIdorEndpoint;
  final Future<void> Function(String text) onVoiceNarrate;

  const HackerEntryMapScreen({
    super.key,
    required this.apiBase,
    required this.initialUrl,
    required this.authHeaders,
    required this.user,
    required this.agencyName,
    required this.agencyContact,
    this.currentApkResult,
    this.initialBearerJwt,
    this.initialMode,
    this.initialIdorEndpoint,
    required this.onVoiceNarrate,
  });

  @override
  State<HackerEntryMapScreen> createState() => _HackerEntryMapScreenState();
}

class _HackerEntryMapScreenState extends State<HackerEntryMapScreen> {
  late final TextEditingController urlCtrl;
  late final TextEditingController jwtCtrl;
  final idorEpCtrl = TextEditingController();
  bool loading = false;
  // 0: Deep X-Ray & Cloud, 1: IDOR Probe, 2: JWT X-Ray, 3: Subdomain Takeover, 4: Native APK .so/.dex
  int activeMode = 0;
  Map<String, dynamic>? xrayData;
  Map<String, dynamic>? idorData;
  Map<String, dynamic>? jwtData;
  Map<String, dynamic>? takeoverData;
  String? errorText;
  String? verifyLinkUrl;

  @override
  void initState() {
    super.initState();
    urlCtrl = TextEditingController(
      text: widget.initialUrl.trim().isNotEmpty
          ? widget.initialUrl.trim()
          : "https://example.com",
    );
    jwtCtrl = TextEditingController(text: (widget.initialBearerJwt ?? "").trim());
    if ((widget.initialIdorEndpoint ?? "").trim().isNotEmpty) {
      idorEpCtrl.text = widget.initialIdorEndpoint!.trim();
    }
    final rev = ((widget.currentApkResult?["xray_modules"] as Map?)?["reverse_engineering"] as Map?) ?? {};
    final bool hasApkData = (rev["internal_ips"] as List?)?.isNotEmpty == true ||
        (rev["staging_urls"] as List?)?.isNotEmpty == true ||
        (rev["weak_crypto_hits"] as List?)?.isNotEmpty == true ||
        (widget.currentApkResult?["target_type"]?.toString().contains("APK") == true);
    if (widget.initialMode != null) {
      activeMode = widget.initialMode!.clamp(0, 4);
      if (activeMode == 2 && jwtCtrl.text.trim().isNotEmpty) {
        WidgetsBinding.instance.addPostFrameCallback((_) => _runJwtXray());
      } else if (activeMode == 1) {
        WidgetsBinding.instance.addPostFrameCallback((_) => _runIdorProbe());
      } else if (activeMode == 0) {
        _runDeepXray();
      }
    } else if (hasApkData && !widget.initialUrl.startsWith("http")) {
      activeMode = 4;
    } else {
      _runDeepXray();
    }
  }

  @override
  void dispose() {
    urlCtrl.dispose();
    jwtCtrl.dispose();
    idorEpCtrl.dispose();
    super.dispose();
  }

  Future<void> _runIdorProbe() async {
    setState(() {
      loading = true;
      errorText = null;
    });
    final eps = <String>[];
    if (idorEpCtrl.text.trim().isNotEmpty) eps.add(idorEpCtrl.text.trim());
    final crawled = (xrayData?["discovered_resource_endpoints"] as List<dynamic>?) ?? [];
    for (final c in crawled) {
      eps.add(c.toString());
    }
    try {
      final res = await http
          .post(
            Uri.parse("${widget.apiBase}/api/scan/idor-probe"),
            headers: {"Content-Type": "application/json"},
            body: jsonEncode({
              "url": urlCtrl.text.trim(),
              "auth_headers": widget.authHeaders,
              "candidate_endpoints": eps,
            }),
          )
          .timeout(const Duration(seconds: 20));
      if (res.statusCode == 200) {
        final d = jsonDecode(res.body) as Map<String, dynamic>;
        setState(() {
          idorData = d;
          loading = false;
        });
        final voice = (d["voice_narration_hi"] ?? "").toString();
        if (voice.isNotEmpty) await widget.onVoiceNarrate(voice);
        return;
      }
      setState(() {
        errorText = "IDOR Probe error (${res.statusCode})";
        loading = false;
      });
    } catch (e) {
      setState(() {
        errorText = "IDOR Probe failed: $e";
        loading = false;
      });
    }
  }

  Future<void> _runJwtXray() async {
    final tok = jwtCtrl.text.trim();
    if (tok.isEmpty) {
      setState(() => errorText = "Paste a Bearer eyJ... JWT token first.");
      return;
    }
    setState(() {
      loading = true;
      errorText = null;
    });
    try {
      final res = await http
          .post(
            Uri.parse("${widget.apiBase}/api/scan/jwt-xray"),
            headers: {"Content-Type": "application/json"},
            body: jsonEncode({"token": tok}),
          )
          .timeout(const Duration(seconds: 12));
      if (res.statusCode == 200) {
        final d = jsonDecode(res.body) as Map<String, dynamic>;
        setState(() {
          jwtData = d;
          loading = false;
        });
        final voice = (d["voice_narration_hi"] ?? "").toString();
        if (voice.isNotEmpty) await widget.onVoiceNarrate(voice);
        return;
      }
      setState(() {
        errorText = "JWT Decode failed (${res.statusCode})";
        loading = false;
      });
    } catch (e) {
      setState(() {
        errorText = "JWT X-Ray failed: $e";
        loading = false;
      });
    }
  }

  Future<void> _runSubdomainTakeover() async {
    setState(() {
      loading = true;
      errorText = null;
    });
    try {
      final res = await http
          .post(
            Uri.parse("${widget.apiBase}/api/scan/subdomain-takeover"),
            headers: {"Content-Type": "application/json"},
            body: jsonEncode({"url": urlCtrl.text.trim()}),
          )
          .timeout(const Duration(seconds: 28));
      if (res.statusCode == 200) {
        final d = jsonDecode(res.body) as Map<String, dynamic>;
        setState(() {
          takeoverData = d;
          loading = false;
        });
        final voice = (d["voice_narration_hi"] ?? "").toString();
        if (voice.isNotEmpty) await widget.onVoiceNarrate(voice);
        return;
      }
      setState(() {
        errorText = "Subdomain hunter error (${res.statusCode})";
        loading = false;
      });
    } catch (e) {
      setState(() {
        errorText = "Subdomain hunter failed: $e";
        loading = false;
      });
    }
  }

  Future<void> _runDeepXray() async {
    var target = urlCtrl.text.trim();
    if (target.isEmpty) return;
    if (!target.startsWith("http://") && !target.startsWith("https://")) {
      target = "https://$target";
      urlCtrl.text = target;
    }
    setState(() {
      loading = true;
      errorText = null;
      verifyLinkUrl = null;
    });

    try {
      final res = await http
          .post(
            Uri.parse("${widget.apiBase}/api/scan/deep-hacker-xray"),
            headers: {"Content-Type": "application/json"},
            body: jsonEncode({
              "url": target,
              "auth_headers": widget.authHeaders,
              "client_name": (widget.user["full_name"] ?? "").toString(),
              "user_mobile": (widget.user["mobile"] ?? "").toString(),
            }),
          )
          .timeout(const Duration(seconds: 25));

      if (res.statusCode == 200) {
        final d = jsonDecode(res.body) as Map<String, dynamic>;
        final jwts = (d["discovered_jwt_tokens"] as List<dynamic>?) ?? [];
        setState(() {
          xrayData = d;
          loading = false;
          if (jwts.isNotEmpty && jwtCtrl.text.trim().isEmpty) {
            jwtCtrl.text = jwts.first.toString();
          }
        });
        final voice = (d["voice_narration_hi"] ?? "").toString();
        if (voice.isNotEmpty) {
          await widget.onVoiceNarrate(voice);
        }
        return;
      }
      errorText = "Server error (${res.statusCode}) — switching to local probe.";
    } catch (_) {}

    // Offline / local fallback crawler so UX never breaks even offline
    final openDoors = <Map<String, dynamic>>[];
    final paths = <Map<String, dynamic>>[];
    final bundles = <String>[];
    final findings = <Map<String, dynamic>>[];

    try {
      final mainRes = await http
          .get(Uri.parse(target),
              headers: widget.authHeaders.isEmpty ? null : widget.authHeaders)
          .timeout(const Duration(seconds: 10));
      for (final m in RegExp(r'<script[^>]+src="([^"]+\.js[^"]*)"')
          .allMatches(mainRes.body)
          .take(5)) {
        bundles.add(m.group(1)!);
      }
      for (final p in ["/.env", "/.git/config", "/swagger.json", "/firebase.json"]) {
        try {
          final pr = await http
              .get(Uri.parse("${Uri.parse(target).origin}$p"))
              .timeout(const Duration(seconds: 5));
          if (pr.statusCode == 200 &&
              !pr.body.toLowerCase().contains("<html")) {
            openDoors.add({
              "path": p,
              "url": "${Uri.parse(target).origin}$p",
              "status": pr.statusCode,
              "severity": p == "/.env" || p == "/.git/config" ? "Critical" : "Medium",
              "title": "Public Path Open ($p)",
              "publicly_readable": true,
            });
            findings.add({
              "severity": p == "/.env" || p == "/.git/config" ? "Critical" : "Medium",
              "title_hi": "Khula Rasta: $p bina lock (HTTP ${pr.statusCode}) khula hai",
              "title_en": "Exposed Sensitive Route ($p)",
              "exact_location": "${Uri.parse(target).origin}$p",
              "remediation_code": "location = $p { deny all; return 403; }",
            });
            paths.add({
              "step_id": paths.length + 1,
              "severity": "High",
              "title_hi": "Khula Rasta: $p",
              "exact_mistake_hi": "Developer ne $p file public host kar di hai.",
              "file_location": "${Uri.parse(target).origin}$p",
              "read_only_poc_request": "GET ${Uri.parse(target).origin}$p -> HTTP ${pr.statusCode}",
              "live_proof_status": "Verified Open (Local Probe)",
              "walkthrough_steps_hi": [
                "1. Jagah: $p",
                "2. Direct HTTP GET par 200 OK response aa raha hai.",
              ],
              "fix_patch": "location = $p { deny all; return 403; }",
            });
          }
        } catch (_) {}
      }
      final int sc = (100 - findings.length * 20).clamp(0, 100);
      final voiceStr =
          "Bhai $target ka Hacker-Eye scan complete hai. Score $sc/100 aaya hai aur ${openDoors.length} open paths mile hain.";
      setState(() {
        xrayData = {
          "target_name": target,
          "security_score": sc,
          "findings": findings,
          "open_doors": openDoors,
          "forgotten_keys": <Map<String, dynamic>>[],
          "attack_paths": paths,
          "crawled_bundles": bundles,
          "voice_narration_hi": voiceStr,
        };
        loading = false;
      });
      await widget.onVoiceNarrate(voiceStr);
    } catch (e) {
      setState(() {
        loading = false;
        errorText = "Connection failed: $e";
      });
    }
  }

  Future<void> _generateDevVerifyLink() async {
    final target = (xrayData?["target_name"] ?? urlCtrl.text.trim()).toString();
    final score = int.tryParse("${xrayData?['security_score'] ?? 100}") ?? 100;
    final findings = (xrayData?["findings"] as List<dynamic>?) ?? [];
    try {
      final res = await http
          .post(
            Uri.parse("${widget.apiBase}/api/verify/create"),
            headers: {"Content-Type": "application/json"},
            body: jsonEncode({
              "target_url": target,
              "target_type": "Website / API",
              "initial_score": score,
              "findings": findings,
            }),
          )
          .timeout(const Duration(seconds: 10));
      if (res.statusCode == 200) {
        final d = jsonDecode(res.body);
        final fullUrl = "${widget.apiBase}${d['verify_path']}";
        setState(() => verifyLinkUrl = fullUrl);
        await Clipboard.setData(ClipboardData(text: fullUrl));
        if (mounted) {
          showKavachSnack(context, "Developer Verify Link copied & ready ✅");
        }
        return;
      }
    } catch (_) {}
    if (mounted) {
      showKavachSnack(context, "Backend unreachable for share link.", isError: true);
    }
  }

  @override
  Widget build(BuildContext context) {
    final openDoors = (xrayData?["open_doors"] as List<dynamic>?) ?? [];
    final keys = (xrayData?["forgotten_keys"] as List<dynamic>?) ?? [];
    final paths = (xrayData?["attack_paths"] as List<dynamic>?) ?? [];
    final bundles = (xrayData?["crawled_bundles"] as List<dynamic>?) ?? [];
    final int score = int.tryParse("${xrayData?['security_score'] ?? 100}") ?? 100;

    return Scaffold(
      backgroundColor: kObsidianBg,
      appBar: AppBar(
        backgroundColor: kMidnightNavy,
        title: const Text(
          "Hacker-Eye Deep X-Ray",
          style: TextStyle(fontWeight: FontWeight.w800, fontSize: 16),
        ),
        actions: [
          IconButton(
            tooltip: "Generate Developer Verify Link",
            icon: const Icon(Icons.verified_user_rounded, color: kElectricEmerald),
            onPressed: _generateDevVerifyLink,
          ),
          IconButton(
            tooltip: "Open Quote Builder",
            icon: const Icon(Icons.request_quote_rounded, color: kCyberCyan),
            onPressed: () => Navigator.push(
              context,
              MaterialPageRoute(
                builder: (_) => QuotationBuilderScreen(
                  apiBase: widget.apiBase,
                  targetName: urlCtrl.text.trim(),
                  securityScore: score,
                  findings: (xrayData?["findings"] as List<dynamic>?) ?? [],
                  agencyName: widget.agencyName,
                  agencyContact: widget.agencyContact,
                ),
              ),
            ),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          FrostedGlassCard(
            borderColor: kCyberCyan,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  "Deep Open-Doors & Forgotten-Keys Crawler",
                  style: TextStyle(fontWeight: FontWeight.w800, color: kCyberCyan),
                ),
                const SizedBox(height: 8),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: urlCtrl,
                        style: const TextStyle(fontSize: 12.5),
                        decoration: const InputDecoration(
                          isDense: true,
                          hintText: "https://client-site.com",
                          border: OutlineInputBorder(),
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    FilledButton(
                      style: FilledButton.styleFrom(
                        backgroundColor: kElectricEmerald,
                        foregroundColor: Colors.black,
                      ),
                      onPressed: loading ? null : _runDeepXray,
                      child: Text(loading ? "..." : "Crawl"),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                Row(
                  children: [
                    Text(
                      "Score: $score/100  •  Doors: ${openDoors.length}  •  Keys: ${keys.length}  •  JS: ${bundles.length}",
                      style: const TextStyle(fontSize: 11.5, color: kElectricEmerald),
                    ),
                  ],
                ),
                const SizedBox(height: 10),
                SingleChildScrollView(
                  scrollDirection: Axis.horizontal,
                  child: Row(
                    children: [
                      for (final m in [
                        [0, "Deep X-Ray & Cloud"],
                        [1, "IDOR Probe"],
                        [2, "JWT X-Ray"],
                        [3, "Subdomain Hunter"],
                        [4, "APK .so/.dex"],
                      ])
                        Padding(
                          padding: const EdgeInsets.only(right: 6),
                          child: ChoiceChip(
                            label: Text("${m[1]}", style: const TextStyle(fontSize: 11)),
                            selected: activeMode == m[0],
                            selectedColor: const Color(0x3300F5A0),
                            onSelected: (_) => setState(() => activeMode = m[0] as int),
                          ),
                        ),
                    ],
                  ),
                ),
              ],
            ),
          ),
          if (verifyLinkUrl != null) ...[
            const SizedBox(height: 10),
            FrostedGlassCard(
              borderColor: kElectricEmerald,
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text(
                    "Developer Live Fix-Verify Link Ready:",
                    style: TextStyle(fontWeight: FontWeight.bold, color: kElectricEmerald, fontSize: 12),
                  ),
                  const SizedBox(height: 4),
                  SelectableText(
                    verifyLinkUrl!,
                    style: const TextStyle(fontSize: 11, fontFamily: 'monospace', color: kCyberCyan),
                  ),
                  const SizedBox(height: 6),
                  Row(
                    children: [
                      OutlinedButton.icon(
                        onPressed: () => Share.share(
                          "Hello Developer! Please apply the security patches and click this live link to verify your server locks:\n$verifyLinkUrl\n— ${widget.agencyName} (${widget.agencyContact})",
                        ),
                        icon: const Icon(Icons.share_rounded, size: 16),
                        label: const Text("Share with Dev"),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ],
          if (errorText != null) ...[
            const SizedBox(height: 10),
            Text(errorText!, style: const TextStyle(color: kAlertOrange, fontSize: 12)),
          ],
          const SizedBox(height: 14),
          if (activeMode == 1) ..._buildIdorSection(),
          if (activeMode == 2) ..._buildJwtSection(),
          if (activeMode == 3) ..._buildSubdomainSection(),
          if (activeMode == 4) ..._buildNativeApkSection(),
          if (activeMode == 0) ...[
            if (((xrayData?["cloud_verifications"] as List<dynamic>?) ?? []).isNotEmpty) ...[
              const Text(
                "0. Live Cloud Storage & DB Public-Access Verifier",
                style: TextStyle(fontWeight: FontWeight.w800, color: kCyberCyan, fontSize: 14),
              ),
              const SizedBox(height: 8),
              ...((xrayData?["cloud_verifications"] as List<dynamic>?) ?? []).map((rawCv) {
                final cv = Map<String, dynamic>.from(rawCv as Map);
                final isOpen = cv["publicly_accessible"] == true;
                return Padding(
                  padding: const EdgeInsets.only(bottom: 8),
                  child: FrostedGlassCard(
                    padding: const EdgeInsets.all(12),
                    borderColor: isOpen ? kAlertCrimson : kElectricEmerald,
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          "${cv['provider']} • ${cv['detail']}",
                          style: TextStyle(
                            fontWeight: FontWeight.w800,
                            fontSize: 12.5,
                            color: isOpen ? kAlertCrimson : kElectricEmerald,
                          ),
                        ),
                        Text(
                          "${cv['endpoint']} (HTTP ${cv['status']})",
                          style: const TextStyle(fontSize: 11, fontFamily: 'monospace', color: Colors.white70),
                        ),
                      ],
                    ),
                  ),
                );
              }),
              const SizedBox(height: 10),
            ],
            const Text(
              "1. Open Doors & Source Maps",
              style: TextStyle(fontWeight: FontWeight.w800, color: kAlertCrimson, fontSize: 14),
            ),
            const SizedBox(height: 8),
            if (openDoors.isEmpty)
              const FrostedGlassCard(
                borderColor: kElectricEmerald,
                child: Text(
                  "Zero public .env / .git / source-map doors detected.",
                  style: TextStyle(fontSize: 12, color: kElectricEmerald),
                ),
              )
            else
              ...openDoors.map((raw) {
                final d = Map<String, dynamic>.from(raw as Map);
                return Padding(
                  padding: const EdgeInsets.only(bottom: 8),
                  child: FrostedGlassCard(
                    padding: const EdgeInsets.all(12),
                    borderColor: kAlertCrimson,
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          "[${d['severity']}] ${d['title']} (HTTP ${d['status']})",
                          style: const TextStyle(fontWeight: FontWeight.w800, fontSize: 13),
                        ),
                        const SizedBox(height: 3),
                        SelectableText(
                          "${d['url']}",
                          style: const TextStyle(fontSize: 11, fontFamily: 'monospace', color: kCyberCyan),
                        ),
                      ],
                    ),
                  ),
                );
              }),
            const SizedBox(height: 14),
            const Text(
              "2. Forgotten Keys & Cloud Configs in JS/HTML",
              style: TextStyle(fontWeight: FontWeight.w800, color: kAlertOrange, fontSize: 14),
            ),
            const SizedBox(height: 8),
            if (keys.isEmpty)
              const FrostedGlassCard(
                borderColor: kElectricEmerald,
                child: Text(
                  "Zero hardcoded cloud/Firebase/Stripe keys extracted in crawled bundles.",
                  style: TextStyle(fontSize: 12, color: kElectricEmerald),
                ),
              )
            else
              ...keys.map((raw) {
                final k = Map<String, dynamic>.from(raw as Map);
                return Padding(
                  padding: const EdgeInsets.only(bottom: 8),
                  child: FrostedGlassCard(
                    padding: const EdgeInsets.all(12),
                    borderColor: kAlertOrange,
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          "[${k['severity']}] ${k['category']}",
                          style: const TextStyle(fontWeight: FontWeight.bold, fontSize: 13),
                        ),
                        Text(
                          "File: ${k['file_location']}  •  Preview: ${k['snippet_masked']}",
                          style: const TextStyle(fontSize: 11, color: Colors.white70),
                        ),
                      ],
                    ),
                  ),
                );
              }),
            const SizedBox(height: 14),
            const Text(
              "3. Interactive Hacker Attack-Path Walkthrough & Fix Patches",
              style: TextStyle(fontWeight: FontWeight.w800, color: kCyberCyan, fontSize: 14),
            ),
            const SizedBox(height: 8),
            if (paths.isEmpty)
              const FrostedGlassCard(
                borderColor: kElectricEmerald,
                child: Text("No exploitable entry paths observed on scanned routes.", style: TextStyle(fontSize: 12)),
              )
            else
              ...paths.map((raw) {
                final p = Map<String, dynamic>.from(raw as Map);
                final steps = (p["walkthrough_steps_hi"] as List<dynamic>?) ?? [];
                final fixPatch = (p["fix_patch"] ?? "").toString();
                return Padding(
                  padding: const EdgeInsets.only(bottom: 10),
                  child: FrostedGlassCard(
                    padding: const EdgeInsets.all(14),
                    borderColor: kCyberCyan,
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          "Step #${p['step_id']} • [${p['severity']}] ${p['title_hi']}",
                          style: const TextStyle(fontWeight: FontWeight.w800, fontSize: 13.5, color: kAlertOrange),
                        ),
                        const SizedBox(height: 4),
                        Text(
                          "${p['exact_mistake_hi']}",
                          style: const TextStyle(fontSize: 12, color: Colors.white),
                        ),
                        const SizedBox(height: 6),
                        Text(
                          "PoC Verification: ${p['read_only_poc_request']} -> ${p['live_proof_status']}",
                          style: const TextStyle(fontSize: 11, fontFamily: 'monospace', color: kCyberCyan),
                        ),
                        const SizedBox(height: 6),
                        ...steps.map((s) => Text("• $s", style: const TextStyle(fontSize: 11.5, color: Colors.white70))),
                        const SizedBox(height: 8),
                        Container(
                          width: double.infinity,
                          padding: const EdgeInsets.all(8),
                          decoration: BoxDecoration(
                            color: const Color(0xFF04070C),
                            borderRadius: BorderRadius.circular(10),
                          ),
                          child: SelectableText(
                            fixPatch,
                            style: const TextStyle(fontFamily: 'monospace', fontSize: 10.5, color: kElectricEmerald),
                          ),
                        ),
                        Align(
                          alignment: Alignment.centerRight,
                          child: TextButton.icon(
                            onPressed: () {
                              Clipboard.setData(ClipboardData(text: fixPatch));
                              showKavachSnack(context, "Fix Patch copied ✅");
                            },
                            icon: const Icon(Icons.copy_rounded, size: 15, color: kElectricEmerald),
                            label: const Text("Copy Fix Patch", style: TextStyle(fontSize: 11.5, color: kElectricEmerald)),
                          ),
                        ),
                      ],
                    ),
                  ),
                );
              }),
          ],
        ],
      ),
    );
  }

  List<Widget> _buildIdorSection() {
    final results = (idorData?["results"] as List<dynamic>?) ?? [];
    final fixPatch = (idorData?["fix_patch"] ?? "").toString();
    return [
      FrostedGlassCard(
        borderColor: kAlertCrimson,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text("IDOR & Broken Access Control Auto-Prober", style: TextStyle(fontWeight: FontWeight.w800, color: kAlertCrimson)),
            const SizedBox(height: 8),
            TextField(
              controller: idorEpCtrl,
              style: const TextStyle(fontSize: 12),
              decoration: const InputDecoration(
                isDense: true,
                hintText: "/api/users/102 or /orders/55 (Optional extra path)",
                border: OutlineInputBorder(),
              ),
            ),
            const SizedBox(height: 8),
            SizedBox(
              width: double.infinity,
              child: FilledButton.icon(
                style: FilledButton.styleFrom(backgroundColor: kAlertCrimson, foregroundColor: Colors.white),
                onPressed: loading ? null : _runIdorProbe,
                icon: const Icon(Icons.lock_open_rounded, size: 17),
                label: Text(loading ? "Probing Access Boundaries..." : "Run Safe IDOR Boundary Probe"),
              ),
            ),
          ],
        ),
      ),
      const SizedBox(height: 10),
      ...results.map((raw) {
        final r = Map<String, dynamic>.from(raw as Map);
        final vuln = r["broken_access_control"] == true;
        return Padding(
          padding: const EdgeInsets.only(bottom: 8),
          child: FrostedGlassCard(
            padding: const EdgeInsets.all(12),
            borderColor: vuln ? kAlertCrimson : kElectricEmerald,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text("${r['verdict']}", style: TextStyle(fontWeight: FontWeight.w800, fontSize: 12.5, color: vuln ? kAlertCrimson : kElectricEmerald)),
                Text("${r['endpoint']}  •  Unauth HTTP: ${r['unauth_status']}", style: const TextStyle(fontSize: 11, fontFamily: 'monospace')),
              ],
            ),
          ),
        );
      }),
      if (fixPatch.isNotEmpty)
        FrostedGlassCard(
          borderColor: kElectricEmerald,
          child: SelectableText(fixPatch, style: const TextStyle(fontFamily: 'monospace', fontSize: 10.5, color: kElectricEmerald)),
        ),
    ];
  }

  List<Widget> _buildJwtSection() {
    final risks = (jwtData?["risks"] as List<dynamic>?) ?? [];
    final fixPatch = (jwtData?["fix_patch"] ?? "").toString();
    return [
      FrostedGlassCard(
        borderColor: kCyberCyan,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text("JWT Decoder & Escalation X-Ray", style: TextStyle(fontWeight: FontWeight.w800, color: kCyberCyan)),
            const SizedBox(height: 8),
            TextField(
              controller: jwtCtrl,
              maxLines: 2,
              style: const TextStyle(fontSize: 11.5, fontFamily: 'monospace'),
              decoration: const InputDecoration(
                isDense: true,
                hintText: "eyJhbGciOi...",
                border: OutlineInputBorder(),
              ),
            ),
            const SizedBox(height: 8),
            SizedBox(
              width: double.infinity,
              child: FilledButton.icon(
                style: FilledButton.styleFrom(backgroundColor: kCyberCyan, foregroundColor: Colors.black),
                onPressed: loading ? null : _runJwtXray,
                icon: const Icon(Icons.key_rounded, size: 17),
                label: Text(loading ? "Decoding..." : "Decode & Audit JWT Claims"),
              ),
            ),
          ],
        ),
      ),
      if (jwtData != null) ...[
        const SizedBox(height: 10),
        FrostedGlassCard(
          borderColor: kAlertOrange,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text("Alg: ${jwtData!['algorithm']}  •  Severity: ${jwtData!['highest_severity']}", style: const TextStyle(fontWeight: FontWeight.w800, color: kAlertOrange)),
              const SizedBox(height: 4),
              SelectableText("Payload: ${jsonEncode(jwtData!['payload'] ?? {})}", style: const TextStyle(fontFamily: 'monospace', fontSize: 10.5, color: kCyberCyan)),
            ],
          ),
        ),
        const SizedBox(height: 8),
        ...risks.map((raw) {
          final r = Map<String, dynamic>.from(raw as Map);
          return Padding(
            padding: const EdgeInsets.only(bottom: 8),
            child: FrostedGlassCard(
              padding: const EdgeInsets.all(12),
              borderColor: r["severity"] == "Critical" ? kAlertCrimson : kAlertOrange,
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text("[${r['severity']}] ${r['title']}", style: const TextStyle(fontWeight: FontWeight.bold, fontSize: 12.5)),
                  Text("${r['detail_hi']}", style: const TextStyle(fontSize: 11.5, color: Colors.white70)),
                ],
              ),
            ),
          );
        }),
        if (fixPatch.isNotEmpty)
          FrostedGlassCard(
            borderColor: kElectricEmerald,
            child: SelectableText(fixPatch, style: const TextStyle(fontFamily: 'monospace', fontSize: 10.5, color: kElectricEmerald)),
          ),
      ],
    ];
  }

  List<Widget> _buildSubdomainSection() {
    final subs = (takeoverData?["subdomains_found"] as List<dynamic>?) ?? [];
    final takeovers = (takeoverData?["takeover_risks"] as List<dynamic>?) ?? [];
    final openStg = (takeoverData?["unprotected_staging"] as List<dynamic>?) ?? [];
    return [
      FrostedGlassCard(
        borderColor: kAlertOrange,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text("Subdomain Takeover & Staging Hunter", style: TextStyle(fontWeight: FontWeight.w800, color: kAlertOrange)),
            const SizedBox(height: 6),
            const Text("Checks dev/staging/test/beta/old/portal + CT logs & dangling CNAME fingerprints.", style: TextStyle(fontSize: 11, color: Colors.white70)),
            const SizedBox(height: 8),
            SizedBox(
              width: double.infinity,
              child: FilledButton.icon(
                style: FilledButton.styleFrom(backgroundColor: kAlertOrange, foregroundColor: Colors.black),
                onPressed: loading ? null : _runSubdomainTakeover,
                icon: const Icon(Icons.radar_rounded, size: 17),
                label: Text(loading ? "Hunting Subdomains..." : "Hunt Subdomains & CNAMEs"),
              ),
            ),
          ],
        ),
      ),
      if (takeoverData != null) ...[
        const SizedBox(height: 10),
        Text("Takeovers: ${takeovers.length}  •  Open Staging: ${openStg.length}  •  Hosts: ${subs.length}", style: const TextStyle(fontWeight: FontWeight.bold, color: kCyberCyan, fontSize: 12.5)),
        const SizedBox(height: 8),
        ...subs.map((raw) {
          final s = Map<String, dynamic>.from(raw as Map);
          final risky = s["dangling_cname"] == true || s["open_staging"] == true;
          return Padding(
            padding: const EdgeInsets.only(bottom: 8),
            child: FrostedGlassCard(
              padding: const EdgeInsets.all(12),
              borderColor: risky ? kAlertCrimson : kCyberCyan.withOpacity(0.5),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text("${s['subdomain']} (HTTP ${s['http_status']})", style: TextStyle(fontWeight: FontWeight.bold, color: risky ? kAlertCrimson : Colors.white)),
                  Text("CNAME: ${s['cname']}  •  IP: ${s['ip']}", style: const TextStyle(fontSize: 11, color: Colors.white70)),
                ],
              ),
            ),
          );
        }),
      ],
    ];
  }

  List<Widget> _buildNativeApkSection() {
    final rev = ((widget.currentApkResult?["xray_modules"] as Map?)?["reverse_engineering"] as Map?) ?? {};
    final ips = (rev["internal_ips"] as List<dynamic>?) ?? [];
    final stgs = (rev["staging_urls"] as List<dynamic>?) ?? [];
    final weakCrypto = (rev["weak_crypto_hits"] as List<dynamic>?) ?? [];
    final urls = (rev["extracted_api_urls"] as List<dynamic>?) ?? [];
    final pinned = rev["ssl_pinning_present"] == true;
    return [
      FrostedGlassCard(
        borderColor: kElectricEmerald,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text("Deep APK Native .so & classes.dex Extractor", style: TextStyle(fontWeight: FontWeight.w800, color: kElectricEmerald)),
            const SizedBox(height: 6),
            Text(
              widget.currentApkResult == null
                  ? "Scan an .APK/.OBB from Home first to inspect lib/arm64-v8a/*.so & classes.dex strings."
                  : "Target: ${widget.currentApkResult!['target_name']}  •  SSL Pinning: ${pinned ? 'Present ✅' : 'Missing ⚠️'}",
              style: const TextStyle(fontSize: 12, color: Colors.white70),
            ),
            const SizedBox(height: 6),
            Text("Internal LAN IPs: ${ips.isEmpty ? 'None' : ips.join(', ')}", style: const TextStyle(fontSize: 11.5, color: kCyberCyan)),
            Text("Staging URLs: ${stgs.isEmpty ? 'None' : stgs.join(', ')}", style: const TextStyle(fontSize: 11.5, color: kAlertOrange)),
            Text("Weak Crypto/PIN: ${weakCrypto.isEmpty ? 'None' : weakCrypto.join(', ')}", style: const TextStyle(fontSize: 11.5, color: kAlertCrimson)),
            if (urls.isNotEmpty) ...[
              const SizedBox(height: 6),
              Text("Extracted Native/DEX URLs (${urls.length}): ${urls.take(5).join(' | ')}", style: const TextStyle(fontFamily: 'monospace', fontSize: 10.5, color: Colors.white70)),
            ],
            const SizedBox(height: 8),
            OutlinedButton.icon(
              onPressed: () => widget.onVoiceNarrate(
                "Bhai APK native .so aur classes.dex binary scan mein ${ips.length} internal IPs, ${stgs.length} staging URLs, ${weakCrypto.length} weak crypto/PIN flags mile hain aur SSL pinning ${pinned ? 'active hai' : 'missing hai'}.",
              ),
              icon: const Icon(Icons.volume_up_rounded, size: 17, color: kElectricEmerald),
              label: const Text("Narrate Native APK Findings"),
            ),
          ],
        ),
      ),
    ];
  }
}

// ============================================================================
// 2. LIVE SHADOW-API & WEBVIEW TRAFFIC SANDBOX (LiveTrafficSandboxScreen)
// ============================================================================
class LiveTrafficSandboxScreen extends StatefulWidget {
  final String apiBase;
  final String initialUrl;
  final Map<String, String> authHeaders;
  final Map<String, dynamic> user;
  final String agencyName;
  final String agencyContact;
  final Future<void> Function(String text) onVoiceExplain;

  const LiveTrafficSandboxScreen({
    super.key,
    required this.apiBase,
    required this.initialUrl,
    this.authHeaders = const {},
    this.user = const {"full_name": "Kavach Auditor", "email": "auditor@kavachscan.pro"},
    this.agencyName = "KavachScan Cyber Consultancy",
    this.agencyContact = "security@kavachscan.pro",
    required this.onVoiceExplain,
  });

  @override
  State<LiveTrafficSandboxScreen> createState() => _LiveTrafficSandboxScreenState();
}

class _LiveTrafficSandboxScreenState extends State<LiveTrafficSandboxScreen> {
  late final TextEditingController urlCtrl;
  late final WebViewController _webCtrl;
  final List<Map<String, dynamic>> capturedCalls = [];
  bool pageLoading = false;

  static const String _jsFetchHook = r'''
    (function() {
      if (window.__kavachHooked) return;
      window.__kavachHooked = true;
      const send = (payload) => {
        try { KavachTraffic.postMessage(JSON.stringify(payload)); } catch (e) {}
      };
      const stringifyBody = (b) => {
        if (!b) return '';
        try {
          if (typeof b === 'string') return b.slice(0, 1500);
          if (b instanceof URLSearchParams) return b.toString().slice(0, 1500);
          if (typeof FormData !== 'undefined' && b instanceof FormData) {
            const obj = {};
            b.forEach((v, k) => { obj[k] = typeof v === 'string' ? v : '[file]'; });
            return JSON.stringify(obj).slice(0, 1500);
          }
          return JSON.stringify(b).slice(0, 1500);
        } catch (e) { return '[binary/body]'; }
      };
      const origFetch = window.fetch;
      window.fetch = function(input, init) {
        const u = (typeof input === 'string') ? input : (input && input.url ? input.url : '');
        const m = (init && init.method) ? init.method : 'GET';
        let hdrs = '';
        try {
          if (init && init.headers) {
            hdrs = (typeof Headers !== 'undefined' && init.headers instanceof Headers)
              ? JSON.stringify(Object.fromEntries(init.headers.entries()))
              : JSON.stringify(init.headers);
          }
        } catch (e) {}
        const bodyStr = stringifyBody(init ? init.body : '');
        send({type: 'fetch', method: m, url: u, headers: hdrs, body: bodyStr, ts: new Date().toISOString()});
        return origFetch.apply(this, arguments);
      };
      const origOpen = XMLHttpRequest.prototype.open;
      const origSetHdr = XMLHttpRequest.prototype.setRequestHeader;
      const origSend = XMLHttpRequest.prototype.send;
      XMLHttpRequest.prototype.open = function(method, url) {
        this.__kMethod = method || 'GET';
        this.__kUrl = String(url || '');
        this.__kHeaders = {};
        return origOpen.apply(this, arguments);
      };
      XMLHttpRequest.prototype.setRequestHeader = function(k, v) {
        try { if (this.__kHeaders) this.__kHeaders[k] = v; } catch (e) {}
        return origSetHdr.apply(this, arguments);
      };
      XMLHttpRequest.prototype.send = function(body) {
        send({
          type: 'xhr',
          method: this.__kMethod || 'GET',
          url: this.__kUrl || '',
          headers: JSON.stringify(this.__kHeaders || {}),
          body: stringifyBody(body),
          ts: new Date().toISOString()
        });
        return origSend.apply(this, arguments);
      };
    })();
  ''';

  @override
  void initState() {
    super.initState();
    final startUrl = widget.initialUrl.trim().startsWith("http")
        ? widget.initialUrl.trim()
        : "https://${widget.initialUrl.trim().isEmpty ? 'example.com' : widget.initialUrl.trim()}";
    urlCtrl = TextEditingController(text: startUrl);

    _webCtrl = WebViewController()
      ..setJavaScriptMode(JavaScriptMode.unrestricted)
      ..addJavaScriptChannel(
        'KavachTraffic',
        onMessageReceived: (JavaScriptMessage msg) {
          try {
            final item = jsonDecode(msg.message) as Map<String, dynamic>;
            if (mounted) {
              setState(() {
                capturedCalls.insert(0, item);
                if (capturedCalls.length > 60) capturedCalls.removeLast();
              });
            }
          } catch (_) {}
        },
      )
      ..setNavigationDelegate(
        NavigationDelegate(
          onPageStarted: (url) {
            if (mounted) setState(() => pageLoading = true);
          },
          onPageFinished: (url) async {
            await _webCtrl.runJavaScript(_jsFetchHook);
            if (mounted) setState(() => pageLoading = false);
          },
        ),
      )
      ..loadRequest(Uri.parse(startUrl));
  }

  @override
  void dispose() {
    urlCtrl.dispose();
    super.dispose();
  }

  void _navigateToUrl() {
    var u = urlCtrl.text.trim();
    if (u.isEmpty) return;
    if (!u.startsWith("http://") && !u.startsWith("https://")) {
      u = "https://$u";
      urlCtrl.text = u;
    }
    _webCtrl.loadRequest(Uri.parse(u));
  }

  List<String> _detectTamperingParams(Map<String, dynamic> call) {
    final u = (call["url"] ?? "").toString();
    final b = (call["body"] ?? "").toString();
    final combined = "$u\n$b";
    final matches = RegExp(
      r'\b(amount|price|total|payable|discount|coupon_value|credits|wallet_credit|unit_price)\b',
      caseSensitive: false,
    ).allMatches(combined);
    final found = <String>[];
    for (final m in matches) {
      final k = (m.group(1) ?? "").toLowerCase();
      if (k.isNotEmpty && !found.contains(k)) found.add(k);
    }
    return found;
  }

  String? _extractBearerFromCalls([Map<String, dynamic>? preferredCall]) {
    final sources = [if (preferredCall != null) preferredCall, ...capturedCalls];
    final rx = RegExp(r'eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*');
    for (final c in sources) {
      final raw = "${c['headers'] ?? ''} ${c['url'] ?? ''} ${c['body'] ?? ''}";
      final m = rx.firstMatch(raw);
      if (m != null) return m.group(0);
    }
    return null;
  }

  void _openRedTeamMode(int mode, {Map<String, dynamic>? call}) {
    final targetU = (call?["url"] ?? "").toString().trim().startsWith("http")
        ? (call!["url"]).toString().trim()
        : urlCtrl.text.trim();
    final epUrl = (call?["url"] ?? "").toString().trim();
    Navigator.push(
      context,
      MaterialPageRoute(
        builder: (_) => HackerEntryMapScreen(
          apiBase: widget.apiBase,
          initialUrl: targetU.isNotEmpty ? targetU : "https://example.com",
          authHeaders: widget.authHeaders,
          user: widget.user,
          agencyName: widget.agencyName,
          agencyContact: widget.agencyContact,
          initialBearerJwt: _extractBearerFromCalls(call),
          initialMode: mode,
          initialIdorEndpoint: mode == 1 && epUrl.isNotEmpty ? epUrl : null,
          onVoiceNarrate: widget.onVoiceExplain,
        ),
      ),
    );
  }

  void _showTamperingFixDialog(Map<String, dynamic> call, List<String> keys) {
    final m = (call["method"] ?? "POST").toString();
    final u = (call["url"] ?? "").toString();
    const fixCode = '''# SECURE SERVER-SIDE PAYMENT & CART VALIDATION (Python / FastAPI)
import hmac, hashlib
from fastapi import HTTPException

def create_verified_order(item_id: str, qty: int, coupon_code: str | None, db, webhook_secret: str, raw_body: bytes, sig: str):
    # 1. NEVER trust client-supplied amount/price/total/discount fields!
    product = db.get_product_price(item_id)
    if not product or qty <= 0:
        raise HTTPException(status_code=400, detail="Invalid item or quantity")
    server_amount = product.price_paise * qty
    if coupon_code:
        server_amount = db.apply_verified_coupon(coupon_code, server_amount)

    # 2. Verify Razorpay/Stripe payment webhook with constant-time HMAC
    expected_sig = hmac.new(webhook_secret.encode(), raw_body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_sig, sig):
        raise HTTPException(status_code=401, detail="Invalid gateway signature")
    return {"verified_amount_paise": server_amount}''';

    showDialog(
      context: context,
      builder: (_) => AlertDialog(
        backgroundColor: kMidnightNavy,
        title: const Text(
          "⚠️ Payment Amount-Tampering Fix",
          style: TextStyle(color: kAlertCrimson, fontWeight: FontWeight.w800, fontSize: 15),
        ),
        content: SingleChildScrollView(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            mainAxisSize: MainAxisSize.min,
            children: [
              Text(
                "[$m] $u\nDetected client fields: ${keys.join(', ')}",
                style: const TextStyle(color: kCyberCyan, fontSize: 11.5, fontFamily: 'monospace'),
              ),
              const SizedBox(height: 8),
              const Text(
                "Hinglish Advice: Frontend se bheje gaye amount/price/total/discount ko kabhi trust mat karo. Backend DB se product price fetch karo aur Razorpay/Stripe webhook par HMAC-SHA256 signature verify lagao.",
                style: TextStyle(color: Colors.white70, fontSize: 12),
              ),
              const SizedBox(height: 10),
              SelectableText(
                fixCode,
                style: const TextStyle(color: kElectricEmerald, fontFamily: 'monospace', fontSize: 10.5),
              ),
            ],
          ),
        ),
        actions: [
          TextButton(
            onPressed: () {
              Clipboard.setData(const ClipboardData(text: fixCode));
              showKavachSnack(context, "Payment DB lookup + HMAC fix copied!");
            },
            child: const Text("Copy Fix Code", style: TextStyle(color: kElectricEmerald)),
          ),
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: const Text("Close"),
          ),
        ],
      ),
    );
  }

  Future<void> _explainCapturedCall(Map<String, dynamic> call) async {
    final u = (call["url"] ?? "").toString();
    final m = (call["method"] ?? "GET").toString();
    final tamperKeys = _detectTamperingParams(call);
    final hasHttpOnlyIssue = u.startsWith("http://");
    final hasQueryToken = RegExp(r"(token|key|secret|auth|password)=").hasMatch(u.toLowerCase());
    final msg = tamperKeys.isNotEmpty
        ? "Savdhaan bhai! Payment ya cart API '$m $u' mein client-supplied ${tamperKeys.join(', ')} bheja jaa raha hai! User request modify karke price kam kar sakta hai. Backend par db.get_product_price se amount calculate karo aur HMAC signature verify lagao."
        : hasQueryToken
            ? "Savdhaan bhai! Captured API call '$m $u' ke query parameter mein secret/token jaa raha hai — isse server logs aur browser history mein token leak ho sakta hai. Authorization header mein JWT bhejo."
            : hasHttpOnlyIssue
                ? "Bhai '$m $u' plain HTTP par jaa raha hai bina HTTPS encryption ke! Network par data intercept ho sakta hai."
                : "Captured API route '$m $u' dekha gaya hai. Check karo ki backend par Bearer JWT auth, rate-limit aur object ownership validation active ho.";
    await widget.onVoiceExplain(msg);
  }

  @override
  Widget build(BuildContext context) {
    final tamperCount = capturedCalls.where((c) => _detectTamperingParams(c).isNotEmpty).length;
    return Scaffold(
      backgroundColor: kObsidianBg,
      appBar: AppBar(
        backgroundColor: kMidnightNavy,
        title: const Text(
          "Live Shadow-API & Traffic Sandbox",
          style: TextStyle(fontWeight: FontWeight.w800, fontSize: 15.5),
        ),
        actions: [
          IconButton(
            tooltip: "Clear Capture Feed",
            icon: const Icon(Icons.delete_sweep_rounded, color: kAlertOrange),
            onPressed: () => setState(() => capturedCalls.clear()),
          ),
        ],
      ),
      body: Column(
        children: [
          Padding(
            padding: const EdgeInsets.all(10),
            child: Row(
              children: [
                Expanded(
                  child: TextField(
                    controller: urlCtrl,
                    style: const TextStyle(fontSize: 12),
                    decoration: const InputDecoration(
                      isDense: true,
                      border: OutlineInputBorder(),
                      hintText: "https://target-webapp.com",
                    ),
                    onSubmitted: (_) => _navigateToUrl(),
                  ),
                ),
                const SizedBox(width: 8),
                FilledButton(
                  style: FilledButton.styleFrom(
                    backgroundColor: kCyberCyan,
                    foregroundColor: Colors.black,
                  ),
                  onPressed: _navigateToUrl,
                  child: const Text("Inspect"),
                ),
              ],
            ),
          ),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 10),
            child: Row(
              children: [
                Expanded(
                  child: OutlinedButton.icon(
                    style: OutlinedButton.styleFrom(
                      foregroundColor: kAlertOrange,
                      side: const BorderSide(color: kAlertOrange),
                      padding: const EdgeInsets.symmetric(vertical: 6),
                    ),
                    onPressed: () => _openRedTeamMode(1),
                    icon: const Icon(Icons.lock_open_rounded, size: 15),
                    label: const Text("IDOR Probe", style: TextStyle(fontSize: 11.5, fontWeight: FontWeight.w700)),
                  ),
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: OutlinedButton.icon(
                    style: OutlinedButton.styleFrom(
                      foregroundColor: kCyberCyan,
                      side: const BorderSide(color: kCyberCyan),
                      padding: const EdgeInsets.symmetric(vertical: 6),
                    ),
                    onPressed: () => _openRedTeamMode(2),
                    icon: const Icon(Icons.key_rounded, size: 15),
                    label: const Text("JWT X-Ray", style: TextStyle(fontSize: 11.5, fontWeight: FontWeight.w700)),
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 6),
          if (pageLoading) const LinearProgressIndicator(color: kElectricEmerald),
          Expanded(
            flex: 5,
            child: Container(
              margin: const EdgeInsets.symmetric(horizontal: 10),
              decoration: BoxDecoration(
                border: Border.all(color: kCyberCyan.withOpacity(0.5)),
                borderRadius: BorderRadius.circular(12),
              ),
              clipBehavior: Clip.antiAlias,
              child: WebViewWidget(controller: _webCtrl),
            ),
          ),
          const SizedBox(height: 8),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 12),
            child: Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                Text(
                  "Captured XHR / Fetch (${capturedCalls.length})${tamperCount > 0 ? ' • ⚠️ $tamperCount Tamper Risks' : ''}",
                  style: TextStyle(
                      fontWeight: FontWeight.w800,
                      color: tamperCount > 0 ? kAlertCrimson : kElectricEmerald,
                      fontSize: 12),
                ),
                const Text(
                  "Live Payment & API Audit",
                  style: TextStyle(fontSize: 10.5, color: Colors.white54),
                ),
              ],
            ),
          ),
          Expanded(
            flex: 4,
            child: capturedCalls.isEmpty
                ? const Center(
                    child: Text(
                      "Browse or tap buttons above — Fetch/XHR calls appear here live.",
                      style: TextStyle(color: Colors.white54, fontSize: 12),
                    ),
                  )
                : ListView.builder(
                    padding: const EdgeInsets.all(10),
                    itemCount: capturedCalls.length,
                    itemBuilder: (_, idx) {
                      final c = capturedCalls[idx];
                      final urlStr = (c["url"] ?? "").toString();
                      final bodyStr = (c["body"] ?? "").toString();
                      final tamperKeys = _detectTamperingParams(c);
                      final isTamperRisk = tamperKeys.isNotEmpty;
                      final isHttp = urlStr.startsWith("http://");
                      final isRisk = isTamperRisk || isHttp;
                      final hasJwt = _extractBearerFromCalls(c) != null;
                      return Padding(
                        padding: const EdgeInsets.only(bottom: 6),
                        child: FrostedGlassCard(
                          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
                          borderColor: isRisk ? kAlertCrimson : kCyberCyan.withOpacity(0.4),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Row(
                                children: [
                                  Expanded(
                                    child: Column(
                                      crossAxisAlignment: CrossAxisAlignment.start,
                                      children: [
                                        Text(
                                          isTamperRisk
                                              ? "⚠️ AMOUNT-TAMPERING RISK [${c['method']}]"
                                              : "[${c['method']}] ${c['type'].toString().toUpperCase()}",
                                          style: TextStyle(
                                            fontSize: 11,
                                            fontWeight: FontWeight.bold,
                                            color: isRisk ? kAlertCrimson : kElectricEmerald,
                                          ),
                                        ),
                                        Text(
                                          urlStr,
                                          maxLines: 2,
                                          overflow: TextOverflow.ellipsis,
                                          style: const TextStyle(fontFamily: 'monospace', fontSize: 10.5),
                                        ),
                                        if (isTamperRisk)
                                          Text(
                                            "Client-supplied: ${tamperKeys.join(', ')}${bodyStr.isNotEmpty ? ' • body captured' : ''}",
                                            maxLines: 1,
                                            overflow: TextOverflow.ellipsis,
                                            style: const TextStyle(fontSize: 10.5, color: kAlertOrange),
                                          ),
                                      ],
                                    ),
                                  ),
                                  if (isTamperRisk)
                                    TextButton(
                                      style: TextButton.styleFrom(
                                        padding: const EdgeInsets.symmetric(horizontal: 8),
                                        foregroundColor: kElectricEmerald,
                                      ),
                                      onPressed: () => _showTamperingFixDialog(c, tamperKeys),
                                      child: const Text("Fix Code", style: TextStyle(fontSize: 11, fontWeight: FontWeight.bold)),
                                    ),
                                  IconButton(
                                    tooltip: "IDOR Probe",
                                    icon: const Icon(Icons.lock_open_rounded, color: kAlertOrange, size: 17),
                                    onPressed: () => _openRedTeamMode(1, call: c),
                                  ),
                                  if (hasJwt)
                                    IconButton(
                                      tooltip: "JWT X-Ray",
                                      icon: const Icon(Icons.key_rounded, color: kCyberCyan, size: 17),
                                      onPressed: () => _openRedTeamMode(2, call: c),
                                    ),
                                  IconButton(
                                    tooltip: "Ask Hinglish Voice",
                                    icon: const Icon(Icons.volume_up_rounded, color: kElectricEmerald, size: 19),
                                    onPressed: () => _explainCapturedCall(c),
                                  ),
                                ],
                              ),
                            ],
                          ),
                        ),
                      );
                    },
                  ),
          ),
        ],
      ),
    );
  }
}

// ============================================================================
// 3. CONSULTANT CRM & DEAL PIPELINE VAULT (ClientDealVaultScreen)
// ============================================================================
class ClientDealVaultScreen extends StatefulWidget {
  final String apiBase;
  final String agencyName;
  final String agencyContact;

  const ClientDealVaultScreen({
    super.key,
    required this.apiBase,
    required this.agencyName,
    required this.agencyContact,
  });

  @override
  State<ClientDealVaultScreen> createState() => _ClientDealVaultScreenState();
}

class _ClientDealVaultScreenState extends State<ClientDealVaultScreen> {
  final nameCtrl = TextEditingController();
  final companyCtrl = TextEditingController();
  final phoneCtrl = TextEditingController();
  final targetCtrl = TextEditingController();
  final feeCtrl = TextEditingController(text: "15000");
  final notesCtrl = TextEditingController();
  String stage = "Lead";
  List<Map<String, dynamic>> clients = [];
  bool loading = false;

  @override
  void initState() {
    super.initState();
    _loadClients();
  }

  @override
  void dispose() {
    nameCtrl.dispose();
    companyCtrl.dispose();
    phoneCtrl.dispose();
    targetCtrl.dispose();
    feeCtrl.dispose();
    notesCtrl.dispose();
    super.dispose();
  }

  Future<void> _loadClients() async {
    setState(() => loading = true);
    try {
      final res = await http
          .get(Uri.parse("${widget.apiBase}/api/crm/clients"))
          .timeout(const Duration(seconds: 8));
      if (res.statusCode == 200) {
        final d = jsonDecode(res.body);
        setState(() {
          clients = List<Map<String, dynamic>>.from(
            (d["clients"] as List<dynamic>? ?? []).map((e) => Map<String, dynamic>.from(e as Map)),
          );
          loading = false;
        });
        return;
      }
    } catch (_) {}
    if (mounted) setState(() => loading = false);
  }

  Future<void> _saveClient() async {
    if (nameCtrl.text.trim().isEmpty) {
      showKavachSnack(context, "Enter client name", isError: true);
      return;
    }
    final fee = int.tryParse(feeCtrl.text.trim()) ?? 15000;
    try {
      final res = await http
          .post(
            Uri.parse("${widget.apiBase}/api/crm/clients"),
            headers: {"Content-Type": "application/json"},
            body: jsonEncode({
              "client_name": nameCtrl.text.trim(),
              "company": companyCtrl.text.trim(),
              "phone_whatsapp": phoneCtrl.text.trim(),
              "deal_stage": stage,
              "target_url": targetCtrl.text.trim(),
              "custom_fee_inr": fee,
              "notes": notesCtrl.text.trim(),
            }),
          )
          .timeout(const Duration(seconds: 10));
      if (res.statusCode == 200) {
        nameCtrl.clear();
        companyCtrl.clear();
        phoneCtrl.clear();
        targetCtrl.clear();
        notesCtrl.clear();
        await _loadClients();
        if (mounted) showKavachSnack(context, "Client saved to Deal Vault ✅");
        return;
      }
    } catch (_) {}
    // Local fallback entry
    setState(() {
      clients.insert(0, {
        "client_name": nameCtrl.text.trim(),
        "company": companyCtrl.text.trim(),
        "phone_whatsapp": phoneCtrl.text.trim(),
        "deal_stage": stage,
        "target_url": targetCtrl.text.trim(),
        "custom_fee_inr": fee,
        "notes": notesCtrl.text.trim(),
      });
    });
    if (mounted) showKavachSnack(context, "Saved locally (Backend offline) ✅");
  }

  Future<void> _updateStage(Map<String, dynamic> client, String nextStage) async {
    setState(() => client["deal_stage"] = nextStage);
    final cid = client["id"];
    if (cid == null) return;
    try {
      await http.put(
        Uri.parse("${widget.apiBase}/api/crm/clients/$cid"),
        headers: {"Content-Type": "application/json"},
        body: jsonEncode({
          "client_name": client["client_name"] ?? "",
          "company": client["company"] ?? "",
          "phone_whatsapp": client["phone_whatsapp"] ?? "",
          "deal_stage": nextStage,
          "target_url": client["target_url"] ?? "",
          "custom_fee_inr": int.tryParse("${client['custom_fee_inr'] ?? 15000}") ?? 15000,
          "notes": client["notes"] ?? "",
          "last_scan_score": int.tryParse("${client['last_scan_score'] ?? 100}") ?? 100,
        }),
      );
    } catch (_) {}
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: kObsidianBg,
      appBar: AppBar(
        backgroundColor: kMidnightNavy,
        title: const Text("Client Deal Vault & CRM", style: TextStyle(fontWeight: FontWeight.w800, fontSize: 16)),
        actions: [
          IconButton(icon: const Icon(Icons.refresh, color: kCyberCyan), onPressed: _loadClients),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          FrostedGlassCard(
            borderColor: kElectricEmerald,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text("Add Client / Deal Opportunity", style: TextStyle(fontWeight: FontWeight.w800, color: kElectricEmerald)),
                const SizedBox(height: 8),
                TextField(controller: nameCtrl, decoration: const InputDecoration(labelText: "Client Name", isDense: true, border: OutlineInputBorder())),
                const SizedBox(height: 6),
                Row(
                  children: [
                    Expanded(child: TextField(controller: companyCtrl, decoration: const InputDecoration(labelText: "Company", isDense: true, border: OutlineInputBorder()))),
                    const SizedBox(width: 8),
                    Expanded(child: TextField(controller: phoneCtrl, keyboardType: TextInputType.phone, decoration: const InputDecoration(labelText: "WhatsApp / Phone", isDense: true, border: OutlineInputBorder()))),
                  ],
                ),
                const SizedBox(height: 6),
                Row(
                  children: [
                    Expanded(child: TextField(controller: targetCtrl, decoration: const InputDecoration(labelText: "Target Website / App", isDense: true, border: OutlineInputBorder()))),
                    const SizedBox(width: 8),
                    SizedBox(width: 110, child: TextField(controller: feeCtrl, keyboardType: TextInputType.number, decoration: const InputDecoration(labelText: "Fee (INR)", isDense: true, border: OutlineInputBorder()))),
                  ],
                ),
                const SizedBox(height: 6),
                DropdownButtonFormField<String>(
                  value: stage,
                  dropdownColor: kMidnightNavy,
                  decoration: const InputDecoration(labelText: "Deal Stage", isDense: true, border: OutlineInputBorder()),
                  items: ["Lead", "Audit Sent", "Negotiating", "Closed"]
                      .map((s) => DropdownMenuItem(value: s, child: Text(s)))
                      .toList(),
                  onChanged: (v) { if (v != null) setState(() => stage = v); },
                ),
                const SizedBox(height: 6),
                TextField(controller: notesCtrl, maxLines: 2, decoration: const InputDecoration(labelText: "Private Consultancy Notes", isDense: true, border: OutlineInputBorder())),
                const SizedBox(height: 8),
                SizedBox(
                  width: double.infinity,
                  child: FilledButton.icon(
                    style: FilledButton.styleFrom(backgroundColor: kElectricEmerald, foregroundColor: Colors.black),
                    onPressed: _saveClient,
                    icon: const Icon(Icons.person_add_alt_1_rounded, size: 18),
                    label: const Text("Save Client Deal"),
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 14),
          if (loading) const Center(child: CircularProgressIndicator()),
          ...clients.map((c) {
            final st = (c["deal_stage"] ?? "Lead").toString();
            final stCol = st == "Closed" ? kElectricEmerald : (st == "Negotiating" ? kAlertOrange : kCyberCyan);
            return Padding(
              padding: const EdgeInsets.only(bottom: 10),
              child: FrostedGlassCard(
                padding: const EdgeInsets.all(14),
                borderColor: stCol,
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      mainAxisAlignment: MainAxisAlignment.spaceBetween,
                      children: [
                        Expanded(
                          child: Text(
                            "${c['client_name']} • ${c['company'] ?? ''}",
                            style: const TextStyle(fontWeight: FontWeight.w800, fontSize: 14),
                          ),
                        ),
                        Container(
                          padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                          decoration: BoxDecoration(
                            borderRadius: BorderRadius.circular(12),
                            color: stCol.withOpacity(0.18),
                            border: Border.all(color: stCol),
                          ),
                          child: Text(st, style: TextStyle(fontSize: 10.5, fontWeight: FontWeight.bold, color: stCol)),
                        ),
                      ],
                    ),
                    const SizedBox(height: 4),
                    Text(
                      "Fee: ₹${c['custom_fee_inr'] ?? 15000} INR  •  WA: ${c['phone_whatsapp'] ?? 'N/A'}",
                      style: const TextStyle(fontSize: 12, color: kElectricEmerald),
                    ),
                    if ((c["target_url"] ?? "").toString().isNotEmpty)
                      Text("Target: ${c['target_url']}", style: const TextStyle(fontSize: 11, color: kCyberCyan)),
                    if ((c["notes"] ?? "").toString().isNotEmpty)
                      Text("Notes: ${c['notes']}", style: const TextStyle(fontSize: 11, color: Colors.white60)),
                    const SizedBox(height: 8),
                    Wrap(
                      spacing: 6,
                      runSpacing: 6,
                      children: [
                        ...["Lead", "Audit Sent", "Negotiating", "Closed"].map((opt) => ChoiceChip(
                          label: Text(opt, style: const TextStyle(fontSize: 10)),
                          selected: st == opt,
                          onSelected: (_) => _updateStage(c, opt),
                        )),
                        OutlinedButton.icon(
                          onPressed: () => Navigator.push(
                            context,
                            MaterialPageRoute(
                              builder: (_) => QuotationBuilderScreen(
                                apiBase: widget.apiBase,
                                clientName: (c["client_name"] ?? "").toString(),
                                clientCompany: (c["company"] ?? "").toString(),
                                clientPhone: (c["phone_whatsapp"] ?? "").toString(),
                                targetName: (c["target_url"] ?? "Client Asset").toString(),
                                initialFeeInr: int.tryParse("${c['custom_fee_inr'] ?? 15000}") ?? 15000,
                                securityScore: int.tryParse("${c['last_scan_score'] ?? 80}") ?? 80,
                                findings: const [],
                                agencyName: widget.agencyName,
                                agencyContact: widget.agencyContact,
                              ),
                            ),
                          ),
                          icon: const Icon(Icons.request_quote, size: 15),
                          label: const Text("Build Quote PDF", style: TextStyle(fontSize: 11)),
                        ),
                      ],
                    ),
                  ],
                ),
              ),
            );
          }),
        ],
      ),
    );
  }
}

// ============================================================================
// 4. CUSTOM FEE QUOTATION, INVOICE PDF & WHATSAPP DEAL CLOSER
// ============================================================================
class QuotationBuilderScreen extends StatefulWidget {
  final String apiBase;
  final String clientName;
  final String clientCompany;
  final String clientPhone;
  final String targetName;
  final int initialFeeInr;
  final int securityScore;
  final List<dynamic> findings;
  final String agencyName;
  final String agencyContact;

  const QuotationBuilderScreen({
    super.key,
    required this.apiBase,
    this.clientName = "",
    this.clientCompany = "",
    this.clientPhone = "",
    this.targetName = "Client Website / App",
    this.initialFeeInr = 15000,
    this.securityScore = 75,
    required this.findings,
    this.agencyName = "KavachScan Cyber Consultancy",
    this.agencyContact = "security@kavachscan.pro",
  });

  @override
  State<QuotationBuilderScreen> createState() => _QuotationBuilderScreenState();
}

class _QuotationBuilderScreenState extends State<QuotationBuilderScreen> {
  late final TextEditingController clientCtrl;
  late final TextEditingController companyCtrl;
  late final TextEditingController phoneCtrl;
  late final TextEditingController targetCtrl;
  late final TextEditingController feeCtrl;
  final upiCtrl = TextEditingController(text: "consultancy@upi");
  final gstinCtrl = TextEditingController();
  bool includeGst = false;
  bool busy = false;

  @override
  void initState() {
    super.initState();
    clientCtrl = TextEditingController(text: widget.clientName);
    companyCtrl = TextEditingController(text: widget.clientCompany);
    phoneCtrl = TextEditingController(text: widget.clientPhone);
    targetCtrl = TextEditingController(text: widget.targetName);
    feeCtrl = TextEditingController(text: "${widget.initialFeeInr}");
    _loadUpiFromBranding();
  }

  Future<void> _loadUpiFromBranding() async {
    try {
      final res = await http
          .get(Uri.parse("${widget.apiBase}/api/agency/branding"))
          .timeout(const Duration(seconds: 5));
      if (res.statusCode == 200) {
        final b = jsonDecode(res.body)["branding"] ?? {};
        if ((b["upi_id"] ?? "").toString().trim().isNotEmpty && mounted) {
          setState(() => upiCtrl.text = b["upi_id"].toString());
        }
      }
    } catch (_) {}
  }

  @override
  void dispose() {
    clientCtrl.dispose();
    companyCtrl.dispose();
    phoneCtrl.dispose();
    targetCtrl.dispose();
    feeCtrl.dispose();
    upiCtrl.dispose();
    gstinCtrl.dispose();
    super.dispose();
  }

  int get _baseFee => int.tryParse(feeCtrl.text.trim()) ?? 15000;
  int get _gstAmount => includeGst ? (_baseFee * 0.18).round() : 0;
  int get _totalAmount => _baseFee + _gstAmount;

  Future<void> _generateAndSharePdf() async {
    setState(() => busy = true);
    final scope = widget.findings.isEmpty
        ? [
            "Server-Side JWT Auth + RBAC Endpoint Lock",
            "Security Headers (HSTS, CSP, X-Frame) + CORS Hardening",
            "Live Re-Verification Certificate (100/100 Seal)",
          ]
        : widget.findings
            .take(8)
            .map((f) => "[${f['severity']}] Fix: ${f['title_en'] ?? f['title_hi']}")
            .toList();

    try {
      final res = await http
          .post(
            Uri.parse("${widget.apiBase}/api/report/quotation-pdf"),
            headers: {"Content-Type": "application/json"},
            body: jsonEncode({
              "client_name": clientCtrl.text.trim().isEmpty ? "Valued Client" : clientCtrl.text.trim(),
              "client_company": companyCtrl.text.trim(),
              "client_phone": phoneCtrl.text.trim(),
              "target_name": targetCtrl.text.trim(),
              "security_score": widget.securityScore,
              "base_fee_inr": _baseFee,
              "include_gst": includeGst,
              "upi_id": upiCtrl.text.trim(),
              "gstin": gstinCtrl.text.trim(),
              "scope_items": scope,
              "agency_name": widget.agencyName,
              "agency_contact": widget.agencyContact,
            }),
          )
          .timeout(const Duration(seconds: 20));
      if (res.statusCode == 200) {
        final dir = await getTemporaryDirectory();
        final file = File("${dir.path}/KavachScan_Quotation_INR.pdf");
        await file.writeAsBytes(res.bodyBytes);
        await Share.shareXFiles(
          [XFile(file.path, mimeType: "application/pdf")],
          text:
              "Namaste ${clientCtrl.text.trim().isEmpty ? 'Sir' : clientCtrl.text.trim()}! Attached is our official Security Remediation Quotation & UPI Payment QR for ${targetCtrl.text.trim()} (Total: ₹$_totalAmount INR).",
        );
        if (mounted) setState(() => busy = false);
        return;
      }
    } catch (_) {}

    if (mounted) setState(() => busy = false);
    await Share.share(_buildWhatsAppPitch());
  }

  String _buildWhatsAppPitch() {
    final c = clientCtrl.text.trim().isEmpty ? "Sir/Ma'am" : clientCtrl.text.trim();
    return "Namaste $c,\n"
        "Aapke platform *${targetCtrl.text.trim()}* ka live security scan Score *${widget.securityScore}/100* aaya hai "
        "(${widget.findings.length} risks detected).\n\n"
        "Hum isko end-to-end server patches, key rotation aur 100/100 Trust Seal ke saath secure kar sakte hain.\n"
        "• Consulting & Fix Fee: ₹$_baseFee INR"
        "${includeGst ? ' + 18% GST (₹$_gstAmount) = Total ₹$_totalAmount INR' : ' (Non-GST)'}\n"
        "• Direct UPI ID: ${upiCtrl.text.trim()}\n\n"
        "Confirm karein toh aaj hi patch start kar dein!\n— ${widget.agencyName} (${widget.agencyContact})";
  }

  Future<void> _sendWhatsAppPitch() async {
    final digits = phoneCtrl.text.replaceAll(RegExp(r"[^0-9]"), "");
    final msg = Uri.encodeComponent(_buildWhatsAppPitch());
    final waUrl = digits.length >= 10
        ? "https://wa.me/${digits.length == 10 ? '91$digits' : digits}?text=$msg"
        : "https://wa.me/?text=$msg";
    final uri = Uri.parse(waUrl);
    if (await canLaunchUrl(uri)) {
      await launchUrl(uri, mode: LaunchMode.externalApplication);
    } else {
      await Share.share(_buildWhatsAppPitch());
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: kObsidianBg,
      appBar: AppBar(
        backgroundColor: kMidnightNavy,
        title: const Text("Quotation & Deal Closer (₹ INR)", style: TextStyle(fontWeight: FontWeight.w800, fontSize: 15.5)),
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          FrostedGlassCard(
            borderColor: kCyberCyan,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  "White-Label Header: ${widget.agencyName}",
                  style: const TextStyle(fontSize: 11.5, color: kElectricEmerald, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 10),
                TextField(controller: clientCtrl, decoration: const InputDecoration(labelText: "Client Name", isDense: true, border: OutlineInputBorder())),
                const SizedBox(height: 8),
                Row(
                  children: [
                    Expanded(child: TextField(controller: companyCtrl, decoration: const InputDecoration(labelText: "Company", isDense: true, border: OutlineInputBorder()))),
                    const SizedBox(width: 8),
                    Expanded(child: TextField(controller: phoneCtrl, keyboardType: TextInputType.phone, decoration: const InputDecoration(labelText: "Client WhatsApp #", isDense: true, border: OutlineInputBorder()))),
                  ],
                ),
                const SizedBox(height: 8),
                TextField(controller: targetCtrl, decoration: const InputDecoration(labelText: "Target Website / App", isDense: true, border: OutlineInputBorder())),
                const SizedBox(height: 8),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: feeCtrl,
                        keyboardType: TextInputType.number,
                        onChanged: (_) => setState(() {}),
                        decoration: const InputDecoration(labelText: "Your Consulting Fee (₹ INR)", isDense: true, border: OutlineInputBorder()),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: TextField(
                        controller: upiCtrl,
                        decoration: const InputDecoration(labelText: "Your UPI ID (for PDF QR)", isDense: true, border: OutlineInputBorder()),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 6),
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  value: includeGst,
                  activeColor: kElectricEmerald,
                  onChanged: (v) => setState(() => includeGst = v),
                  title: const Text("Add 18% GST Tax Invoice Breakup", style: TextStyle(fontSize: 12.5)),
                ),
                if (includeGst)
                  TextField(
                    controller: gstinCtrl,
                    decoration: const InputDecoration(labelText: "Your GSTIN (Optional)", isDense: true, border: OutlineInputBorder()),
                  ),
              ],
            ),
          ),
          const SizedBox(height: 12),
          FrostedGlassCard(
            borderColor: kElectricEmerald,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text("Base Fee: ₹$_baseFee INR", style: const TextStyle(fontSize: 13)),
                if (includeGst) Text("GST (18%): ₹$_gstAmount INR", style: const TextStyle(fontSize: 13, color: Colors.white70)),
                const Divider(color: Colors.white24),
                Text(
                  "Total Payable Invoice: ₹$_totalAmount INR",
                  style: const TextStyle(fontSize: 16, fontWeight: FontWeight.w900, color: kElectricEmerald),
                ),
                const SizedBox(height: 12),
                SizedBox(
                  width: double.infinity,
                  child: FilledButton.icon(
                    style: FilledButton.styleFrom(backgroundColor: kElectricEmerald, foregroundColor: Colors.black),
                    onPressed: busy ? null : _generateAndSharePdf,
                    icon: const Icon(Icons.picture_as_pdf_rounded, size: 18),
                    label: Text(busy ? "Generating PDF..." : "Generate Quotation PDF + UPI QR & Share"),
                  ),
                ),
                const SizedBox(height: 8),
                SizedBox(
                  width: double.infinity,
                  child: FilledButton.icon(
                    style: FilledButton.styleFrom(backgroundColor: kCyberCyan, foregroundColor: Colors.black),
                    onPressed: _sendWhatsAppPitch,
                    icon: const Icon(Icons.chat_rounded, size: 18),
                    label: const Text("1-Tap Send Personalized Pitch on WhatsApp"),
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
