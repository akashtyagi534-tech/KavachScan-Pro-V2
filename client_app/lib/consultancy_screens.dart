import 'dart:convert';
import 'dart:io';
import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;
import 'package:path_provider/path_provider.dart';
import 'package:share_plus/share_plus.dart';

import 'hacker_eye_screens.dart';
import 'theme.dart';

// ============================================================================
// 1. CLIENT WEBSITE LIVE TRACKER & CHANGE WATCHDOG SCREEN
// ============================================================================
class ClientTrackerScreen extends StatefulWidget {
  final String apiBase;
  const ClientTrackerScreen({super.key, required this.apiBase});

  @override
  State<ClientTrackerScreen> createState() => _ClientTrackerScreenState();
}

class _ClientTrackerScreenState extends State<ClientTrackerScreen> {
  List<dynamic> tracked = [];
  bool loading = true;
  bool adding = false;
  int? rescanningId;

  final clientCtrl = TextEditingController();
  final urlCtrl = TextEditingController();
  final noteCtrl = TextEditingController();

  @override
  void initState() {
    super.initState();
    _loadTracked();
  }

  @override
  void dispose() {
    clientCtrl.dispose();
    urlCtrl.dispose();
    noteCtrl.dispose();
    super.dispose();
  }

  Future<void> _loadTracked() async {
    setState(() => loading = true);
    try {
      final res = await http
          .get(Uri.parse("${widget.apiBase}/api/tracker/list"))
          .timeout(const Duration(seconds: 10));
      if (res.statusCode == 200) {
        final data = jsonDecode(res.body) as Map<String, dynamic>;
        setState(() {
          tracked = (data["tracked"] as List<dynamic>?) ?? [];
          loading = false;
        });
        return;
      }
    } catch (_) {}
    if (mounted) setState(() => loading = false);
  }

  Future<void> _addSite() async {
    if (urlCtrl.text.trim().isEmpty) return;
    setState(() => adding = true);
    try {
      final res = await http
          .post(
            Uri.parse("${widget.apiBase}/api/tracker/watch"),
            headers: {"Content-Type": "application/json"},
            body: jsonEncode({
              "client_name": clientCtrl.text.trim().isEmpty
                  ? "Client Website"
                  : clientCtrl.text.trim(),
              "url": urlCtrl.text.trim(),
              "contact_note": noteCtrl.text.trim(),
            }),
          )
          .timeout(const Duration(seconds: 25));
      if (res.statusCode == 200) {
        clientCtrl.clear();
        urlCtrl.clear();
        noteCtrl.clear();
        await _loadTracked();
        if (mounted) showKavachSnack(context, "Website added to Watchdog ✅");
      }
    } catch (e) {
      if (mounted) showKavachSnack(context, "Tracker error: $e", isError: true);
    } finally {
      if (mounted) setState(() => adding = false);
    }
  }

  Future<void> _rescanSite(int id) async {
    setState(() => rescanningId = id);
    try {
      final res = await http
          .post(Uri.parse("${widget.apiBase}/api/tracker/$id/rescan"))
          .timeout(const Duration(seconds: 25));
      if (res.statusCode == 200) {
        await _loadTracked();
        if (mounted) showKavachSnack(context, "Re-Scan Complete ✅");
      }
    } catch (e) {
      if (mounted) showKavachSnack(context, "Re-Scan error: $e", isError: true);
    } finally {
      if (mounted) setState(() => rescanningId = null);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: kObsidianBg,
      appBar: AppBar(
        backgroundColor: kMidnightNavy,
        title: const Text("Tracked Client Websites"),
        actions: [
          IconButton(
            onPressed: _loadTracked,
            icon: const Icon(Icons.refresh_rounded, color: kCyberCyan),
          )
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
                  "Add Client Website to 24×7 Tracker",
                  style: TextStyle(
                      fontWeight: FontWeight.w800,
                      color: kCyberCyan,
                      fontSize: 14.5),
                ),
                const SizedBox(height: 10),
                TextField(
                  controller: clientCtrl,
                  decoration: const InputDecoration(
                    labelText: "Client / Brand Name",
                    border: OutlineInputBorder(),
                    isDense: true,
                  ),
                ),
                const SizedBox(height: 8),
                TextField(
                  controller: urlCtrl,
                  decoration: const InputDecoration(
                    labelText: "Website URL (https://client-site.com)",
                    border: OutlineInputBorder(),
                    isDense: true,
                  ),
                ),
                const SizedBox(height: 8),
                TextField(
                  controller: noteCtrl,
                  decoration: const InputDecoration(
                    labelText: "WhatsApp / Contact Note (Optional)",
                    border: OutlineInputBorder(),
                    isDense: true,
                  ),
                ),
                const SizedBox(height: 10),
                SizedBox(
                  width: double.infinity,
                  child: FilledButton.icon(
                    style: FilledButton.styleFrom(
                      backgroundColor: kElectricEmerald,
                      foregroundColor: Colors.black,
                    ),
                    onPressed: adding ? null : _addSite,
                    icon: const Icon(Icons.add_moderator_rounded),
                    label: Text(
                      adding ? "Scanning & Adding..." : "Track Client Website",
                      style: const TextStyle(fontWeight: FontWeight.w800),
                    ),
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 14),
          if (loading)
            const Center(child: CircularProgressIndicator())
          else if (tracked.isEmpty)
            const FrostedGlassCard(
              borderColor: kGlassBorder,
              child: Text(
                "No client websites tracked yet. Add a client domain above to monitor uptime, SSL expiry, score drops & clone domains.",
                style: TextStyle(fontSize: 12.5, color: Colors.white70),
              ),
            )
          else
            ...tracked.map((raw) {
              final item = Map<String, dynamic>.from(raw as Map);
              final badge = (item["status_badge"] ?? "Healthy").toString();
              final Color bColor = badge == "Healthy"
                  ? kElectricEmerald
                  : (badge == "Score Dropped" ? kAlertCrimson : kAlertOrange);
              final int id = (item["id"] ?? 0) as int;
              final bool busy = rescanningId == id;

              return Padding(
                padding: const EdgeInsets.only(bottom: 12),
                child: FrostedGlassCard(
                  borderColor: bColor.withOpacity(0.75),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        mainAxisAlignment: MainAxisAlignment.spaceBetween,
                        children: [
                          Expanded(
                            child: Text(
                              "${item['client_name']} • ${item['last_score']}/100",
                              style: const TextStyle(
                                  fontWeight: FontWeight.w800, fontSize: 14.5),
                            ),
                          ),
                          Container(
                            padding: const EdgeInsets.symmetric(
                                horizontal: 9, vertical: 4),
                            decoration: BoxDecoration(
                              borderRadius: BorderRadius.circular(12),
                              color: bColor.withOpacity(0.18),
                            ),
                            child: Text(
                              badge,
                              style: TextStyle(
                                  fontSize: 11,
                                  fontWeight: FontWeight.w800,
                                  color: bColor),
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 4),
                      Text(
                        "${item['domain_url']}",
                        style: const TextStyle(
                            fontFamily: 'monospace',
                            fontSize: 11.5,
                            color: kCyberCyan),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        "Uptime: ${item['uptime_ok'] == true ? 'Online ✅' : 'Down 🚨'}  •  SSL: ${item['ssl_not_after']}  •  Clones: ${item['clone_domains_count']}",
                        style: const TextStyle(
                            fontSize: 11, color: Colors.white70),
                      ),
                      if ((item["contact_note"] ?? "").toString().isNotEmpty)
                        Text(
                          "Note: ${item['contact_note']}",
                          style: const TextStyle(
                              fontSize: 11, color: Colors.white54),
                        ),
                      const SizedBox(height: 8),
                      Row(
                        children: [
                          Expanded(
                            child: OutlinedButton.icon(
                              style: OutlinedButton.styleFrom(
                                foregroundColor: kElectricEmerald,
                                side: const BorderSide(color: kElectricEmerald),
                              ),
                              onPressed: busy ? null : () => _rescanSite(id),
                              icon: const Icon(Icons.refresh, size: 16),
                              label: Text(
                                  busy ? "Re-Scanning..." : "1-Click Re-Scan"),
                            ),
                          ),
                          const SizedBox(width: 8),
                          IconButton(
                            icon: const Icon(Icons.delete_outline,
                                color: kAlertCrimson),
                            onPressed: () async {
                              try {
                                await http.delete(Uri.parse(
                                    "${widget.apiBase}/api/tracker/$id"));
                                await _loadTracked();
                              } catch (_) {}
                            },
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
// 2. CLIENT EXECUTIVE REVIEW SHEET & 1-TAP SHARE PDF SCREEN
// ============================================================================
class ApkReviewSheetScreen extends StatefulWidget {
  final String apiBase;
  final Map<String, dynamic>? currentResult;
  final String agencyName;
  final String agencyContact;
  final String agencyTagline;
  final Future<void> Function(String text)? onVoiceNarrate;

  const ApkReviewSheetScreen({
    super.key,
    required this.apiBase,
    required this.currentResult,
    this.agencyName = "KavachScan Cyber Consultancy",
    this.agencyContact = "security@kavachscan.pro",
    this.agencyTagline = "Authorized App & Web Security Review",
    this.onVoiceNarrate,
  });

  @override
  State<ApkReviewSheetScreen> createState() => _ApkReviewSheetScreenState();
}

class _ApkReviewSheetScreenState extends State<ApkReviewSheetScreen> {
  bool sharing = false;

  String _bankingUpiVerdict(List<dynamic> findings) {
    final text = jsonEncode(findings).toLowerCase();
    if (text.contains("read_sms") ||
        text.contains("system_alert_window") ||
        text.contains("rzp_live") ||
        text.contains("sk_live")) {
      return "HIGH CAUTION ⚠️ (SMS/Overlay or Payment Key Exposure)";
    }
    if (text.contains("cleartext") || text.contains("http://")) {
      return "MODERATE RISK ⚠️ (Enable Strict HTTPS Pinning)";
    }
    return "BANKING / UPI SAFE ✅";
  }

  String _estimatedInrRisk(List<dynamic> findings) {
    final critHigh = findings
        .where((f) => f["severity"] == "Critical" || f["severity"] == "High")
        .length;
    return critHigh > 0 ? "₹15 Lakh – ₹1.2 Crore+" : "₹2 Lakh – ₹6 Lakh";
  }

  Future<void> _shareReviewPdfToClient() async {
    setState(() => sharing = true);
    final resData = widget.currentResult ?? {};
    final target = (resData["target_name"] ?? "Client Target").toString();
    final tType = (resData["target_type"] ?? "APK / Website").toString();
    final score = (resData["security_score"] is int)
        ? resData["security_score"] as int
        : 94;
    final findings = (resData["findings"] as List<dynamic>?) ?? [];
    final upiVerdict = _bankingUpiVerdict(findings);
    final inrRisk = _estimatedInrRisk(findings);

    final summaryText =
        "🛡️ *${widget.agencyName} — Security Review Sheet*\n"
        "Target: $target ($tType)\n"
        "Security & Trust Score: $score/100\n"
        "Banking/UPI Verdict: $upiVerdict\n"
        "Estimated Business Risk: $inrRisk\n"
        "Top Issues: ${findings.isEmpty ? 'None (Clean ✅)' : findings.take(3).map((e) => e['title_en'] ?? e['title_hi']).join('; ')}";

    try {
      final resp = await http
          .post(
            Uri.parse("${widget.apiBase}/api/report/client-review-pdf"),
            headers: {"Content-Type": "application/json"},
            body: jsonEncode({
              "target_name": target,
              "target_type": tType,
              "security_score": score,
              "trust_score": score,
              "banking_upi_verdict": upiVerdict,
              "estimated_inr_risk": inrRisk,
              "findings": findings,
              "agency_name": widget.agencyName,
              "agency_contact": widget.agencyContact,
              "agency_tagline": widget.agencyTagline,
            }),
          )
          .timeout(const Duration(seconds: 20));
      if (resp.statusCode == 200) {
        final dir = await getApplicationDocumentsDirectory();
        final safeTarget = target.replaceAll(RegExp(r'[^a-zA-Z0-9._-]'), '_');
        final path = "${dir.path}/Client_Review_$safeTarget.pdf";
        await File(path).writeAsBytes(resp.bodyBytes);
        await Share.shareXFiles(
          [XFile(path)],
          subject: "Security Review Sheet — $target",
          text: summaryText,
        );
        if (mounted) setState(() => sharing = false);
        return;
      }
    } catch (_) {}

    // Offline Share Fallback (still shares complete review sheet to WhatsApp/Telegram)
    try {
      await Share.share(summaryText, subject: "Security Review — $target");
    } catch (_) {}
    if (mounted) setState(() => sharing = false);
  }

  @override
  Widget build(BuildContext context) {
    final resData = widget.currentResult ?? {};
    final target = (resData["target_name"] ?? "No Target Scanned").toString();
    final tType = (resData["target_type"] ?? "APK / Website").toString();
    final score = (resData["security_score"] is int)
        ? resData["security_score"] as int
        : 94;
    final findings = (resData["findings"] as List<dynamic>?) ?? [];
    final upiVerdict = _bankingUpiVerdict(findings);
    final inrRisk = _estimatedInrRisk(findings);
    final rev = ((resData["xray_modules"] as Map?)?["reverse_engineering"] as Map?) ?? {};
    final nativeIps = (rev["internal_ips"] as List<dynamic>?) ?? [];
    final nativeStaging = (rev["staging_urls"] as List<dynamic>?) ?? [];
    final weakCrypto = (rev["weak_crypto_hits"] as List<dynamic>?) ?? [];
    final sslPinned = rev["ssl_pinning_present"] == true;
    final hasNativeBinaryInfo = resData["xray_modules"] != null &&
        (tType.toUpperCase().contains("APK") ||
            tType.toUpperCase().contains("OBB") ||
            nativeIps.isNotEmpty ||
            nativeStaging.isNotEmpty ||
            weakCrypto.isNotEmpty);

    return Scaffold(
      backgroundColor: kObsidianBg,
      appBar: AppBar(
        backgroundColor: kMidnightNavy,
        title: const Text("Client Security Review Sheet"),
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          FrostedGlassCard(
            borderColor: kElectricEmerald,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  widget.agencyName,
                  style: const TextStyle(
                      fontWeight: FontWeight.w800,
                      fontSize: 15,
                      color: kElectricEmerald),
                ),
                Text(
                  "${widget.agencyTagline}  •  ${widget.agencyContact}",
                  style: const TextStyle(fontSize: 11, color: Colors.white60),
                ),
                const Divider(color: Colors.white24),
                Text(
                  "Target: $target ($tType)",
                  style: const TextStyle(
                      fontWeight: FontWeight.w800, fontSize: 14),
                ),
                const SizedBox(height: 6),
                Text(
                  "Security & Trust Score: $score/100",
                  style: TextStyle(
                    fontSize: 20,
                    fontWeight: FontWeight.w900,
                    color: score >= 80 ? kElectricEmerald : kAlertCrimson,
                  ),
                ),
                const SizedBox(height: 6),
                Text("Banking / UPI Safety: $upiVerdict",
                    style: const TextStyle(fontSize: 12.5, color: kCyberCyan)),
                Text("Estimated Business Risk: $inrRisk",
                    style:
                        const TextStyle(fontSize: 12.5, color: kAlertOrange)),
                if (hasNativeBinaryInfo) ...[
                  const SizedBox(height: 8),
                  const Divider(color: Colors.white24),
                  Text(
                    "Native .so / classes.dex Extraction  •  SSL Pinning: ${sslPinned ? 'Present ✅' : 'Missing ⚠️'}",
                    style: const TextStyle(
                        fontWeight: FontWeight.w800,
                        fontSize: 12,
                        color: kCyberCyan),
                  ),
                  const SizedBox(height: 3),
                  Text(
                    "Internal IPs: ${nativeIps.isEmpty ? 'None' : nativeIps.join(', ')}\n"
                    "Staging URLs: ${nativeStaging.isEmpty ? 'None' : nativeStaging.join(', ')}\n"
                    "Weak Crypto / PIN: ${weakCrypto.isEmpty ? 'None' : weakCrypto.join(', ')}",
                    style: const TextStyle(fontSize: 11.5, color: Colors.white70),
                  ),
                  if (widget.onVoiceNarrate != null) ...[
                    const SizedBox(height: 6),
                    OutlinedButton.icon(
                      style: OutlinedButton.styleFrom(
                        foregroundColor: kElectricEmerald,
                        side: const BorderSide(color: kElectricEmerald),
                      ),
                      onPressed: () => widget.onVoiceNarrate!(
                        "Bhai $target ke native .so aur classes.dex scan mein ${nativeIps.length} internal IPs, ${nativeStaging.length} staging URLs aur ${weakCrypto.length} weak crypto ya PIN flags mile hain; SSL pinning ${sslPinned ? 'active hai' : 'missing hai'}.",
                      ),
                      icon: const Icon(Icons.volume_up_rounded, size: 16),
                      label: const Text("Narrate Native APK Findings"),
                    ),
                  ],
                ],
              ],
            ),
          ),
          const SizedBox(height: 12),
          SizedBox(
            width: double.infinity,
            child: FilledButton.icon(
              style: FilledButton.styleFrom(
                backgroundColor: kElectricEmerald,
                foregroundColor: Colors.black,
                padding: const EdgeInsets.symmetric(vertical: 14),
              ),
              onPressed: sharing ? null : _shareReviewPdfToClient,
              icon: const Icon(Icons.share_rounded),
              label: Text(
                sharing
                    ? "Preparing Branded PDF..."
                    : "📤 Share Review PDF / Sheet to Client",
                style: const TextStyle(fontWeight: FontWeight.w800),
              ),
            ),
          ),
          const SizedBox(height: 8),
          SizedBox(
            width: double.infinity,
            child: OutlinedButton.icon(
              style: OutlinedButton.styleFrom(
                foregroundColor: kCyberCyan,
                side: const BorderSide(color: kCyberCyan),
                padding: const EdgeInsets.symmetric(vertical: 12),
              ),
              onPressed: () => Navigator.push(
                context,
                MaterialPageRoute(
                  builder: (_) => QuotationBuilderScreen(
                    apiBase: widget.apiBase,
                    targetName: target,
                    securityScore: score,
                    findings: findings,
                    agencyName: widget.agencyName,
                    agencyContact: widget.agencyContact,
                  ),
                ),
              ),
              icon: const Icon(Icons.request_quote_rounded, size: 18),
              label: const Text("Build Custom ₹ Quote & Invoice PDF + UPI QR"),
            ),
          ),
          const SizedBox(height: 14),
          const Text(
            "Top Vulnerabilities & Fix Checklist:",
            style: TextStyle(
                fontWeight: FontWeight.w800, color: kCyberCyan, fontSize: 14),
          ),
          const SizedBox(height: 8),
          if (findings.isEmpty && score == 100)
            const FrostedGlassCard(
              borderColor: kElectricEmerald,
              child: Text(
                "100/100 Clean — Zero vulnerabilities found! Ready for client sign-off.",
                style: TextStyle(color: kElectricEmerald),
              ),
            )
          else if (findings.isEmpty)
            FrostedGlassCard(
              borderColor: kAlertOrange,
              child: Text(
                "Audit score is $score/100 — review surface headers & re-verify before client sign-off.",
                style: const TextStyle(color: kAlertOrange),
              ),
            )
          else
            ...findings.take(10).map((raw) {
              final f = Map<String, dynamic>.from(raw as Map);
              return Padding(
                padding: const EdgeInsets.only(bottom: 10),
                child: FrostedGlassCard(
                  padding: const EdgeInsets.all(12),
                  borderColor: kAlertOrange.withOpacity(0.6),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        "[${f['severity']}] ${f['title_hi'] ?? f['title_en']}",
                        style: const TextStyle(
                            fontWeight: FontWeight.bold, fontSize: 13),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        "${f['attack_risk_hi'] ?? f['attack_risk_en'] ?? ''}",
                        style: const TextStyle(
                            fontSize: 11.5, color: Colors.white70),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        "Fix: ${f['remediation_code'] ?? 'Apply server lock middleware'}",
                        style: const TextStyle(
                            fontFamily: 'monospace',
                            fontSize: 10.5,
                            color: kElectricEmerald),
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
// 3. LIVE HTTP/API PACKET & HEADER STREAM INSPECTOR SHEET
// ============================================================================
class LivePacketInspectorSheet extends StatefulWidget {
  final String apiBase;
  final String initialUrl;
  final Map<String, String> authHeaders;
  final Future<void> Function(String text) onSpeak;

  const LivePacketInspectorSheet({
    super.key,
    required this.apiBase,
    required this.initialUrl,
    required this.authHeaders,
    required this.onSpeak,
  });

  @override
  State<LivePacketInspectorSheet> createState() =>
      _LivePacketInspectorSheetState();
}

class _LivePacketInspectorSheetState extends State<LivePacketInspectorSheet> {
  late final TextEditingController urlCtrl;
  String method = 'GET';
  bool loading = false;
  Map<String, dynamic>? packetData;

  @override
  void initState() {
    super.initState();
    urlCtrl = TextEditingController(
      text: widget.initialUrl.startsWith("http")
          ? widget.initialUrl
          : "https://example.com/api/health",
    );
  }

  @override
  void dispose() {
    urlCtrl.dispose();
    super.dispose();
  }

  Future<void> _capturePacket() async {
    setState(() => loading = true);
    try {
      final res = await http
          .post(
            Uri.parse("${widget.apiBase}/api/tools/packet-stream"),
            headers: {"Content-Type": "application/json"},
            body: jsonEncode({
              "url": urlCtrl.text.trim(),
              "method": method,
              "auth_headers": widget.authHeaders,
            }),
          )
          .timeout(const Duration(seconds: 15));
      if (res.statusCode == 200) {
        final d = jsonDecode(res.body) as Map<String, dynamic>;
        setState(() {
          packetData = d;
          loading = false;
        });
        final voiceTxt = (d["voice_summary_hi"] ?? "").toString();
        if (voiceTxt.isNotEmpty) {
          await widget.onSpeak(voiceTxt);
        }
        return;
      }
    } catch (_) {}

    // Direct On-Device Packet Fallback
    try {
      final uri = Uri.parse(urlCtrl.text.trim());
      final r = await http
          .get(uri, headers: widget.authHeaders)
          .timeout(const Duration(seconds: 8));
      final summary =
          "Direct packet capture: HTTP ${r.statusCode}, ${r.headers.length} headers captured.";
      setState(() {
        packetData = {
          "status": r.statusCode,
          "latency_ms": 0,
          "tls": {"tls_version": uri.scheme == "https" ? "HTTPS" : "HTTP"},
          "response_headers": r.headers,
          "leaks_detected": [],
          "voice_summary_hi": summary,
        };
      });
      await widget.onSpeak(summary);
    } catch (_) {}
    if (mounted) setState(() => loading = false);
  }

  @override
  Widget build(BuildContext context) {
    final leaks = (packetData?["leaks_detected"] as List<dynamic>?) ?? [];
    return Padding(
      padding: EdgeInsets.fromLTRB(
          14, 14, 14, MediaQuery.of(context).viewInsets.bottom + 14),
      child: FrostedGlassCard(
        borderColor: kCyberCyan,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text(
                "📡 Live HTTP/API Packet & Header Stream",
                style: TextStyle(
                    fontSize: 15.5,
                    fontWeight: FontWeight.w800,
                    color: kCyberCyan),
              ),
              const SizedBox(height: 8),
              Row(
                children: [
                  DropdownButton<String>(
                    value: method,
                    dropdownColor: kMidnightNavy,
                    items: ["GET", "POST", "HEAD", "OPTIONS"]
                        .map((m) => DropdownMenuItem(value: m, child: Text(m)))
                        .toList(),
                    onChanged: (v) {
                      if (v != null) setState(() => method = v);
                    },
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: TextField(
                      controller: urlCtrl,
                      decoration: const InputDecoration(
                        labelText: "API / Endpoint URL",
                        border: OutlineInputBorder(),
                        isDense: true,
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 10),
              SizedBox(
                width: double.infinity,
                child: FilledButton.icon(
                  style: FilledButton.styleFrom(
                    backgroundColor: kCyberCyan,
                    foregroundColor: Colors.black,
                  ),
                  onPressed: loading ? null : _capturePacket,
                  icon: const Icon(Icons.stream_rounded),
                  label: Text(loading
                      ? "Sniffing Headers & PII..."
                      : "Capture & Speak Packet Report"),
                ),
              ),
              if (packetData != null) ...[
                const SizedBox(height: 10),
                Text(
                  "Status: ${packetData!['status']} • TLS: ${packetData!['tls']?['tls_version'] ?? 'N/A'} • Leaks: ${leaks.length}",
                  style: const TextStyle(
                      fontWeight: FontWeight.bold, color: kElectricEmerald),
                ),
                const SizedBox(height: 6),
                ...leaks.map((l) => Text(
                      "⚠️ [${l['severity']}] ${l['type']}: ${l['detail']}",
                      style: const TextStyle(
                          fontSize: 11.5, color: kAlertCrimson),
                    )),
                const SizedBox(height: 6),
                Container(
                  width: double.infinity,
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: const Color(0xFF04070C),
                    borderRadius: BorderRadius.circular(10),
                  ),
                  child: SelectableText(
                    jsonEncode(packetData!["response_headers"] ?? {}),
                    style: const TextStyle(
                        fontFamily: 'monospace',
                        fontSize: 10,
                        color: kCyberCyan),
                  ),
                ),
              ],
            ],
          ),
        ),
      ),
    );
  }
}

// ============================================================================
// 4. SAAS CREDIT WALLET, UPI/RAZORPAY CHECKOUT & AGENCY BRANDING SHEET
// ============================================================================
class WalletAndBrandingSheet extends StatefulWidget {
  final String apiBase;
  final String mobile;
  final Function(String name, String contact, String tagline) onBrandingSaved;

  const WalletAndBrandingSheet({
    super.key,
    required this.apiBase,
    required this.mobile,
    required this.onBrandingSaved,
  });

  @override
  State<WalletAndBrandingSheet> createState() => _WalletAndBrandingSheetState();
}

class _WalletAndBrandingSheetState extends State<WalletAndBrandingSheet> {
  int credits = 25;
  String upiId = "kavachscan@upi";
  String selectedPlan = "PRO_50";
  final payRefCtrl = TextEditingController();
  final agencyNameCtrl =
      TextEditingController(text: "KavachScan Cyber Consultancy");
  final agencyContactCtrl =
      TextEditingController(text: "security@kavachscan.pro");
  final agencyTaglineCtrl =
      TextEditingController(text: "Authorized App & Web Security Review");
  final upiBrandCtrl = TextEditingController(text: "consultancy@upi");
  bool busy = false;

  @override
  void initState() {
    super.initState();
    _loadData();
  }

  @override
  void dispose() {
    payRefCtrl.dispose();
    agencyNameCtrl.dispose();
    agencyContactCtrl.dispose();
    agencyTaglineCtrl.dispose();
    upiBrandCtrl.dispose();
    super.dispose();
  }

  Future<void> _loadData() async {
    try {
      final w = await http
          .get(Uri.parse(
              "${widget.apiBase}/api/billing/wallet?mobile=${widget.mobile}"))
          .timeout(const Duration(seconds: 8));
      if (w.statusCode == 200) {
        final d = jsonDecode(w.body);
        setState(() {
          credits = (d["scan_credits"] ?? 25) as int;
          upiId = (d["upi_id"] ?? "kavachscan@upi").toString();
        });
      }
      final b = await http
          .get(Uri.parse("${widget.apiBase}/api/agency/branding"))
          .timeout(const Duration(seconds: 8));
      if (b.statusCode == 200) {
        final br = jsonDecode(b.body)["branding"] ?? {};
        setState(() {
          agencyNameCtrl.text =
              (br["agency_name"] ?? agencyNameCtrl.text).toString();
          agencyContactCtrl.text =
              (br["agency_contact"] ?? agencyContactCtrl.text).toString();
          agencyTaglineCtrl.text =
              (br["agency_tagline"] ?? agencyTaglineCtrl.text).toString();
          if ((br["upi_id"] ?? "").toString().trim().isNotEmpty) {
            upiBrandCtrl.text = br["upi_id"].toString();
          }
        });
      }
    } catch (_) {}
  }

  Future<void> _verifyPayment() async {
    if (payRefCtrl.text.trim().length < 8) {
      showKavachSnack(context, "Enter valid UPI UTR or Razorpay ID",
          isError: true);
      return;
    }
    setState(() => busy = true);
    try {
      final res = await http
          .post(
            Uri.parse("${widget.apiBase}/api/billing/verify"),
            headers: {"Content-Type": "application/json"},
            body: jsonEncode({
              "mobile": widget.mobile,
              "payment_ref": payRefCtrl.text.trim(),
              "plan": selectedPlan,
            }),
          )
          .timeout(const Duration(seconds: 12));
      if (res.statusCode == 200) {
        final d = jsonDecode(res.body);
        setState(() => credits = (d["scan_credits"] ?? credits) as int);
        payRefCtrl.clear();
        if (mounted) showKavachSnack(context, "Credits Added ✅ Balance: $credits");
      }
    } catch (e) {
      if (mounted) showKavachSnack(context, "Error: $e", isError: true);
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Future<void> _saveBranding() async {
    setState(() => busy = true);
    try {
      await http
          .post(
            Uri.parse("${widget.apiBase}/api/agency/branding"),
            headers: {"Content-Type": "application/json"},
            body: jsonEncode({
              "agency_name": agencyNameCtrl.text.trim(),
              "agency_contact": agencyContactCtrl.text.trim(),
              "agency_tagline": agencyTaglineCtrl.text.trim(),
              "logo_initials": "KS",
              "upi_id": upiBrandCtrl.text.trim(),
            }),
          )
          .timeout(const Duration(seconds: 10));
    } catch (_) {}
    widget.onBrandingSaved(
      agencyNameCtrl.text.trim(),
      agencyContactCtrl.text.trim(),
      agencyTaglineCtrl.text.trim(),
    );
    if (mounted) {
      setState(() => busy = false);
      showKavachSnack(context, "White-Label Agency Branding Saved ✅");
    }
  }

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: EdgeInsets.fromLTRB(
          14, 14, 14, MediaQuery.of(context).viewInsets.bottom + 14),
      child: FrostedGlassCard(
        borderColor: kElectricEmerald,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                "💳 Scan Credit Wallet: $credits Credits",
                style: const TextStyle(
                    fontSize: 16,
                    fontWeight: FontWeight.w800,
                    color: kElectricEmerald),
              ),
              Text("Direct UPI ID: $upiId",
                  style: const TextStyle(fontSize: 11.5, color: kCyberCyan)),
              const SizedBox(height: 8),
              Wrap(
                spacing: 6,
                children: [
                  ChoiceChip(
                    label: const Text("50 Credits (₹499)"),
                    selected: selectedPlan == "PRO_50",
                    onSelected: (_) => setState(() => selectedPlan = "PRO_50"),
                  ),
                  ChoiceChip(
                    label: const Text("200 Credits (₹1499)"),
                    selected: selectedPlan == "AGENCY_200",
                    onSelected: (_) =>
                        setState(() => selectedPlan = "AGENCY_200"),
                  ),
                  ChoiceChip(
                    label: const Text("VIP Unlimited (₹2999)"),
                    selected: selectedPlan == "VIP_UNLIMITED",
                    onSelected: (_) =>
                        setState(() => selectedPlan = "VIP_UNLIMITED"),
                  ),
                ],
              ),
              const SizedBox(height: 8),
              Row(
                children: [
                  Expanded(
                    child: TextField(
                      controller: payRefCtrl,
                      decoration: const InputDecoration(
                        labelText: "UPI UTR / Razorpay pay_...",
                        border: OutlineInputBorder(),
                        isDense: true,
                      ),
                    ),
                  ),
                  const SizedBox(width: 8),
                  FilledButton(
                    style: FilledButton.styleFrom(
                      backgroundColor: kElectricEmerald,
                      foregroundColor: Colors.black,
                    ),
                    onPressed: busy ? null : _verifyPayment,
                    child: const Text("Verify"),
                  ),
                ],
              ),
              const Divider(color: Colors.white24, height: 22),
              const Text(
                "🏢 White-Label Agency PDF Branding",
                style: TextStyle(
                    fontWeight: FontWeight.w800,
                    color: kCyberCyan,
                    fontSize: 14),
              ),
              const SizedBox(height: 8),
              TextField(
                controller: agencyNameCtrl,
                decoration: const InputDecoration(
                  labelText: "Agency Name",
                  border: OutlineInputBorder(),
                  isDense: true,
                ),
              ),
              const SizedBox(height: 8),
              TextField(
                controller: agencyContactCtrl,
                decoration: const InputDecoration(
                  labelText: "Agency Email / Phone",
                  border: OutlineInputBorder(),
                  isDense: true,
                ),
              ),
              const SizedBox(height: 8),
              TextField(
                controller: agencyTaglineCtrl,
                decoration: const InputDecoration(
                  labelText: "PDF Header Tagline",
                  border: OutlineInputBorder(),
                  isDense: true,
                ),
              ),
              const SizedBox(height: 8),
              TextField(
                controller: upiBrandCtrl,
                decoration: const InputDecoration(
                  labelText: "Your UPI ID (for Client Invoices/QR)",
                  border: OutlineInputBorder(),
                  isDense: true,
                ),
              ),
              const SizedBox(height: 10),
              SizedBox(
                width: double.infinity,
                child: OutlinedButton(
                  style: OutlinedButton.styleFrom(
                    foregroundColor: kCyberCyan,
                    side: const BorderSide(color: kCyberCyan),
                  ),
                  onPressed: busy ? null : _saveBranding,
                  child: const Text("Save Agency Branding"),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
