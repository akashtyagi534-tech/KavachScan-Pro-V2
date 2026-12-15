import 'dart:convert';
import 'dart:io';
import 'package:crypto/crypto.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;
import 'package:mobile_scanner/mobile_scanner.dart';
import 'package:path_provider/path_provider.dart';

import 'theme.dart';

// ============================================================================
// REAL FIX PACK ZIP & WHITE-LABEL PDF DOWNLOAD HELPERS
// ============================================================================
Future<void> downloadAndSaveFixPackZip({
  required BuildContext context,
  required String apiBase,
  required String targetName,
  required String targetType,
  required List<dynamic> findings,
}) async {
  try {
    final res = await http
        .post(
          Uri.parse("$apiBase/api/poc/fix-pack.zip"),
          headers: {"Content-Type": "application/json"},
          body: jsonEncode({
            "target_name": targetName,
            "target_type": targetType,
            "findings": findings,
            "xray_modules": {},
            "authorized": true,
          }),
        )
        .timeout(const Duration(seconds: 15));
    if (res.statusCode == 200) {
      final dir = await getApplicationDocumentsDirectory();
      final outPath = "${dir.path}/kavachscan-complete-fix-pack.zip";
      await File(outPath).writeAsBytes(res.bodyBytes);
      if (context.mounted) {
        showKavachSnack(
          context,
          "Saved Fix Pack ZIP ✅ ($outPath)",
        );
      }
      return;
    }
  } catch (_) {}
  if (context.mounted) {
    showKavachSnack(
      context,
      "Backend unreachable for ZIP download — copy Fix Code below!",
      isError: true,
    );
  }
}

Future<void> downloadAuditCertificatePdf({
  required BuildContext context,
  required String apiBase,
  required String targetName,
  required String targetType,
  required int securityScore,
  required String auditorName,
  required List<dynamic> findings,
}) async {
  try {
    final res = await http
        .post(
          Uri.parse("$apiBase/api/ultra/certificate.pdf"),
          headers: {"Content-Type": "application/json"},
          body: jsonEncode({
            "target_name": targetName,
            "target_type": targetType,
            "security_score": securityScore,
            "auditor_name": auditorName,
            "findings": findings,
          }),
        )
        .timeout(const Duration(seconds: 20));
    if (res.statusCode == 200) {
      final dir = await getApplicationDocumentsDirectory();
      final stamp = DateTime.now().millisecondsSinceEpoch;
      final outPath = "${dir.path}/KavachScan_Certificate_$stamp.pdf";
      await File(outPath).writeAsBytes(res.bodyBytes);
      if (context.mounted) {
        showKavachSnack(
          context,
          "PDF Audit Certificate Saved ✅ ($outPath)",
        );
      }
      return;
    }
  } catch (_) {}
  if (context.mounted) {
    showKavachSnack(
      context,
      "Could not generate PDF from cloud server right now.",
      isError: true,
    );
  }
}

// ============================================================================
// ULTRA-01: 1-CLICK GITHUB AUTO-HEAL PR DIALOG
// ============================================================================
void showAutoHealPrSheet({
  required BuildContext context,
  required String apiBase,
  required String initialTarget,
  required List<dynamic> findings,
}) {
  final repoCtrl = TextEditingController(
    text: initialTarget.contains("github.com")
        ? initialTarget
        : "https://github.com/owner/repo",
  );
  final tokenCtrl = TextEditingController();
  bool authorized = false;
  bool loading = false;
  Map<String, dynamic>? prResult;

  showModalBottomSheet(
    context: context,
    backgroundColor: Colors.transparent,
    isScrollControlled: true,
    builder: (ctx) => StatefulBuilder(
      builder: (ctx, setModalState) => Padding(
        padding: EdgeInsets.fromLTRB(
            14, 14, 14, MediaQuery.of(ctx).viewInsets.bottom + 14),
        child: FrostedGlassCard(
          borderColor: kElectricEmerald,
          child: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  "🤖 ULTRA-01: 1-Click GitHub Auto-Heal PR",
                  style: TextStyle(
                    fontSize: 16,
                    fontWeight: FontWeight.w800,
                    color: kElectricEmerald,
                  ),
                ),
                const SizedBox(height: 6),
                const Text(
                  "Creates a patch branch (kavachscan-security-shield) & opens a PR with JWT/RBAC middleware, Nginx headers & Secret Guard CI.",
                  style: TextStyle(fontSize: 12, color: Colors.white70),
                ),
                const SizedBox(height: 12),
                TextField(
                  controller: repoCtrl,
                  decoration: const InputDecoration(
                    labelText: "Authorized GitHub Repo URL",
                    border: OutlineInputBorder(),
                  ),
                ),
                const SizedBox(height: 10),
                TextField(
                  controller: tokenCtrl,
                  obscureText: true,
                  decoration: const InputDecoration(
                    labelText: "GitHub Token (repo + workflow scope)",
                    border: OutlineInputBorder(),
                  ),
                ),
                CheckboxListTile(
                  value: authorized,
                  contentPadding: EdgeInsets.zero,
                  activeColor: kElectricEmerald,
                  onChanged: (v) =>
                      setModalState(() => authorized = v ?? false),
                  title: const Text(
                    "I own or am explicitly authorized to open a security PR on this repo",
                    style: TextStyle(fontSize: 12),
                  ),
                ),
                if (prResult != null) ...[
                  const SizedBox(height: 8),
                  Container(
                    width: double.infinity,
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(
                      color: const Color(0xFF04070C),
                      borderRadius: BorderRadius.circular(12),
                      border: Border.all(
                        color: prResult!["ok"] == true
                            ? kElectricEmerald
                            : kAlertCrimson,
                      ),
                    ),
                    child: SelectableText(
                      prResult!["ok"] == true
                          ? "✅ PR #${prResult!['pr_number']} Opened!\n${prResult!['pr_url']}"
                          : "❌ ${prResult!['detail']}",
                      style: TextStyle(
                        fontSize: 12,
                        color: prResult!["ok"] == true
                            ? kElectricEmerald
                            : kAlertCrimson,
                      ),
                    ),
                  ),
                ],
                const SizedBox(height: 12),
                SizedBox(
                  width: double.infinity,
                  child: FilledButton.icon(
                    style: FilledButton.styleFrom(
                      backgroundColor: kElectricEmerald,
                      foregroundColor: Colors.black,
                    ),
                    onPressed: loading
                        ? null
                        : () async {
                            setModalState(() {
                              loading = true;
                              prResult = null;
                            });
                            try {
                              final res = await http
                                  .post(
                                    Uri.parse(
                                        "$apiBase/api/ultra/auto-heal-pr"),
                                    headers: {
                                      "Content-Type": "application/json"
                                    },
                                    body: jsonEncode({
                                      "repo_url": repoCtrl.text.trim(),
                                      "github_token": tokenCtrl.text.trim(),
                                      "target_name": initialTarget,
                                      "findings": findings,
                                      "authorized": authorized,
                                    }),
                                  )
                                  .timeout(const Duration(seconds: 25));
                              setModalState(() {
                                prResult = jsonDecode(res.body)
                                    as Map<String, dynamic>;
                              });
                            } catch (e) {
                              setModalState(() {
                                prResult = {"ok": false, "detail": "$e"};
                              });
                            } finally {
                              setModalState(() => loading = false);
                            }
                          },
                    icon: const Icon(Icons.auto_fix_high_rounded),
                    label: Text(
                      loading ? "Creating PR..." : "Create Auto-Heal PR",
                      style: const TextStyle(fontWeight: FontWeight.w800),
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    ),
  );
}

// ============================================================================
// ULTRA-07: SUSPICIOUS QR & PHISHING PAYMENT LINK SCANNER SHEET
// ============================================================================
class QrPhishingScannerSheet extends StatefulWidget {
  final String apiBase;
  final bool isHindi;

  const QrPhishingScannerSheet({
    super.key,
    required this.apiBase,
    required this.isHindi,
  });

  @override
  State<QrPhishingScannerSheet> createState() => _QrPhishingScannerSheetState();
}

class _QrPhishingScannerSheetState extends State<QrPhishingScannerSheet> {
  final inputCtrl = TextEditingController();
  final MobileScannerController _scannerCtrl = MobileScannerController();
  bool showCamera = false;
  bool loading = false;
  Map<String, dynamic>? inspection;

  @override
  void dispose() {
    inputCtrl.dispose();
    _scannerCtrl.dispose();
    super.dispose();
  }

  Future<void> inspectLink(String raw) async {
    final text = raw.trim();
    if (text.isEmpty) return;
    setState(() {
      inputCtrl.text = text;
      loading = true;
      showCamera = false;
    });
    try {
      final res = await http
          .post(
            Uri.parse("${widget.apiBase}/api/ultra/qr-url-inspect"),
            headers: {"Content-Type": "application/json"},
            body: jsonEncode({"target": text}),
          )
          .timeout(const Duration(seconds: 12));
      if (res.statusCode == 200) {
        setState(() {
          inspection = jsonDecode(res.body) as Map<String, dynamic>;
          loading = false;
        });
        return;
      }
    } catch (_) {}

    // Offline UPI / Phishing Inspector Fallback
    final flags = <String>[];
    if (text.toLowerCase().startsWith("upi://")) {
      final uri = Uri.tryParse(text);
      final pa = uri?.queryParameters["pa"] ?? "";
      final pn = uri?.queryParameters["pn"] ?? "";
      final am = uri?.queryParameters["am"] ?? "";
      if (am.isNotEmpty) {
        flags.add("Pre-filled payment amount ₹$am detected!");
      }
      setState(() {
        inspection = {
          "type": "UPI Payment QR",
          "risk_level": flags.isNotEmpty ? "CAUTION ⚠️" : "VERIFY MERCHANT ✅",
          "verdict_hi":
              "UPI Payee: $pn ($pa) | राशि: ${am.isEmpty ? 'Manual' : '₹$am'} — UPI PIN केवल पैसे भेजने के लिए होता है!",
          "risk_flags": flags,
        };
        loading = false;
      });
      return;
    }

    if (text.startsWith("http://")) flags.add("Unencrypted HTTP URL");
    if (text.contains("xn--")) flags.add("Punycode homograph lookalike domain");
    setState(() {
      inspection = {
        "type": "URL Link",
        "risk_level": flags.isNotEmpty ? "CAUTION ⚠️" : "BASIC CHECK OK",
        "verdict_hi": flags.isNotEmpty
            ? "सावधान: ${flags.join(', ')}"
            : "लिंक प्रारूप सामान्य दिख रहा है (ऑनलाइन SSL जांच के लिए सर्वर से जुड़ें)।",
        "risk_flags": flags,
      };
      loading = false;
    });
  }

  Future<void> pickQrImage() async {
    try {
      final picked = await FilePicker.platform.pickFiles(type: FileType.image);
      if (picked == null || picked.files.isEmpty) return;
      final path = picked.files.first.path;
      if (path != null) {
        final cap = await _scannerCtrl.analyzeImage(path);
        if (cap != null && cap.barcodes.isNotEmpty) {
          final raw = cap.barcodes.first.rawValue;
          if (raw != null && raw.isNotEmpty) {
            await inspectLink(raw);
            return;
          }
        }
      }
      if (mounted) {
        showKavachSnack(context, "No QR code detected in selected image.",
            isError: true);
      }
    } catch (e) {
      if (mounted) {
        showKavachSnack(context, "QR Image scan error: $e", isError: true);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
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
                "📷 ULTRA-07: QR & Phishing Payment Inspector",
                style: TextStyle(
                  fontSize: 16,
                  fontWeight: FontWeight.w800,
                  color: kCyberCyan,
                ),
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
                      onPressed: () =>
                          setState(() => showCamera = !showCamera),
                      icon: const Icon(Icons.qr_code_scanner, size: 18),
                      label: Text(showCamera ? "Hide Camera" : "Scan Camera"),
                    ),
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: OutlinedButton.icon(
                      style: OutlinedButton.styleFrom(
                        foregroundColor: kCyberCyan,
                        side: const BorderSide(color: kCyberCyan),
                      ),
                      onPressed: pickQrImage,
                      icon: const Icon(Icons.image_search, size: 18),
                      label: const Text("Scan QR Image"),
                    ),
                  ),
                ],
              ),
              if (showCamera) ...[
                const SizedBox(height: 10),
                SizedBox(
                  height: 200,
                  child: ClipRRect(
                    borderRadius: BorderRadius.circular(14),
                    child: MobileScanner(
                      controller: _scannerCtrl,
                      onDetect: (BarcodeCapture capture) {
                        final raw = capture.barcodes.isNotEmpty
                            ? capture.barcodes.first.rawValue
                            : null;
                        if (raw != null && raw.isNotEmpty) {
                          inspectLink(raw);
                        }
                      },
                    ),
                  ),
                ),
              ],
              const SizedBox(height: 10),
              TextField(
                controller: inputCtrl,
                decoration: const InputDecoration(
                  labelText: "Paste QR text, short URL, or upi://pay link",
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 10),
              SizedBox(
                width: double.infinity,
                child: FilledButton(
                  style: FilledButton.styleFrom(
                    backgroundColor: kCyberCyan,
                    foregroundColor: Colors.black,
                  ),
                  onPressed:
                      loading ? null : () => inspectLink(inputCtrl.text),
                  child: Text(
                    loading ? "Inspecting..." : "Inspect Before Opening",
                    style: const TextStyle(fontWeight: FontWeight.w800),
                  ),
                ),
              ),
              if (inspection != null) ...[
                const SizedBox(height: 12),
                FrostedGlassCard(
                  padding: const EdgeInsets.all(12),
                  borderColor: (inspection!["risk_level"] ?? "")
                          .toString()
                          .contains("SAFE")
                      ? kElectricEmerald
                      : kAlertOrange,
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        "${inspection!['risk_level']} • ${inspection!['type']}",
                        style: const TextStyle(
                          fontWeight: FontWeight.w800,
                          color: kElectricEmerald,
                        ),
                      ),
                      const SizedBox(height: 6),
                      Text(
                        (inspection!["verdict_hi"] ?? "").toString(),
                        style: const TextStyle(fontSize: 12.5),
                      ),
                      if (inspection!["final_url"] != null)
                        Text(
                          "Final URL: ${inspection!['final_url']}",
                          style: const TextStyle(
                            fontFamily: 'monospace',
                            fontSize: 10.5,
                            color: kCyberCyan,
                          ),
                        ),
                    ],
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
// ULTRA-08: AGENCY MULTI-TARGET WAR-ROOM MATRIX (UP TO 25 URLs)
// ============================================================================
class AgencyWarRoomSheet extends StatefulWidget {
  final String apiBase;
  const AgencyWarRoomSheet({super.key, required this.apiBase});

  @override
  State<AgencyWarRoomSheet> createState() => _AgencyWarRoomSheetState();
}

class _AgencyWarRoomSheetState extends State<AgencyWarRoomSheet> {
  final urlsCtrl = TextEditingController(
      text: "https://example.com\nhttps://iana.org");
  bool loading = false;
  List<dynamic> matrix = [];
  String? errorMsg;

  @override
  void dispose() {
    urlsCtrl.dispose();
    super.dispose();
  }

  Future<void> runBatch() async {
    final urls = urlsCtrl.text
        .split("\n")
        .map((e) => e.trim())
        .where((e) => e.isNotEmpty)
        .take(25)
        .toList();
    if (urls.isEmpty) return;
    setState(() {
      loading = true;
      errorMsg = null;
    });
    try {
      final res = await http
          .post(
            Uri.parse("${widget.apiBase}/api/ultra/war-room-batch"),
            headers: {"Content-Type": "application/json"},
            body: jsonEncode({"urls": urls}),
          )
          .timeout(const Duration(seconds: 45));
      if (res.statusCode == 200) {
        final data = jsonDecode(res.body) as Map<String, dynamic>;
        setState(() {
          matrix = (data["matrix"] as List<dynamic>?) ?? [];
          loading = false;
        });
        return;
      }
      setState(() => errorMsg = "Server returned ${res.statusCode}");
    } catch (e) {
      setState(() => errorMsg = "Batch scan error: $e");
    } finally {
      if (mounted) setState(() => loading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: EdgeInsets.fromLTRB(
          14, 14, 14, MediaQuery.of(context).viewInsets.bottom + 14),
      child: FrostedGlassCard(
        borderColor: kAlertOrange,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text(
                "🛰️ ULTRA-08: Multi-Target Agency War-Room (Max 25)",
                style: TextStyle(
                  fontSize: 15.5,
                  fontWeight: FontWeight.w800,
                  color: kAlertOrange,
                ),
              ),
              const SizedBox(height: 8),
              TextField(
                controller: urlsCtrl,
                maxLines: 4,
                style: const TextStyle(fontSize: 12),
                decoration: const InputDecoration(
                  labelText: "One target URL per line (up to 25)",
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 10),
              SizedBox(
                width: double.infinity,
                child: FilledButton.icon(
                  style: FilledButton.styleFrom(
                    backgroundColor: kAlertOrange,
                    foregroundColor: Colors.black,
                  ),
                  onPressed: loading ? null : runBatch,
                  icon: const Icon(Icons.radar_rounded),
                  label: Text(
                    loading ? "Scanning Matrix..." : "Launch War-Room Batch",
                    style: const TextStyle(fontWeight: FontWeight.w800),
                  ),
                ),
              ),
              if (errorMsg != null) ...[
                const SizedBox(height: 8),
                Text(errorMsg!, style: const TextStyle(color: kAlertCrimson)),
              ],
              if (matrix.isNotEmpty) ...[
                const SizedBox(height: 10),
                ...matrix.map((row) {
                  final m = Map<String, dynamic>.from(row as Map);
                  final s = (m["security_score"] ?? 0) as int;
                  return ListTile(
                    dense: true,
                    contentPadding: EdgeInsets.zero,
                    leading: CircleAvatar(
                      radius: 18,
                      backgroundColor: s >= 80
                          ? const Color(0x2800F5A0)
                          : const Color(0x28FF2A5F),
                      child: Text(
                        "$s",
                        style: TextStyle(
                          fontSize: 11,
                          fontWeight: FontWeight.bold,
                          color: s >= 80 ? kElectricEmerald : kAlertCrimson,
                        ),
                      ),
                    ),
                    title: Text(
                      "${m['target']}",
                      style: const TextStyle(
                          fontSize: 12.5, fontWeight: FontWeight.bold),
                    ),
                    subtitle: Text(
                      "WAF: ${m['waf']} | IP: ${m['server_ip']} | Findings: ${m['total_findings']}",
                      style: const TextStyle(fontSize: 11),
                    ),
                  );
                }),
              ],
            ],
          ),
        ),
      ),
    );
  }
}

// ============================================================================
// ULTRA-09 & ULTRA-10: PIN-PROTECTED HANDOVER TRACKER & TRUST SEAL SHEET
// ============================================================================
class HandoverAndTrustSealSheet extends StatefulWidget {
  final String apiBase;
  final Map<String, dynamic>? currentResult;
  final String auditorName;

  const HandoverAndTrustSealSheet({
    super.key,
    required this.apiBase,
    required this.currentResult,
    required this.auditorName,
  });

  @override
  State<HandoverAndTrustSealSheet> createState() =>
      _HandoverAndTrustSealSheetState();
}

class _HandoverAndTrustSealSheetState extends State<HandoverAndTrustSealSheet> {
  final pinCtrl = TextEditingController(text: "4321");
  final shareIdCtrl = TextEditingController();
  bool loading = false;
  String? shareId;
  int liveScore = 100;
  List<dynamic> findings = [];
  Set<int> fixedIndices = {};
  Map<String, dynamic>? sealData;

  @override
  void initState() {
    super.initState();
    findings = List<dynamic>.from(
        (widget.currentResult?["findings"] as List<dynamic>?) ?? []);
    liveScore = (widget.currentResult?["security_score"] is int)
        ? widget.currentResult!["security_score"] as int
        : 100;
  }

  @override
  void dispose() {
    pinCtrl.dispose();
    shareIdCtrl.dispose();
    super.dispose();
  }

  int _recomputeScoreLocal() {
    int crit = 0, high = 0, med = 0, low = 0;
    for (int i = 0; i < findings.length; i++) {
      if (fixedIndices.contains(i)) continue;
      final sev = (findings[i]["severity"] ?? "").toString();
      if (sev == "Critical") {
        crit++;
      } else if (sev == "High") {
        high++;
      } else if (sev == "Medium") {
        med++;
      } else {
        low++;
      }
    }
    return (100 - (crit * 30 + high * 20 + med * 10 + low * 5)).clamp(0, 100);
  }

  Future<void> createHandoverLink() async {
    setState(() => loading = true);
    try {
      final res = await http
          .post(
            Uri.parse("${widget.apiBase}/api/ultra/handover/create"),
            headers: {"Content-Type": "application/json"},
            body: jsonEncode({
              "pin": pinCtrl.text.trim(),
              "target_name":
                  widget.currentResult?["target_name"] ?? "Target System",
              "target_type":
                  widget.currentResult?["target_type"] ?? "Website / APK",
              "findings": findings,
              "security_score": liveScore,
            }),
          )
          .timeout(const Duration(seconds: 12));
      if (res.statusCode == 200) {
        final data = jsonDecode(res.body) as Map<String, dynamic>;
        setState(() {
          shareId = data["share_id"]?.toString();
          shareIdCtrl.text = shareId ?? "";
        });
      }
    } catch (_) {
      final localId = sha256
          .convert(utf8.encode(DateTime.now().toIso8601String()))
          .toString()
          .substring(0, 8)
          .toUpperCase();
      setState(() => shareId = "LOCAL-$localId");
    } finally {
      if (mounted) setState(() => loading = false);
    }
  }

  Future<void> toggleFixed(int idx) async {
    setState(() {
      if (fixedIndices.contains(idx)) {
        fixedIndices.remove(idx);
      } else {
        fixedIndices.add(idx);
      }
      liveScore = _recomputeScoreLocal();
    });
    if (shareId != null && !shareId!.startsWith("LOCAL-")) {
      try {
        await http.post(
          Uri.parse("${widget.apiBase}/api/ultra/handover/$shareId/toggle"),
          headers: {"Content-Type": "application/json"},
          body: jsonEncode({"pin": pinCtrl.text.trim(), "finding_index": idx}),
        );
      } catch (_) {}
    }
  }

  Future<void> generateTrustSeal() async {
    final tName =
        (widget.currentResult?["target_name"] ?? "https://example.com")
            .toString();
    try {
      final res = await http
          .post(
            Uri.parse("${widget.apiBase}/api/ultra/trust-seal"),
            headers: {"Content-Type": "application/json"},
            body: jsonEncode({
              "target_name": tName,
              "security_score": liveScore,
              "auditor_name": widget.auditorName,
              "findings": findings,
            }),
          )
          .timeout(const Duration(seconds: 10));
      if (res.statusCode == 200) {
        setState(() => sealData = jsonDecode(res.body) as Map<String, dynamic>);
        return;
      }
    } catch (_) {}
    final digest = sha256
        .convert(utf8.encode("$tName|$liveScore|${widget.auditorName}"))
        .toString();
    setState(() {
      sealData = {
        "badge_status": liveScore >= 100
            ? "SUPREME 100/100 VERIFIED"
            : "AUDITED ($liveScore/100)",
        "sha256_seal": digest,
        "html_embed":
            "<!-- KavachScan Verified ($liveScore/100) SHA256:${digest.substring(0, 16)} -->",
      };
    });
  }

  @override
  Widget build(BuildContext context) {
    final target =
        (widget.currentResult?["target_name"] ?? "Target").toString();
    final tType =
        (widget.currentResult?["target_type"] ?? "Website / APK").toString();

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
              Row(
                mainAxisAlignment: MainAxisAlignment.spaceBetween,
                children: [
                  const Expanded(
                    child: Text(
                      "🔐 ULTRA-09 & 10: Handover Tracker & Trust Seal",
                      style: TextStyle(
                        fontSize: 15,
                        fontWeight: FontWeight.w800,
                        color: kElectricEmerald,
                      ),
                    ),
                  ),
                  Container(
                    padding:
                        const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                    decoration: BoxDecoration(
                      borderRadius: BorderRadius.circular(14),
                      color: liveScore == 100
                          ? const Color(0x3300F5A0)
                          : const Color(0x33FF8A00),
                    ),
                    child: Text(
                      "Live Score: $liveScore/100",
                      style: TextStyle(
                        fontWeight: FontWeight.w800,
                        fontSize: 11.5,
                        color:
                            liveScore == 100 ? kElectricEmerald : kAlertOrange,
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 10),
              Row(
                children: [
                  Expanded(
                    child: TextField(
                      controller: pinCtrl,
                      decoration: const InputDecoration(
                        labelText: "Handover PIN (4+ chars)",
                        border: OutlineInputBorder(),
                        isDense: true,
                      ),
                    ),
                  ),
                  const SizedBox(width: 8),
                  FilledButton(
                    style: FilledButton.styleFrom(
                      backgroundColor: kCyberCyan,
                      foregroundColor: Colors.black,
                    ),
                    onPressed: loading ? null : createHandoverLink,
                    child: Text(shareId == null ? "Create PIN Link" : "Created ✅"),
                  ),
                ],
              ),
              if (shareId != null) ...[
                const SizedBox(height: 8),
                SelectableText(
                  "Share ID: $shareId (PIN: ${pinCtrl.text.trim()})",
                  style: const TextStyle(
                    fontFamily: 'monospace',
                    fontSize: 12,
                    color: kElectricEmerald,
                  ),
                ),
              ],
              const SizedBox(height: 10),
              if (findings.isEmpty)
                const Text(
                  "Zero open bugs — Ready for Supreme 100/100 Seal!",
                  style: TextStyle(color: kElectricEmerald, fontSize: 12),
                )
              else
                ...List.generate(findings.length, (i) {
                  final f = findings[i];
                  final isFixed = fixedIndices.contains(i);
                  return CheckboxListTile(
                    dense: true,
                    contentPadding: EdgeInsets.zero,
                    value: isFixed,
                    activeColor: kElectricEmerald,
                    onChanged: (_) => toggleFixed(i),
                    title: Text(
                      "[${f['severity']}] ${f['title_en'] ?? f['title_hi']}",
                      style: TextStyle(
                        fontSize: 12,
                        decoration:
                            isFixed ? TextDecoration.lineThrough : null,
                      ),
                    ),
                  );
                }),
              const SizedBox(height: 10),
              Row(
                children: [
                  Expanded(
                    child: OutlinedButton.icon(
                      style: OutlinedButton.styleFrom(
                        foregroundColor: kElectricEmerald,
                        side: const BorderSide(color: kElectricEmerald),
                      ),
                      onPressed: generateTrustSeal,
                      icon: const Icon(Icons.verified_rounded, size: 17),
                      label: const Text("Trust Seal Badge"),
                    ),
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: FilledButton.icon(
                      style: FilledButton.styleFrom(
                        backgroundColor: kElectricEmerald,
                        foregroundColor: Colors.black,
                      ),
                      onPressed: () => downloadAuditCertificatePdf(
                        context: context,
                        apiBase: widget.apiBase,
                        targetName: target,
                        targetType: tType,
                        securityScore: liveScore,
                        auditorName: widget.auditorName,
                        findings: findings
                            .asMap()
                            .entries
                            .where((e) => !fixedIndices.contains(e.key))
                            .map((e) => e.value)
                            .toList(),
                      ),
                      icon: const Icon(Icons.picture_as_pdf, size: 17),
                      label: const Text("PDF Certificate"),
                    ),
                  ),
                ],
              ),
              if (sealData != null) ...[
                const SizedBox(height: 10),
                Container(
                  width: double.infinity,
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: const Color(0xFF04070C),
                    borderRadius: BorderRadius.circular(12),
                    border: Border.all(color: kElectricEmerald),
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        "🏆 ${sealData!['badge_status']}",
                        style: const TextStyle(
                          fontWeight: FontWeight.w800,
                          color: kElectricEmerald,
                        ),
                      ),
                      const SizedBox(height: 4),
                      SelectableText(
                        "${sealData!['html_embed']}",
                        style: const TextStyle(
                          fontFamily: 'monospace',
                          fontSize: 10,
                          color: kCyberCyan,
                        ),
                      ),
                    ],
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
