import 'dart:convert';
import 'dart:math' as math;
import 'dart:ui' show ImageFilter;
import 'package:audioplayers/audioplayers.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_tts/flutter_tts.dart';
import 'package:http/http.dart' as http;
import 'package:speech_to_text/speech_recognition_result.dart';
import 'package:speech_to_text/speech_to_text.dart';
import 'package:url_launcher/url_launcher.dart';

import 'ota_updater.dart';

const String kDefaultApiBase =
    "https://kavachscan-pro-api-production.up.railway.app";

/// Programmatic Crowned Crimson/Cyan Shield & Padlock Logo for Master Admin
class KavachAdminShieldLogo extends StatelessWidget {
  final double size;
  const KavachAdminShieldLogo({super.key, this.size = 64});

  @override
  Widget build(BuildContext context) {
    return Container(
      width: size,
      height: size,
      decoration: BoxDecoration(
        shape: BoxShape.circle,
        color: kObsidianBg,
        border: Border.all(color: kAlertCrimson.withOpacity(0.8), width: 1.5),
        boxShadow: [
          BoxShadow(
            color: kAlertCrimson.withOpacity(0.35),
            blurRadius: size * 0.35,
          ),
        ],
      ),
      child: CustomPaint(painter: _AdminShieldLogoPainter()),
    );
  }
}

class _AdminShieldLogoPainter extends CustomPainter {
  @override
  void paint(Canvas canvas, Size size) {
    final w = size.width;
    final h = size.height;
    final cx = w / 2;

    // Crown triangles at top
    final crown = Path()
      ..moveTo(w * 0.32, h * 0.25)
      ..lineTo(w * 0.36, h * 0.13)
      ..lineTo(cx - w * 0.06, h * 0.21)
      ..lineTo(cx, h * 0.10)
      ..lineTo(cx + w * 0.06, h * 0.21)
      ..lineTo(w * 0.64, h * 0.13)
      ..lineTo(w * 0.68, h * 0.25)
      ..close();
    canvas.drawPath(crown, Paint()..color = kAlertCrimson);

    // Shield body
    final shield = Path()
      ..moveTo(cx, h * 0.23)
      ..lineTo(w * 0.80, h * 0.34)
      ..lineTo(w * 0.74, h * 0.65)
      ..quadraticBezierTo(cx, h * 0.88, cx, h * 0.90)
      ..quadraticBezierTo(cx, h * 0.88, w * 0.26, h * 0.65)
      ..lineTo(w * 0.20, h * 0.34)
      ..close();
    canvas.drawPath(
      shield,
      Paint()
        ..shader = const LinearGradient(
          colors: [Color(0xFF280B18), Color(0xFF0A1D2D)],
        ).createShader(Rect.fromLTWH(0, 0, w, h)),
    );
    canvas.drawPath(
      shield,
      Paint()
        ..shader = const LinearGradient(colors: [kAlertCrimson, kCyberCyan])
            .createShader(Rect.fromLTWH(0, 0, w, h))
        ..style = PaintingStyle.stroke
        ..strokeWidth = math.max(1.6, w * 0.048),
    );

    // Crosshairs + Padlock body
    final crossPaint = Paint()
      ..color = kCyberCyan.withOpacity(0.55)
      ..strokeWidth = math.max(1.0, w * 0.025);
    canvas.drawCircle(
        Offset(cx, h * 0.56), w * 0.17, crossPaint..style = PaintingStyle.stroke);
    canvas.drawArc(
      Rect.fromCenter(center: Offset(cx, h * 0.52), width: w * 0.12, height: w * 0.12),
      math.pi,
      math.pi,
      false,
      Paint()
        ..color = kCyberCyan
        ..style = PaintingStyle.stroke
        ..strokeWidth = math.max(1.4, w * 0.04),
    );
    canvas.drawRRect(
      RRect.fromRectAndRadius(
        Rect.fromCenter(center: Offset(cx, h * 0.60), width: w * 0.16, height: h * 0.13),
        Radius.circular(w * 0.03),
      ),
      Paint()..color = kCyberCyan,
    );
  }

  @override
  bool shouldRepaint(covariant _AdminShieldLogoPainter oldDelegate) => false;
}

const Color kObsidianBg = Color(0xFF06090F);
const Color kMidnightNavy = Color(0xFF0B1220);
const Color kElectricEmerald = Color(0xFF00F5A0);
const Color kCyberCyan = Color(0xFF00D9F5);
const Color kAlertCrimson = Color(0xFFFF2A5F);
const Color kGlassBorder = Color(0x4000F5D4);

void main() => runApp(const KavachAdminApp());

class KavachAdminApp extends StatelessWidget {
  const KavachAdminApp({super.key});
  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      title: 'KavachScan Master Admin',
      theme: ThemeData.dark(useMaterial3: true).copyWith(
        scaffoldBackgroundColor: kObsidianBg,
        colorScheme: ColorScheme.fromSeed(
          seedColor: kAlertCrimson,
          brightness: Brightness.dark,
        ),
      ),
      home: const AdminHomeScreen(),
    );
  }
}

class AdminGlassCard extends StatelessWidget {
  final Widget child;
  final EdgeInsetsGeometry padding;
  final Color borderColor;

  const AdminGlassCard({
    super.key,
    required this.child,
    this.padding = const EdgeInsets.all(16),
    this.borderColor = kGlassBorder,
  });

  @override
  Widget build(BuildContext context) {
    return ClipRRect(
      borderRadius: BorderRadius.circular(20),
      child: BackdropFilter(
        filter: ImageFilter.blur(sigmaX: 14, sigmaY: 14),
        child: Container(
          padding: padding,
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(20),
            gradient: const LinearGradient(
              begin: Alignment.topLeft,
              end: Alignment.bottomRight,
              colors: [
                Color(0x3316283E),
                Color(0x1A09111C),
              ],
            ),
            border: Border.all(color: borderColor, width: 1.1),
          ),
          child: child,
        ),
      ),
    );
  }
}

class AdminWaveformPainter extends CustomPainter {
  final double phase;
  final bool active;

  AdminWaveformPainter({required this.phase, required this.active});

  @override
  void paint(Canvas canvas, Size size) {
    const int barCount = 42;
    final double spacing = size.width / barCount;
    final double midY = size.height / 2;

    for (int i = 0; i < barCount; i++) {
      final double norm = (i - barCount / 2).abs() / (barCount / 2);
      final double envelope = math.max(0.08, 1.0 - norm * norm);
      final double wave = active
          ? (0.45 + 0.55 * math.sin(phase * 2 * math.pi + i * 0.45).abs())
          : (0.28 + 0.52 * math.sin(i * 0.55 + phase * math.pi).abs());
      final double barHeight =
          math.max(3.0, size.height * 0.88 * envelope * wave);

      final double ratio = i / barCount;
      Color barColor;
      if (ratio < 0.25) {
        barColor = kCyberCyan;
      } else if (ratio < 0.50) {
        barColor = const Color(0xFFA855F7);
      } else if (ratio < 0.75) {
        barColor = kAlertCrimson;
      } else {
        barColor = kElectricEmerald;
      }

      final paint = Paint()
        ..color = barColor.withOpacity(0.92)
        ..strokeWidth = 2.3
        ..strokeCap = StrokeCap.round;

      final double x = i * spacing + spacing / 2;
      canvas.drawLine(
        Offset(x, midY - barHeight / 2),
        Offset(x, midY + barHeight / 2),
        paint,
      );
    }
  }

  @override
  bool shouldRepaint(covariant AdminWaveformPainter oldDelegate) =>
      oldDelegate.phase != phase || oldDelegate.active != active;
}

class AdminHomeScreen extends StatefulWidget {
  const AdminHomeScreen({super.key});
  @override
  State<AdminHomeScreen> createState() => _AdminHomeScreenState();
}

class _AdminHomeScreenState extends State<AdminHomeScreen>
    with SingleTickerProviderStateMixin {
  final FlutterTts _tts = FlutterTts();
  final AudioPlayer _audioPlayer = AudioPlayer();
  late final AnimationController _waveCtrl;
  AdminOtaState adminOta = const AdminOtaState();
  final apiBaseCtrl = TextEditingController(text: kDefaultApiBase);
  final pinCtrl = TextEditingController();
  bool unlocked = false;
  bool loading = false;
  String? authError;

  List<dynamic> redAlerts = [];
  List<dynamic> users = [];
  List<dynamic> keySlots = [
    {
      "slot": 1,
      "name": "Primary Key Slot 1",
      "masked": "•••••••••••• (Server Env)",
      "active": true
    },
    {
      "slot": 2,
      "name": "Backup Failover Key 2",
      "masked": "•••••••••••• (Server Env)",
      "active": false
    },
    {
      "slot": 3,
      "name": "Backup Failover Key 3",
      "masked": "•••••••••••• (Server Env)",
      "active": false
    },
  ];

  // Tab 3: AI API Keys & Model Control State
  final key1Ctrl = TextEditingController();
  final key2Ctrl = TextEditingController();
  final key3Ctrl = TextEditingController();
  final customEndpointCtrl = TextEditingController();
  String activeAiModel = "gemini-2.5-flash";
  bool failoverEnabled = true;
  int dailyFreeScans = 5;
  bool vipPaywallEnabled = false;
  bool emergencyLockdown = false;
  bool savingConfig = false;
  String? configStatusMsg;
  bool testingAi = false;
  String? aiTestResultLabel;

  // Tab 4: 24x7 Watchdog & VIP License Keys State
  final telegramChatIdCtrl = TextEditingController();
  final watchdogTargetsCtrl =
      TextEditingController(text: "https://example.com");
  bool watchdogEnabled = true;
  bool testingWatchdog = false;
  String? watchdogSummary;
  List<dynamic> vipKeys = [];

  // Live Client Radar & Remote License Control State
  List<dynamic> clientActivityEvents = [];
  String selectedLicensePlan = "Monthly Pro";
  final licenseClientCtrl = TextEditingController();
  final licenseCreditsCtrl = TextEditingController(text: "100");

  // Two-Way Voice Copilot for Master Admin
  final SpeechToText _stt = SpeechToText();
  final adminChatCtrl = TextEditingController();
  bool sttReady = false;
  bool isListening = false;
  bool aiReplying = false;
  String? adminAiReply;

  // Target Admin & Test-ID PoC Panel
  final panelTargetCtrl = TextEditingController();
  final panelTokenCtrl = TextEditingController();
  bool panelLoading = false;
  Map<String, dynamic>? panelResult;

  // 5-Provider AI Key Vault
  List<dynamic> aiVaultProviders = [];
  List<dynamic> aiVaultKeys = [];
  bool aiVaultLoading = false;
  bool _aiVaultLoadedOnce = false;

  bool isSpeaking = false;
  bool _otaDialogShown = false;

  String get _apiBase => apiBaseCtrl.text.trim().isEmpty
      ? kDefaultApiBase
      : apiBaseCtrl.text.trim();

  @override
  void initState() {
    super.initState();
    _waveCtrl = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 2200),
    )..repeat(reverse: true);
    _audioPlayer.onPlayerComplete.listen((_) {
      if (mounted) setState(() => isSpeaking = false);
    });
    _initTts();
    _syncAdminOta();
  }

  Future<void> _syncAdminOta() async {
    final next = await AdminOtaService.syncAndCheck(_apiBase);
    if (!mounted) return;
    setState(() => adminOta = next);
    if (next.updateAvailable && !_otaDialogShown) {
      _otaDialogShown = true;
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) showAdminOtaUpdateDialog(context, next);
      });
    }
  }

  Future<void> _initTts() async {
    try {
      await _tts.setLanguage("hi-IN");
      await _tts.setPitch(0.95);
      await _tts.setSpeechRate(0.48);
      _tts.setStartHandler(() {
        if (mounted) setState(() => isSpeaking = true);
      });
      _tts.setCompletionHandler(() {
        if (mounted) setState(() => isSpeaking = false);
      });
      final voices = await _tts.getVoices;
      if (voices is List) {
        for (final v in voices) {
          if (v is Map) {
            final loc = (v["locale"] ?? "").toString().toLowerCase();
            final name = (v["name"] ?? "").toString().toLowerCase();
            if ((loc.contains("hi-in") || loc.contains("en-in")) &&
                (name.contains("madhur") ||
                    name.contains("prabhat") ||
                    name.contains("male") ||
                    name.contains("hid"))) {
              await _tts.setVoice({
                "name": v["name"].toString(),
                "locale": v["locale"].toString(),
              });
              break;
            }
          }
        }
      }
    } catch (_) {}
  }

  Future<void> _speakAdminNaturalVoice(String text, [Map<String, dynamic>? ttsObj]) async {
    final clean = text.trim();
    if (clean.isEmpty) return;
    setState(() => isSpeaking = true);
    try {
      final b64 = (ttsObj?["audio_base64"] ?? "").toString();
      if (ttsObj?["mode"] == "gemini_native_audio" && b64.isNotEmpty) {
        await _audioPlayer.play(BytesSource(base64Decode(b64)));
        return;
      }
      final ttsRes = await http
          .post(
            Uri.parse("$_apiBase/api/ai/tts"),
            headers: {"Content-Type": "application/json"},
            body: jsonEncode({"text": clean, "voice": "Charon"}),
          )
          .timeout(const Duration(seconds: 10));
      if (ttsRes.statusCode == 200) {
        final d = jsonDecode(ttsRes.body) as Map<String, dynamic>;
        final ab64 = (d["audio_base64"] ?? "").toString();
        if (d["mode"] == "gemini_native_audio" && ab64.isNotEmpty) {
          await _audioPlayer.play(BytesSource(base64Decode(ab64)));
          return;
        }
      }
    } catch (_) {}
    await _tts.speak(clean);
  }

  @override
  void dispose() {
    _waveCtrl.dispose();
    _audioPlayer.dispose();
    _tts.stop();
    _stt.cancel();
    adminChatCtrl.dispose();
    apiBaseCtrl.dispose();
    pinCtrl.dispose();
    key1Ctrl.dispose();
    key2Ctrl.dispose();
    key3Ctrl.dispose();
    customEndpointCtrl.dispose();
    telegramChatIdCtrl.dispose();
    licenseClientCtrl.dispose();
    panelTargetCtrl.dispose();
    panelTokenCtrl.dispose();
    licenseCreditsCtrl.dispose();
    watchdogTargetsCtrl.dispose();
    super.dispose();
  }

  Future<void> _toggleAdminMic() async {
    if (isListening) {
      await _stt.stop();
      setState(() => isListening = false);
      if (adminChatCtrl.text.trim().isNotEmpty) {
        await _askAdminVoiceCopilot(adminChatCtrl.text.trim());
      }
      return;
    }
    try {
      if (!sttReady) {
        sttReady = await _stt.initialize(
          onStatus: (s) {
            if (s == 'done' || s == 'notListening') {
              if (mounted) setState(() => isListening = false);
            }
          },
        );
      }
      if (!sttReady) return;
      setState(() => isListening = true);
      await _stt.listen(
        localeId: 'hi_IN',
        listenOptions: SpeechListenOptions(
            partialResults: true, listenMode: ListenMode.dictation),
        onResult: (SpeechRecognitionResult res) {
          setState(() => adminChatCtrl.text = res.recognizedWords);
          if (res.finalResult && res.recognizedWords.trim().isNotEmpty) {
            setState(() => isListening = false);
            _askAdminVoiceCopilot(res.recognizedWords.trim());
          }
        },
      );
    } catch (_) {
      setState(() => isListening = false);
    }
  }

  Future<void> _askAdminVoiceCopilot(String q) async {
    if (q.trim().isEmpty) return;
    setState(() => aiReplying = true);
    try {
      final res = await http
          .post(
            Uri.parse("$_apiBase/api/ai/voice-ask"),
            headers: {"Content-Type": "application/json"},
            body: jsonEncode({
              "transcript": q.trim(),
              "target_name": redAlerts.isNotEmpty
                  ? redAlerts.first["target_name"]
                  : "Master Admin Fleet",
              "target_type": "Admin Red-Alert Feed",
              "security_score": redAlerts.isNotEmpty
                  ? redAlerts.first["security_score"]
                  : 100,
              "findings": redAlerts.isNotEmpty
                  ? (redAlerts.first["findings"] ?? [])
                  : [],
            }),
          )
          .timeout(const Duration(seconds: 18));
      if (res.statusCode == 200) {
        final data = jsonDecode(res.body) as Map<String, dynamic>;
        final ans =
            (data["reply"]?["answer_hinglish"] ?? "Admin analysis complete.")
                .toString();
        setState(() {
          adminAiReply = ans;
          aiReplying = false;
        });
        await _speakAdminNaturalVoice(
            ans, data["tts"] as Map<String, dynamic>?);
        return;
      }
    } catch (_) {}
    setState(() => aiReplying = false);
  }

  Future<void> fetchAdminData() async {
    HapticFeedback.lightImpact();
    final pin = pinCtrl.text.trim();
    if (pin.length < 4) {
      setState(() => authError = "Admin PIN must be at least 4 characters");
      return;
    }
    setState(() {
      loading = true;
      authError = null;
    });
    try {
      final res = await http
          .get(
            Uri.parse("$_apiBase/api/admin/red-alerts"),
            headers: {"X-Admin-Pin": pin},
          )
          .timeout(const Duration(seconds: 12));
      if (res.statusCode == 200) {
        final data = jsonDecode(res.body) as Map<String, dynamic>;
        final cfg = (data["admin_config"] as Map<String, dynamic>?) ?? {};
        setState(() {
          unlocked = true;
          redAlerts = (data["red_alerts"] as List<dynamic>?) ?? [];
          users = (data["users"] as List<dynamic>?) ?? [];
          if (data["key_slots"] != null) {
            keySlots = data["key_slots"] as List<dynamic>;
          }
          activeAiModel =
              (cfg["active_ai_model"] ?? "gemini-2.5-flash").toString();
          if (![
            "gemini-2.5-flash",
            "gemini-2.5-pro",
            "gemini-3.1-flash-lite",
            "gemini-4-hydrogen"
          ].contains(activeAiModel)) {
            activeAiModel = "gemini-2.5-flash";
          }
          customEndpointCtrl.text =
              (cfg["custom_ai_endpoint"] ?? "").toString();
          failoverEnabled = cfg["failover_enabled"] != false;
          dailyFreeScans = (cfg["daily_free_scans"] is int)
              ? cfg["daily_free_scans"] as int
              : 5;
          vipPaywallEnabled = cfg["vip_paywall_enabled"] == true;
          emergencyLockdown = cfg["emergency_lockdown"] == true;
          telegramChatIdCtrl.text =
              (cfg["telegram_chat_id"] ?? "").toString();
          watchdogEnabled = cfg["watchdog_enabled"] != false;
          final targets = (cfg["watchdog_targets"] as List<dynamic>?) ??
              ["https://example.com"];
          watchdogTargetsCtrl.text = targets.join(", ");
          vipKeys = (cfg["vip_license_keys"] as List<dynamic>?) ?? [];
        });
        await _fetchClientActivity();
        return;
      } else {
        final errData = jsonDecode(res.body);
        setState(() => authError =
            (errData["detail"] ?? "Invalid Master Admin PIN").toString());
      }
    } catch (e) {
      setState(() => authError = "Connection error: $e");
    } finally {
      if (mounted) setState(() => loading = false);
    }
  }

  Future<void> toggleEmergencyLockdown(bool nextState) async {
    HapticFeedback.heavyImpact();
    try {
      final res = await http
          .post(
            Uri.parse(
                "$_apiBase/api/admin/lockdown?pin=${pinCtrl.text.trim()}"),
            headers: {"Content-Type": "application/json"},
            body: jsonEncode({
              "pin": pinCtrl.text.trim(),
              "enabled": nextState,
            }),
          )
          .timeout(const Duration(seconds: 10));
      if (res.statusCode == 200) {
        setState(() => emergencyLockdown = nextState);
        if (mounted) {
          ScaffoldMessenger.of(context).showSnackBar(
            SnackBar(
              backgroundColor: kMidnightNavy,
              content: Text(
                nextState
                    ? "🚨 EMERGENCY LOCKDOWN ACTIVATED!"
                    : "✅ Emergency Lockdown Lifted",
                style: TextStyle(
                  color: nextState ? kAlertCrimson : kElectricEmerald,
                  fontWeight: FontWeight.bold,
                ),
              ),
            ),
          );
        }
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text("Lockdown toggle error: $e")),
        );
      }
    }
  }

  Future<void> saveAiAndSystemConfig() async {
    HapticFeedback.lightImpact();
    setState(() {
      savingConfig = true;
      configStatusMsg = null;
    });
    try {
      final res = await http
          .post(
            Uri.parse(
                "$_apiBase/api/admin/system-config?pin=${pinCtrl.text.trim()}"),
            headers: {"Content-Type": "application/json"},
            body: jsonEncode({
              "pin": pinCtrl.text.trim(),
              "active_ai_model": activeAiModel,
              "custom_ai_endpoint": customEndpointCtrl.text.trim(),
              "failover_enabled": failoverEnabled,
              "daily_free_scans": dailyFreeScans,
              "vip_paywall_enabled": vipPaywallEnabled,
              "emergency_lockdown": emergencyLockdown,
              "telegram_chat_id": telegramChatIdCtrl.text.trim(),
              "watchdog_enabled": watchdogEnabled,
              "watchdog_targets": watchdogTargetsCtrl.text
                  .split(",")
                  .map((e) => e.trim())
                  .where((e) => e.isNotEmpty)
                  .toList(),
              "primary_ai_key": key1Ctrl.text.trim(),
              "backup_ai_key_2": key2Ctrl.text.trim(),
              "backup_ai_key_3": key3Ctrl.text.trim(),
            }),
          )
          .timeout(const Duration(seconds: 12));
      if (res.statusCode == 200) {
        key1Ctrl.clear();
        key2Ctrl.clear();
        key3Ctrl.clear();
        setState(() => configStatusMsg =
            "Saved ✅ AI Keys (Masked on Server), Model & Failover updated!");
        await fetchAdminData();
      } else {
        setState(() => configStatusMsg =
            "Error saving configuration (${res.statusCode})");
      }
    } catch (e) {
      setState(() => configStatusMsg = "Network error saving config: $e");
    } finally {
      if (mounted) setState(() => savingConfig = false);
    }
  }

  Future<void> testAiConnectionLive() async {
    HapticFeedback.lightImpact();
    setState(() {
      testingAi = true;
      aiTestResultLabel = null;
    });
    try {
      final res = await http
          .post(
            Uri.parse(
                "$_apiBase/api/admin/test-ai?pin=${pinCtrl.text.trim()}"),
            headers: {"Content-Type": "application/json"},
            body: jsonEncode({
              "pin": pinCtrl.text.trim(),
              "model": activeAiModel,
            }),
          )
          .timeout(const Duration(seconds: 15));
      final data = jsonDecode(res.body) as Map<String, dynamic>;
      setState(() {
        aiTestResultLabel =
            "${data['status_label'] ?? (data['connected'] == true ? 'Connected ✅' : 'Invalid Key ❌')} — ${data['used_slot'] ?? data['detail'] ?? ''}";
      });
    } catch (e) {
      setState(() =>
          aiTestResultLabel = "Invalid Key / Connection Error ❌ ($e)");
    } finally {
      if (mounted) setState(() => testingAi = false);
    }
  }

  Future<void> generateNewVipLicenseKey() async {
    await _createPlanLicenseKey();
  }

  Future<void> _fetchClientActivity() async {
    try {
      final res = await http
          .get(Uri.parse(
              "$_apiBase/api/admin/client-activity?pin=${pinCtrl.text.trim()}"))
          .timeout(const Duration(seconds: 10));
      if (res.statusCode == 200) {
        final data = jsonDecode(res.body) as Map<String, dynamic>;
        if (mounted) {
          setState(() {
            clientActivityEvents = (data["events"] as List<dynamic>?) ?? [];
          });
        }
      }
    } catch (_) {}
  }

  Future<void> _createPlanLicenseKey() async {
    HapticFeedback.lightImpact();
    final creds = int.tryParse(licenseCreditsCtrl.text.trim()) ?? 100;
    try {
      final res = await http
          .post(
            Uri.parse(
                "$_apiBase/api/admin/license/create?pin=${pinCtrl.text.trim()}"),
            headers: {"Content-Type": "application/json"},
            body: jsonEncode({
              "pin": pinCtrl.text.trim(),
              "plan": selectedLicensePlan,
              "credits_limit": creds,
              "assigned_to": licenseClientCtrl.text.trim(),
            }),
          )
          .timeout(const Duration(seconds: 10));
      if (res.statusCode == 200) {
        final data = jsonDecode(res.body) as Map<String, dynamic>;
        licenseClientCtrl.clear();
        setState(() {
          vipKeys = (data["vip_license_keys"] as List<dynamic>?) ?? vipKeys;
        });
      }
    } catch (_) {}
  }

  Future<void> _toggleLicenseKeyStatus(String key, String action) async {
    HapticFeedback.lightImpact();
    try {
      final res = await http
          .post(
            Uri.parse(
                "$_apiBase/api/admin/license/toggle?pin=${pinCtrl.text.trim()}"),
            headers: {"Content-Type": "application/json"},
            body: jsonEncode({
              "pin": pinCtrl.text.trim(),
              "key": key,
              "action": action,
              "extra_credits": 50,
            }),
          )
          .timeout(const Duration(seconds: 10));
      if (res.statusCode == 200) {
        final data = jsonDecode(res.body) as Map<String, dynamic>;
        setState(() {
          vipKeys = (data["vip_license_keys"] as List<dynamic>?) ?? vipKeys;
        });
      }
    } catch (_) {}
  }

  Future<void> _contactClient(String mobile, String summary,
      {required bool whatsapp}) async {
    final digits = mobile.replaceAll(RegExp(r"[^0-9]"), "");
    if (digits.isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text("No client mobile number logged for this event.")),
      );
      return;
    }
    final Uri uri;
    if (whatsapp) {
      final formatted = digits.length == 10 ? "91$digits" : digits;
      final msg = Uri.encodeComponent(
          "Namaste! KavachScan Audit Team se — aapke target scan ($summary) par kuch critical issues mile hain. Kaise madad karein?");
      uri = Uri.parse("https://wa.me/$formatted?text=$msg");
    } else {
      uri = Uri.parse("tel:$digits");
    }
    if (await canLaunchUrl(uri)) {
      await launchUrl(uri, mode: LaunchMode.externalApplication);
    }
  }

  Future<void> runLiveWatchdogTest() async {
    HapticFeedback.lightImpact();
    setState(() {
      testingWatchdog = true;
      watchdogSummary = null;
    });
    try {
      final res = await http
          .post(
            Uri.parse(
                "$_apiBase/api/admin/test-watchdog?pin=${pinCtrl.text.trim()}"),
            headers: {"Content-Type": "application/json"},
            body: jsonEncode({"pin": pinCtrl.text.trim()}),
          )
          .timeout(const Duration(seconds: 15));
      if (res.statusCode == 200) {
        final data = jsonDecode(res.body) as Map<String, dynamic>;
        setState(() => watchdogSummary =
            (data["summary_hi"] ?? "Watchdog scan complete ✅").toString());
      }
    } catch (e) {
      setState(() => watchdogSummary = "Watchdog test error: $e");
    } finally {
      if (mounted) setState(() => testingWatchdog = false);
    }
  }

  void showVoiceAlertModal(Map<String, dynamic> f) {
    HapticFeedback.mediumImpact();
    final msg = (f["voice_narration_hi"] ??
            f["attack_risk_hi"] ??
            f["attack_risk_en"] ??
            "Security Red Alert detected.")
        .toString();
    _tts.speak(msg);

    showModalBottomSheet(
      context: context,
      backgroundColor: Colors.transparent,
      builder: (ctx) => Padding(
        padding: const EdgeInsets.all(16),
        child: AdminGlassCard(
          borderColor: kAlertCrimson,
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              const Icon(Icons.record_voice_over,
                  size: 48, color: kAlertCrimson),
              const SizedBox(height: 12),
              const Text(
                "Master Admin Voice Briefing",
                style: TextStyle(
                  fontSize: 18,
                  fontWeight: FontWeight.w800,
                  color: kAlertCrimson,
                ),
              ),
              const SizedBox(height: 12),
              Text(
                msg,
                textAlign: TextAlign.center,
                style: const TextStyle(fontSize: 15, height: 1.5),
              ),
              const SizedBox(height: 20),
              Row(
                mainAxisAlignment: MainAxisAlignment.center,
                children: [
                  OutlinedButton.icon(
                    style: OutlinedButton.styleFrom(
                      foregroundColor: kCyberCyan,
                      side: const BorderSide(color: kCyberCyan),
                    ),
                    onPressed: () => _tts.speak(msg),
                    icon: const Icon(Icons.replay_rounded),
                    label: const Text("Replay"),
                  ),
                  const SizedBox(width: 12),
                  FilledButton(
                    style: FilledButton.styleFrom(
                      backgroundColor: kAlertCrimson,
                      foregroundColor: Colors.white,
                    ),
                    onPressed: () {
                      _tts.stop();
                      Navigator.pop(ctx);
                    },
                    child: const Text("Stop & Close"),
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }

  Future<void> runTargetPanel() async {
    if (panelTargetCtrl.text.trim().isEmpty) return;
    setState(() => panelLoading = true);
    try {
      final res = await http
          .post(
            Uri.parse("$_apiBase/api/scan/build-admin-panel"),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({
              'target_url': panelTargetCtrl.text.trim(),
              'auth_token': panelTokenCtrl.text.trim(),
              'authorized_test_account': true,
              'scenario_type': 'auto_admin_panel',
              'user_mobile': '9876543210',
            }),
          )
          .timeout(const Duration(seconds: 240));
      final decoded = jsonDecode(res.body);
      if (res.statusCode >= 400) {
        throw Exception(decoded is Map
            ? (decoded['detail'] ?? 'HTTP ${res.statusCode}')
            : 'HTTP ${res.statusCode}');
      }
      setState(() => panelResult = decoded is Map<String, dynamic> ? decoded : null);
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(e.toString())));
      }
    } finally {
      if (mounted) setState(() => panelLoading = false);
    }
  }

  Widget _buildTargetPocTab() {
    final panel = (panelResult?['generated_admin_panel'] as Map?) ?? const {};
    final matrix = (panel['capability_matrix'] as Map?) ?? const {};
    final green = (matrix['manageable_vulnerable'] as List?) ?? const [];
    final red = (matrix['blocked_protected'] as List?) ?? const [];
    final exposed = (panel['exposed_user_records'] as Map?) ?? const {};
    final rows = (exposed['masked_preview_rows'] as List?) ?? const [];
    return ListView(
      padding: const EdgeInsets.fromLTRB(14, 14, 14, 24),
      children: [
        AdminGlassCard(
          borderColor: kElectricEmerald,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text(
                "🎛️ Target Admin & Test-ID PoC Panel",
                style: TextStyle(
                    color: kElectricEmerald,
                    fontWeight: FontWeight.w900,
                    fontSize: 15),
              ),
              const SizedBox(height: 4),
              const Text(
                "Authorized test-ID only. Probes keep verified working actions and mask all user-directory data.",
                style: TextStyle(color: Colors.white70, fontSize: 11),
              ),
              const SizedBox(height: 12),
              TextField(
                controller: panelTargetCtrl,
                style: const TextStyle(color: Colors.white, fontSize: 12.5),
                decoration: const InputDecoration(
                  labelText: "Target API URL (wallet / recharge / admin)",
                  hintText: "https://target.com/api/wallet/recharge",
                  prefixIcon: Icon(Icons.link_rounded, color: kCyberCyan),
                ),
              ),
              const SizedBox(height: 10),
              TextField(
                controller: panelTokenCtrl,
                obscureText: true,
                style: const TextStyle(color: Colors.white, fontSize: 12.5),
                decoration: const InputDecoration(
                  labelText: "Authorized Test-ID Token / Cookie",
                  hintText: "Bearer eyJ... / Cookie: session=...",
                  prefixIcon: Icon(Icons.key_rounded, color: kElectricEmerald),
                ),
              ),
              const SizedBox(height: 12),
              SizedBox(
                width: double.infinity,
                child: FilledButton.icon(
                  style: FilledButton.styleFrom(
                    backgroundColor: kElectricEmerald,
                    foregroundColor: kObsidianBg,
                    padding: const EdgeInsets.symmetric(vertical: 13),
                  ),
                  onPressed: panelLoading ? null : runTargetPanel,
                  icon: panelLoading
                      ? const SizedBox(
                          width: 16,
                          height: 16,
                          child: CircularProgressIndicator(
                              strokeWidth: 2, color: kObsidianBg),
                        )
                      : const Icon(Icons.bolt_rounded),
                  label: Text(
                    panelLoading
                        ? "Probing authorized test ID..."
                        : "⚡ Generate Live Target Admin Panel",
                    style: const TextStyle(fontWeight: FontWeight.w900),
                  ),
                ),
              ),
            ],
          ),
        ),
        if (panelResult != null) ...[
          const SizedBox(height: 12),
          AdminGlassCard(
            borderColor: kCyberCyan,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  "🟢 ${green.length} manageable  •  🔴 ${red.length} blocked",
                  style: const TextStyle(
                      color: kCyberCyan,
                      fontWeight: FontWeight.w900,
                      fontSize: 13),
                ),
                const SizedBox(height: 6),
                Text(
                  "Target: ${panel['target_origin'] ?? '-'}",
                  style: const TextStyle(color: Colors.white70, fontSize: 11),
                ),
                Text(
                  "Balance: ${panel['balance_before'] ?? '--'} → ${panel['balance_after'] ?? '--'}  (diff ${panel['balance_diff'] ?? '--'})",
                  style: const TextStyle(color: kElectricEmerald, fontSize: 11),
                ),
                const Divider(height: 18),
                ...green.take(6).map((entry) {
                  final m = entry is Map ? entry : const {};
                  return Padding(
                    padding: const EdgeInsets.only(bottom: 4),
                    child: Text(
                      "🟢 ${m['capability'] ?? m['id'] ?? ''} • HTTP ${m['http_status'] ?? '--'} • ${m['endpoint'] ?? ''}",
                      style: const TextStyle(
                          color: kElectricEmerald, fontSize: 10.5),
                    ),
                  );
                }),
                ...red.take(6).map((entry) {
                  final m = entry is Map ? entry : const {};
                  return Padding(
                    padding: const EdgeInsets.only(bottom: 4),
                    child: Text(
                      "🔴 ${m['capability'] ?? m['id'] ?? ''} • HTTP ${m['http_status'] ?? '--'} • ${m['reason'] ?? 'blocked'}",
                      style: const TextStyle(
                          color: kAlertCrimson, fontSize: 10.5),
                    ),
                  );
                }),
                if (rows.isNotEmpty) ...[
                  const Divider(height: 18),
                  Text(
                    "⚠️ Exposed users: ${exposed['total_exposed_count']} @ ${exposed['endpoint']}",
                    style: const TextStyle(
                        color: kAlertCrimson,
                        fontWeight: FontWeight.w800,
                        fontSize: 11),
                  ),
                  ...rows.take(6).map((row) {
                    final m = row is Map ? row : const {};
                    return Text(
                      "• ${m['user_id'] ?? '--'} | ${m['name'] ?? '--'} | ${m['masked_phone'] ?? '--'} | balance ${m['balance'] ?? '--'}",
                      style:
                          const TextStyle(color: Colors.white54, fontSize: 10),
                    );
                  }),
                ],
              ],
            ),
          ),
        ],
      ],
    );
  }

  Color _providerColor(String provider) {
    switch (provider) {
      case 'gemini':
        return kElectricEmerald;
      case 'openrouter':
        return kAlertCrimson;
      case 'mistral':
        return const Color(0xFFFF8A00);
      case 'groq':
      case 'cerebras':
      default:
        return kCyberCyan;
    }
  }

  Future<void> loadAiVault() async {
    final pin = pinCtrl.text.trim();
    if (pin.isEmpty) return;
    setState(() => aiVaultLoading = true);
    try {
      final res = await http
          .get(Uri.parse("$_apiBase/api/admin/ai-keys?pin=${Uri.encodeQueryComponent(pin)}"))
          .timeout(const Duration(seconds: 30));
      final decoded = jsonDecode(res.body);
      if (res.statusCode >= 400) {
        throw Exception(decoded is Map
            ? (decoded['detail'] ?? 'HTTP ${res.statusCode}')
            : 'HTTP ${res.statusCode}');
      }
      setState(() {
        aiVaultProviders = (decoded['providers'] as List?) ?? [];
        aiVaultKeys = (decoded['keys'] as List?) ?? [];
      });
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(e.toString())));
      }
    } finally {
      if (mounted) setState(() => aiVaultLoading = false);
    }
  }

  Future<void> _submitAiVaultKey(
    Map provider,
    String apiKey,
    String label,
    String tier,
    String model,
  ) async {
    final pin = pinCtrl.text.trim();
    final res = await http
        .post(
          Uri.parse("$_apiBase/api/admin/ai-keys?pin=${Uri.encodeQueryComponent(pin)}"),
          headers: {'Content-Type': 'application/json'},
          body: jsonEncode({
            'provider': provider['provider'],
            'api_key': apiKey,
            'label': label,
            'tier': tier,
            'model_name': model,
          }),
        )
        .timeout(const Duration(seconds: 45));
    final decoded = jsonDecode(res.body);
    if (res.statusCode >= 400) {
      throw Exception(decoded is Map
          ? (decoded['detail'] ?? 'HTTP ${res.statusCode}')
          : 'HTTP ${res.statusCode}');
    }
    await loadAiVault();
  }

  Future<void> _showAddAiKeyDialog(Map provider) async {
    final keyCtrl = TextEditingController();
    final labelCtrl = TextEditingController();
    final models = ((provider['models'] as List?) ?? []).map((e) => e.toString()).toList();
    String tier = (provider['default_tier'] ?? 'free_daily').toString();
    String model = models.isNotEmpty ? models.first : '';
    await showDialog<void>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDialog) => AlertDialog(
          backgroundColor: kMidnightNavy,
          title: Text(
            "${provider['label'] ?? provider['provider']} • Add Key",
            style: const TextStyle(color: kElectricEmerald, fontSize: 15),
          ),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                TextField(
                  controller: keyCtrl,
                  obscureText: true,
                  style: const TextStyle(color: Colors.white),
                  decoration: const InputDecoration(
                    labelText: "API Key",
                    hintText: "Paste provider API key",
                  ),
                ),
                TextField(
                  controller: labelCtrl,
                  style: const TextStyle(color: Colors.white),
                  decoration: const InputDecoration(labelText: "Label (optional)"),
                ),
                const SizedBox(height: 10),
                DropdownButtonFormField<String>(
                  value: tier,
                  dropdownColor: kMidnightNavy,
                  style: const TextStyle(color: Colors.white),
                  decoration: const InputDecoration(labelText: "Tier"),
                  items: const [
                    DropdownMenuItem(value: "free_always", child: Text("🆓 Always-Free")),
                    DropdownMenuItem(value: "free_daily", child: Text("⏳ Daily-Free")),
                    DropdownMenuItem(value: "paid_pro", child: Text("💳 Paid/Pro")),
                  ],
                  onChanged: (v) {
                    if (v != null) setDialog(() => tier = v);
                  },
                ),
                if (models.isNotEmpty)
                  DropdownButtonFormField<String>(
                    value: model,
                    dropdownColor: kMidnightNavy,
                    style: const TextStyle(color: Colors.white),
                    decoration: const InputDecoration(labelText: "Model"),
                    items: models
                        .map((m) => DropdownMenuItem(value: m, child: Text(m)))
                        .toList(),
                    onChanged: (v) {
                      if (v != null) setDialog(() => model = v);
                    },
                  ),
              ],
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(ctx),
              child: const Text("Cancel"),
            ),
            FilledButton(
              onPressed: () async {
                try {
                  await _submitAiVaultKey(
                      provider, keyCtrl.text.trim(), labelCtrl.text.trim(), tier, model);
                  if (ctx.mounted) Navigator.pop(ctx);
                } catch (e) {
                  if (ctx.mounted) {
                    ScaffoldMessenger.of(ctx)
                        .showSnackBar(SnackBar(content: Text(e.toString())));
                  }
                }
              },
              child: const Text("Save Key"),
            ),
          ],
        ),
      ),
    );
    keyCtrl.dispose();
    labelCtrl.dispose();
  }

  Future<void> _testAiVaultKey(int id) async {
    try {
      final res = await http
          .post(Uri.parse(
              "$_apiBase/api/admin/ai-keys/$id/test?pin=${Uri.encodeQueryComponent(pinCtrl.text.trim())}"))
          .timeout(const Duration(seconds: 40));
      final decoded = jsonDecode(res.body);
      final msg = decoded is Map
          ? (decoded['ok'] == true
              ? "✅ ${decoded['provider']} replied: ${decoded['reply'] ?? 'OK'}"
              : "❌ ${decoded['provider']} HTTP ${decoded['status']}: ${decoded['error'] ?? 'failed'}")
          : "HTTP ${res.statusCode}";
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg)));
      }
      await loadAiVault();
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(e.toString())));
      }
    }
  }

  Future<void> _toggleAiVaultKey(int id, bool next) async {
    try {
      await http
          .patch(Uri.parse(
              "$_apiBase/api/admin/ai-keys/$id/toggle?pin=${Uri.encodeQueryComponent(pinCtrl.text.trim())}&is_active=$next"))
          .timeout(const Duration(seconds: 30));
      await loadAiVault();
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(e.toString())));
      }
    }
  }

  Future<void> _deleteAiVaultKey(int id) async {
    try {
      await http
          .delete(Uri.parse(
              "$_apiBase/api/admin/ai-keys/$id?pin=${Uri.encodeQueryComponent(pinCtrl.text.trim())}"))
          .timeout(const Duration(seconds: 30));
      await loadAiVault();
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(e.toString())));
      }
    }
  }

  Widget _buildAiVaultTab() {
    if (!_aiVaultLoadedOnce && pinCtrl.text.trim().isNotEmpty) {
      _aiVaultLoadedOnce = true;
      WidgetsBinding.instance.addPostFrameCallback((_) => loadAiVault());
    }
    return ListView(
      padding: const EdgeInsets.fromLTRB(14, 14, 14, 24),
      children: [
        Row(
          children: [
            const Expanded(
              child: Text(
                "🔑 AI Keys Vault (5 Providers)",
                style: TextStyle(
                    color: kElectricEmerald,
                    fontWeight: FontWeight.w900,
                    fontSize: 16),
              ),
            ),
            IconButton(
              onPressed: aiVaultLoading ? null : loadAiVault,
              icon: const Icon(Icons.refresh_rounded, color: kCyberCyan),
            ),
          ],
        ),
        const Text(
          "Keys are encrypted at rest and only a masked preview is returned. Admin PIN required.",
          style: TextStyle(color: Colors.white70, fontSize: 11),
        ),
        if (aiVaultLoading)
          const Padding(
            padding: EdgeInsets.symmetric(vertical: 8),
            child: LinearProgressIndicator(minHeight: 2, color: kElectricEmerald),
          ),
        const SizedBox(height: 10),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: aiVaultProviders.map((raw) {
            final provider = raw is Map ? Map<String, dynamic>.from(raw) : <String, dynamic>{};
            final name = (provider['provider'] ?? '').toString();
            final color = _providerColor(name);
            final models = (provider['models'] as List?) ?? const [];
            return SizedBox(
              width: 300,
              child: AdminGlassCard(
                borderColor: color,
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      "${provider['label'] ?? name}",
                      style: TextStyle(
                          color: color, fontWeight: FontWeight.w900, fontSize: 13),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      models.join(" • "),
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(color: Colors.white54, fontSize: 9.5),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      "Configured ${provider['configured_count'] ?? 0} • Active ${provider['active_count'] ?? 0}",
                      style: const TextStyle(color: Colors.white70, fontSize: 10),
                    ),
                    const SizedBox(height: 6),
                    SizedBox(
                      width: double.infinity,
                      child: FilledButton.icon(
                        style: FilledButton.styleFrom(
                          backgroundColor: color,
                          foregroundColor: kObsidianBg,
                          padding: const EdgeInsets.symmetric(vertical: 8),
                        ),
                        onPressed: () => _showAddAiKeyDialog(provider),
                        icon: const Icon(Icons.add_rounded, size: 15),
                        label: const Text(
                          "Add / Paste Key",
                          style: TextStyle(fontSize: 10.5, fontWeight: FontWeight.w900),
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            );
          }).toList(),
        ),
        const Divider(height: 24),
        if (aiVaultKeys.isEmpty)
          const Text(
            "No AI keys added yet. Deterministic fallback is active.",
            style: TextStyle(color: Colors.white54, fontSize: 11),
          )
        else
          ...aiVaultKeys.map((raw) {
            final key = raw is Map ? Map<String, dynamic>.from(raw) : <String, dynamic>{};
            final id = int.tryParse((key['id'] ?? '').toString()) ?? 0;
            final active = key['is_active'] == true;
            final color = _providerColor((key['provider'] ?? '').toString());
            return Padding(
              padding: const EdgeInsets.only(bottom: 8),
              child: AdminGlassCard(
                borderColor: active ? color : Colors.white24,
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
                                "${key['provider']} • ${key['label'] ?? ''}",
                                style: TextStyle(
                                    color: color,
                                    fontWeight: FontWeight.w900,
                                    fontSize: 12.5),
                              ),
                              Text(
                                "${key['api_key_masked'] ?? ''}",
                                style: const TextStyle(
                                    color: Colors.white70,
                                    fontSize: 11,
                                    fontFamily: "monospace"),
                              ),
                              Text(
                                "tier ${key['tier']} • ${key['model_name']} • ${key['last_status']}",
                                style: const TextStyle(
                                    color: Colors.white38, fontSize: 9.5),
                              ),
                            ],
                          ),
                        ),
                        Switch(
                          value: active,
                          activeColor: kElectricEmerald,
                          onChanged: (v) => _toggleAiVaultKey(id, v),
                        ),
                      ],
                    ),
                    Row(
                      children: [
                        TextButton.icon(
                          onPressed: () => _testAiVaultKey(id),
                          icon: const Icon(Icons.bolt_rounded, size: 15),
                          label: const Text("Test Key",
                              style: TextStyle(fontSize: 10.5)),
                        ),
                        TextButton.icon(
                          onPressed: () => _deleteAiVaultKey(id),
                          icon: const Icon(Icons.delete_outline_rounded,
                              size: 15, color: kAlertCrimson),
                          label: const Text("Delete",
                              style: TextStyle(
                                  fontSize: 10.5, color: kAlertCrimson)),
                        ),
                      ],
                    ),
                  ],
                ),
              ),
            );
          }),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    if (!unlocked) {
      return Scaffold(
        body: Container(
          decoration: const BoxDecoration(
            gradient: RadialGradient(
              center: Alignment(0, -0.5),
              radius: 1.3,
              colors: [Color(0xFF1F0E1C), kMidnightNavy, kObsidianBg],
            ),
          ),
          child: SafeArea(
            child: Center(
              child: SingleChildScrollView(
                padding: const EdgeInsets.all(24),
                child: AdminGlassCard(
                  borderColor: kAlertCrimson,
                  padding: const EdgeInsets.all(24),
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      const KavachAdminShieldLogo(size: 76),
                      const SizedBox(height: 14),
                      const Text(
                        "KavachScan Pro Max",
                        style: TextStyle(
                            fontSize: 20, fontWeight: FontWeight.w800),
                      ),
                      const SizedBox(height: 4),
                      const Text(
                        "RED-ALERT MASTER ADMIN CONTROL",
                        style: TextStyle(
                          fontSize: 11,
                          fontWeight: FontWeight.bold,
                          letterSpacing: 1.5,
                          color: kAlertCrimson,
                        ),
                      ),
                      const SizedBox(height: 16),
                      TextField(
                        controller: apiBaseCtrl,
                        style: const TextStyle(fontSize: 11.5),
                        decoration: InputDecoration(
                          prefixIcon: const Icon(Icons.cloud_outlined,
                              color: kCyberCyan),
                          labelText: "Backend Server URL",
                          filled: true,
                          fillColor: const Color(0x6606090F),
                          border: OutlineInputBorder(
                            borderRadius: BorderRadius.circular(14),
                          ),
                        ),
                      ),
                      const SizedBox(height: 12),
                      TextField(
                        controller: pinCtrl,
                        obscureText: true,
                        decoration: InputDecoration(
                          prefixIcon: const Icon(Icons.key_rounded,
                              color: kAlertCrimson),
                          labelText: "Enter Master Admin PIN / Password",
                          filled: true,
                          fillColor: const Color(0x6606090F),
                          border: OutlineInputBorder(
                            borderRadius: BorderRadius.circular(14),
                          ),
                        ),
                        onSubmitted: (_) => fetchAdminData(),
                      ),
                      const SizedBox(height: 6),
                      const Align(
                        alignment: Alignment.centerLeft,
                        child: Text(
                          "Protected by server-configured Master Admin PIN",
                          style: TextStyle(fontSize: 11.5, color: Colors.white60),
                        ),
                      ),
                      if (authError != null) ...[
                        const SizedBox(height: 10),
                        Text(
                          authError!,
                          style: const TextStyle(
                              color: kAlertCrimson, fontSize: 12),
                        ),
                      ],
                      const SizedBox(height: 18),
                      SizedBox(
                        width: double.infinity,
                        child: FilledButton.icon(
                          style: FilledButton.styleFrom(
                            backgroundColor: kAlertCrimson,
                            foregroundColor: Colors.white,
                            padding: const EdgeInsets.symmetric(vertical: 14),
                          ),
                          onPressed: loading ? null : fetchAdminData,
                          icon: const Icon(Icons.lock_open_rounded),
                          label: Text(
                            loading
                                ? "Verifying PIN..."
                                : "Unlock Master Admin Panel",
                            style:
                                const TextStyle(fontWeight: FontWeight.w800),
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ),
          ),
        ),
      );
    }

    return DefaultTabController(
      length: 7,
      child: Scaffold(
        backgroundColor: kObsidianBg,
        appBar: AppBar(
          backgroundColor:
              emergencyLockdown ? const Color(0xFF3A0A18) : kMidnightNavy,
          title: Row(
            children: [
              const KavachAdminShieldLogo(size: 28),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  emergencyLockdown
                      ? "🚨 LOCKDOWN ACTIVE — Admin"
                      : "KavachScan Master Admin",
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(fontWeight: FontWeight.w800, fontSize: 16),
                ),
              ),
            ],
          ),
          actions: [
            IconButton(
              tooltip: "Toggle Emergency Lockdown",
              icon: Icon(
                emergencyLockdown
                    ? Icons.lock_rounded
                    : Icons.shield_outlined,
                color: emergencyLockdown ? kAlertCrimson : kElectricEmerald,
              ),
              onPressed: () => toggleEmergencyLockdown(!emergencyLockdown),
            ),
            IconButton(
              icon: const Icon(Icons.refresh_rounded, color: kCyberCyan),
              onPressed: fetchAdminData,
            ),
          ],
          bottom: TabBar(
            isScrollable: true,
            indicatorColor: kElectricEmerald,
            labelColor: kElectricEmerald,
            tabs: [
              Tab(text: "1. RED ALERTS (${redAlerts.length})"),
              Tab(text: "2. Users & Logs (${users.length})"),
              const Tab(text: "3. AI API Keys & Model"),
              const Tab(text: "4. Watchdog, Lockdown & VIP"),
              Tab(text: "5. Client Radar & Issues (${clientActivityEvents.length})"),
              const Tab(text: "6. Target PoC Panel"),
              const Tab(text: "7. AI Keys Vault"),
            ],
          ),
        ),
        body: Container(
          decoration: const BoxDecoration(
            gradient: RadialGradient(
              center: Alignment(0, -0.5),
              radius: 1.3,
              colors: [Color(0xFF0E2231), kMidnightNavy, kObsidianBg],
            ),
          ),
          child: TabBarView(
            children: [
              // TAB 1: RED ALERTS FEED
              Column(
                children: [
                  AdminOtaBanner(ota: adminOta),
                  Padding(
                    padding: const EdgeInsets.fromLTRB(14, 12, 14, 4),
                    child: AdminGlassCard(
                      padding: const EdgeInsets.symmetric(
                          horizontal: 14, vertical: 6),
                      borderColor:
                          emergencyLockdown ? kAlertCrimson : kElectricEmerald,
                      child: SwitchListTile(
                        contentPadding: EdgeInsets.zero,
                        value: emergencyLockdown,
                        activeColor: kAlertCrimson,
                        onChanged: toggleEmergencyLockdown,
                        title: const Text(
                          "Emergency Under-Attack Lockdown",
                          style: TextStyle(
                              fontWeight: FontWeight.w800, fontSize: 13.5),
                        ),
                        subtitle: Text(
                          emergencyLockdown
                              ? "LOCKED: All public client scans paused (503)"
                              : "Normal Operations: All scanner APIs online",
                          style: const TextStyle(fontSize: 11),
                        ),
                      ),
                    ),
                  ),
                  Expanded(
                    child: redAlerts.isEmpty
                        ? const Center(
                            child: Text(
                              "Zero Red Alerts — All recent scans are 100% clean.",
                              style: TextStyle(color: kElectricEmerald),
                            ),
                          )
                        : ListView.builder(
                            padding: const EdgeInsets.all(14),
                            itemCount: redAlerts.length,
                            itemBuilder: (_, i) {
                              final a = redAlerts[i];
                              final bugs =
                                  (a["findings"] as List<dynamic>?) ?? [];
                              final pdfUrl =
                                  "$_apiBase/api/admin/export-pdf/${a['id']}?pin=${pinCtrl.text.trim()}";
                              return Padding(
                                padding: const EdgeInsets.only(bottom: 12),
                                child: AdminGlassCard(
                                  borderColor: kAlertCrimson,
                                  padding: EdgeInsets.zero,
                                  child: ExpansionTile(
                                    leading: const Icon(
                                      Icons.warning_amber_rounded,
                                      color: kAlertCrimson,
                                      size: 30,
                                    ),
                                    title: Text(
                                      "${a["target_name"]} (${a["target_type"]})",
                                      style: const TextStyle(
                                          fontWeight: FontWeight.w800),
                                    ),
                                    subtitle: Text(
                                      "By: ${a["user_name"]} | ${a["user_mobile"]}\nEmail: ${a["user_email"]} | Score: ${a["security_score"]}/100",
                                      style: const TextStyle(fontSize: 12),
                                    ),
                                    trailing: IconButton(
                                      tooltip: "Copy PDF Export URL",
                                      icon: const Icon(
                                          Icons.picture_as_pdf_rounded,
                                          color: kCyberCyan),
                                      onPressed: () {
                                        Clipboard.setData(
                                            ClipboardData(text: pdfUrl));
                                        ScaffoldMessenger.of(context)
                                            .showSnackBar(
                                          const SnackBar(
                                            content: Text(
                                                "PDF Report Download URL Copied ✅"),
                                          ),
                                        );
                                      },
                                    ),
                                    children: bugs
                                        .map(
                                          (b) => ListTile(
                                            title: Text(
                                              "[${b["severity"]}] ${b["title_hi"] ?? b["title_en"]}",
                                              style: const TextStyle(
                                                fontWeight: FontWeight.bold,
                                                fontSize: 13,
                                              ),
                                            ),
                                            subtitle: Text(
                                              "Location: ${b["exact_location"]}\n${b["attack_risk_hi"] ?? b["attack_risk_en"]}",
                                              style:
                                                  const TextStyle(fontSize: 12),
                                            ),
                                            trailing: IconButton(
                                              icon: const Icon(
                                                Icons.volume_up_rounded,
                                                color: kCyberCyan,
                                              ),
                                              onPressed: () =>
                                                  showVoiceAlertModal(
                                                Map<String, dynamic>.from(
                                                    b as Map),
                                              ),
                                            ),
                                          ),
                                        )
                                        .toList(),
                                  ),
                                ),
                              );
                            },
                          ),
                  ),
                ],
              ),

              // TAB 2: REGISTERED USERS & SCAN LOGS
              ListView.builder(
                padding: const EdgeInsets.all(14),
                itemCount: users.length,
                itemBuilder: (_, i) {
                  final u = users[i];
                  return Padding(
                    padding: const EdgeInsets.only(bottom: 10),
                    child: AdminGlassCard(
                      padding: const EdgeInsets.all(8),
                      child: ListTile(
                        leading: const CircleAvatar(
                          backgroundColor: Color(0x2400F5A0),
                          child: Icon(Icons.person_rounded,
                              color: kElectricEmerald),
                        ),
                        title: Text(
                          "${u["full_name"]} • ${u["mobile"]}",
                          style: const TextStyle(fontWeight: FontWeight.bold),
                        ),
                        subtitle: Text(
                          "Email: ${u["email"]}\nRed-Alert Scans: ${u["vulnerable_scans_count"]} | Daily Used: ${u["daily_scans_used"] ?? 0} | VIP: ${u["is_vip"] == true ? 'YES 👑' : 'Free'}",
                        ),
                      ),
                    ),
                  );
                },
              ),

              // TAB 3: 3-KEY AI API MANAGER & MODEL SWITCHER
              ListView(
                padding: const EdgeInsets.all(16),
                children: [
                  AdminGlassCard(
                    borderColor: kCyberCyan,
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        const Text(
                          "Dynamic 3-Slot AI Key Manager (No-Rebuild Failover)",
                          style: TextStyle(
                            fontSize: 16,
                            fontWeight: FontWeight.w800,
                            color: kElectricEmerald,
                          ),
                        ),
                        const SizedBox(height: 6),
                        const Text(
                          "Keys are stored securely on the backend and masked as ••••••••. Slot 1 automatically fails over to Slot 2 & Slot 3.",
                          style: TextStyle(fontSize: 12, color: Colors.white70),
                        ),
                        const SizedBox(height: 12),
                        ...keySlots.map(
                          (slot) => Card(
                            color: const Color(0xFF0B1422),
                            child: ListTile(
                              dense: true,
                              leading: Icon(
                                Icons.vpn_key_rounded,
                                color: slot["active"] == true
                                    ? kElectricEmerald
                                    : Colors.grey,
                              ),
                              title: Text("${slot['name']}"),
                              subtitle: Text(
                                "Server Status: ${slot['masked']}",
                                style:
                                    const TextStyle(fontFamily: 'monospace'),
                              ),
                            ),
                          ),
                        ),
                        const SizedBox(height: 12),
                        TextField(
                          controller: key1Ctrl,
                          obscureText: true,
                          decoration: const InputDecoration(
                            labelText: "Update Primary AI API Key (Slot 1)",
                            hintText: "•••••••• (Leave blank to keep current)",
                            border: OutlineInputBorder(),
                          ),
                        ),
                        const SizedBox(height: 10),
                        TextField(
                          controller: key2Ctrl,
                          obscureText: true,
                          decoration: const InputDecoration(
                            labelText:
                                "Update Backup AI Key 2 (Auto-Failover Slot 2)",
                            hintText: "•••••••• (Leave blank to keep current)",
                            border: OutlineInputBorder(),
                          ),
                        ),
                        const SizedBox(height: 10),
                        TextField(
                          controller: key3Ctrl,
                          obscureText: true,
                          decoration: const InputDecoration(
                            labelText:
                                "Update Backup AI Key 3 (Auto-Failover Slot 3)",
                            hintText: "•••••••• (Leave blank to keep current)",
                            border: OutlineInputBorder(),
                          ),
                        ),
                        const SizedBox(height: 14),
                        DropdownButtonFormField<String>(
                          value: activeAiModel,
                          decoration: const InputDecoration(
                            labelText: "Active AI Security Expert Model",
                            border: OutlineInputBorder(),
                          ),
                          items: const [
                            DropdownMenuItem(
                              value: "gemini-2.5-flash",
                              child: Text(
                                  "gemini-2.5-flash (Fast Hinglish Copilot)"),
                            ),
                            DropdownMenuItem(
                              value: "gemini-2.5-pro",
                              child: Text(
                                  "gemini-2.5-pro (Deep Security Reasoning)"),
                            ),
                            DropdownMenuItem(
                              value: "gemini-3.1-flash-lite",
                              child: Text(
                                  "gemini-3.1-flash-lite (Ultra Low Latency)"),
                            ),
                            DropdownMenuItem(
                              value: "gemini-4-hydrogen",
                              child: Text(
                                  "gemini-4-hydrogen (Default Server Alias)"),
                            ),
                          ],
                          onChanged: (v) {
                            if (v != null) setState(() => activeAiModel = v);
                          },
                        ),
                        const SizedBox(height: 10),
                        SwitchListTile(
                          value: failoverEnabled,
                          activeColor: kElectricEmerald,
                          onChanged: (v) =>
                              setState(() => failoverEnabled = v),
                          title: const Text(
                              "Automatic 3-Key Failover (Zero Downtime)"),
                        ),
                        if (configStatusMsg != null) ...[
                          const SizedBox(height: 8),
                          Text(
                            configStatusMsg!,
                            style: const TextStyle(
                              color: kElectricEmerald,
                              fontWeight: FontWeight.bold,
                            ),
                          ),
                        ],
                        if (aiTestResultLabel != null) ...[
                          const SizedBox(height: 8),
                          Text(
                            aiTestResultLabel!,
                            style: const TextStyle(
                              color: kCyberCyan,
                              fontWeight: FontWeight.bold,
                            ),
                          ),
                        ],
                        const SizedBox(height: 12),
                        Row(
                          children: [
                            Expanded(
                              child: FilledButton.icon(
                                style: FilledButton.styleFrom(
                                  backgroundColor: kElectricEmerald,
                                  foregroundColor: Colors.black,
                                ),
                                onPressed: savingConfig
                                    ? null
                                    : saveAiAndSystemConfig,
                                icon: const Icon(Icons.save_rounded),
                                label: Text(
                                  savingConfig
                                      ? "Saving..."
                                      : "Save AI Config",
                                  style: const TextStyle(
                                      fontWeight: FontWeight.w800),
                                ),
                              ),
                            ),
                            const SizedBox(width: 10),
                            Expanded(
                              child: OutlinedButton.icon(
                                style: OutlinedButton.styleFrom(
                                  foregroundColor: kCyberCyan,
                                  side: const BorderSide(color: kCyberCyan),
                                ),
                                onPressed:
                                    testingAi ? null : testAiConnectionLive,
                                icon: const Icon(Icons.bolt_rounded),
                                label: Text(testingAi
                                    ? "Testing..."
                                    : "Test API Connection"),
                              ),
                            ),
                          ],
                        ),
                      ],
                    ),
                  ),
                ],
              ),

              // TAB 4: 24x7 WATCHDOG, QUOTA & VIP LICENSE GENERATOR
              ListView(
                padding: const EdgeInsets.all(16),
                children: [
                  AdminGlassCard(
                    borderColor: kElectricEmerald,
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        const Text(
                          "24×7 Autonomous Watchdog & Telegram Alerts",
                          style: TextStyle(
                            fontSize: 16,
                            fontWeight: FontWeight.w800,
                            color: kElectricEmerald,
                          ),
                        ),
                        const SizedBox(height: 10),
                        TextField(
                          controller: telegramChatIdCtrl,
                          decoration: const InputDecoration(
                            labelText:
                                "Telegram Admin Chat ID (for Instant Red-Alert Push)",
                            hintText: "e.g. 123456789",
                            border: OutlineInputBorder(),
                          ),
                        ),
                        const SizedBox(height: 10),
                        TextField(
                          controller: watchdogTargetsCtrl,
                          decoration: const InputDecoration(
                            labelText:
                                "24×7 Watchdog Monitored URLs (Comma-separated)",
                            border: OutlineInputBorder(),
                          ),
                        ),
                        const SizedBox(height: 10),
                        SwitchListTile(
                          contentPadding: EdgeInsets.zero,
                          value: vipPaywallEnabled,
                          activeColor: kElectricEmerald,
                          onChanged: (v) =>
                              setState(() => vipPaywallEnabled = v),
                          title: const Text(
                              "Enforce Daily Free Scan Quota & VIP Paywall"),
                          subtitle: Text(
                              "Free daily scans per user: $dailyFreeScans"),
                        ),
                        Row(
                          children: [
                            Expanded(
                              child: FilledButton.icon(
                                style: FilledButton.styleFrom(
                                  backgroundColor: kElectricEmerald,
                                  foregroundColor: Colors.black,
                                ),
                                onPressed: savingConfig
                                    ? null
                                    : saveAiAndSystemConfig,
                                icon: const Icon(Icons.save_rounded),
                                label: const Text("Save Watchdog",
                                    style: TextStyle(
                                        fontWeight: FontWeight.bold)),
                              ),
                            ),
                            const SizedBox(width: 10),
                            Expanded(
                              child: OutlinedButton.icon(
                                style: OutlinedButton.styleFrom(
                                  foregroundColor: kCyberCyan,
                                  side: const BorderSide(color: kCyberCyan),
                                ),
                                onPressed: testingWatchdog
                                    ? null
                                    : runLiveWatchdogTest,
                                icon: const Icon(Icons.radar_rounded),
                                label: Text(testingWatchdog
                                    ? "Probing..."
                                    : "Run Watchdog Now"),
                              ),
                            ),
                          ],
                        ),
                        if (watchdogSummary != null) ...[
                          const SizedBox(height: 8),
                          Text(
                            watchdogSummary!,
                            style: const TextStyle(
                                color: kElectricEmerald, fontSize: 12),
                          ),
                        ],
                      ],
                    ),
                  ),
                  const SizedBox(height: 16),
                  AdminGlassCard(
                    borderColor: kCyberCyan,
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        const Text(
                          "Client App License & Remote Key Controller",
                          style: TextStyle(
                            fontSize: 15,
                            fontWeight: FontWeight.w800,
                            color: kCyberCyan,
                          ),
                        ),
                        const SizedBox(height: 8),
                        Row(
                          children: [
                            Expanded(
                              child: DropdownButtonFormField<String>(
                                value: selectedLicensePlan,
                                dropdownColor: kMidnightNavy,
                                decoration: const InputDecoration(
                                  labelText: "Plan",
                                  isDense: true,
                                  border: OutlineInputBorder(),
                                ),
                                items: [
                                  "Trial",
                                  "Per-Scan Credits",
                                  "Monthly Pro",
                                  "Yearly Pro"
                                ]
                                    .map((p) => DropdownMenuItem(
                                        value: p,
                                        child: Text(p,
                                            style:
                                                const TextStyle(fontSize: 12))))
                                    .toList(),
                                onChanged: (v) {
                                  if (v != null) {
                                    setState(() => selectedLicensePlan = v);
                                  }
                                },
                              ),
                            ),
                            const SizedBox(width: 8),
                            SizedBox(
                              width: 90,
                              child: TextField(
                                controller: licenseCreditsCtrl,
                                keyboardType: TextInputType.number,
                                style: const TextStyle(fontSize: 12),
                                decoration: const InputDecoration(
                                  labelText: "Credits",
                                  isDense: true,
                                  border: OutlineInputBorder(),
                                ),
                              ),
                            ),
                          ],
                        ),
                        const SizedBox(height: 8),
                        Row(
                          children: [
                            Expanded(
                              child: TextField(
                                controller: licenseClientCtrl,
                                style: const TextStyle(fontSize: 12),
                                decoration: const InputDecoration(
                                  labelText: "Client Name / Note (Optional)",
                                  isDense: true,
                                  border: OutlineInputBorder(),
                                ),
                              ),
                            ),
                            const SizedBox(width: 8),
                            FilledButton.icon(
                              style: FilledButton.styleFrom(
                                backgroundColor: kCyberCyan,
                                foregroundColor: Colors.black,
                              ),
                              onPressed: _createPlanLicenseKey,
                              icon: const Icon(Icons.add, size: 18),
                              label: const Text("Issue Key",
                                  style:
                                      TextStyle(fontWeight: FontWeight.bold)),
                            ),
                          ],
                        ),
                        const SizedBox(height: 10),
                        ...vipKeys.map((k) {
                          final km = Map<String, dynamic>.from(k as Map);
                          final st = (km["status"] ?? "Active").toString();
                          final isSuspended = st == "Suspended";
                          return Card(
                            color: const Color(0xFF0A1422),
                            child: Padding(
                              padding: const EdgeInsets.all(10),
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  Row(
                                    mainAxisAlignment:
                                        MainAxisAlignment.spaceBetween,
                                    children: [
                                      Expanded(
                                        child: Text(
                                          "${km['key']}",
                                          style: TextStyle(
                                            fontFamily: 'monospace',
                                            fontWeight: FontWeight.bold,
                                            color: isSuspended
                                                ? kAlertCrimson
                                                : kElectricEmerald,
                                          ),
                                        ),
                                      ),
                                      Container(
                                        padding: const EdgeInsets.symmetric(
                                            horizontal: 8, vertical: 2),
                                        decoration: BoxDecoration(
                                          borderRadius:
                                              BorderRadius.circular(10),
                                          color: (isSuspended
                                                  ? kAlertCrimson
                                                  : kElectricEmerald)
                                              .withOpacity(0.18),
                                        ),
                                        child: Text(
                                          "$st • ${km['plan'] ?? 'Pro'}",
                                          style: TextStyle(
                                            fontSize: 10,
                                            fontWeight: FontWeight.bold,
                                            color: isSuspended
                                                ? kAlertCrimson
                                                : kElectricEmerald,
                                          ),
                                        ),
                                      ),
                                    ],
                                  ),
                                  const SizedBox(height: 4),
                                  Text(
                                    "Quota: ${km['credits_limit'] ?? 100} • Uses: ${km['usage_count'] ?? 0} • ${km['redeemed_by'] != null ? 'Client: ${km['redeemed_by']}' : (km['assigned_to'] != null && km['assigned_to'].toString().isNotEmpty ? 'For: ${km['assigned_to']}' : 'Unclaimed')}",
                                    style: const TextStyle(
                                        fontSize: 11, color: Colors.white70),
                                  ),
                                  const SizedBox(height: 6),
                                  Wrap(
                                    spacing: 6,
                                    children: [
                                      OutlinedButton(
                                        onPressed: () =>
                                            _toggleLicenseKeyStatus(
                                                km["key"].toString(),
                                                isSuspended
                                                    ? "activate"
                                                    : "suspend"),
                                        child: Text(
                                          isSuspended ? "Activate" : "Suspend",
                                          style: const TextStyle(fontSize: 11),
                                        ),
                                      ),
                                      OutlinedButton(
                                        onPressed: () =>
                                            _toggleLicenseKeyStatus(
                                                km["key"].toString(), "renew"),
                                        child: const Text("Renew +50",
                                            style: TextStyle(fontSize: 11)),
                                      ),
                                      IconButton(
                                        icon: const Icon(Icons.copy_rounded,
                                            size: 18, color: kCyberCyan),
                                        onPressed: () {
                                          Clipboard.setData(ClipboardData(
                                              text: km["key"].toString()));
                                          ScaffoldMessenger.of(context)
                                              .showSnackBar(
                                            SnackBar(
                                                content: Text(
                                                    "Copied ${km['key']}")),
                                          );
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
                  ),
                ],
              ),

              // TAB 5: LIVE CLIENT RADAR, QUESTIONS & ISSUE TRACKER
              ListView(
                padding: const EdgeInsets.all(14),
                children: [
                  AdminGlassCard(
                    borderColor: kCyberCyan,
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        const Text(
                          "Web Admin Control Panel (/control-panel)",
                          style: TextStyle(
                              fontWeight: FontWeight.w800,
                              color: kCyberCyan,
                              fontSize: 13.5),
                        ),
                        const SizedBox(height: 3),
                        const SelectableText(
                          "https://kavachscan-pro-api-production.up.railway.app/control-panel",
                          style: TextStyle(
                              fontFamily: 'monospace',
                              fontSize: 11,
                              color: Colors.white70),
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
                                onPressed: () {
                                  const cpUrl =
                                      "https://kavachscan-pro-api-production.up.railway.app/control-panel";
                                  Clipboard.setData(
                                      const ClipboardData(text: cpUrl));
                                  ScaffoldMessenger.of(context).showSnackBar(
                                    const SnackBar(
                                      content: Text(
                                          "Web Admin Control Panel URL Copied ✅"),
                                    ),
                                  );
                                },
                                icon: const Icon(Icons.copy_rounded, size: 15),
                                label: const Text("Copy Web Admin URL",
                                    style: TextStyle(fontSize: 11.5)),
                              ),
                            ),
                            const SizedBox(width: 8),
                            Expanded(
                              child: FilledButton.icon(
                                style: FilledButton.styleFrom(
                                  backgroundColor: kCyberCyan,
                                  foregroundColor: Colors.black,
                                ),
                                onPressed: () async {
                                  final uri = Uri.parse("$_apiBase/control-panel");
                                  await launchUrl(uri,
                                      mode: LaunchMode.externalApplication);
                                },
                                icon: const Icon(Icons.open_in_browser_rounded,
                                    size: 15),
                                label: const Text("Open Panel",
                                    style: TextStyle(
                                        fontSize: 11.5,
                                        fontWeight: FontWeight.w800)),
                              ),
                            ),
                          ],
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(height: 10),
                  AdminGlassCard(
                    borderColor: kElectricEmerald,
                    child: Row(
                      mainAxisAlignment: MainAxisAlignment.spaceBetween,
                      children: [
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              const Text(
                                "Live Client Questions & PoC / Repeater Radar",
                                style: TextStyle(
                                    fontWeight: FontWeight.w800,
                                    color: kElectricEmerald,
                                    fontSize: 14.5),
                              ),
                              Text(
                                "Tracked Events: ${clientActivityEvents.length}  •  Includes Scans, PoC/Repeater/MITM & EOF Prompts",
                                style: const TextStyle(
                                    fontSize: 11, color: Colors.white70),
                              ),
                            ],
                          ),
                        ),
                        IconButton(
                          onPressed: _fetchClientActivity,
                          icon: const Icon(Icons.sync_rounded,
                              color: kCyberCyan),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(height: 12),
                  if (clientActivityEvents.isEmpty)
                    const AdminGlassCard(
                      borderColor: kCyberCyan,
                      child: Text(
                        "No client scans, Copilot questions, or issues logged yet.",
                        style: TextStyle(color: Colors.white70, fontSize: 12.5),
                      ),
                    )
                  else
                    ...clientActivityEvents.map((rawEv) {
                      final ev = Map<String, dynamic>.from(rawEv as Map);
                      final evTypeRaw = (ev["event_type"] ?? "").toString();
                      final evBadge = evTypeRaw == "poc_http_repeater"
                          ? "Burp HTTP Repeater"
                          : (evTypeRaw == "poc_mitm_intercept_check"
                              ? "MITM / Proxy Lab"
                              : (evTypeRaw == "poc_admin_blueprint"
                                  ? "Admin EOF Blueprint"
                                  : (evTypeRaw.startsWith("poc_")
                                      ? "Live PoC (${evTypeRaw.substring(4)})"
                                      : evTypeRaw)));
                      final hasErr =
                          (ev["error_message"] ?? "").toString().isNotEmpty;
                      final hasQ =
                          (ev["question"] ?? "").toString().isNotEmpty;
                      final int score =
                          int.tryParse("${ev['threat_score'] ?? 100}") ?? 100;
                      final borderC = hasErr || score < 70
                          ? kAlertCrimson
                          : (evTypeRaw.startsWith("poc_")
                              ? const Color(0xFFFF8A00)
                              : (hasQ ? kCyberCyan : kElectricEmerald));
                      final mobile = (ev["user_mobile"] ?? "").toString();
                      return Padding(
                        padding: const EdgeInsets.only(bottom: 10),
                        child: AdminGlassCard(
                          padding: const EdgeInsets.all(14),
                          borderColor: borderC,
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Row(
                                mainAxisAlignment:
                                    MainAxisAlignment.spaceBetween,
                                children: [
                                  Expanded(
                                    child: Text(
                                      "${(ev['client_name'] ?? '').toString().isEmpty ? 'Client User' : ev['client_name']} • $evBadge",
                                      style: TextStyle(
                                          fontWeight: FontWeight.w800,
                                          color: borderC,
                                          fontSize: 13),
                                    ),
                                  ),
                                  Text(
                                    "Score $score/100",
                                    style: const TextStyle(
                                        fontSize: 11.5,
                                        fontWeight: FontWeight.bold,
                                        color: Colors.white),
                                  ),
                                ],
                              ),
                              const SizedBox(height: 4),
                              if ((ev["target_name"] ?? "")
                                  .toString()
                                  .isNotEmpty)
                                Text(
                                  "Target: ${ev['target_name']}",
                                  style: const TextStyle(
                                      fontSize: 12, color: kCyberCyan),
                                ),
                              if ((ev["device_id"] ?? "").toString().isNotEmpty ||
                                  (ev["license_key"] ?? "")
                                      .toString()
                                      .isNotEmpty)
                                Text(
                                  "Device: ${ev['device_id']}  •  Key: ${ev['license_key'] ?? '-'}  •  Mob: $mobile",
                                  style: const TextStyle(
                                      fontSize: 10.5, color: Colors.white60),
                                ),
                              if (hasQ) ...[
                                const SizedBox(height: 6),
                                Text(
                                  "Q: \"${ev['question']}\"",
                                  style: const TextStyle(
                                      fontSize: 12,
                                      fontWeight: FontWeight.bold,
                                      color: Colors.white),
                                ),
                              ],
                              if ((ev["ai_reply_summary"] ?? "")
                                  .toString()
                                  .isNotEmpty) ...[
                                const SizedBox(height: 3),
                                Text(
                                  "AI Summary: ${ev['ai_reply_summary']}",
                                  maxLines: 3,
                                  overflow: TextOverflow.ellipsis,
                                  style: const TextStyle(
                                      fontSize: 11, color: Colors.white70),
                                ),
                              ],
                              if (hasErr) ...[
                                const SizedBox(height: 5),
                                Text(
                                  "Issue / Risk: ${ev['error_message']}",
                                  style: const TextStyle(
                                      fontSize: 11.5,
                                      color: kAlertCrimson,
                                      fontWeight: FontWeight.w600),
                                ),
                              ],
                              const SizedBox(height: 8),
                              Row(
                                children: [
                                  OutlinedButton.icon(
                                    style: OutlinedButton.styleFrom(
                                      foregroundColor: kCyberCyan,
                                      side: const BorderSide(color: kCyberCyan),
                                    ),
                                    onPressed: () => _contactClient(
                                      mobile,
                                      "${ev['target_name'] ?? 'Security Scan'}",
                                      whatsapp: false,
                                    ),
                                    icon: const Icon(Icons.call_rounded, size: 15),
                                    label: const Text("Call Client",
                                        style: TextStyle(fontSize: 11)),
                                  ),
                                  const SizedBox(width: 8),
                                  FilledButton.icon(
                                    style: FilledButton.styleFrom(
                                      backgroundColor: kElectricEmerald,
                                      foregroundColor: Colors.black,
                                    ),
                                    onPressed: () => _contactClient(
                                      mobile,
                                      "${ev['target_name'] ?? 'Security Scan'}",
                                      whatsapp: true,
                                    ),
                                    icon: const Icon(Icons.chat_rounded, size: 15),
                                    label: const Text("WhatsApp Client",
                                        style: TextStyle(fontSize: 11)),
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
              // TAB 6: TARGET ADMIN & TEST-ID POC PANEL
              _buildTargetPocTab(),
              // TAB 7: 5-PROVIDER AI KEY VAULT
              _buildAiVaultTab(),
            ],
          ),
        ),
        bottomNavigationBar: SafeArea(
          child: Padding(
            padding: const EdgeInsets.fromLTRB(12, 4, 12, 8),
            child: AdminGlassCard(
              padding: const EdgeInsets.all(11),
              borderColor:
                  isListening ? kAlertCrimson : const Color(0x6600D9F5),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.center,
                children: [
                  // Left: Glowing Neon Cyan Circular AI Robot Avatar
                  GestureDetector(
                    onTap: () => _askAdminVoiceCopilot(
                        "Bhai abhi ke sabse critical Red Alerts aur priority action batao."),
                    child: Container(
                      width: 48,
                      height: 48,
                      decoration: BoxDecoration(
                        shape: BoxShape.circle,
                        gradient: const RadialGradient(
                          colors: [kCyberCyan, Color(0xFF0A2738)],
                        ),
                        border: Border.all(color: kCyberCyan, width: 1.6),
                        boxShadow: [
                          BoxShadow(
                            color: kCyberCyan.withOpacity(0.6),
                            blurRadius: 14,
                          ),
                        ],
                      ),
                      child: const Icon(
                        Icons.smart_toy_rounded,
                        color: Colors.white,
                        size: 26,
                      ),
                    ),
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          mainAxisAlignment: MainAxisAlignment.spaceBetween,
                          children: [
                            const Text(
                              "Hinglish AI Security Copilot",
                              style: TextStyle(
                                fontSize: 13,
                                fontWeight: FontWeight.w800,
                                color: Colors.white,
                              ),
                            ),
                            GestureDetector(
                              onTap: _toggleAdminMic,
                              child: Container(
                                width: 30,
                                height: 30,
                                decoration: BoxDecoration(
                                  shape: BoxShape.circle,
                                  gradient: LinearGradient(
                                    colors: isListening
                                        ? [kAlertCrimson, Colors.orange]
                                        : [kElectricEmerald, kCyberCyan],
                                  ),
                                  boxShadow: [
                                    BoxShadow(
                                      color: (isListening
                                              ? kAlertCrimson
                                              : kElectricEmerald)
                                          .withOpacity(0.55),
                                      blurRadius: 10,
                                    ),
                                  ],
                                ),
                                child: Icon(
                                  isListening
                                      ? Icons.stop_rounded
                                      : Icons.mic_rounded,
                                  color: Colors.black,
                                  size: 17,
                                ),
                              ),
                            ),
                          ],
                        ),
                        const SizedBox(height: 5),
                        SizedBox(
                          height: 24,
                          width: double.infinity,
                          child: AnimatedBuilder(
                            animation: _waveCtrl,
                            builder: (_, __) => CustomPaint(
                              painter: AdminWaveformPainter(
                                phase: _waveCtrl.value,
                                active:
                                    isListening || isSpeaking || aiReplying,
                              ),
                            ),
                          ),
                        ),
                        if (adminAiReply != null) ...[
                          const SizedBox(height: 4),
                          Text(
                            adminAiReply!,
                            maxLines: 2,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(
                                fontSize: 11, color: kElectricEmerald),
                          ),
                        ],
                        const SizedBox(height: 6),
                        Container(
                          padding: const EdgeInsets.symmetric(
                              horizontal: 10, vertical: 2),
                          decoration: BoxDecoration(
                            borderRadius: BorderRadius.circular(22),
                            color: const Color(0x7706090F),
                            border:
                                Border.all(color: const Color(0x4400D9F5)),
                          ),
                          child: Row(
                            children: [
                              Expanded(
                                child: TextField(
                                  controller: adminChatCtrl,
                                  style: const TextStyle(fontSize: 11.5),
                                  decoration: const InputDecoration(
                                    hintText:
                                        "Pucho, what's the vulnerability in that API?",
                                    hintStyle: TextStyle(
                                        fontSize: 10.5, color: Colors.white54),
                                    border: InputBorder.none,
                                    isDense: true,
                                  ),
                                  onSubmitted: _askAdminVoiceCopilot,
                                ),
                              ),
                              GestureDetector(
                                onTap: _toggleAdminMic,
                                child: Icon(
                                  isListening
                                      ? Icons.mic_off_rounded
                                      : Icons.mic_none_rounded,
                                  size: 17,
                                  color: isListening
                                      ? kAlertCrimson
                                      : kCyberCyan,
                                ),
                              ),
                              const SizedBox(width: 8),
                              GestureDetector(
                                onTap: aiReplying
                                    ? null
                                    : () => _askAdminVoiceCopilot(
                                        adminChatCtrl.text),
                                child: Icon(
                                  aiReplying
                                      ? Icons.hourglass_top
                                      : Icons.send_rounded,
                                  size: 17,
                                  color: kElectricEmerald,
                                ),
                              ),
                            ],
                          ),
                        ),
                      ],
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
}
