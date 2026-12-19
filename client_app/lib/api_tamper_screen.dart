import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;
import 'package:open_filex/open_filex.dart';
import 'package:path_provider/path_provider.dart';

import 'test_id_session_grabber.dart';
import 'agent_war_room_screen.dart';
import 'local_apk_extractor.dart';
import 'live_traffic_sniffer.dart';
import 'self_hardening_guard.dart';
import 'theme.dart';
import 'voice_service.dart';

/// v4.8.0 — Authorized Test-ID Amount Tamper PoC (Rs.10 -> Rs.500).
///
/// Client-approved QA verifier: reads the test ID balance, sends ONE tampered
/// authenticated amount request, then reads the balance again and shows the
/// exact before/after diff. Every run requires an explicit authorization
/// checkbox and is written to the backend audit trail with a masked token.
class ApiTamperScreen extends StatefulWidget {
  final String apiBase;
  final bool isHindi;
  final String initialTargetUrl;
  final String initialBalanceUrl;
  final String initialToken;
  final Map<String, dynamic>? initialPayload;
  final String initialMethod;

  const ApiTamperScreen({
    super.key,
    required this.apiBase,
    this.isHindi = true,
    this.initialTargetUrl = '',
    this.initialBalanceUrl = '',
    this.initialToken = '',
    this.initialPayload,
    this.initialMethod = 'POST',
  });

  @override
  State<ApiTamperScreen> createState() => _ApiTamperScreenState();
}

class _ApiTamperScreenState extends State<ApiTamperScreen> {
  final targetCtrl = TextEditingController();
  final balanceCtrl = TextEditingController();
  final tokenCtrl = TextEditingController();
  final originalCtrl = TextEditingController(text: '10');
  final tamperedCtrl = TextEditingController(text: '500');
  final payloadCtrl = TextEditingController();
  final webReconCtrl = TextEditingController();

  String method = 'POST';
  bool authorized = false;
  bool running = false;
  bool pdfLoading = false;
  bool extracting = false;
  bool parsingRequest = false;
  String? errorMsg;
  Map<String, dynamic>? result;

  static const MethodChannel _appsChannel =
      MethodChannel("com.kavachscan/installed_apps");
  static const MethodChannel _updaterChannel =
      MethodChannel("com.kavachscan/updater");

  Uint8List? apkBytes;
  String apkName = '';
  String apkPath = '';
  String? apkTokenHint;
  // v6.4.0 - in-memory miner candidates (raw values never serialized).
  List<LocalApkSecret> apkSecrets = [];
  String scenarioType = 'full_capability_matrix';
  bool panelLoading = false;
  bool webReconLoading = false;
  Map<String, dynamic>? webReconResult;

  // v5.2.0 - direct in-app API/OTP login + interactive practical PoC lab.
  final phoneCtrl = TextEditingController();
  final passwordCtrl = TextEditingController();
  final otpCtrl = TextEditingController();
  final deviceIdCtrl = TextEditingController(); // v5.9.0 guest/device token
  bool directOtpMode = false;
  bool directGuestMode = false; // v5.9.0 - guest/device token fallback
  bool otpSending = false;
  bool directLoginRunning = false;
  String? directLoginMsg;
  Map<String, dynamic>? directLoginResult;
  bool practicalRunning = false;
  String? practicalActiveCheck;
  String? practicalError;
  final Map<String, Map<String, dynamic>> practicalChecks = {};
  Map<String, dynamic>? practicalMatrix;
  Map<String, dynamic>? practicalSummary;
  Map<String, dynamic>? practicalChains;
  bool practicalRunningAll = false;

  // v5.8.0 - Client Audit & Threat-Model Console.
  bool clientAuditRunning = false;
  bool clientAuditPdfLoading = false;
  String? clientAuditError;
  Map<String, dynamic>? clientAuditResult;
  final Set<String> clientAuditExpanded = <String>{};

  // v6.2.0 - 1-Tap Master Audit Autopilot + unified single PDF.
  bool masterAuditLoading = false;
  int masterStage = 0;
  String? masterAuditError;
  Map<String, dynamic>? masterAuditResult;
  Timer? _masterProgressTimer;

  // v5.5.0 - Kavach-Copilot Hinglish AI + voice.
  final copilotCtrl = TextEditingController();
  final KavachVoiceService _voice = KavachVoiceService();
  bool copilotLoading = false;
  bool copilotSpeaking = false;
  String? copilotError;
  Map<String, dynamic>? copilotResult;
  static const List<String> _copilotQuickChips = [
    'Agla attack kya check karoon?',
    'Client ko Hindi mein samjhao',
    'Is endpoint ka risk kya hai?',
  ];
  List<String> extractedEndpoints = [];
  List<String> discoveredOrigins = [];
  List<String> liveApiRoutes = [];
  int localExtractMs = 0;
  String detectedLoginUrl = '';
  bool snifferRunning = false;
  bool snifferStarting = false;
  bool autoAuditLoading = false;
  String? liveTokenHint;
  String? capturedEndpointHint;
  final LiveTrafficSniffer _sniffer = LiveTrafficSniffer.instance;
  StreamSubscription<CapturedTrafficEvent>? _trafficSub;
  StreamSubscription<CapturedSessionToken>? _tokenSub;

  // v6.0.0 - fully automatic Onion stealth + self-armor status.
  Map<String, dynamic>? onionStatus;
  String? onionStatusError;
  Timer? _onionTimer;

  bool get hi => widget.isHindi;

  @override
  void initState() {
    super.initState();
    if (widget.initialTargetUrl.trim().isNotEmpty) {
      final raw = widget.initialTargetUrl.trim();
      targetCtrl.text = raw.startsWith('http') ? raw : 'https://$raw';
    }
    if (widget.initialBalanceUrl.trim().isNotEmpty) {
      final raw = widget.initialBalanceUrl.trim();
      balanceCtrl.text = raw.startsWith('http') ? raw : 'https://$raw';
    }
    if (widget.initialToken.trim().isNotEmpty) {
      tokenCtrl.text = widget.initialToken.trim();
    }
    if (widget.initialPayload != null) {
      try {
        payloadCtrl.text = jsonEncode(widget.initialPayload);
      } catch (_) {}
    }
    final initialMethod = widget.initialMethod.toUpperCase();
    if (const ['POST', 'PUT', 'PATCH'].contains(initialMethod)) {
      method = initialMethod;
    }
    // v5.0.0 - live traffic / clipboard token auto-capture listeners.
    _trafficSub = _sniffer.events.listen(_onTrafficEvent);
    _tokenSub = _sniffer.tokens.listen(_onCapturedToken);
    snifferRunning = _sniffer.isRunning;
    // v6.0.0 - automatic self-armor + passive Onion status (zero user setup).
    SelfHardeningGuard.instance.addListener(_onSelfArmorUpdate);
    SelfHardeningGuard.instance.registerWipeCallback(_wipeSensitiveState);
    unawaited(SelfHardeningGuard.instance.evaluate());
    // v6.1.0 - keep FLAG_SECURE cleared so recordings/screenshots work.
    unawaited(SelfHardeningGuard.instance.disableSecureScreen());
    _loadOnionStatus();
    _onionTimer = Timer.periodic(
      const Duration(seconds: 45),
      (_) => _loadOnionStatus(),
    );
  }

  @override
  void dispose() {
    _masterProgressTimer?.cancel();
    _masterProgressTimer = null;
    _onionTimer?.cancel();
    _onionTimer = null;
    SelfHardeningGuard.instance.removeListener(_onSelfArmorUpdate);
    SelfHardeningGuard.instance.unregisterWipeCallback(_wipeSensitiveState);
    _trafficSub?.cancel();
    _tokenSub?.cancel();
    _sniffer.stop();
    targetCtrl.dispose();
    balanceCtrl.dispose();
    tokenCtrl.dispose();
    originalCtrl.dispose();
    tamperedCtrl.dispose();
    payloadCtrl.dispose();
    webReconCtrl.dispose();
    phoneCtrl.dispose();
    passwordCtrl.dispose();
    otpCtrl.dispose();
    deviceIdCtrl.dispose();
    copilotCtrl.dispose();
    _voice.stopSpeaking();
    _voice.dispose();
    super.dispose();
  }

  void _onTrafficEvent(CapturedTrafficEvent event) {
    if (!mounted) return;
    final url = event.url.trim();
    setState(() {
      if (url.isNotEmpty &&
          !liveApiRoutes.contains(url) &&
          liveApiRoutes.length < 30) {
        liveApiRoutes.add(url);
      }
      final token = (event.token ?? '').trim();
      if (token.isNotEmpty && tokenCtrl.text.trim().isEmpty) {
        tokenCtrl.text = token;
      }
      if (liveApiRoutes.isNotEmpty) {
        capturedEndpointHint = liveApiRoutes.firstWhere(
          (u) => LiveTrafficSniffer.classifyEndpoint(u) == 'payment',
          orElse: () => liveApiRoutes.first,
        );
      }
    });
  }

  void _onCapturedToken(CapturedSessionToken token) {
    if (!mounted) return;
    setState(() {
      liveTokenHint = token.masked;
      if (tokenCtrl.text.trim().isEmpty) tokenCtrl.text = token.token;
    });
    _snack(
      hi
          ? 'Session token auto-capture: ${token.masked}'
          : 'Session token auto-captured: ${token.masked}',
    );
  }

  Future<void> _toggleSniffer() async {
    if (snifferStarting) return;
    setState(() => snifferStarting = true);
    try {
      if (snifferRunning) {
        final res = await _sniffer.stop();
        if (!mounted) return;
        setState(() => snifferRunning = false);
        _snack(
          res['ok'] == true
              ? (hi ? 'Live traffic capture band.' : 'Live traffic capture stopped.')
              : (res['error'] ?? 'Traffic capture stopped').toString(),
          isError: res['ok'] != true,
        );
        return;
      }
      final res = await _sniffer.start();
      if (!mounted) return;
      final ok = res['ok'] == true;
      setState(() => snifferRunning = ok);
      if (!ok) {
        _snack((res['error'] ?? 'Traffic sniffer unavailable').toString(), isError: true);
        return;
      }
      _snack(
        hi
            ? 'Live capture ON. Test app me login karo — token + wallet API auto-grab honge.'
            : 'Live capture ON. Log into the test app — token + wallet APIs auto-grab.',
      );
    } finally {
      if (mounted) setState(() => snifferStarting = false);
    }
  }

  Future<void> _captureSessionBubble() async {
    if (!snifferRunning) await _toggleSniffer();
    await _openSessionGrabber();
  }

  // v6.1.0 - prominent 1-tap token capture from the already-open target app.
  Future<void> _captureTokenLiveFromApp() async {
    FocusScope.of(context).unfocus();
    if (!_guardAuthorized()) return;
    if (!snifferRunning) {
      await _toggleSniffer();
    }
    if (!mounted) return;
    _snack(
      hi
          ? '📡 Live capture ON — target app kholo aur Wallet/Profile screen par jao. Active Bearer token + /v2 endpoints auto-fill honge.'
          : '📡 Live capture ON — open the target app and its Wallet/Profile screen. The active Bearer token + /v2 endpoints auto-fill.',
    );
    await _openSessionGrabber();
  }

  Future<void> _runAutoFullAudit() async {
    FocusScope.of(context).unfocus();
    if (!authorized) {
      setState(() => errorMsg = hi
          ? 'Pehle confirm karein ki yeh aapka authorized test ID hai.'
          : 'Please confirm this is your authorized test ID.');
      return;
    }
    final target = targetCtrl.text.trim();
    if (target.isEmpty &&
        liveApiRoutes.isEmpty &&
        extractedEndpoints.isEmpty) {
      setState(() => errorMsg = hi
          ? 'Target URL do, ya APK / live traffic se endpoints capture karo.'
          : 'Enter a target URL, or capture endpoints from the APK / live traffic.');
      return;
    }
    final original = double.tryParse(originalCtrl.text.trim());
    final tampered = double.tryParse(tamperedCtrl.text.trim());
    if (original == null || tampered == null || original <= 0 || tampered <= 0) {
      setState(() => errorMsg = hi
          ? 'Original aur Tampered amount valid numbers hone chahiye.'
          : 'Original and tampered amounts must be valid numbers.');
      return;
    }
    Map<String, dynamic>? payload;
    final rawPayload = payloadCtrl.text.trim();
    if (rawPayload.isNotEmpty) {
      try {
        final decoded = jsonDecode(rawPayload);
        if (decoded is Map<String, dynamic>) {
          payload = decoded;
        } else {
          throw const FormatException('JSON object expected');
        }
      } catch (_) {
        setState(() => errorMsg = hi
            ? 'Custom JSON body valid JSON object nahi hai.'
            : 'Custom JSON body is not a valid JSON object.');
        return;
      }
    }
    final endpointsPool = <String>{
      ...extractedEndpoints,
      ...liveApiRoutes,
    }.take(60).toList();
    setState(() {
      autoAuditLoading = true;
      errorMsg = null;
      result = null;
    });
    try {
      final res = await http
          .post(
            Uri.parse('${widget.apiBase}/api/scan/auto-full-audit'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({
              'target_url': target,
              'balance_check_url': balanceCtrl.text.trim(),
              'auth_token': tokenCtrl.text.trim(),
              'urls': endpointsPool,
              'discovered_endpoints': endpointsPool,
              'original_amount': original,
              'tampered_amount': tampered,
              'sample_payload': payload,
              'method': method,
              'authorized_test_account': true,
              'scenario_type': 'auto_full_audit',
              'use_ai_swarm': true,
              'user_mobile': '9876543210',
            }),
          )
          .timeout(const Duration(seconds: 360));
      final decoded = jsonDecode(res.body);
      if (res.statusCode >= 400) {
        throw Exception(
          decoded is Map ? (decoded['detail'] ?? 'HTTP ${res.statusCode}') : 'HTTP ${res.statusCode}',
        );
      }
      if (!mounted) return;
      final map = decoded is Map<String, dynamic> ? decoded : <String, dynamic>{};
      final discovery = map['discovery'];
      if (discovery is Map) {
        final txn = (discovery['suggested_transaction_url'] ?? '').toString();
        final bal = (discovery['suggested_balance_url'] ?? '').toString();
        final verified = (discovery['verified_urls'] as List?) ?? const [];
        setState(() {
          if (targetCtrl.text.trim().isEmpty && txn.isNotEmpty) targetCtrl.text = txn;
          if (balanceCtrl.text.trim().isEmpty && bal.isNotEmpty) balanceCtrl.text = bal;
          if (verified.isNotEmpty) {
            liveApiRoutes = verified.map((e) => e.toString()).toSet().toList();
          }
        });
      }
      setState(() => result = map);
      _snack(
        hi
            ? '1-Click Full Audit complete — PDF report ready.'
            : '1-Click full audit complete — PDF report ready.',
      );
    } catch (e) {
      if (!mounted) return;
      setState(() => errorMsg = e.toString().replaceAll('Exception: ', ''));
    } finally {
      if (mounted) setState(() => autoAuditLoading = false);
    }
  }

  // ---------------------------------------------------------------------
  // v6.2.0 - 1-Tap Master Audit Autopilot (Recon -> Session -> Matrix -> PoC)
  // ---------------------------------------------------------------------
  String _firstHttpUrl(Iterable<dynamic> values) {
    for (final raw in values) {
      final value = raw.toString().trim();
      if (value.startsWith('http://') || value.startsWith('https://')) {
        return value;
      }
    }
    return '';
  }

  Future<void> _runMasterAutopilot() async {
    FocusScope.of(context).unfocus();
    if (!_guardAuthorized()) return;
    final endpointsPool = <String>{...extractedEndpoints, ...liveApiRoutes}
        .where((e) =>
            e.trim().isNotEmpty &&
            _isCleanRoute(e, targetUrl: targetCtrl.text.trim()))
        .take(60)
        .toList();
    var target = targetCtrl.text.trim();
    if (target.isEmpty) {
      target = _firstHttpUrl(endpointsPool);
      if (target.isNotEmpty) targetCtrl.text = target;
    }
    if (target.isEmpty) {
      setState(() => masterAuditError = hi
          ? 'Target URL do, ya Advanced Tools me APK / live traffic se endpoints capture karo.'
          : 'Enter a target URL, or capture endpoints from the APK / live traffic in Advanced Tools.');
      return;
    }
    // v7.1.0 - the 1-tap audit opens the 11-Agent War Room; the master audit
    // below keeps running in the background so its existing results stay intact.
    unawaited(Navigator.of(context).push(
      MaterialPageRoute(
        builder: (_) => AgentWarRoomScreen(
          apiBase: widget.apiBase,
          targetUrl: target,
          testToken: tokenCtrl.text.trim(),
          apkName: apkName,
          isHindi: hi,
        ),
      ),
    ));
    Map<String, dynamic>? samplePayload;
    final rawPayload = payloadCtrl.text.trim();
    if (rawPayload.isNotEmpty) {
      try {
        final decoded = jsonDecode(rawPayload);
        if (decoded is Map<String, dynamic>) samplePayload = decoded;
      } catch (_) {}
    }
    final original = double.tryParse(originalCtrl.text.trim()) ?? 10;
    final tampered = double.tryParse(tamperedCtrl.text.trim()) ?? 500;
    setState(() {
      masterAuditLoading = true;
      masterAuditError = null;
      masterAuditResult = null;
      masterStage = 1;
    });
    _masterProgressTimer?.cancel();
    // Live 4-step progress: advances while the single server call is running.
    _masterProgressTimer = Timer.periodic(const Duration(seconds: 8), (_) {
      if (!mounted || !masterAuditLoading) return;
      setState(() {
        if (masterStage < 3) masterStage += 1;
      });
    });
    try {
      final res = await http
          .post(
            Uri.parse('${widget.apiBase}/api/scan/master-autopilot'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({
              'target_base_url': target,
              'test_token': tokenCtrl.text.trim(),
              'discovered_endpoints': endpointsPool,
              'user_mobile': '9876543210',
              'authorized_test_account': true,
              'user_name': 'Kavach Auditor',
              'user_email': 'user@kavachscan.pro',
              'original_amount': original,
              'tampered_amount': tampered,
              'scenario_type': 'master_autopilot',
              'method': method,
              'sample_payload': samplePayload,
            }),
          )
          .timeout(const Duration(seconds: 540));
      final decoded = jsonDecode(res.body);
      if (res.statusCode >= 400) {
        throw Exception(decoded is Map
            ? (decoded['detail'] ?? 'HTTP ${res.statusCode}')
            : 'HTTP ${res.statusCode}');
      }
      if (!mounted) return;
      _applyMasterResult(
          decoded is Map<String, dynamic> ? decoded : <String, dynamic>{});
      setState(() => masterStage = 4);
      _snack(
        hi
            ? '🚀 1-Tap Master Audit complete — sab results auto-sync ho gaye.'
            : '🚀 1-Tap Master Audit complete — all results auto-synced.',
      );
    } catch (e) {
      if (!mounted) return;
      setState(() =>
          masterAuditError = e.toString().replaceAll('Exception: ', ''));
    } finally {
      _masterProgressTimer?.cancel();
      _masterProgressTimer = null;
      if (mounted) setState(() => masterAuditLoading = false);
    }
  }

  // v6.3.0 - client-side mirror of the backend SDK / Java bytecode filter.
  static const List<String> _sdkNoiseSuffixes = [
    'psb.dev', 'aomedia.org', 'slf4j.org', 'mxpnl.com', 'mixpanel.com',
    'google.com', 'googleapis.com', 'gstatic.com', 'firebaseio.com',
    'crashlytics.com', 'razorpay.com', 'apache.org', 'w3.org',
    'xmlpull.org', 'schemas.android.com',
  ];
  static final RegExp _javaMethodRe = RegExp(r'^[a-z][a-zA-Z0-9$]*[A-Z][a-zA-Z0-9$]*$');
  static final RegExp _javaConstantRe = RegExp(r'^[A-Z][A-Z0-9_]{2,}$');

  bool _isSdkNoiseHost(String url) {
    final host = Uri.tryParse(url)?.host.toLowerCase() ?? '';
    if (host.isEmpty) return false;
    return _sdkNoiseSuffixes.any((s) => host == s || host.endsWith('.$s'));
  }

  bool _isJavaSymbolRoute(String raw) {
    var path = raw.trim();
    if (path.startsWith('http')) path = Uri.tryParse(path)?.path ?? '';
    final segments = path.split('/').where((e) => e.isNotEmpty).toList();
    if (segments.length != 1) return false;
    final seg = segments.first.split('?').first.split('#').first;
    if (seg.isEmpty) return false;
    const assets = ['.json', '.js', '.css', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.xml', '.html'];
    if (assets.any((ext) => seg.toLowerCase().endsWith(ext))) return false;
    return _javaMethodRe.hasMatch(seg) || _javaConstantRe.hasMatch(seg);
  }

  bool _isCleanRoute(String raw, {String targetUrl = ''}) {
    final value = raw.trim();
    if (value.isEmpty) return false;
    if (value.startsWith('http')) {
      final targetHost = Uri.tryParse(targetUrl.trim())?.host.toLowerCase() ?? '';
      final host = Uri.tryParse(value)?.host.toLowerCase() ?? '';
      if (host != targetHost && _isSdkNoiseHost(value)) return false;
    }
    return !_isJavaSymbolRoute(value);
  }

  void _applyMasterResult(Map<String, dynamic> map) {
    final master = map['master_audit_result'] is Map
        ? Map<String, dynamic>.from(map['master_audit_result'] as Map)
        : map;
    final recon =
        map['recon'] is Map ? Map<String, dynamic>.from(map['recon'] as Map) : null;
    final session = map['session'] is Map
        ? Map<String, dynamic>.from(map['session'] as Map)
        : null;
    final threat = map['threat_matrix'] is Map
        ? Map<String, dynamic>.from(map['threat_matrix'] as Map)
        : null;
    final pocLab =
        map['poc_lab'] is Map ? Map<String, dynamic>.from(map['poc_lab'] as Map) : null;

    final targetForFilter = (map['target_base_url'] ?? targetCtrl.text).toString();
    final endpointSet = <String>{};
    for (final raw in (map['discovered_endpoints'] as List?) ?? const []) {
      final value = raw.toString().trim();
      if (value.startsWith('http') && _isCleanRoute(value, targetUrl: targetForFilter)) {
        endpointSet.add(value);
      }
    }
    for (final raw in (recon?['discovered_urls'] as List?) ?? const []) {
      final value = raw.toString().trim();
      if (value.startsWith('http') && _isCleanRoute(value, targetUrl: targetForFilter)) {
        endpointSet.add(value);
      }
    }
    for (final raw in ((threat?['client_audit_console_matrix'] as Map?)?['items'] as List?) ??
        const []) {
      if (raw is Map) {
        final value = (raw['endpoint'] ?? '').toString().trim();
        if (value.startsWith('http') && _isCleanRoute(value, targetUrl: targetForFilter)) {
          endpointSet.add(value);
        }
      }
    }

    final checks = (pocLab?['checks'] as List?) ?? const [];
    final capturedToken = (map['captured_token'] ?? '').toString().trim();

    setState(() {
      masterAuditResult = map;
      result = map;
      masterAuditError = null;
      webReconResult = recon;
      clientAuditResult = threat;
      directLoginResult = session;
      practicalSummary = pocLab?['summary'] is Map
          ? Map<String, dynamic>.from(pocLab!['summary'] as Map)
          : null;
      practicalMatrix = pocLab?['owasp_api_top10'] is Map
          ? Map<String, dynamic>.from(pocLab!['owasp_api_top10'] as Map)
          : null;
      practicalChains = pocLab?['attack_chains'] is Map
          ? Map<String, dynamic>.from(pocLab!['attack_chains'] as Map)
          : null;
      practicalChecks.clear();
      for (final raw in checks) {
        if (raw is Map && (raw['check_type'] ?? '').toString().isNotEmpty) {
          practicalChecks[raw['check_type'].toString()] =
              Map<String, dynamic>.from(raw);
        }
      }
      extractedEndpoints = endpointSet.toList();
      liveApiRoutes = endpointSet.take(30).toList();
      if (capturedToken.isNotEmpty) tokenCtrl.text = capturedToken;
      final wallet = (map['wallet_endpoint'] ?? session?['balance_url'] ?? '')
          .toString()
          .trim();
      if (wallet.isNotEmpty && balanceCtrl.text.trim().isEmpty) {
        balanceCtrl.text = wallet;
      }
    });
  }

  // v6.3.0 - REAL PDF export: every path validates %PDF magic bytes, writes a
  // .pdf file and opens it as application/pdf. It never saves .json.
  bool _isPdfBytes(List<int> bytes) {
    return bytes.length >= 5 &&
        bytes[0] == 0x25 &&
        bytes[1] == 0x50 &&
        bytes[2] == 0x44 &&
        bytes[3] == 0x46;
  }

  Future<bool> _saveAndOpenPdf(List<int> bytes) async {
    if (!_isPdfBytes(bytes)) return false;
    final dir = await getTemporaryDirectory();
    final stamp = DateTime.now().millisecondsSinceEpoch;
    final path = '${dir.path}/kavachscan-master-audit-$stamp.pdf';
    await File(path).writeAsBytes(bytes);
    await OpenFilex.open(path, type: 'application/pdf');
    return true;
  }

  Future<bool> _downloadMasterPdfViaDirect() async {
    final map = masterAuditResult ?? result;
    if (map == null) return false;
    final master = map['master_audit_result'] is Map
        ? Map<String, dynamic>.from(map['master_audit_result'] as Map)
        : Map<String, dynamic>.from(map);
    final counts = (master['counts'] as Map?) ?? const {};
    final exec = (master['executive_summary'] as Map?) ?? const {};
    final ai = <String, dynamic>{
      'engine': 'master-autopilot-unified-pdf',
      'headline_en': exec['headline_en'] ?? '',
      'headline_hi': exec['headline_hi'] ?? '',
      'summary_en': exec['summary_en'] ?? '',
      'summary_hi': exec['summary_hi'] ?? '',
      'next_actions': exec['next_actions'] ?? const [],
    };
    final zp = map['zero_payment_proof'] ?? master['zero_payment_proof'];
    if (zp is Map) ai['zero_payment_proof'] = Map<String, dynamic>.from(zp);
    if (map['tamper'] is Map) {
      ai['tamper_poc'] = {
        ...Map<String, dynamic>.from(map['tamper'] as Map),
        'practical_lab': map['poc_lab'] ?? {},
      };
    }
    final threat = map['threat_matrix'];
    if (threat is Map) {
      final t = Map<String, dynamic>.from(threat);
      ai['client_audit'] = {
        'summary': t['summary'] ?? {},
        'executive_scorecard': t['executive_scorecard'] ?? {},
        'client_audit_console_matrix': t['client_audit_console_matrix'] ?? {},
        'priority_actions': t['priority_actions'] ?? {},
      };
    }
    final findings = <Map<String, dynamic>>[];
    for (final raw in (master['findings'] as List?) ?? const []) {
      if (raw is Map) findings.add(Map<String, dynamic>.from(raw));
    }
    final score = (master['security_score'] as num?)?.toInt() ?? 0;
    final res = await http
        .post(
          Uri.parse('${widget.apiBase}/api/report/pdf-direct'),
          headers: {'Content-Type': 'application/json'},
          body: jsonEncode({
            'target_name': targetCtrl.text.trim(),
            'security_score': score,
            'summary': {
              'critical': counts['poc_vulnerable'] ?? 0,
              'high': counts['audit_needs_remediation'] ?? 0,
              'medium': 0,
              'pass': counts['poc_protected'] ?? 0,
              'info': 0,
            },
            'findings': findings,
            'ai_summary': ai,
          }),
        )
        .timeout(const Duration(seconds: 180));
    if (res.statusCode != 200 || !_isPdfBytes(res.bodyBytes)) return false;
    return _saveAndOpenPdf(res.bodyBytes);
  }

  Future<void> _downloadMasterPdf() async {
    final scanId = masterAuditResult?['scan_id'] ?? result?['scan_id'];
    if (scanId == null && masterAuditResult == null) {
      _snack(
        hi
            ? 'Pehle 🚀 RUN COMPLETE 1-TAP AUDIT chalao — phir unified PDF milega.'
            : 'Run the 🚀 1-Tap Complete Audit first to get the unified PDF.',
        isError: true,
      );
      return;
    }
    setState(() => pdfLoading = true);
    try {
      var opened = false;
      if (scanId != null) {
        final res = await http
            .get(Uri.parse('${widget.apiBase}/api/report/pdf/$scanId'))
            .timeout(const Duration(seconds: 180));
        if (res.statusCode == 200 && _isPdfBytes(res.bodyBytes)) {
          opened = await _saveAndOpenPdf(res.bodyBytes);
        }
      }
      if (!opened) {
        opened = await _downloadMasterPdfViaDirect();
      }
      if (!opened) {
        throw Exception(
          hi
              ? 'Server ne valid PDF (%PDF) nahi bheja — dobara try karo.'
              : 'Server did not return a valid PDF (%PDF) — please retry.',
        );
      }
    } catch (e) {
      if (!mounted) return;
      _snack(e.toString().replaceAll('Exception: ', ''), isError: true);
    } finally {
      if (mounted) setState(() => pdfLoading = false);
    }
  }

  // ---------------------------------------------------------------------
  // v5.2.0 - Direct In-App API / OTP Login (no external app needed)
  // ---------------------------------------------------------------------
  // v6.0.0 - automatic Onion stealth status + self-armor reaction.
  Future<void> _loadOnionStatus() async {
    try {
      final res = await http
          .get(Uri.parse('${widget.apiBase}/api/privacy/onion-status'))
          .timeout(const Duration(seconds: 20));
      final decoded = jsonDecode(res.body);
      if (!mounted) return;
      if (res.statusCode >= 400) {
        setState(() => onionStatusError = _serverDetail(decoded, res.statusCode));
        return;
      }
      setState(() {
        onionStatus = decoded is Map<String, dynamic> ? decoded : null;
        onionStatusError = null;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() => onionStatusError = e.toString().replaceAll('Exception: ', ''));
    }
  }

  void _onSelfArmorUpdate() {
    if (!mounted) return;
    if (SelfHardeningGuard.instance.isTampered) {
      _wipeSensitiveState();
    }
    setState(() {});
  }

  void _wipeSensitiveState() {
    try {
      tokenCtrl.clear();
      passwordCtrl.clear();
      otpCtrl.clear();
      deviceIdCtrl.clear();
      directLoginResult = null;
      clientAuditResult = null;
      copilotResult = null;
      webReconResult = null;
      practicalChecks.clear();
      liveTokenHint = null;
      capturedEndpointHint = null;
    } catch (_) {}
  }

  // v6.4.0 - compact executive status bar (title + Onion + recording badge).
  Widget _topStatusBar() {
    final onion = onionStatus ?? const <String, dynamic>{};
    final torReady = onion['tor_ready'] == true || onion['auto_mode'] == true;
    final transport = (onion['transport'] ?? 'tor-socks5-remote-dns-3hop').toString();
    return Container(
      margin: const EdgeInsets.only(bottom: 14),
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      decoration: BoxDecoration(
        color: kGlassSurface.withOpacity(0.75),
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: kCyberCyan.withOpacity(0.35)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              const Icon(Icons.shield_rounded, color: kCyberCyan, size: 19),
              const SizedBox(width: 8),
              const Expanded(
                child: Text(
                  'KavachScan Pro V2',
                  style: TextStyle(
                      color: Colors.white,
                      fontWeight: FontWeight.w900,
                      fontSize: 14),
                ),
              ),
              _pocChip('📸 Recording Allowed', kElectricEmerald),
            ],
          ),
          const SizedBox(height: 7),
          Wrap(
            spacing: 6,
            runSpacing: 6,
            children: [
              _pocChip(
                torReady ? '🧅 Onion 3-Hop Active' : '🧅 Onion Connecting…',
                torReady ? kElectricEmerald : kAlertOrange,
              ),
              _pocChip(
                transport.contains('3hop') ? '🔒 Remote DNS' : transport,
                kCyberCyan,
              ),
              _pocChip('🛡️ FLAG_SECURE OFF', kElectricEmerald),
            ],
          ),
        ],
      ),
    );
  }

  // v6.4.0 - Token-Hunter quick bar: VPN sniff, APK miner, cURL/HTTP parser.
  Widget _hunterChip({
    required String label,
    required IconData icon,
    required Color color,
    required VoidCallback? onTap,
    bool busy = false,
  }) {
    return ActionChip(
      avatar: busy
          ? const SizedBox(
              width: 13,
              height: 13,
              child: CircularProgressIndicator(strokeWidth: 2, color: kCyberCyan),
            )
          : Icon(icon, size: 14, color: color),
      label: Text(
        label,
        style: TextStyle(
            color: color, fontSize: 10.5, fontWeight: FontWeight.w900),
      ),
      backgroundColor: color.withOpacity(0.10),
      side: BorderSide(color: color.withOpacity(0.55)),
      onPressed: onTap,
      padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 4),
    );
  }

  Widget _tokenHunterBar() {
    return Wrap(
      spacing: 6,
      runSpacing: 6,
      children: [
        _hunterChip(
          label: snifferRunning ? '📡 Live VPN: ON' : '📡 Live VPN Sniff',
          icon: Icons.podcasts_rounded,
          color: snifferRunning ? kAlertCrimson : kElectricEmerald,
          busy: snifferStarting,
          onTap: snifferStarting ? null : _toggleSniffer,
        ),
        _hunterChip(
          label: extracting ? '🔑 Mining APK…' : '🔑 APK Token Miner',
          icon: Icons.key_rounded,
          color: kCyberCyan,
          busy: extracting,
          onTap: extracting ? null : _runApkTokenMiner,
        ),
        _hunterChip(
          label: parsingRequest ? '📋 Parsing…' : '📋 Paste cURL / HTTP',
          icon: Icons.content_paste_rounded,
          color: kAlertOrange,
          busy: parsingRequest,
          onTap: parsingRequest ? null : _pasteCapturedRequest,
        ),
      ],
    );
  }

  // v6.4.0 - masked APK secrets stay visible; tap fills the raw token in memory.
  Widget _apkSecretChips() {
    final candidates = apkSecrets
        .where((s) => s.autoFillable && s.rawValue.isNotEmpty)
        .take(8)
        .toList();
    if (candidates.isEmpty) return const SizedBox.shrink();
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        _label(hi
            ? '🔑 APK me mile tokens (tap to auto-fill)'
            : '🔑 Tokens found in APK (tap to auto-fill)'),
        const SizedBox(height: 5),
        Wrap(
          spacing: 6,
          runSpacing: 6,
          children: [
            for (final secret in candidates)
              ActionChip(
                avatar: const Icon(Icons.key_rounded,
                    size: 13, color: kElectricEmerald),
                label: Text(
                  '${secret.label} ${secret.masked}',
                  style: const TextStyle(
                      color: kElectricEmerald,
                      fontSize: 9.5,
                      fontWeight: FontWeight.w800),
                ),
                backgroundColor: kElectricEmerald.withOpacity(0.08),
                side: BorderSide(color: kElectricEmerald.withOpacity(0.5)),
                onPressed: () {
                  setState(() {
                    tokenCtrl.text = secret.rawValue;
                    apkTokenHint = secret.masked;
                  });
                  _snack(hi
                      ? '🔑 ${secret.label} token auto-fill ho gaya.'
                      : '🔑 ${secret.label} token auto-filled.');
                },
              ),
          ],
        ),
      ],
    );
  }

  // v6.2.0 - clean primary workflow: one tap runs all four stages.
  Widget _masterHeroCard() {
    final masterRaw = masterAuditResult;
    final master = masterRaw?['master_audit_result'] is Map
        ? Map<String, dynamic>.from(masterRaw!['master_audit_result'] as Map)
        : masterRaw;
    final counts = (master?['counts'] as Map?) ?? const {};
    final exec = (master?['executive_summary'] as Map?) ?? const {};
    final headline = (hi ? exec['headline_hi'] : exec['headline_en'])?.toString() ?? '';
    final score = master?['security_score'];
    final tokenCaptured = master?['token_captured'] == true;
    final hasResult = masterRaw != null;
    return FrostedGlassCard(
      borderColor: kCyberCyan.withOpacity(0.75),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              const Expanded(
                child: Text(
                  '🚀 1-Tap Complete Security Audit',
                  style: TextStyle(
                      color: kCyberCyan,
                      fontWeight: FontWeight.w900,
                      fontSize: 16.5),
                ),
              ),
              _pocChip('V2', kElectricEmerald),
            ],
          ),
          const SizedBox(height: 4),
          Text(
            hi
                ? 'Do hi buttons: poora audit (Recon → Session/Routes → Threat Matrix → Zero-Payment Rs.0→Rs.500 Proof → 16-Check PoC Lab) aur Unified PDF. Upar Token-Hunter bar se Live VPN token, APK miner ya cURL/HTTP paste — sab 1 tap.'
                : 'Only two buttons: the complete audit (Recon → Session/Routes → Threat Matrix → Zero-Payment Rs.0→Rs.500 Proof → 16-Check PoC Lab) and the Unified PDF. The Token-Hunter bar above captures live VPN tokens, mines APKs or parses cURL/HTTP in 1 tap.',
            style: const TextStyle(color: Colors.white70, fontSize: 11.5, height: 1.35),
          ),
          const SizedBox(height: 12),
          _label(hi ? 'Target URL / APK API Base' : 'Target URL / APK API Base'),
          _field(targetCtrl, 'https://api.client.com'),
          if (apkName.isNotEmpty) ...[
            const SizedBox(height: 6),
            Wrap(
              spacing: 6,
              runSpacing: 6,
              children: [
                _pocChip('📦 $apkName', kCyberCyan),
                if (apkTokenHint != null) _pocChip('token $apkTokenHint', kAlertOrange),
              ],
            ),
          ],
          const SizedBox(height: 10),
          _label(hi
              ? 'Test Bearer Token (optional — auto-captured)'
              : 'Test Bearer Token (optional — auto-captured)'),
          _field(tokenCtrl, 'eyJhbGci...  (optional)', obscure: true),
          if (liveTokenHint != null) ...[
            const SizedBox(height: 5),
            _pocChip('📡 Captured $liveTokenHint', kElectricEmerald),
          ],
          const SizedBox(height: 10),
          _label(hi ? '🎯 Token Hunter (1-tap capture)' : '🎯 Token Hunter (1-tap capture)'),
          const SizedBox(height: 6),
          _tokenHunterBar(),
          if (apkSecrets.any((s) => s.autoFillable && s.rawValue.isNotEmpty)) ...[
            const SizedBox(height: 8),
            _apkSecretChips(),
          ],
          const SizedBox(height: 6),
          CheckboxListTile(
            value: authorized,
            onChanged: (v) => setState(() => authorized = v ?? false),
            contentPadding: EdgeInsets.zero,
            controlAffinity: ListTileControlAffinity.leading,
            activeColor: kElectricEmerald,
            checkColor: kObsidianBg,
            title: Text(
              hi
                  ? 'Main confirm karta hoon ki yeh mera authorized test account hai.'
                  : 'I confirm this is my authorized test account.',
              style: const TextStyle(color: Colors.white70, fontSize: 11.5),
            ),
          ),
          const SizedBox(height: 4),
          SizedBox(
            width: double.infinity,
            height: 54,
            child: ElevatedButton.icon(
              onPressed: masterAuditLoading ? null : _runMasterAutopilot,
              icon: masterAuditLoading
                  ? const SizedBox(
                      width: 19,
                      height: 19,
                      child: CircularProgressIndicator(
                          strokeWidth: 2.2, color: kObsidianBg),
                    )
                  : const Icon(Icons.rocket_launch_rounded, size: 21),
              label: Text(
                masterAuditLoading
                    ? (hi ? 'MASTER AUDIT CHAL RAHI HAI…' : 'MASTER AUDIT RUNNING…')
                    : (hi
                        ? '🚀 RUN COMPLETE 1-TAP AUDIT'
                        : '🚀 RUN COMPLETE 1-TAP AUDIT'),
                style: const TextStyle(fontWeight: FontWeight.w900, fontSize: 14.5),
              ),
              style: ElevatedButton.styleFrom(
                backgroundColor: kElectricEmerald,
                foregroundColor: kObsidianBg,
                shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(14)),
              ),
            ),
          ),
          if (masterAuditError != null) ...[
            const SizedBox(height: 8),
            Text(masterAuditError!,
                style: const TextStyle(color: kAlertCrimson, fontSize: 11.5)),
          ],
          if (hasResult) ...[
            const SizedBox(height: 12),
            Wrap(
              spacing: 6,
              runSpacing: 6,
              children: [
                _pocChip('Score ${score ?? '--'}/100',
                    ((score is num && score >= 80) ? kElectricEmerald : kAlertOrange)),
                _pocChip(
                    'PoC ${counts['poc_vulnerable'] ?? 0}/${counts['poc_total'] ?? 16}',
                    ((counts['poc_vulnerable'] ?? 0) > 0) ? kAlertCrimson : kElectricEmerald),
                _pocChip('Routes to fix ${counts['audit_needs_remediation'] ?? 0}',
                    ((counts['audit_needs_remediation'] ?? 0) > 0)
                        ? kAlertOrange
                        : kElectricEmerald),
                _pocChip('Recon ${counts['discovered_urls'] ?? 0} URLs', kCyberCyan),
                if (tokenCaptured)
                  _pocChip('🔑 Token captured', kElectricEmerald),
              ],
            ),
            if (headline.isNotEmpty) ...[
              const SizedBox(height: 8),
              Text(headline,
                  style: const TextStyle(
                      color: Colors.white70, fontSize: 11.5, height: 1.35)),
            ],
          ],
          const SizedBox(height: 10),
          SizedBox(
            width: double.infinity,
            height: 48,
            child: ElevatedButton.icon(
              onPressed: (hasResult && !pdfLoading) ? _downloadMasterPdf : null,
              icon: pdfLoading
                  ? const SizedBox(
                      width: 17,
                      height: 17,
                      child: CircularProgressIndicator(
                          strokeWidth: 2, color: kObsidianBg),
                    )
                  : const Icon(Icons.picture_as_pdf_rounded, size: 19),
              label: Text(
                pdfLoading
                    ? (hi ? 'Master PDF ban raha…' : 'Building master PDF…')
                    : (hi
                        ? '📄 Download Complete Master PoC PDF'
                        : '📄 Download Complete Master PoC PDF'),
                style: const TextStyle(fontWeight: FontWeight.w900, fontSize: 12.5),
              ),
              style: ElevatedButton.styleFrom(
                backgroundColor: kAlertOrange,
                foregroundColor: kObsidianBg,
                shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(12)),
              ),
            ),
          ),
          const SizedBox(height: 5),
          Text(
            hasResult
                ? (hi
                    ? 'Executive Summary + Tamper PoC + Client Audit Matrix + 16-Check Lab + OWASP Matrix + Remediation Code — sab ek PDF me.'
                    : 'Executive Summary + Tamper PoC + Client Audit Matrix + 16-Check Lab + OWASP Matrix + Remediation Code — all in one PDF.')
                : (hi
                    ? 'PDF button audit complete hone ke baad enable hota hai.'
                    : 'The PDF button enables after the audit completes.'),
            style: const TextStyle(color: Colors.white38, fontSize: 9.5, height: 1.3),
          ),
        ],
      ),
    );
  }

  // v6.3.0 - unmistakable client proof card: Before -> Tampered (Rs.0 paid) -> After.
  Widget _zeroPaymentProofCard() {
    final raw = masterAuditResult;
    if (raw == null) return const SizedBox.shrink();
    final master = raw['master_audit_result'] is Map
        ? Map<String, dynamic>.from(raw['master_audit_result'] as Map)
        : raw;
    final zpRaw = master['zero_payment_proof'] ?? raw['zero_payment_proof'];
    if (zpRaw is! Map) return const SizedBox.shrink();
    final zp = Map<String, dynamic>.from(zpRaw);
    if (zp.isEmpty) return const SizedBox.shrink();
    final verdict = (zp['verdict'] ?? 'NOT_RUN').toString();
    final vulnerable = verdict == 'VULNERABLE_ZERO_PAYMENT_CREDIT';
    final protected = verdict == 'PROTECTED';
    final color = vulnerable
        ? kAlertCrimson
        : (protected ? kElectricEmerald : kAlertOrange);
    final headline =
        (hi ? zp['headline_hi'] : zp['headline_en'])?.toString() ?? '';
    final summary =
        (hi ? zp['proof_summary_hi'] : zp['proof_summary_en'])?.toString() ?? '';
    final before = zp['before_balance'];
    final after = zp['after_balance'];
    final diff = zp['diff_balance'] ?? zp['balance_diff'];
    final tampered = zp['tampered_amount'] ?? 500;
    Widget cell(String label, String value, Color c) => Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.center,
            children: [
              Text(label,
                  textAlign: TextAlign.center,
                  style: const TextStyle(color: Colors.white54, fontSize: 9.5)),
              const SizedBox(height: 3),
              Text(value,
                  textAlign: TextAlign.center,
                  style: TextStyle(
                      color: c, fontWeight: FontWeight.w900, fontSize: 14)),
            ],
          ),
        );
    return FrostedGlassCard(
      borderColor: color.withOpacity(0.85),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              const Expanded(
                child: Text(
                  '💸 Zero-Payment Tamper Proof (Rs.0 → Rs.500)',
                  style: TextStyle(
                      color: Colors.white,
                      fontWeight: FontWeight.w900,
                      fontSize: 13.5),
                ),
              ),
              _pocChip(verdict, color),
            ],
          ),
          const SizedBox(height: 10),
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 10),
            decoration: BoxDecoration(
              color: color.withOpacity(0.08),
              borderRadius: BorderRadius.circular(12),
              border: Border.all(color: color.withOpacity(0.55)),
            ),
            child: Row(
              children: [
                cell('BEFORE', _money(before), kCyberCyan),
                const Icon(Icons.arrow_forward_rounded,
                    color: Colors.white38, size: 18),
                cell('TAMPERED\n(Rs.0 paid)', _money(tampered), kAlertOrange),
                const Icon(Icons.arrow_forward_rounded,
                    color: Colors.white38, size: 18),
                cell('AFTER', _money(after), color),
                const Icon(Icons.arrow_forward_rounded,
                    color: Colors.white38, size: 18),
                cell('DIFF', _money(diff), color),
              ],
            ),
          ),
          if (headline.isNotEmpty) ...[
            const SizedBox(height: 8),
            Text(headline,
                style: TextStyle(
                    color: color, fontWeight: FontWeight.w800, fontSize: 11)),
          ],
          if (summary.isNotEmpty) ...[
            const SizedBox(height: 5),
            Text(summary,
                style: const TextStyle(
                    color: Colors.white70, fontSize: 10.5, height: 1.35)),
          ],
        ],
      ),
    );
  }

  // V2 - executive live progress tracker + circular security score gauge.
  Widget _liveProgressAndScoreCard() {
    final masterRaw = masterAuditResult;
    final master = masterRaw?['master_audit_result'] is Map
        ? Map<String, dynamic>.from(masterRaw!['master_audit_result'] as Map)
        : masterRaw;
    final rawScore = master?['security_score'];
    final score = rawScore is num
        ? rawScore.toDouble()
        : double.tryParse(rawScore?.toString() ?? '');
    final hasResult = masterRaw != null;
    return FrostedGlassCard(
      borderColor: kCyberCyan.withOpacity(0.45),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Text(
            '🛰️ Live Audit Progress & Security Score',
            style: TextStyle(
                color: kCyberCyan,
                fontWeight: FontWeight.w900,
                fontSize: 13.5),
          ),
          const SizedBox(height: 12),
          _masterProgressTracker(),
          const SizedBox(height: 16),
          Row(
            crossAxisAlignment: CrossAxisAlignment.center,
            children: [
              _securityScoreGauge(score, hasResult),
              const SizedBox(width: 16),
              Expanded(child: _scoreBreakdown()),
            ],
          ),
        ],
      ),
    );
  }

  Widget _masterProgressTracker() {
    const labels = [
      'Recon',
      'Session',
      'Matrix',
      'PoC Lab',
    ];
    final done = masterAuditResult != null;
    final active = done ? 4 : masterStage;
    final progress = masterAuditLoading
        ? (active.clamp(1, 4) / 4).toDouble()
        : (done ? 1.0 : 0.0);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: List.generate(labels.length, (i) {
            final stepDone = done || active > i + 1;
            final stepActive = !done && masterAuditLoading && active == i + 1;
            final color = stepDone
                ? kElectricEmerald
                : (stepActive ? kCyberCyan : Colors.white24);
            return Expanded(
              child: Column(
                children: [
                  Container(
                    width: 30,
                    height: 30,
                    alignment: Alignment.center,
                    decoration: BoxDecoration(
                      shape: BoxShape.circle,
                      color: color.withOpacity(stepDone || stepActive ? 0.16 : 0.05),
                      border: Border.all(color: color, width: 1.5),
                    ),
                    child: stepDone
                        ? Icon(Icons.check_rounded, size: 16, color: color)
                        : Text(
                            '${i + 1}',
                            style: TextStyle(
                                color: color,
                                fontWeight: FontWeight.w900,
                                fontSize: 12),
                          ),
                  ),
                  const SizedBox(height: 6),
                  Text(
                    labels[i],
                    textAlign: TextAlign.center,
                    style: TextStyle(
                        color: color == Colors.white24
                            ? Colors.white38
                            : color,
                        fontSize: 9.5,
                        fontWeight: FontWeight.w800),
                  ),
                ],
              ),
            );
          }),
        ),
        const SizedBox(height: 10),
        ClipRRect(
          borderRadius: BorderRadius.circular(8),
          child: LinearProgressIndicator(
            value: progress,
            minHeight: 5,
            backgroundColor: kGlassSurface,
            color: done ? kElectricEmerald : kCyberCyan,
          ),
        ),
      ],
    );
  }

  Widget _securityScoreGauge(double? score, bool hasResult) {
    final value = (score ?? 0).clamp(0, 100).toDouble();
    final color = !hasResult || score == null
        ? Colors.white24
        : (value >= 80
            ? kElectricEmerald
            : (value >= 50 ? kAlertOrange : kAlertCrimson));
    return SizedBox(
      width: 118,
      height: 118,
      child: CustomPaint(
        painter: _ScoreGaugePainter(
          progress: hasResult && score != null ? value / 100 : 0,
          color: color,
        ),
        child: Center(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Text(
                hasResult && score != null ? value.round().toString() : '--',
                style: TextStyle(
                    color: color,
                    fontWeight: FontWeight.w900,
                    fontSize: 30,
                    height: 1),
              ),
              const SizedBox(height: 2),
              const Text(
                '/100',
                style: TextStyle(
                    color: Colors.white54,
                    fontSize: 9.5,
                    fontWeight: FontWeight.w700),
              ),
              const SizedBox(height: 4),
              const Text(
                'SECURITY\nSCORE',
                textAlign: TextAlign.center,
                style: TextStyle(
                    color: Colors.white54,
                    fontSize: 7.5,
                    fontWeight: FontWeight.w800,
                    height: 1.2),
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _scoreBreakdown() {
    final raw = masterAuditResult;
    final master = raw?['master_audit_result'] is Map
        ? Map<String, dynamic>.from(raw!['master_audit_result'] as Map)
        : raw;
    final counts = (master?['counts'] as Map?) ?? const {};
    final zpRaw = master?['zero_payment_proof'] ?? raw?['zero_payment_proof'];
    final zp = zpRaw is Map ? zpRaw : const {};
    final verdict = (zp['verdict'] ?? 'NOT_RUN').toString();
    final rows = <List<String>>[
      ['PoC', '${counts['poc_vulnerable'] ?? 0}/${counts['poc_total'] ?? 16}'],
      ['Routes to fix', '${counts['audit_needs_remediation'] ?? 0}'],
      ['Recon URLs', '${counts['discovered_urls'] ?? 0}'],
      ['Zero-Payment', verdict],
    ];
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        for (final row in rows)
          Padding(
            padding: const EdgeInsets.only(bottom: 6),
            child: Row(
              children: [
                Expanded(
                  child: Text(
                    row[0],
                    style: const TextStyle(
                        color: Colors.white54,
                        fontSize: 10,
                        fontWeight: FontWeight.w700),
                  ),
                ),
                Flexible(
                  child: Text(
                    row[1],
                    textAlign: TextAlign.right,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                        color: Colors.white,
                        fontSize: 10.5,
                        fontWeight: FontWeight.w900),
                  ),
                ),
              ],
            ),
          ),
      ],
    );
  }

  // v6.2.0 - every existing manual card stays intact inside one clean drawer.
  Widget _advancedToolsSection() {
    return Theme(
      data: Theme.of(context).copyWith(dividerColor: Colors.transparent),
      child: ExpansionTile(
        initiallyExpanded: false,
        maintainState: true,
        tilePadding: const EdgeInsets.symmetric(horizontal: 6),
        childrenPadding: const EdgeInsets.only(top: 8),
        collapsedBackgroundColor: kGlassSurface.withOpacity(0.35),
        backgroundColor: kGlassSurface.withOpacity(0.35),
        iconColor: kCyberCyan,
        collapsedIconColor: kCyberCyan,
        leading: const Icon(Icons.tune_rounded, color: kCyberCyan),
        title: const Text(
          '⚙️ Advanced Manual Tools & Settings',
          style: TextStyle(
              color: Colors.white,
              fontWeight: FontWeight.w900,
              fontSize: 13.5),
        ),
        subtitle: const Text(
          'Token Hunter • Direct API/OTP Login • Client Audit Console • 16-Check Lab • Kavach-Copilot • Auto-Onion Status',
          style: TextStyle(color: Colors.white54, fontSize: 10.5),
        ),
        children: [
          SizedBox(
            width: double.infinity,
            height: 44,
            child: OutlinedButton.icon(
              onPressed: _captureSessionBubble,
              icon: const Icon(Icons.my_location_rounded, size: 17),
              label: const Text(
                '🎯 Capture Session (Advanced)',
                style: TextStyle(fontWeight: FontWeight.w900, fontSize: 12),
              ),
              style: OutlinedButton.styleFrom(
                foregroundColor: kAlertOrange,
                side: const BorderSide(color: kAlertOrange),
                shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(12)),
              ),
            ),
          ),
          const SizedBox(height: 8),
          SizedBox(
            width: double.infinity,
            height: 44,
            child: OutlinedButton.icon(
              onPressed: _openCaInstallHelper,
              icon: const Icon(Icons.security_rounded, size: 17),
              label: const Text(
                '🔐 User CA Install Helper (HTTPS Header Capture)',
                style: TextStyle(fontWeight: FontWeight.w900, fontSize: 11.5),
              ),
              style: OutlinedButton.styleFrom(
                foregroundColor: kElectricEmerald,
                side: const BorderSide(color: kElectricEmerald),
                shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(12)),
              ),
            ),
          ),
          const SizedBox(height: 14),
          _onionStealthCard(),
          const SizedBox(height: 14),
          _inputCard(),
          const SizedBox(height: 14),
          _directApiLoginCard(),
          const SizedBox(height: 14),
          _copilotCard(),
          const SizedBox(height: 14),
          _clientAuditConsoleCard(),
          const SizedBox(height: 14),
          _practicalLabCard(),
          const SizedBox(height: 14),
          SizedBox(
            width: double.infinity,
            height: 52,
            child: ElevatedButton.icon(
              onPressed: running ? null : _run,
              icon: running
                  ? const SizedBox(
                      width: 18,
                      height: 18,
                      child: CircularProgressIndicator(
                          strokeWidth: 2, color: kObsidianBg),
                    )
                  : const Icon(Icons.bolt_rounded),
              label: Text(
                running
                    ? (hi ? 'Live verification chal rahi hai...' : 'Running live verification...')
                    : (hi
                        ? '⚡ Run Token Tampering & ₹10 → ₹500 Check'
                        : '⚡ Run Token Tampering & ₹10 → ₹500 Check'),
                style: const TextStyle(fontWeight: FontWeight.w900, fontSize: 15),
              ),
              style: ElevatedButton.styleFrom(
                backgroundColor: kAlertOrange,
                foregroundColor: kObsidianBg,
                shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(14)),
              ),
            ),
          ),
          if (errorMsg != null) ...[
            const SizedBox(height: 12),
            Text(errorMsg!,
                style: const TextStyle(color: kAlertCrimson, fontSize: 12.5)),
          ],
          if (result != null) ...[
            const SizedBox(height: 18),
            _resultCard(),
          ],
        ],
      ),
    );
  }

  Widget _onionStealthCard() {
    return AnimatedBuilder(
      animation: SelfHardeningGuard.instance,
      builder: (context, _) {
        final armor = SelfHardeningGuard.instance.report;
        final onion = onionStatus ?? const <String, dynamic>{};
        final ready = onion['tor_ready'] == true;
        final rotation = onion['auto_rotate_seconds'] ?? 45;
        final countdown = onion['rotation_countdown_seconds'] ?? rotation;
        final exitIp = (onion['exit_ip'] ?? '').toString();
        final country = (onion['exit_country'] ?? '').toString();
        final rotations = onion['rotation_count'] ?? 0;
        final zeroTrace = onion['zero_trace_headers'] == true;
        final activeColor = ready ? kElectricEmerald : kCyberCyan;
        return FrostedGlassCard(
          borderColor: activeColor.withOpacity(0.5),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                ready
                    ? '🧅 Auto-Onion 3-Hop: ACTIVE (Rotating Every ${rotation}s)'
                    : '🧅 Auto-Onion Stealth: ARMED (Direct Fallback While Tor Bootstraps)',
                style: TextStyle(
                    color: activeColor,
                    fontWeight: FontWeight.w900,
                    fontSize: 13.5),
              ),
              const SizedBox(height: 5),
              Text(
                hi
                    ? 'Zero manual setup — har probe 3-hop Tor circuit, auto IP rotation aur zero-trace headers ke saath chalti hai.'
                    : 'Zero manual setup — every probe uses the 3-hop Tor circuit, automatic IP rotation and zero-trace headers.',
                style: const TextStyle(
                    color: Colors.white70, fontSize: 11, height: 1.35),
              ),
              const SizedBox(height: 9),
              Wrap(
                spacing: 6,
                runSpacing: 6,
                children: [
                  _pocChip('Zero-Trace: ${zeroTrace ? 'ON' : 'OFF'}',
                      zeroTrace ? kElectricEmerald : kAlertOrange),
                  _pocChip(
                      'Exit ${exitIp.isEmpty ? 'rotating…' : exitIp}${country.isEmpty ? '' : ' • $country'}',
                      kCyberCyan),
                  _pocChip('Rotations $rotations • Next ${countdown}s',
                      Colors.white54),
                  _pocChip('3-Hop • Remote DNS', Colors.white54),
                  _pocChip(
                      '🛡️ Self-Armor ${armor.verdict} ${armor.integrityScore}/100',
                      armor.tampered ? kAlertCrimson : kElectricEmerald),
                  _pocChip(
                      'Obfuscated APK: ${armor.buildMode == 'release' ? 'VERIFIED' : 'DEBUG'}',
                      armor.buildMode == 'release'
                          ? kElectricEmerald
                          : kAlertOrange),
                  _pocChip('📸 Screen Recording: ALLOWED', kElectricEmerald),
                ],
              ),
              if (armor.details.isNotEmpty) ...[
                const SizedBox(height: 6),
                ...armor.details.take(3).map((d) => Text(
                      '• $d',
                      style: TextStyle(
                          color: armor.tampered ? kAlertCrimson : Colors.white54,
                          fontSize: 9.5,
                          height: 1.3),
                    )),
              ],
              if (onionStatusError != null) ...[
                const SizedBox(height: 5),
                Text(
                  hi
                      ? 'Status sync fallback: ${onionStatusError!}'
                      : 'Status sync fallback: ${onionStatusError!}',
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(color: Colors.white38, fontSize: 9.5),
                ),
              ],
            ],
          ),
        );
      },
    );
  }

  bool _guardAuthorized() {
    unawaited(SelfHardeningGuard.instance.evaluate());
    if (SelfHardeningGuard.instance.isTampered) {
      _wipeSensitiveState();
      setState(() => errorMsg = hi
          ? 'Self-Armor alert: tampering detect hui — tokens wipe kar diye gaye.'
          : 'Self-Armor alert: tampering detected — tokens were wiped.');
      return false;
    }
    if (authorized) return true;
    setState(() => errorMsg = hi
        ? 'Pehle confirm karein ki yeh aapka authorized test ID hai.'
        : 'Please confirm this is your authorized test ID.');
    return false;
  }

  String _serverDetail(Object? decoded, int status) {
    if (decoded is Map && decoded['detail'] != null) {
      return decoded['detail'].toString();
    }
    return 'HTTP $status';
  }

  Future<void> _sendDirectOtp() async {
    FocusScope.of(context).unfocus();
    if (!_guardAuthorized()) return;
    final target = targetCtrl.text.trim();
    final phone = phoneCtrl.text.trim();
    if (target.isEmpty) {
      setState(() => directLoginMsg = hi ? 'Target URL required hai.' : 'Target URL is required.');
      return;
    }
    if (phone.isEmpty) {
      setState(() => directLoginMsg = hi
          ? 'Authorized test phone number dalein.'
          : 'Enter the authorized test phone number.');
      return;
    }
    setState(() {
      otpSending = true;
      directLoginMsg = null;
      directLoginResult = null;
    });
    try {
      final res = await http
          .post(
            Uri.parse('${widget.apiBase}/api/scan/direct-api-send-otp'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({
              'target_url': target,
              'phone': phone,
              'auth_token': tokenCtrl.text.trim(),
              'extracted_routes': <String>{
                ...extractedEndpoints,
                ...liveApiRoutes,
              }.take(24).toList(),
              'user_mobile': '9876543210',
              'authorized_test_account': true,
            }),
          )
          .timeout(const Duration(seconds: 120));
      final decoded = jsonDecode(res.body);
      if (res.statusCode >= 400) {
        throw Exception(_serverDetail(decoded, res.statusCode));
      }
      if (!mounted) return;
      final data = decoded is Map<String, dynamic> ? decoded : <String, dynamic>{};
      final leaked = (data['leaked_otp_value'] ?? '').toString().trim();
      final status = data['http_status'];
      setState(() {
        directLoginResult = data;
        if (leaked.isNotEmpty) otpCtrl.text = leaked;
        directLoginMsg = leaked.isNotEmpty
            ? (hi
                ? 'OTP response me mila — OTP field me auto-fill kar diya.'
                : 'OTP found in the API response — auto-filled into the OTP field.')
            : (status != null
                ? (hi
                    ? 'OTP request bheji gayi (HTTP $status). Test phone par OTP dekhein.'
                    : 'OTP request sent (HTTP $status). Check the test phone for the OTP.')
                : (hi ? 'OTP request complete.' : 'OTP request completed.'));
      });
      _snack(hi ? 'OTP step complete' : 'OTP step complete');
    } catch (e) {
      if (!mounted) return;
      setState(() => directLoginMsg = e.toString().replaceAll('Exception: ', ''));
    } finally {
      if (mounted) setState(() => otpSending = false);
    }
  }

  Future<void> _directLogin() async {
    FocusScope.of(context).unfocus();
    if (!_guardAuthorized()) return;
    final target = targetCtrl.text.trim();
    final phone = phoneCtrl.text.trim();
    if (target.isEmpty) {
      setState(() => directLoginMsg = hi
          ? 'Target URL required hai.'
          : 'Target URL is required.');
      return;
    }
    if (!directGuestMode && phone.isEmpty) {
      setState(() => directLoginMsg = hi
          ? 'Authorized test phone number dalein, ya Guest / Device Token mode chunein.'
          : 'Enter the authorized test phone number, or choose Guest / Device Token mode.');
      return;
    }
    if (!directGuestMode &&
        (directOtpMode ? otpCtrl.text.trim().isEmpty : passwordCtrl.text.isEmpty)) {
      setState(() => directLoginMsg = directOtpMode
          ? (hi ? 'OTP dalein.' : 'Enter the OTP.')
          : (hi ? 'Password dalein.' : 'Enter the password.'));
      return;
    }
    setState(() {
      directLoginRunning = true;
      directLoginMsg = null;
      directLoginResult = null;
    });
    try {
      final routes = <String>{
        ...extractedEndpoints,
        ...liveApiRoutes,
      }.take(24).toList();
      final res = await http
          .post(
            Uri.parse('${widget.apiBase}${directGuestMode ? '/api/scan/direct-api-guest-login' : '/api/scan/direct-api-login'}'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({
              'target_url': target,
              if (!directGuestMode) 'phone': phone,
              if (!directGuestMode) 'password': passwordCtrl.text,
              if (!directGuestMode) 'otp': otpCtrl.text.trim(),
              if (!directGuestMode) 'mode': directOtpMode ? 'otp' : 'password',
              'login_url': detectedLoginUrl,
              'balance_check_url': balanceCtrl.text.trim(),
              'auth_token': tokenCtrl.text.trim(),
              'extracted_routes': routes,
              if (directGuestMode) 'device_id': deviceIdCtrl.text.trim(),
              'user_mobile': '9876543210',
              'authorized_test_account': true,
            }),
          )
          .timeout(const Duration(seconds: 180));
      final decoded = jsonDecode(res.body);
      if (res.statusCode >= 400) {
        throw Exception(_serverDetail(decoded, res.statusCode));
      }
      if (!mounted) return;
      final data = decoded is Map<String, dynamic> ? decoded : <String, dynamic>{};
      final token = (data['auth_token'] ?? '').toString().trim();
      final balanceUrl = (data['balance_url'] ?? '').toString().trim();
      setState(() {
        directLoginResult = data;
        if (token.isNotEmpty) tokenCtrl.text = token;
        if (balanceUrl.isNotEmpty && balanceCtrl.text.trim().isEmpty) {
          balanceCtrl.text = balanceUrl;
        }
        directLoginMsg = data['login_success'] == true
            ? (directGuestMode
                ? (hi
                    ? 'Guest/device token capture ho gaya — token + balance auto-fill.'
                    : 'Guest/device token captured — token and balance auto-filled.')
                : (hi
                    ? 'Login successful — token aur balance auto-fill ho gaye.'
                    : 'Login succeeded — token and balance were auto-filled.'))
            : (directGuestMode
                ? (hi
                    ? 'Koi guest/device token nahi mila. Diagnostics dekho ya Live Traffic Capture try karo.'
                    : 'No guest/device token returned. Check diagnostics or try Live Traffic Capture.')
                : (hi
                    ? 'Login token nahi mila. Login URL / credentials verify karein.'
                    : 'No login token returned. Verify the login URL / credentials.'));
      });
      _snack(
        data['login_success'] == true
            ? (hi ? 'Token + balance auto-filled' : 'Token + balance auto-filled')
            : (hi ? 'Login response received' : 'Login response received'),
      );
    } catch (e) {
      if (!mounted) return;
      setState(() => directLoginMsg = e.toString().replaceAll('Exception: ', ''));
    } finally {
      if (mounted) setState(() => directLoginRunning = false);
    }
  }

  // ---------------------------------------------------------------------
  // v5.2.0 - Interactive Practical PoC Lab (single live check per tap)
  // ---------------------------------------------------------------------
  static const List<({String type, String label, String hint})> _practicalRows = [
    (type: 'wallet_amount_tamper', label: 'Wallet ₹10 → ₹500 Tamper', hint: 'Before/after balance + credit proof'),
    (type: 'negative_amount_tamper', label: 'Negative Amount (-₹500)', hint: 'Debit validation bypass proof'),
    (type: 'float_precision_tamper', label: 'Float Precision (₹0.0001)', hint: 'Rounding / ledger overflow'),
    (type: 'race_condition_burst', label: 'Race Condition 5-Burst', hint: 'Parallel double-credit proof'),
    (type: 'webhook_signature_spoof', label: 'Webhook Signature Spoof', hint: 'Unsigned payment.captured callback'),
    (type: 'http_param_pollution', label: 'HTTP Parameter Pollution', hint: 'Duplicate amount + type confusion'),
    (type: 'mass_assignment_admin', label: 'Mass Assignment (role=admin)', hint: 'Privilege escalation proof'),
    (type: 'idor_user_swap', label: 'IDOR user_id Swap', hint: 'Adjacent account data access'),
    (type: 'otp_response_leak', label: 'OTP Response Leak', hint: 'Checks if OTP is returned in JSON'),
    (type: 'otp_weak_backdoor', label: 'Weak OTP Backdoor', hint: 'Tries 0000 / 1234 / 123456'),
    (type: 'otp_rate_limit', label: 'OTP Rate Limit', hint: '5 rapid invalid OTP attempts'),
    (type: 'jwt_alg_none_tamper', label: 'JWT alg=none / Bad Sig', hint: 'Forged token acceptance check'),
    (type: 'refresh_token_reuse', label: 'Refresh Token Reuse', hint: 'Replay after logout'),
    (type: 'cors_credential_leak', label: 'CORS Credential Leak', hint: 'Origin: evil.com reflection'),
    (type: 'sensitive_file_exposure', label: 'Sensitive File Exposure', hint: '.env / .git / swagger / firebase'),
    (type: 'unauth_replay', label: 'Unauthenticated + Replay', hint: 'No-auth request + duplicate submit'),
  ];

  void _recomputePracticalSummary() {
    final items = practicalChecks.values.toList();
    final vuln = items.where((c) => c['vulnerable'] == true).length;
    final notTested = items
        .where((c) => c['applicable'] == false || c['executed'] == false)
        .length;
    practicalSummary = <String, dynamic>{
      'total_checks': items.length,
      'vulnerable_count': vuln,
      'protected_count': items.length - vuln - notTested,
      'not_tested_count': notTested,
      'verdict': vuln > 0 ? 'VULNERABLE' : 'PROTECTED',
    };
  }

  int _statusRank(String status) {
    if (status == 'VULNERABLE') return 3;
    if (status == 'PROTECTED') return 2;
    return 1;
  }

  Map<String, dynamic> _mergePracticalMatrix(
      Map<String, dynamic>? previous, Map<String, dynamic> incoming) {
    final merged = <String, Map<String, dynamic>>{};
    final order = <String>[];
    void add(Map<String, dynamic> src) {
      for (final raw in ((src['items'] as List?) ?? const [])) {
        if (raw is! Map) continue;
        final item = Map<String, dynamic>.from(raw);
        final id = (item['id'] ?? '').toString();
        if (id.isEmpty) continue;
        final existing = merged[id];
        if (existing == null) {
          order.add(id);
          merged[id] = item;
          continue;
        }
        if (_statusRank((item['status'] ?? '').toString()) >
            _statusRank((existing['status'] ?? '').toString())) {
          merged[id] = item;
        }
      }
    }

    if (previous != null) add(previous);
    add(incoming);
    return <String, dynamic>{
      'items': [for (final id in order) merged[id]],
      'updated_at': DateTime.now().toIso8601String(),
    };
  }

  Map<String, dynamic> _mergePracticalChains(
      Map<String, dynamic>? previous, Map<String, dynamic> incoming) {
    final byEntry = <String, Map<String, dynamic>>{};
    void add(Map<String, dynamic> src) {
      for (final raw in ((src['chains'] as List?) ?? const [])) {
        if (raw is! Map) continue;
        final chain = Map<String, dynamic>.from(raw);
        final entry = (chain['entry_check'] ?? chain['id'] ?? '').toString();
        if (entry.isEmpty) continue;
        final existing = byEntry[entry];
        final newSteps = ((chain['steps'] as List?) ?? const []).length;
        final oldSteps = ((existing?['steps'] as List?) ?? const []).length;
        if (existing == null || newSteps > oldSteps) byEntry[entry] = chain;
      }
    }

    if (previous != null) add(previous);
    add(incoming);
    final chains = byEntry.values.toList();
    for (var i = 0; i < chains.length; i++) {
      chains[i]['id'] = 'CHAIN-${(i + 1).toString().padLeft(2, '0')}';
    }
    return <String, dynamic>{
      'total_vulnerable': chains.length,
      'total_chains': chains.length,
      'chains': chains,
    };
  }

  Future<void> _runPracticalCheck(String checkType, {bool silent = false}) async {
    if (!silent) FocusScope.of(context).unfocus();
    if (!_guardAuthorized()) return;
    final target = targetCtrl.text.trim();
    if (target.isEmpty) {
      setState(() => practicalError = hi
          ? 'Pehle Target URL dalein.'
          : 'Enter the Target URL first.');
      return;
    }
    final original = double.tryParse(originalCtrl.text.trim()) ?? 10;
    final tampered = double.tryParse(tamperedCtrl.text.trim()) ?? 500;
    setState(() {
      practicalRunning = true;
      practicalActiveCheck = checkType;
      practicalError = null;
    });
    try {
      final res = await http
          .post(
            Uri.parse('${widget.apiBase}/api/scan/practical-poc-step'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({
              'check_type': checkType,
              'target_url': target,
              'balance_check_url': balanceCtrl.text.trim(),
              'login_url': detectedLoginUrl,
              'auth_token': tokenCtrl.text.trim(),
              'test_phone': phoneCtrl.text.trim(),
              'test_otp': otpCtrl.text.trim(),
              'original_amount': original,
              'tampered_amount': tampered,
              'sample_payload': _practicalPayload(),
              'method': method,
              'user_mobile': '9876543210',
              'authorized_test_account': true,
            }),
          )
          .timeout(const Duration(seconds: 180));
      final decoded = jsonDecode(res.body);
      if (res.statusCode >= 400) {
        throw Exception(_serverDetail(decoded, res.statusCode));
      }
      if (!mounted) return;
      final map = decoded is Map<String, dynamic> ? decoded : <String, dynamic>{};
      final check = map['check'];
      setState(() {
        if (check is Map<String, dynamic>) {
          practicalChecks[checkType] = check;
        }
        if (map['owasp_api_top10'] is Map<String, dynamic>) {
          practicalMatrix = _mergePracticalMatrix(
              practicalMatrix, map['owasp_api_top10'] as Map<String, dynamic>);
        }
        if (map['attack_chains'] is Map<String, dynamic>) {
          practicalChains = _mergePracticalChains(
              practicalChains, map['attack_chains'] as Map<String, dynamic>);
        }
        _recomputePracticalSummary();
      });
      if (!silent) {
        _snack(
          (check is Map && check['vulnerable'] == true)
              ? (hi ? '⚠️ VULNERABLE — live proof mila' : '⚠️ VULNERABLE — live proof captured')
              : (hi ? '🛡️ PROTECTED — request reject hui' : '🛡️ PROTECTED — request rejected'),
          isError: check is Map && check['vulnerable'] == true,
        );
      }
    } catch (e) {
      if (!mounted) return;
      setState(() => practicalError = e.toString().replaceAll('Exception: ', ''));
    } finally {
      if (mounted) {
        setState(() {
          practicalRunning = false;
          practicalActiveCheck = null;
        });
      }
    }
  }

  Future<void> _runAllPracticalChecks() async {
    if (practicalRunning || practicalRunningAll) return;
    if (!_guardAuthorized()) return;
    setState(() => practicalRunningAll = true);
    try {
      for (final row in _practicalRows) {
        await _runPracticalCheck(row.type, silent: true);
        if (!mounted) return;
      }
      if (!mounted) return;
      _snack(hi ? '✅ Saare 16 live checks complete' : '✅ All 16 live checks complete');
    } finally {
      if (mounted) setState(() => practicalRunningAll = false);
    }
  }

  // ---------------------------------------------------------------------
  // v5.5.0 - Kavach-Copilot AI (Hinglish, voice, 1-tap next check)
  // ---------------------------------------------------------------------
  Future<void> _askCopilot([String? preset]) async {
    final question = (preset ?? copilotCtrl.text).trim();
    if (question.isEmpty) {
      setState(() => copilotError = hi
          ? 'Copilot se kuch poochhein — jaise "agla attack kya?".'
          : 'Ask Copilot something — e.g. "what next?".');
      return;
    }
    if (!_guardAuthorized()) return;
    FocusScope.of(context).unfocus();
    setState(() {
      copilotLoading = true;
      copilotError = null;
    });
    try {
      final last = practicalChecks.isEmpty
          ? ''
          : (practicalActiveCheck ??
              (practicalChecks.keys.isNotEmpty ? practicalChecks.keys.last : ''));
      final res = await http
          .post(
            Uri.parse('${widget.apiBase}/api/ai/copilot-advise'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({
              'question': question,
              'target_url': targetCtrl.text.trim(),
              'target_type': 'API',
              'http_status': (practicalChecks[last]?['http_status']) ?? 0,
              'endpoint': practicalChecks[last]?['endpoint'] ?? targetCtrl.text.trim(),
              'last_check': last,
              'security_score': result?['security_score'] ?? 0,
              'findings': (result?['findings'] as List?) ?? const [],
              'practical': practicalChecks,
              'user_mobile': '9876543210',
              'authorized_test_account': true,
            }),
          )
          .timeout(const Duration(seconds: 45));
      final decoded = jsonDecode(res.body);
      if (res.statusCode >= 400) {
        throw Exception(_serverDetail(decoded, res.statusCode));
      }
      if (!mounted) return;
      setState(() {
        copilotResult = decoded is Map<String, dynamic> ? decoded : <String, dynamic>{};
        copilotCtrl.text = question;
      });
      _speakCopilot();
    } catch (e) {
      if (!mounted) return;
      setState(() => copilotError = e.toString().replaceAll('Exception: ', ''));
    } finally {
      if (mounted) setState(() => copilotLoading = false);
    }
  }

  Future<void> _speakCopilot() async {
    final text = (copilotResult?['reply'] ?? copilotResult?['reply_hi'] ?? '').toString();
    if (text.isEmpty) return;
    setState(() => copilotSpeaking = true);
    try {
      await _voice.speakText(apiBase: widget.apiBase, text: text);
    } catch (_) {
      // Voice is best-effort; the written reply stays visible.
    } finally {
      if (mounted) setState(() => copilotSpeaking = false);
    }
  }

  void _runSuggestedCheck() {
    final rec = copilotResult?['recommendation'];
    final checkId = rec is Map ? (rec['check_id'] ?? '').toString() : '';
    if (checkId.isEmpty) {
      _snack(hi ? 'Pehle Copilot se salah lein.' : 'Ask Copilot for advice first.');
      return;
    }
    _runPracticalCheck(checkId);
  }

  Map<String, dynamic>? _practicalPayload() {
    final raw = payloadCtrl.text.trim();
    if (raw.isEmpty) return null;
    try {
      final decoded = jsonDecode(raw);
      if (decoded is Map<String, dynamic>) return decoded;
    } catch (_) {}
    return null;
  }

  void _applyPreset(String preset) {
    payloadCtrl.text = preset;
    setState(() {});
  }

  void _snack(String msg, {bool isError = false}) {
    if (!mounted) return;
    showKavachSnack(context, msg, isError: isError);
  }

  String _shortUrl(String url) {
    final uri = Uri.tryParse(url);
    if (uri == null || uri.host.isEmpty) {
      return url.length > 32 ? url.substring(0, 32) : url;
    }
    var path = uri.path;
    if (path.length > 14) path = path.substring(0, 14);
    final text = '${uri.host}$path';
    return text.length > 34 ? text.substring(0, 34) : text;
  }

  Widget _appIcon(Map<String, dynamic> app) {
    final encoded = (app['icon'] ?? '').toString();
    if (encoded.isEmpty) {
      return const Icon(Icons.android_rounded, color: kElectricEmerald);
    }
    try {
      return ClipRRect(
        borderRadius: BorderRadius.circular(8),
        child: Image.memory(base64Decode(encoded), width: 34, height: 34),
      );
    } catch (_) {
      return const Icon(Icons.android_rounded, color: kElectricEmerald);
    }
  }

  Future<void> _pickInstalledApp() async {
    try {
      final raw = await _appsChannel.invokeMethod<List<dynamic>>('getInstalledApps');
      final apps = <Map<String, dynamic>>[];
      for (final item in (raw ?? const [])) {
        if (item is Map) apps.add(Map<String, dynamic>.from(item));
      }
      if (!mounted) return;
      if (apps.isEmpty) {
        _snack(hi ? 'Koi installed app nahi mila.' : 'No installed apps found.', isError: true);
        return;
      }
      final selected = await showModalBottomSheet<Map<String, dynamic>>(
        context: context,
        backgroundColor: kMidnightNavy,
        isScrollControlled: true,
        builder: (ctx) => SizedBox(
          height: MediaQuery.of(ctx).size.height * 0.7,
          child: Column(
            children: [
              Padding(
                padding: const EdgeInsets.all(14),
                child: Text(
                  hi ? '📱 Installed App chuno' : '📱 Select an installed app',
                  style: const TextStyle(color: kElectricEmerald, fontWeight: FontWeight.w900, fontSize: 15),
                ),
              ),
              Expanded(
                child: ListView.separated(
                  itemCount: apps.length,
                  separatorBuilder: (_, __) => const Divider(height: 1, color: Colors.white12),
                  itemBuilder: (_, i) {
                    final app = apps[i];
                    final version = (app['versionName'] ?? '').toString();
                    return ListTile(
                      leading: _appIcon(app),
                      title: Text((app['appName'] ?? '').toString(),
                          style: const TextStyle(color: Colors.white, fontSize: 13.5)),
                      subtitle: Text(
                        '${app['packageName'] ?? ''}${version.isEmpty ? '' : ' • v$version'}',
                        style: const TextStyle(color: Colors.white54, fontSize: 10.5),
                      ),
                      onTap: () => Navigator.pop(ctx, app),
                    );
                  },
                ),
              ),
            ],
          ),
        ),
      );
      if (selected != null) await _loadInstalledApk(selected);
    } catch (e) {
      _snack(e.toString().replaceAll('Exception: ', ''), isError: true);
    }
  }

  Future<void> _loadInstalledApk(Map<String, dynamic> app) async {
    final sourceDir = (app['sourceDir'] ?? '').toString();
    if (sourceDir.isEmpty) {
      _snack(hi ? 'APK path unavailable.' : 'APK path unavailable.', isError: true);
      return;
    }
    setState(() => extracting = true);
    try {
      Uint8List bytes = Uint8List(0);
      String path = sourceDir;
      try {
        bytes = await File(sourceDir).readAsBytes();
      } catch (_) {
        final cached = await _appsChannel.invokeMethod<String>(
          'copyApkToCache',
          {'sourceDir': sourceDir},
        );
        if (cached == null || cached.isEmpty) {
          throw Exception('Installed APK readable nahi hai. Storage se .apk pick karo.');
        }
        path = cached;
        bytes = await File(cached).readAsBytes();
      }
      final pkg = (app['packageName'] ?? 'installed').toString();
      final ver = (app['versionName'] ?? '1.0').toString();
      setState(() {
        apkBytes = bytes;
        apkName = '${pkg}_v$ver.apk';
        apkPath = path;
      });
      await _extractSurface();
    } catch (e) {
      _snack(e.toString().replaceAll('Exception: ', ''), isError: true);
    } finally {
      if (mounted) setState(() => extracting = false);
    }
  }

  Future<void> _pickApkFile() async {
    try {
      final picked = await FilePicker.platform.pickFiles(
        type: FileType.custom,
        allowedExtensions: ['apk', 'aab', 'xapk', 'zip', 'obb'],
        withData: true,
      );
      if (picked == null || picked.files.isEmpty) return;
      final file = picked.files.first;
      Uint8List? bytes = file.bytes;
      if (bytes == null && file.path != null) {
        bytes = await File(file.path!).readAsBytes();
      }
      if (bytes == null) {
        _snack(hi ? 'File read nahi ho payi.' : 'Unable to read the selected file.', isError: true);
        return;
      }
      setState(() {
        apkBytes = bytes;
        apkName = file.name;
        apkPath = file.path ?? '';
      });
      await _extractSurface();
    } catch (e) {
      _snack(e.toString().replaceAll('Exception: ', ''), isError: true);
    }
  }

  Future<void> _openSessionGrabber({String exactUrl = ''}) async {
    var loginUrl = '';
    final direct = exactUrl.trim();
    if (direct.isNotEmpty) {
      loginUrl = direct.contains('://') ? direct : 'https://$direct';
    } else {
      final rawTarget = targetCtrl.text.trim();
      if (rawTarget.isNotEmpty) {
        final withScheme = rawTarget.contains('://') ? rawTarget : 'https://$rawTarget';
        final uri = Uri.tryParse(withScheme);
        if (uri != null && uri.host.isNotEmpty) {
          loginUrl = '${uri.scheme}://${uri.host}/';
        }
      }
      if (loginUrl.isEmpty && detectedLoginUrl.isNotEmpty) {
        loginUrl = detectedLoginUrl;
      }
      if (loginUrl.isEmpty && discoveredOrigins.isNotEmpty) {
        loginUrl = '${discoveredOrigins.first}/';
      }
    }
    final session = await Navigator.push<GrabbedSession>(
      context,
      MaterialPageRoute(
        builder: (_) => TestIdSessionGrabber(
          initialUrl: loginUrl,
          isHindi: hi,
        ),
      ),
    );
    if (session == null || !mounted) return;
    setState(() {
      final transaction = session.transactionUrl;
      if (transaction != null && transaction.isNotEmpty) targetCtrl.text = transaction;
      final balance = session.balanceUrl;
      if (balance != null && balance.isNotEmpty) balanceCtrl.text = balance;
      final token = session.token;
      if (token != null && token.isNotEmpty) {
        tokenCtrl.text = token;
      } else {
        final cookie = session.cookie;
        if (cookie != null && cookie.isNotEmpty) tokenCtrl.text = 'Cookie: $cookie';
      }
      final payload = session.payload;
      if (payload != null && payload.isNotEmpty) payloadCtrl.text = jsonEncode(payload);
      if (const ['POST', 'PUT', 'PATCH'].contains(session.method)) method = session.method;
    });
    _snack(hi
        ? 'Session auto-fill ho gaya. Ab ₹10 → ₹500 check chalao.'
        : 'Session auto-filled. Now run the ₹10 → ₹500 check.');
  }

  Future<void> _runWebRecon() async {
    final target = webReconCtrl.text.trim();
    if (target.isEmpty) {
      _snack(hi ? 'Website / H5 URL daalo.' : 'Enter a website / H5 URL.', isError: true);
      return;
    }
    setState(() => webReconLoading = true);
    try {
      final res = await http
          .post(
            Uri.parse('${widget.apiBase}/api/scan/deep-web-recon'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({
              'target_url': target,
              'auth_token': tokenCtrl.text.trim(),
              'authorized': true,
              'user_mobile': '9876543210',
            }),
          )
          .timeout(const Duration(seconds: 240));
      final decoded = jsonDecode(res.body);
      if (res.statusCode >= 400) {
        throw Exception(decoded is Map ? (decoded['detail'] ?? 'HTTP ${res.statusCode}') : 'HTTP ${res.statusCode}');
      }
      if (!mounted) return;
      setState(() => webReconResult = decoded is Map<String, dynamic> ? decoded : null);
      final cfg = decoded is Map ? decoded['auto_fill_tamper_config'] : null;
      if (cfg is Map) {
        final m = Map<String, dynamic>.from(cfg);
        final txn = (m['suggested_transaction_url'] ?? m['primary_origin'] ?? '').toString();
        final bal = (m['suggested_balance_url'] ?? '').toString();
        setState(() {
          if (txn.isNotEmpty) targetCtrl.text = txn;
          if (bal.isNotEmpty) balanceCtrl.text = bal;
        });
      }
      _snack(hi ? 'Deep web recon complete.' : 'Deep web recon complete.');
    } catch (e) {
      _snack(e.toString().replaceAll('Exception: ', ''), isError: true);
    } finally {
      if (mounted) setState(() => webReconLoading = false);
    }
  }

  Widget _webReconCard() {
    return FrostedGlassCard(
      borderColor: kCyberCyan.withOpacity(0.55),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Text(
            '🔍 Direct Website / H5 URL Deep Recon',
            style: TextStyle(color: kCyberCyan, fontWeight: FontWeight.w900, fontSize: 12.5),
          ),
          const SizedBox(height: 4),
          const Text(
            'APK ke bagair bhi: JS bundles, .js.map, hidden APIs, admin paths, GraphQL aur WebSockets.',
            style: TextStyle(color: Colors.white54, fontSize: 10.5, height: 1.35),
          ),
          const SizedBox(height: 8),
          _field(webReconCtrl, 'https://client-site.com  /  https://game.com/h5'),
          const SizedBox(height: 8),
          Row(
            children: [
              Expanded(
                child: ElevatedButton.icon(
                  onPressed: webReconLoading ? null : _runWebRecon,
                  icon: webReconLoading
                      ? const SizedBox(
                          width: 14,
                          height: 14,
                          child: CircularProgressIndicator(strokeWidth: 2, color: kObsidianBg),
                        )
                      : const Icon(Icons.travel_explore_rounded, size: 16),
                  label: const Text(
                    'Deep Scan Website',
                    style: TextStyle(fontSize: 10.5, fontWeight: FontWeight.w900),
                  ),
                  style: ElevatedButton.styleFrom(
                    backgroundColor: kCyberCyan,
                    foregroundColor: kObsidianBg,
                  ),
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: OutlinedButton.icon(
                  onPressed: () => _openSessionGrabber(exactUrl: webReconCtrl.text.trim()),
                  icon: const Icon(Icons.login_rounded, size: 15),
                  label: const Text(
                    '🔑 Login Test ID',
                    style: TextStyle(fontSize: 10.5, fontWeight: FontWeight.w900),
                  ),
                  style: OutlinedButton.styleFrom(
                    foregroundColor: kElectricEmerald,
                    side: const BorderSide(color: kElectricEmerald),
                  ),
                ),
              ),
            ],
          ),
          if (webReconResult != null) ...[
            const SizedBox(height: 8),
            _webReconResults(),
          ],
        ],
      ),
    );
  }

  Widget _webReconResults() {
    final data = webReconResult;
    if (data == null) return const SizedBox.shrink();
    final engines = (data['engines'] as Map?) ?? const {};
    final js = (engines['js_bundles'] as Map?) ?? const {};
    final paths = (engines['path_prober'] as Map?) ?? const {};
    final gql = (engines['graphql'] as Map?) ?? const {};
    final idor = (engines['idor'] as Map?) ?? const {};
    final routes = (js['hidden_api_routes'] as List?) ?? const [];
    final maps = (js['sourcemaps_found'] as List?) ?? const [];
    final adminPaths = (js['admin_paths'] as List?) ?? const [];
    final ws = (js['websocket_endpoints'] as List?) ?? const [];
    final exposed = (paths['exposed'] as List?) ?? const [];
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          'JS bundles ${js['bundles_fetched'] ?? 0} • maps ${maps.length} • APIs ${routes.length} • WS ${ws.length} • paths ${exposed.length}',
          style: const TextStyle(color: Colors.white70, fontSize: 10),
        ),
        const SizedBox(height: 4),
        ...routes.take(8).map((u) => _clickableEndpoint(u.toString(), 'API')),
        ...ws.take(5).map((u) => _clickableEndpoint(u.toString(), 'WS')),
        ...maps.take(3).map((u) => _clickableEndpoint(u.toString(), 'MAP')),
        ...adminPaths.take(4).map((u) => _clickableEndpoint(u.toString(), 'ADMIN')),
        ...exposed.take(5).map((entry) {
          final m = entry is Map ? entry : const {};
          return _clickableEndpoint((m['url'] ?? '').toString(), 'PATH ${m['status'] ?? ''}');
        }),
        Text(
          'GraphQL introspection: ${gql['introspection'] == true ? 'ENABLED' : 'not found'}  •  IDOR: ${idor['vulnerable'] == true ? 'VULNERABLE' : (idor['tested'] == true ? 'tested' : 'n/a')}',
          style: TextStyle(
            color: (gql['introspection'] == true || idor['vulnerable'] == true)
                ? kAlertCrimson
                : kElectricEmerald,
            fontSize: 10,
            fontWeight: FontWeight.w700,
          ),
        ),
      ],
    );
  }

  Widget _clickableEndpoint(String url, String label) {
    if (url.isEmpty) return const SizedBox.shrink();
    return GestureDetector(
      onTap: () => setState(() {
        targetCtrl.text = url;
        webReconCtrl.text = url;
      }),
      onLongPress: () => _openSessionGrabber(exactUrl: url),
      child: Container(
        margin: const EdgeInsets.only(bottom: 4),
        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 6),
        decoration: BoxDecoration(
          color: kGlassSurface,
          borderRadius: BorderRadius.circular(8),
          border: Border.all(color: kCyberCyan.withOpacity(0.35)),
        ),
        child: Row(
          children: [
            Text(
              label,
              style: const TextStyle(
                  color: kCyberCyan, fontSize: 8.5, fontWeight: FontWeight.w900),
            ),
            const SizedBox(width: 6),
            Expanded(
              child: Text(
                url,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: const TextStyle(color: Colors.white70, fontSize: 9.5),
              ),
            ),
            const Icon(Icons.touch_app_rounded, size: 13, color: Colors.white38),
          ],
        ),
      ),
    );
  }

  void _quickAmount(int amount) {
    setState(() {
      originalCtrl.text = '0';
      tamperedCtrl.text = amount.toString();
      payloadCtrl.text = '{"amount": $amount}';
    });
  }

  void _applyScenario(String key) {
    setState(() {
      scenarioType = key;
      if (key == 'balance_tamper') {
        originalCtrl.text = '0';
        tamperedCtrl.text = '10';
        payloadCtrl.text = '{"amount": 10}';
      } else if (key == 'game_result_tamper') {
        payloadCtrl.text =
            '{"result": "win", "win": true, "status": "won", "score": 9999, "amount": 10}';
      } else if (key == 'voucher_bonus_tamper') {
        payloadCtrl.text = '{"voucher_code": "TEST10", "amount": 10}';
      } else if (key == 'admin_privilege_check') {
        payloadCtrl.text = '{"role": "admin", "is_admin": true}';
      } else {
        scenarioType = 'full_capability_matrix';
      }
    });
  }

  Widget _scenarioSelector() {
    final items = [
      {'key': 'balance_tamper', 'label': '💰 ₹1 / ₹10 Balance'},
      {'key': 'game_result_tamper', 'label': '🎮 Win / Loss'},
      {'key': 'voucher_bonus_tamper', 'label': '🎁 Voucher Replay'},
      {'key': 'admin_privilege_check', 'label': '🛡️ Admin Check'},
    ];
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        _label(hi ? 'Scenario Selector' : 'Scenario Selector'),
        Wrap(
          spacing: 6,
          runSpacing: 6,
          children: items.map((item) {
            final key = item['key']!;
            final selected = scenarioType == key;
            return ChoiceChip(
              label: Text(item['label']!, style: const TextStyle(fontSize: 10.5)),
              selected: selected,
              selectedColor: kElectricEmerald,
              backgroundColor: kGlassSurface,
              labelStyle: TextStyle(
                color: selected ? kObsidianBg : Colors.white70,
                fontWeight: FontWeight.w800,
              ),
              onSelected: (_) => _applyScenario(key),
            );
          }).toList(),
        ),
        if (scenarioType == 'balance_tamper') ...[
          const SizedBox(height: 6),
          Wrap(
            spacing: 6,
            children: [1, 10, 500]
                .map((amount) => ActionChip(
                      label: Text('+₹$amount', style: const TextStyle(fontSize: 10.5)),
                      backgroundColor: kGlassSurface,
                      side: BorderSide(color: kAlertOrange.withOpacity(0.5)),
                      onPressed: () => _quickAmount(amount),
                    ))
                .toList(),
          ),
        ],
      ],
    );
  }

  Future<void> _generateAdminPanel() async {
    if (targetCtrl.text.trim().isEmpty) {
      _snack(hi ? 'Pehle target URL daalo.' : 'Enter a target URL first.', isError: true);
      return;
    }
    setState(() {
      panelLoading = true;
      errorMsg = null;
    });
    try {
      final res = await http
          .post(
            Uri.parse('${widget.apiBase}/api/scan/build-admin-panel'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({
              'target_url': targetCtrl.text.trim(),
              'balance_check_url': balanceCtrl.text.trim(),
              'auth_token': tokenCtrl.text.trim(),
              'discovered_endpoints': <String>{
                ...extractedEndpoints,
                ...liveApiRoutes,
              }.take(60).toList(),
              'authorized_test_account': true,
              'scenario_type': 'auto_admin_panel',
              'user_mobile': '9876543210',
            }),
          )
          .timeout(const Duration(seconds: 240));
      final decoded = jsonDecode(res.body);
      if (res.statusCode >= 400) {
        throw Exception(decoded is Map ? (decoded['detail'] ?? 'HTTP ${res.statusCode}') : 'HTTP ${res.statusCode}');
      }
      if (!mounted) return;
      final panel = decoded['generated_admin_panel'];
      final merged = <String, dynamic>{...Map<String, dynamic>.from(decoded)};
      if (panel is Map) {
        final panelMap = Map<String, dynamic>.from(panel);
        final actions = (panelMap['active_panel_actions'] as List?) ?? const [];
        merged['generated_admin_panel'] = panelMap;
        merged['capability_matrix'] = panelMap['capability_matrix'];
        merged['exposed_user_records'] = panelMap['exposed_user_records'];
        merged['active_panel_actions'] = actions;
        merged['before_balance'] = panelMap['balance_before'];
        merged['after_balance'] = panelMap['balance_after'];
        merged['diff_balance'] = panelMap['balance_diff'];
        merged['verdict'] = actions.isNotEmpty ? 'VULNERABLE_AMOUNT_CREDITED' : 'PROTECTED_REJECTED';
        merged['token_verdict'] = 'ADMIN_PANEL_MATRIX';
        merged['proof_summary_en'] = panelMap['summary_en'];
        merged['proof_summary_hi'] = panelMap['summary_hi'];
        merged['server_fix'] = panelMap['server_fix_en'];
      }
      setState(() => result = merged);
      _snack(hi ? 'Target Admin Panel generate ho gaya.' : 'Target admin panel generated.');
    } catch (e) {
      if (mounted) {
        setState(() => errorMsg = e.toString().replaceAll('Exception: ', ''));
      }
    } finally {
      if (mounted) setState(() => panelLoading = false);
    }
  }

  Future<void> _downloadPocBundle() async {
    final scanId = result?['scan_id'];
    if (scanId == null) return;
    try {
      final res = await http
          .get(Uri.parse('${widget.apiBase}/api/report/poc-bundle/$scanId'))
          .timeout(const Duration(seconds: 90));
      if (res.statusCode != 200) throw Exception('PoC bundle HTTP ${res.statusCode}');
      final dir = await getTemporaryDirectory();
      final path = '${dir.path}/kavachscan-poc-bundle-$scanId.json';
      await File(path).writeAsBytes(res.bodyBytes);
      await OpenFilex.open(path);
    } catch (e) {
      _snack(e.toString().replaceAll('Exception: ', ''), isError: true);
    }
  }

  Future<void> _extractSurface() async {
    if (apkBytes == null) return;
    setState(() => extracting = true);
    try {
      final local = await LocalApkExtractor.extract(apkBytes!, filename: apkName);
      if (local.hasUrls) {
        final ranked = await _rankExtractedUrls(
          local.endpoints.isNotEmpty ? local.endpoints : local.urls,
        );
        _applyLocalExtraction(local, ranked);
        _snack(
          hi
              ? 'On-device extraction: ${local.urls.length} URLs in ${local.elapsedMs} ms (koi 41MB upload nahi).'
              : 'On-device extraction: ${local.urls.length} URLs in ${local.elapsedMs} ms (no 41 MB upload).',
        );
        return;
      }
      if (apkBytes!.length > 8 * 1024 * 1024) {
        _snack(
          hi
              ? 'Local extraction me URL nahi mila; bada APK dobara upload nahi kiya ja raha.'
              : 'Local extraction found no URL; the large APK is not re-uploaded.',
          isError: true,
        );
        return;
      }
      await _extractSurfaceFallback();
    } catch (e) {
      _snack(e.toString().replaceAll('Exception: ', ''), isError: true);
    } finally {
      if (mounted) setState(() => extracting = false);
    }
  }

  Future<Map<String, dynamic>?> _rankExtractedUrls(List<String> urls) async {
    try {
      final res = await http
          .post(
            Uri.parse('${widget.apiBase}/api/scan/rank-extracted-urls'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({'urls': urls.take(120).toList(), 'text': ''}),
          )
          .timeout(const Duration(seconds: 20));
      if (res.statusCode >= 400) return null;
      final decoded = jsonDecode(res.body);
      return decoded is Map<String, dynamic> ? decoded : null;
    } catch (_) {
      return null;
    }
  }

  void _applyLocalExtraction(LocalApkExtraction local, Map<String, dynamic>? ranked) {
    final rankedTarget = (ranked?['suggested_transaction_url'] ?? '').toString();
    final rankedBalance = (ranked?['suggested_balance_url'] ?? '').toString();
    final target = rankedTarget.isNotEmpty ? rankedTarget : local.transactionUrl;
    final balance = rankedBalance.isNotEmpty ? rankedBalance : local.balanceUrl;
    final filterTarget = local.origins.isNotEmpty ? local.origins.first : target;
    final cleanEndpoints = [
      ...local.loginEndpoints,
      ...local.endpoints,
    ].where((e) => _isCleanRoute(e, targetUrl: filterTarget)).toSet().toList();
    final token = local.autoTestToken.trim();
    setState(() {
      discoveredOrigins = {
        ...local.origins,
        ...local.stagingUrls,
      }.toList();
      extractedEndpoints = cleanEndpoints;
      localExtractMs = local.elapsedMs;
      detectedLoginUrl = local.loginUrl;
      apkSecrets = local.secrets;
      if (target.isNotEmpty) targetCtrl.text = target;
      if (balance.isNotEmpty) balanceCtrl.text = balance;
      if (token.isNotEmpty) {
        if (tokenCtrl.text.trim().isEmpty) tokenCtrl.text = token;
        apkTokenHint = LocalApkExtraction.maskToken(token);
      }
    });
  }

  /// Small-APK only fallback; the 40-100 MB upload path is never used.
  Future<void> _extractSurfaceFallback() async {
    final req = http.MultipartRequest(
      'POST',
      Uri.parse('${widget.apiBase}/api/scan/apk-extract'),
    );
    req.files.add(http.MultipartFile.fromBytes(
      'file',
      apkBytes!,
      filename: apkName.isEmpty ? 'selected_target.apk' : apkName,
    ));
    final streamed = await req.send().timeout(const Duration(seconds: 180));
    final res = await http.Response.fromStream(streamed);
    final decoded = jsonDecode(res.body);
    if (res.statusCode >= 400) {
      throw Exception(decoded is Map ? (decoded['detail'] ?? 'HTTP ${res.statusCode}') : 'HTTP ${res.statusCode}');
    }
    final origins = (decoded['origins'] as List?) ?? const [];
    final endpoints = (decoded['endpoints'] as List?) ?? const [];
    final tokens = (decoded['tokens_masked'] as List?) ?? const [];
    final staging = (decoded['staging_urls'] as List?) ?? const [];
    final miner = (decoded['miner_mutation_endpoints'] as List?) ?? const [];
    final autoToken = (decoded['auto_test_token'] ?? '').toString().trim();
    final secretCount = (decoded['secret_count'] as num?)?.toInt() ?? 0;
    String? target;
    String? balance;
    for (final raw in endpoints) {
      final endpoint = raw.toString();
      final low = endpoint.toLowerCase();
      if (balance == null && (low.contains('balance') || low.contains('/wallet'))) {
        balance = endpoint;
      }
      if (target == null &&
          (low.contains('credit') ||
              low.contains('withdraw') ||
              low.contains('deposit') ||
              low.contains('claim') ||
              low.contains('bonus'))) {
        target = endpoint;
      }
    }
    target ??= endpoints.isNotEmpty
        ? endpoints.first.toString()
        : (origins.isNotEmpty ? origins.first.toString() : null);
    final chosenTarget = target;
    final chosenBalance = balance;
    final originList = [
      ...origins.map((e) => e.toString()),
      ...staging.map((e) => e.toString()),
    ].toSet().toList();
    final endpointList = [
      ...endpoints.map((e) => e.toString()),
      ...miner.map((e) => e.toString()),
    ].where((e) => _isCleanRoute(e, targetUrl: originList.isNotEmpty ? originList.first : (chosenTarget ?? ''))).toSet().toList();
    setState(() {
      discoveredOrigins = originList;
      extractedEndpoints = endpointList;
      if (chosenTarget != null) targetCtrl.text = chosenTarget;
      if (chosenBalance != null) balanceCtrl.text = chosenBalance;
      if (autoToken.isNotEmpty) {
        if (tokenCtrl.text.trim().isEmpty) tokenCtrl.text = autoToken;
        apkTokenHint = LocalApkExtraction.maskToken(autoToken);
      } else if (tokens.isNotEmpty) {
        apkTokenHint = tokens.first.toString();
      }
      if (secretCount > 0) {
        _snack(
          hi
              ? '🔑 APK miner: $secretCount masked secret mile — token auto-fill ready.'
              : '🔑 APK miner: $secretCount masked secrets found — token auto-fill ready.',
        );
      }
    });
  }

  // ---------------------------------------------------------------------
  // v6.4.0 - Autonomous Token Hunter: APK miner + cURL/HTTP parser.
  // ---------------------------------------------------------------------
  Future<void> _runApkTokenMiner() async {
    FocusScope.of(context).unfocus();
    if (apkBytes == null) {
      _snack(
        hi
            ? '📦 Pehle Advanced Tools me APK select karo — phir Token Miner dabao.'
            : 'Pick an APK in Advanced Tools first, then tap Token Miner.',
      );
      await _pickInstalledApp();
      if (apkBytes == null) return;
    }
    setState(() => extracting = true);
    try {
      final local = await LocalApkExtractor.extract(apkBytes!, filename: apkName);
      _applyLocalExtraction(local, null);
      var token = local.autoTestToken.trim();
      var secretCount = local.secrets.length;
      if (token.isEmpty && apkBytes!.length <= 8 * 1024 * 1024) {
        // Small-APK backend fallback adds the deep Python miner's HMAC-salt,
        // staging URL and secret ledger on top of the on-device pass.
        try {
          await _extractSurfaceFallback();
          token = tokenCtrl.text.trim();
        } catch (_) {
          // Offline is fine: the on-device miner already ran.
        }
      }
      if (!mounted) return;
      final hasToken = token.isNotEmpty || tokenCtrl.text.trim().isNotEmpty;
      _snack(
        hasToken
            ? (hi
                ? '🔑 APK Token Miner: token auto-fill ho gaya (${LocalApkExtraction.maskToken(tokenCtrl.text.trim())}).'
                : '🔑 APK Token Miner: token auto-filled (${LocalApkExtraction.maskToken(tokenCtrl.text.trim())}).')
            : (secretCount > 0
                ? (hi
                    ? '🔑 APK miner: $secretCount masked secrets mile, lekin auto-fill token nahi.'
                    : '🔑 APK miner: $secretCount masked secrets found, but no auto-fill token.')
                : (hi
                    ? '🔑 APK miner: hardcoded token nahi mila — Live VPN se capture karo.'
                    : '🔑 APK miner: no hardcoded token found — capture it with Live VPN.')),
        isError: !hasToken,
      );
    } catch (e) {
      if (mounted) {
        _snack(e.toString().replaceAll('Exception: ', ''), isError: true);
      }
    } finally {
      if (mounted) setState(() => extracting = false);
    }
  }

  Future<void> _pasteCapturedRequest() async {
    FocusScope.of(context).unfocus();
    final controller = TextEditingController();
    final raw = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: kMidnightNavy,
        title: const Text(
          '📋 Paste cURL / Raw HTTP / HAR',
          style: TextStyle(
              color: kCyberCyan, fontWeight: FontWeight.w900, fontSize: 15),
        ),
        content: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text(
                'PCAPdroid / HTTP Toolkit / Burp se raw request, ya browser DevTools se "Copy as cURL" paste karo. Parser URL, method, Bearer token, Cookie, custom headers aur JSON body auto-fill karega — request replay nahi hoti.',
                style: TextStyle(color: Colors.white70, fontSize: 11, height: 1.35),
              ),
              const SizedBox(height: 10),
              TextField(
                controller: controller,
                minLines: 5,
                maxLines: 10,
                style: const TextStyle(
                    color: Colors.white, fontSize: 11, fontFamily: 'monospace'),
                decoration: InputDecoration(
                  hintText:
                      "curl -X POST 'https://api.client.com/v2/wallet/credit' \\\n  -H 'Authorization: Bearer eyJ...' \\\n  -d '{\"amount\":500}'",
                  hintStyle: const TextStyle(color: Colors.white24, fontSize: 10),
                  filled: true,
                  fillColor: kGlassSurface,
                  border: OutlineInputBorder(
                      borderRadius: BorderRadius.circular(10)),
                ),
              ),
            ],
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(),
            child: const Text('Cancel'),
          ),
          ElevatedButton.icon(
            onPressed: () => Navigator.of(ctx).pop(controller.text),
            icon: const Icon(Icons.bolt_rounded, size: 16),
            label: const Text('Parse & Auto-Fill'),
            style: ElevatedButton.styleFrom(
              backgroundColor: kAlertOrange,
              foregroundColor: kObsidianBg,
            ),
          ),
        ],
      ),
    );
    controller.dispose();
    if (raw == null || raw.trim().isEmpty) return;
    await _parseCapturedRequest(raw);
  }

  Future<void> _parseCapturedRequest(String raw) async {
    setState(() => parsingRequest = true);
    try {
      final res = await http
          .post(
            Uri.parse('${widget.apiBase}/api/utils/parse-captured-request'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({'raw': raw, 'source': 'client_paste'}),
          )
          .timeout(const Duration(seconds: 30));
      Map<String, dynamic>? parsed;
      try {
        final decoded = jsonDecode(res.body);
        if (decoded is Map<String, dynamic>) {
          parsed = decoded;
        } else if (decoded is Map) {
          parsed = Map<String, dynamic>.from(decoded);
        }
      } catch (_) {}
      if (res.statusCode >= 400) {
        throw Exception(parsed?['detail']?.toString() ?? 'Parser HTTP ${res.statusCode}');
      }
      if (parsed == null) throw Exception('Invalid parser response');
      _applyParsedRequest(parsed);
      if (!mounted) return;
      _snack(
        hi
            ? '📋 ${parsed['format_detected'] ?? 'request'} parse hua — URL + token auto-fill.'
            : '📋 ${parsed['format_detected'] ?? 'request'} parsed — URL + token auto-filled.',
      );
    } catch (e) {
      final fallback = _fallbackParseCapturedRequest(raw);
      if (fallback != null && mounted) {
        _applyParsedRequest(fallback);
        _snack(
          hi
              ? 'Backend parser offline tha — local cURL parser se auto-fill hua.'
              : 'Backend parser was offline — local cURL parser auto-filled it.',
        );
      } else if (mounted) {
        _snack(e.toString().replaceAll('Exception: ', ''), isError: true);
      }
    } finally {
      if (mounted) setState(() => parsingRequest = false);
    }
  }

  void _applyParsedRequest(Map<String, dynamic> parsed) {
    final endpoint = (parsed['endpoint_url'] ?? '').toString().trim();
    final base = (parsed['target_base_url'] ?? '').toString().trim();
    final token = (parsed['auth_token'] ?? '').toString().trim();
    final methodRaw = (parsed['method'] ?? '').toString().toUpperCase();
    final body = parsed['body'];
    setState(() {
      if (endpoint.isNotEmpty) {
        targetCtrl.text = endpoint;
      } else if (base.isNotEmpty) {
        targetCtrl.text = base;
      }
      if (token.isNotEmpty) {
        tokenCtrl.text = token;
        apkTokenHint = LocalApkExtraction.maskToken(token);
      }
      if (const ['POST', 'PUT', 'PATCH'].contains(methodRaw)) {
        method = methodRaw;
      }
      if (body is Map || body is List) {
        try {
          payloadCtrl.text = const JsonEncoder.withIndent('  ').convert(body);
        } catch (_) {}
      }
      if (base.isNotEmpty) {
        discoveredOrigins = {
          base,
          ...discoveredOrigins,
        }.take(12).toList();
      }
      if (endpoint.isNotEmpty) {
        extractedEndpoints = {
          endpoint,
          ...extractedEndpoints,
        }
            .where((e) => _isCleanRoute(e, targetUrl: base.isNotEmpty ? base : endpoint))
            .take(80)
            .toList();
      }
    });
  }

  Map<String, dynamic>? _fallbackParseCapturedRequest(String raw) {
    final urlMatch = RegExp(r'''https?://[^\s'"]+''').firstMatch(raw);
    final url = urlMatch?.group(0)?.trim() ?? '';
    if (url.isEmpty) return null;
    final bearer = RegExp(
      r'''(?i)bearer\s+([A-Za-z0-9._\-]{16,})''',
    ).firstMatch(raw);
    final jwt = RegExp(
      r'eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{6,}',
    ).firstMatch(raw);
    final token = (bearer?.group(1) ?? jwt?.group(0) ?? '').trim();
    final methodMatch =
        RegExp(r'''(?:-X|--request)\s+([A-Za-z]+)''').firstMatch(raw);
    final method = (methodMatch?.group(1) ?? 'POST').toUpperCase();
    final dataMatch = RegExp(
      r'''(?:-d|--data(?:-raw|-binary)?|--data-urlencode)\s+['"](.+?)['"]''',
      dotAll: true,
    ).firstMatch(raw);
    Map<String, dynamic>? body;
    if (dataMatch != null) {
      try {
        final decoded = jsonDecode(dataMatch.group(1) ?? '');
        if (decoded is Map) body = Map<String, dynamic>.from(decoded);
      } catch (_) {}
    }
    final uri = Uri.tryParse(url);
    final base = uri == null ? '' : '${uri.scheme}://${uri.host}';
    return {
      'ok': true,
      'format_detected': 'local_fallback',
      'endpoint_url': url,
      'target_base_url': base,
      'method': method,
      'auth_token': token,
      'body': body ?? const <String, dynamic>{},
    };
  }

  Future<void> _openCaInstallHelper() async {
    final proceed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: kMidnightNavy,
        title: const Text(
          '🔐 User CA Install Helper',
          style: TextStyle(
              color: kElectricEmerald,
              fontWeight: FontWeight.w900,
              fontSize: 15),
        ),
        content: const Text(
          'HTTPS header capture ke liye Android me user CA certificate install karna padta hai (non-pinned test apps only).\n\n'
          '1. Certificate file ko Downloads me rakho.\n'
          '2. Security → Encryption & credentials → Install a certificate → CA certificate.\n'
          '3. Sirf apne authorized test device/app par use karo.\n\n'
          'Neeche button security settings khol dega.',
          style: TextStyle(color: Colors.white70, fontSize: 11.5, height: 1.4),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: const Text('Cancel'),
          ),
          ElevatedButton.icon(
            onPressed: () => Navigator.of(ctx).pop(true),
            icon: const Icon(Icons.settings_rounded, size: 16),
            label: const Text('Open Security Settings'),
            style: ElevatedButton.styleFrom(
              backgroundColor: kElectricEmerald,
              foregroundColor: kObsidianBg,
            ),
          ),
        ],
      ),
    );
    if (proceed != true) return;
    final res = await LiveTrafficSniffer.instance.openCaInstallHelper();
    if (!mounted) return;
    _snack(
      res['ok'] == true
          ? (hi
              ? '🔐 Security settings khuli — CA certificate install karo.'
              : '🔐 Security settings opened — install the CA certificate.')
          : (hi
              ? 'Settings open nahi hui — manually Security → Install certificate kholo.'
              : 'Could not open settings — open Security → Install certificate manually.'),
      isError: res['ok'] != true,
    );
  }

  Future<void> _installSelectedApk() async {
    try {
      Uint8List? bytes = apkBytes;
      if (bytes == null && apkPath.isNotEmpty) {
        bytes = await File(apkPath).readAsBytes();
      }
      if (bytes == null || bytes.isEmpty) {
        _snack(hi ? 'Pehle APK select karo.' : 'Select an APK first.', isError: true);
        return;
      }
      // /data/app/.../base.apk cannot be shared through FileProvider directly.
      // Always install from an app-owned cache copy.
      final dir = await getTemporaryDirectory();
      final installPath = '${dir.path}/kavach_install_copy.apk';
      await File(installPath).writeAsBytes(bytes);
      await _updaterChannel.invokeMethod('installApk', {'filePath': installPath});
    } catch (e) {
      _snack(e.toString().replaceAll('Exception: ', ''), isError: true);
    }
  }

  Future<void> _run() async {
    FocusScope.of(context).unfocus();
    if (targetCtrl.text.trim().isEmpty && apkBytes == null) {
      setState(() => errorMsg =
          hi ? 'Transaction / Add-Money endpoint URL daalein ya APK select karein.' : 'Enter the transaction endpoint URL or select an APK.');
      return;
    }
    if (!authorized) {
      setState(() => errorMsg = hi
          ? 'Pehle confirm karein ki yeh aapka authorized test ID hai.'
          : 'Please confirm this is your authorized test ID.');
      return;
    }
    double? original = double.tryParse(originalCtrl.text.trim());
    double? tampered = double.tryParse(tamperedCtrl.text.trim());
    if (original == null || tampered == null || original <= 0 || tampered <= 0) {
      setState(() => errorMsg = hi
          ? 'Original aur Tampered amount valid numbers hone chahiye.'
          : 'Original and tampered amounts must be valid numbers.');
      return;
    }

    Map<String, dynamic>? payload;
    final rawPayload = payloadCtrl.text.trim();
    if (rawPayload.isNotEmpty) {
      try {
        final decoded = jsonDecode(rawPayload);
        if (decoded is Map<String, dynamic>) {
          payload = decoded;
        } else {
          throw const FormatException('JSON object expected');
        }
      } catch (_) {
        setState(() => errorMsg = hi
            ? 'Custom JSON body valid JSON object nahi hai.'
            : 'Custom JSON body is not a valid JSON object.');
        return;
      }
    }

    setState(() {
      running = true;
      errorMsg = null;
      result = null;
    });
    try {
      http.Response res;
      if (apkBytes != null) {
        final req = http.MultipartRequest(
          'POST',
          Uri.parse('${widget.apiBase}/api/scan/test-account-tamper'),
        );
        req.fields.addAll({
          'target_url': targetCtrl.text.trim(),
          'balance_check_url': balanceCtrl.text.trim(),
          'method': method,
          'auth_token': tokenCtrl.text.trim(),
          'original_amount': original.toString(),
          'tampered_amount': tampered.toString(),
          'authorized_test_account': 'true',
          'scenario_type': scenarioType,
          if (payload != null) 'sample_payload': jsonEncode(payload),
        });
        req.files.add(http.MultipartFile.fromBytes(
          'file',
          apkBytes!,
          filename: apkName.isEmpty ? 'selected_target.apk' : apkName,
        ));
        final streamed = await req.send().timeout(const Duration(seconds: 180));
        res = await http.Response.fromStream(streamed);
      } else {
        res = await http
            .post(
              Uri.parse('${widget.apiBase}/api/scan/test-account-tamper'),
              headers: {'Content-Type': 'application/json'},
              body: jsonEncode({
                'target_url': targetCtrl.text.trim(),
                'balance_check_url': balanceCtrl.text.trim(),
                'method': method,
                'auth_token': tokenCtrl.text.trim(),
                'original_amount': original,
                'tampered_amount': tampered,
                'sample_payload': payload,
                'authorized_test_account': true,
                'scenario_type': scenarioType,
                'discovered_endpoints': <String>{
                  ...extractedEndpoints,
                  ...liveApiRoutes,
                }.take(60).toList(),
              }),
            )
            .timeout(const Duration(seconds: 120));
      }
      final decoded = jsonDecode(res.body);
      if (res.statusCode >= 400) {
        throw Exception((decoded is Map ? decoded['detail'] : null) ?? 'HTTP ${res.statusCode}');
      }
      if (!mounted) return;
      setState(() => result = decoded is Map<String, dynamic> ? decoded : null);
    } catch (e) {
      if (!mounted) return;
      setState(() => errorMsg = e.toString().replaceAll('Exception: ', ''));
    } finally {
      if (mounted) setState(() => running = false);
    }
  }

  Future<void> _downloadPdf() async {
    // v6.3.0 - single validated PDF path (never saves a .json response).
    await _downloadMasterPdf();
  }

  void _copy(String label, String? value) {
    final text = (value ?? '').trim();
    if (text.isEmpty) return;
    Clipboard.setData(ClipboardData(text: text));
    showKavachSnack(context, hi ? '$label copy ho gaya' : '$label copied');
  }

  String _money(dynamic value) {
    if (value == null) return '--';
    final parsed = value is num ? value : num.tryParse(value.toString());
    if (parsed == null) return value.toString();
    return parsed is int || parsed == parsed.roundToDouble()
        ? '₹${parsed.toInt()}'
        : '₹${parsed.toStringAsFixed(2)}';
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: kObsidianBg,
      appBar: AppBar(
        backgroundColor: kMidnightNavy,
        foregroundColor: kElectricEmerald,
        title: Text(
          hi ? '💰 Test ID Amount Tamper PoC' : '💰 Test ID Amount Tamper PoC',
          style: const TextStyle(fontWeight: FontWeight.w800, fontSize: 16),
        ),
      ),
      body: ListView(
        padding: const EdgeInsets.fromLTRB(16, 16, 16, 40),
        children: [
          _topStatusBar(),
          _masterHeroCard(),
          const SizedBox(height: 14),
          _liveProgressAndScoreCard(),
          const SizedBox(height: 14),
          _zeroPaymentProofCard(),
          const SizedBox(height: 14),
          _advancedToolsSection(),
        ],
      ),
    );
  }

  // v5.9.0 - per-route OTP/login diagnostics + signature hints.
  Widget _authRouteDiagnostics(Map<String, dynamic> data) {
    final routes = (data['probed_routes_summary'] as List?) ?? const [];
    final hints = (data['signature_hints'] as List?) ?? const [];
    final nextStep =
        (hi ? data['next_step_hi'] : data['next_step_en'])?.toString() ?? '';
    if (routes.isEmpty && hints.isEmpty) return const SizedBox.shrink();
    return Container(
      margin: const EdgeInsets.only(top: 10),
      padding: const EdgeInsets.all(10),
      decoration: BoxDecoration(
        color: kObsidianBg.withOpacity(0.55),
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: kCyberCyan.withOpacity(0.35)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            hi
                ? '🔎 Probed Routes & Server Response'
                : '🔎 Probed Routes & Server Response',
            style: const TextStyle(
                color: kCyberCyan, fontWeight: FontWeight.w800, fontSize: 11.5),
          ),
          const SizedBox(height: 6),
          ...routes.take(6).map((raw) {
            final route = raw is Map ? raw : const {};
            final status = route['http_status'] ?? '--';
            final category = (route['category'] ?? '').toString();
            final msg = (route['server_message'] ?? route['error'] ?? '').toString();
            final accepted = category == 'accepted';
            return Padding(
              padding: const EdgeInsets.only(bottom: 4),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  _pocChip('HTTP $status',
                      accepted ? kElectricEmerald : kAlertOrange),
                  const SizedBox(width: 6),
                  Expanded(
                    child: Text(
                      '${route['url'] ?? ''}${msg.isEmpty ? '' : ' • $msg'}',
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                          color: Colors.white60,
                          fontSize: 9.5,
                          fontFamily: 'monospace'),
                    ),
                  ),
                ],
              ),
            );
          }),
          if (hints.isNotEmpty) ...[
            const SizedBox(height: 4),
            ...hints.take(4).map((h) => Padding(
                  padding: const EdgeInsets.only(bottom: 2),
                  child: Text('• ${h.toString()}',
                      style: const TextStyle(
                          color: kAlertOrange, fontSize: 10, height: 1.3)),
                )),
          ],
          if (nextStep.isNotEmpty) ...[
            const SizedBox(height: 4),
            Text(nextStep,
                style: const TextStyle(
                    color: Colors.white70, fontSize: 10, height: 1.3)),
          ],
          const SizedBox(height: 6),
          OutlinedButton.icon(
            onPressed: snifferRunning ? null : () => _toggleSniffer(),
            icon: const Icon(Icons.podcasts_rounded, size: 15),
            label: Text(
              snifferRunning
                  ? (hi ? 'Live Capture ON' : 'Live Capture ON')
                  : (hi
                      ? '📡 Switch to Live App Traffic Capture'
                      : '📡 Switch to Live App Traffic Capture'),
              style: const TextStyle(fontWeight: FontWeight.w800, fontSize: 10.5),
            ),
            style: OutlinedButton.styleFrom(
              foregroundColor: kElectricEmerald,
              side: BorderSide(color: kElectricEmerald.withOpacity(0.5)),
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
            ),
          ),
        ],
      ),
    );
  }

  // v5.9.0 - auth readiness score, blockers and bilingual playbook.
  Widget _authReadinessBox(Map<String, dynamic> data) {
    final readiness =
        data['auth_readiness'] is Map ? data['auth_readiness'] as Map : const {};
    if (readiness.isEmpty) return const SizedBox.shrink();
    final score = readiness['readiness_score'] ?? 0;
    final verdict = (readiness['verdict'] ?? '').toString();
    final headline =
        (hi ? readiness['headline_hi'] : readiness['headline_en'])?.toString() ?? '';
    final blockers = (readiness['blockers'] as List?) ?? const [];
    final actions = (readiness['next_actions'] as List?) ?? const [];
    final claims =
        readiness['token_claims'] is Map ? readiness['token_claims'] as Map : const {};
    final claimFindings =
        (claims is Map ? claims['findings'] as List? : null) ?? const [];
    final families =
        readiness['route_families'] is Map ? readiness['route_families'] as Map : const {};
    final playbook =
        data['auth_playbook'] is Map ? data['auth_playbook'] as Map : const {};
    final steps =
        ((hi ? playbook['steps_hi'] : playbook['steps_en']) as List?) ?? const [];
    final ready = verdict == 'SESSION_READY';
    final color = ready
        ? kElectricEmerald
        : ((score is num && score >= 50) ? kAlertOrange : kAlertCrimson);
    return Container(
      margin: const EdgeInsets.only(top: 8),
      padding: const EdgeInsets.all(10),
      decoration: BoxDecoration(
        color: color.withOpacity(0.07),
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: color.withOpacity(0.4)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Expanded(
                child: Text(
                  hi ? '🧭 Auth Readiness' : '🧭 Auth Readiness',
                  style: TextStyle(
                      color: color, fontWeight: FontWeight.w900, fontSize: 11.5),
                ),
              ),
              _pocChip('$score/100', color),
              const SizedBox(width: 6),
              _pocChip(verdict.isEmpty ? '--' : verdict, color),
            ],
          ),
          if (headline.isNotEmpty) ...[
            const SizedBox(height: 4),
            Text(headline,
                style: const TextStyle(
                    color: Colors.white70, fontSize: 10.5, height: 1.3)),
          ],
          if (families.isNotEmpty) ...[
            const SizedBox(height: 5),
            Wrap(
              spacing: 5,
              runSpacing: 5,
              children: [
                for (final entry in families.entries)
                  _pocChip('${entry.key}: ${entry.value}', Colors.white38),
              ],
            ),
          ],
          if (blockers.isNotEmpty) ...[
            const SizedBox(height: 5),
            ...blockers.take(3).map((b) => Padding(
                  padding: const EdgeInsets.only(bottom: 2),
                  child: Text('• ${b.toString()}',
                      style: const TextStyle(
                          color: kAlertOrange, fontSize: 10, height: 1.3)),
                )),
          ],
          if (claimFindings.isNotEmpty) ...[
            const SizedBox(height: 3),
            ...claimFindings.take(2).map((f) => Padding(
                  padding: const EdgeInsets.only(bottom: 2),
                  child: Text('• ${f.toString()}',
                      style: const TextStyle(
                          color: Colors.white54, fontSize: 9.5, height: 1.3)),
                )),
          ],
          if (actions.isNotEmpty) ...[
            const SizedBox(height: 5),
            Text(hi ? 'Next actions' : 'Next actions',
                style: TextStyle(
                    color: color, fontWeight: FontWeight.w800, fontSize: 10)),
            const SizedBox(height: 2),
            ...actions.take(3).map((a) => Padding(
                  padding: const EdgeInsets.only(bottom: 2),
                  child: Text('→ ${a.toString()}',
                      style: const TextStyle(
                          color: Colors.white70, fontSize: 10, height: 1.3)),
                )),
          ],
          if (steps.isNotEmpty) ...[
            const SizedBox(height: 5),
            ...steps.take(4).map((s) => Padding(
                  padding: const EdgeInsets.only(bottom: 2),
                  child: Text(s.toString(),
                      style: const TextStyle(
                          color: Colors.white60, fontSize: 9.5, height: 1.3)),
                )),
          ],
        ],
      ),
    );
  }

  Widget _directApiLoginCard() {
    final data = directLoginResult ?? const <String, dynamic>{};
    final success = data['login_success'] == true;
    return FrostedGlassCard(
      borderColor: kElectricEmerald.withOpacity(0.55),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            hi
                ? '🔐 Direct In-App API / OTP Login (External App ki zaroorat nahi)'
                : '🔐 Direct In-App API / OTP Login (No External App Needed)',
            style: const TextStyle(
                color: kElectricEmerald, fontWeight: FontWeight.w900, fontSize: 14.5),
          ),
          const SizedBox(height: 6),
          Text(
            hi
                ? 'Authorized test account se seedha in-app login karo — password, 2-step OTP ya Guest / Device token. Token aur wallet balance auto-fill ho jate hain.'
                : 'Log in directly with the authorized test account — password, 2-step OTP, or a guest/device token. The session token and wallet balance auto-fill into the lab.',
            style: const TextStyle(color: Colors.white70, fontSize: 11.5, height: 1.35),
          ),
          const SizedBox(height: 12),
          _label(hi ? 'Test Phone / Account' : 'Test Phone / Account'),
          _field(phoneCtrl, '98765 43210', keyboard: TextInputType.phone),
          const SizedBox(height: 10),
          Wrap(
            spacing: 8,
            children: [
              ChoiceChip(
                label: Text(hi ? 'Password Login' : 'Password', style: const TextStyle(fontSize: 12)),
                selected: !directOtpMode && !directGuestMode,
                selectedColor: kElectricEmerald,
                backgroundColor: kGlassSurface,
                labelStyle: TextStyle(
                  color: !directOtpMode && !directGuestMode ? kObsidianBg : Colors.white70,
                  fontWeight: FontWeight.w800,
                ),
                onSelected: (_) => setState(() {
                  directOtpMode = false;
                  directGuestMode = false;
                }),
              ),
              ChoiceChip(
                label: Text(hi ? '2-Step OTP' : '2-Step OTP', style: const TextStyle(fontSize: 12)),
                selected: directOtpMode && !directGuestMode,
                selectedColor: kElectricEmerald,
                backgroundColor: kGlassSurface,
                labelStyle: TextStyle(
                  color: directOtpMode && !directGuestMode ? kObsidianBg : Colors.white70,
                  fontWeight: FontWeight.w800,
                ),
                onSelected: (_) => setState(() {
                  directOtpMode = true;
                  directGuestMode = false;
                }),
              ),
              ChoiceChip(
                label: Text(hi ? '🎮 Guest / Device Token' : '🎮 Guest / Device',
                    style: const TextStyle(fontSize: 12)),
                selected: directGuestMode,
                selectedColor: kCyberCyan,
                backgroundColor: kGlassSurface,
                labelStyle: TextStyle(
                  color: directGuestMode ? kObsidianBg : Colors.white70,
                  fontWeight: FontWeight.w800,
                ),
                onSelected: (_) => setState(() {
                  directGuestMode = true;
                  directOtpMode = false;
                }),
              ),
            ],
          ),
          const SizedBox(height: 10),
          if (directGuestMode) ...[
            _label(hi ? 'Device ID (optional)' : 'Device ID (optional)'),
            _field(deviceIdCtrl, 'auto-generated'),
            const SizedBox(height: 10),
            SizedBox(
              width: double.infinity,
              child: ElevatedButton.icon(
                onPressed: directLoginRunning ? null : _directLogin,
                icon: directLoginRunning
                    ? const SizedBox(
                        width: 14,
                        height: 14,
                        child: CircularProgressIndicator(strokeWidth: 2, color: kObsidianBg),
                      )
                    : const Icon(Icons.smart_toy_rounded, size: 16),
                label: Text(
                    hi
                        ? 'Grab Guest / Device Token & Auto-Fill'
                        : 'Grab Guest / Device Token & Auto-Fill',
                    style: const TextStyle(fontWeight: FontWeight.w900, fontSize: 12)),
                style: ElevatedButton.styleFrom(
                  backgroundColor: kCyberCyan,
                  foregroundColor: kObsidianBg,
                ),
              ),
            ),
            const SizedBox(height: 6),
            Text(
              hi
                  ? 'SMS ki zaroorat nahi — backends jo device init par turant test-session token dete hain unke liye.'
                  : 'No SMS needed — for backends that issue an immediate test-session token during device initialization.',
              style: const TextStyle(color: Colors.white54, fontSize: 10.5, height: 1.3),
            ),
          ] else if (directOtpMode) ...[
            _label('OTP'),
            _field(otpCtrl, '123456', keyboard: TextInputType.number),
            const SizedBox(height: 10),
            Row(
              children: [
                Expanded(
                  child: OutlinedButton.icon(
                    onPressed: otpSending ? null : _sendDirectOtp,
                    icon: otpSending
                        ? const SizedBox(
                            width: 14,
                            height: 14,
                            child: CircularProgressIndicator(strokeWidth: 2),
                          )
                        : const Icon(Icons.sms_rounded, size: 16),
                    label: Text(hi ? 'Send OTP' : 'Send OTP',
                        style: const TextStyle(fontWeight: FontWeight.w800, fontSize: 12)),
                    style: OutlinedButton.styleFrom(
                      foregroundColor: kCyberCyan,
                      side: BorderSide(color: kCyberCyan.withOpacity(0.6)),
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: ElevatedButton.icon(
                    onPressed: directLoginRunning ? null : _directLogin,
                    icon: directLoginRunning
                        ? const SizedBox(
                            width: 14,
                            height: 14,
                            child: CircularProgressIndicator(strokeWidth: 2, color: kObsidianBg),
                          )
                        : const Icon(Icons.verified_user_rounded, size: 16),
                    label: Text(hi ? 'Verify OTP & Auto-Fill' : 'Verify & Auto-Fill',
                        style: const TextStyle(fontWeight: FontWeight.w900, fontSize: 11.5)),
                    style: ElevatedButton.styleFrom(
                      backgroundColor: kElectricEmerald,
                      foregroundColor: kObsidianBg,
                    ),
                  ),
                ),
              ],
            ),
          ] else ...[
            _label(hi ? 'Password' : 'Password'),
            _field(passwordCtrl, '••••••••', obscure: true),
            const SizedBox(height: 10),
            SizedBox(
              width: double.infinity,
              child: ElevatedButton.icon(
                onPressed: directLoginRunning ? null : _directLogin,
                icon: directLoginRunning
                    ? const SizedBox(
                        width: 14,
                        height: 14,
                        child: CircularProgressIndicator(strokeWidth: 2, color: kObsidianBg),
                      )
                    : const Icon(Icons.login_rounded, size: 16),
                label: Text(hi ? 'Login & Auto-Fill Token / Balance' : 'Login & Auto-Fill Token / Balance',
                    style: const TextStyle(fontWeight: FontWeight.w900, fontSize: 12)),
                style: ElevatedButton.styleFrom(
                  backgroundColor: kElectricEmerald,
                  foregroundColor: kObsidianBg,
                ),
              ),
            ),
          ],
          const SizedBox(height: 10),
          SizedBox(
            width: double.infinity,
            child: ElevatedButton.icon(
              onPressed: snifferStarting ? null : _captureTokenLiveFromApp,
              icon: const Icon(Icons.podcasts_rounded, size: 17),
              label: Text(
                hi
                    ? '📡 Capture Token Live from Open App'
                    : '📡 Capture Token Live from Open App',
                style: const TextStyle(fontWeight: FontWeight.w900, fontSize: 12),
              ),
              style: ElevatedButton.styleFrom(
                backgroundColor: kCyberCyan,
                foregroundColor: kObsidianBg,
                padding: const EdgeInsets.symmetric(vertical: 12),
              ),
            ),
          ),
          const SizedBox(height: 5),
          Text(
            hi
                ? 'Server native APK HMAC signing maang raha hai (401/403/428)? Yeh button live capture ON karta hai — target app ka Wallet/Profile kholo, active Bearer token + /v2 endpoint auto-fill ho jayega.'
                : "Server requires native APK HMAC signing (401/403/428)? This turns on live capture — open the target app's Wallet/Profile so its active Bearer token + /v2 endpoint auto-fill.",
            style: const TextStyle(color: Colors.white54, fontSize: 10, height: 1.3),
          ),
          if (data.isNotEmpty) _authRouteDiagnostics(data),
          if (data.isNotEmpty) _authReadinessBox(data),
          if (directLoginMsg != null) ...[
            const SizedBox(height: 10),
            Text(
              directLoginMsg!,
              style: TextStyle(
                color: success ? kElectricEmerald : kAlertOrange,
                fontSize: 11.5,
                height: 1.3,
              ),
            ),
          ],
          if (data.isNotEmpty) ...[
            const SizedBox(height: 10),
            Wrap(
              spacing: 6,
              runSpacing: 6,
              children: [
                _pocChip('HTTP ${data['http_status'] ?? '--'}', kCyberCyan),
                _pocChip(
                  data['login_success'] == true ? 'TOKEN CAPTURED' : 'NO TOKEN',
                  success ? kElectricEmerald : kAlertOrange,
                ),
                _pocChip(
                  (data['transport_used'] ?? '').toString() == 'direct-sms-fallback'
                      ? '📡 Direct SMS Fallback'
                      : '🛰️ Onion Transport',
                  (data['transport_used'] ?? '').toString() == 'direct-sms-fallback'
                      ? kAlertOrange
                      : kElectricEmerald,
                ),
                if ((data['auth_token_masked'] ?? '').toString().isNotEmpty)
                  _pocChip('token ${data['auth_token_masked']}', Colors.white54),
                if (data['before_balance'] != null)
                  _pocChip('balance ${_money(data['before_balance'])}', kElectricEmerald),
              ],
            ),
            if ((data['transport_fallback_reason'] ?? '').toString().isNotEmpty) ...[
              const SizedBox(height: 6),
              Text(
                (data['transport_fallback_reason'] ?? '').toString(),
                style: const TextStyle(
                    color: kAlertOrange, fontSize: 10, height: 1.3),
              ),
            ],
            if ((data['raw_request_curl'] ?? '').toString().isNotEmpty) ...[
              const SizedBox(height: 8),
              Row(
                children: [
                  Expanded(
                    child: Text(
                      (data['raw_request_curl'] ?? '').toString(),
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                          color: Colors.white54, fontSize: 9.5, fontFamily: 'monospace'),
                    ),
                  ),
                  IconButton(
                    onPressed: () => _copy('cURL', data['raw_request_curl']?.toString()),
                    icon: const Icon(Icons.copy_rounded, size: 16, color: kCyberCyan),
                    tooltip: 'Copy cURL',
                  ),
                ],
              ),
            ],
          ],
        ],
      ),
    );
  }

  // v5.8.0 - Client Audit & Threat-Model Console (adversarial verification).
  Map<String, dynamic> get _clientAuditMatrix {
    final raw = clientAuditResult?['client_audit_console_matrix'];
    return raw is Map<String, dynamic> ? raw : const <String, dynamic>{};
  }

  Future<void> _runClientAudit() async {
    FocusScope.of(context).unfocus();
    if (!_guardAuthorized()) return;
    final target = targetCtrl.text.trim();
    if (target.isEmpty) {
      setState(() => clientAuditError =
          hi ? 'Pehle Target URL dalein.' : 'Enter the Target URL first.');
      return;
    }
    setState(() {
      clientAuditRunning = true;
      clientAuditError = null;
    });
    try {
      final endpoints = <String>{
        ...extractedEndpoints,
        ...liveApiRoutes,
      }.where((e) => e.trim().isNotEmpty).take(24).toList();
      final res = await http
          .post(
            Uri.parse('${widget.apiBase}/api/scan/access-control-audit'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({
              'target_base_url': target,
              'test_token': tokenCtrl.text.trim(),
              'discovered_endpoints': endpoints,
              'user_mobile': '9876543210',
              'authorized_test_account': true,
            }),
          )
          .timeout(const Duration(seconds: 180));
      final decoded = jsonDecode(res.body);
      if (res.statusCode >= 400) {
        throw Exception(_serverDetail(decoded, res.statusCode));
      }
      if (!mounted) return;
      setState(() {
        clientAuditResult =
            decoded is Map<String, dynamic> ? decoded : <String, dynamic>{};
      });
    } catch (e) {
      if (!mounted) return;
      setState(() => clientAuditError = e.toString().replaceAll('Exception: ', ''));
    } finally {
      if (mounted) setState(() => clientAuditRunning = false);
    }
  }

  String _auditRemediationText(Map item) {
    final rem = item['remediation'] is Map ? item['remediation'] as Map : const {};
    final buffer = StringBuffer();
    final title = (rem['title_en'] ?? '').toString();
    if (title.isNotEmpty) buffer.writeln('# Fix: $title');
    for (final lang in const ['python', 'node', 'java']) {
      final code = (rem[lang] ?? '').toString();
      if (code.isNotEmpty) {
        buffer.writeln('\n# ---- ${lang.toUpperCase()} ----');
        buffer.writeln(code);
      }
    }
    return buffer.toString().trim();
  }

  void _copyRemediation(Map item) {
    final text = _auditRemediationText(item);
    if (text.isEmpty) return;
    Clipboard.setData(ClipboardData(text: text));
    showKavachSnack(context, hi ? 'Remediation code copy ho gaya' : 'Remediation code copied');
  }

  Future<void> _downloadClientAuditPdf() async {
    final result = clientAuditResult;
    if (result == null) return;
    final matrix = _clientAuditMatrix;
    final items = ((matrix['items'] as List?) ?? const []);
    final summary = (matrix['summary'] as Map?) ?? const {};
    final scorecard = (result['executive_scorecard'] as Map?) ?? const {};
    final findings = <Map<String, dynamic>>[];
    for (final raw in items) {
      if (raw is! Map || raw['status'] != 'NEEDS_REMEDIATION') continue;
      final rem = raw['remediation'] is Map ? raw['remediation'] as Map : const {};
      final checks = ((raw['checks'] as List?) ?? const [])
          .where((c) => c is Map && c['status'] == 'NEEDS_REMEDIATION')
          .map((c) => (c as Map)['title_en']?.toString() ?? '')
          .where((e) => e.isNotEmpty)
          .join(', ');
      findings.add({
        'title_en': '${raw['risk_category'] ?? 'Access Control'} · ${raw['method']} ${raw['path']}',
        'title_hi': '${rem['title_hi'] ?? raw['risk_category'] ?? ''}',
        'category': raw['risk_category'] ?? 'Access Control',
        'severity': raw['risk_level'] ?? 'High',
        'exact_location':
            '${raw['method']} ${raw['endpoint']} (HTTP ${raw['http_status']})',
        'description_en': 'Flagged checks: $checks',
        'remediation_en': rem['explain_en'] ?? '',
        'remediation_code': rem['python'] ?? '',
        'fix_code': rem['python'] ?? '',
      });
    }
    setState(() => clientAuditPdfLoading = true);
    try {
      final riskScore = (scorecard['risk_score'] as num?)?.toInt() ?? 0;
      final res = await http
          .post(
            Uri.parse('${widget.apiBase}/api/report/pdf-direct'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({
              'target_name': targetCtrl.text.trim(),
              'security_score': (100 - riskScore).clamp(0, 100),
              'summary': {
                'critical': findings.length,
                'high': 0,
                'medium': 0,
                'pass': summary['protected'] ?? 0,
                'info': summary['not_applicable'] ?? 0,
              },
              'findings': findings,
              'ai_summary': {
                'headline_en': scorecard['headline_en'] ?? '',
                'headline_hi': scorecard['headline_hi'] ?? '',
                'business_impact_en': scorecard['business_impact_en'] ?? '',
              },
            }),
          )
          .timeout(const Duration(seconds: 90));
      if (res.statusCode != 200 || !_isPdfBytes(res.bodyBytes)) {
        throw Exception('PDF HTTP ${res.statusCode} (not %PDF)');
      }
      final dir = await getTemporaryDirectory();
      final path =
          '${dir.path}/kavachscan-client-audit-${DateTime.now().millisecondsSinceEpoch}.pdf';
      await File(path).writeAsBytes(res.bodyBytes);
      await OpenFilex.open(path, type: 'application/pdf');
    } catch (e) {
      if (!mounted) return;
      showKavachSnack(context, e.toString().replaceAll('Exception: ', ''), isError: true);
    } finally {
      if (mounted) setState(() => clientAuditPdfLoading = false);
    }
  }

  Widget _clientAuditConsoleCard() {
    final result = clientAuditResult;
    final matrix = _clientAuditMatrix;
    final items = ((matrix['items'] as List?) ?? const []);
    final summary = (matrix['summary'] as Map?) ?? const {};
    final scorecard = (result?['executive_scorecard'] as Map?) ?? const {};
    final posture = (scorecard['posture'] ?? 'NOT RUN').toString();
    final riskScore = (scorecard['risk_score'] as num?)?.toInt() ?? 0;
    final postureColor = posture == 'STRONG'
        ? kElectricEmerald
        : (posture == 'MODERATE' ? kAlertOrange : kAlertCrimson);

    return FrostedGlassCard(
      borderColor: kElectricEmerald.withOpacity(0.6),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Expanded(
                child: Text(
                  hi
                      ? '🛡️ Client Audit & Threat-Model Console'
                      : '🛡️ Client Audit & Threat-Model Console',
                  style: const TextStyle(
                      color: kElectricEmerald,
                      fontWeight: FontWeight.w900,
                      fontSize: 14.5),
                ),
              ),
              _pocChip(posture, postureColor),
            ],
          ),
          const SizedBox(height: 6),
          Text(
            hi
                ? 'Discovered endpoints ko live non-destructive probes se verify karo: schema, JWT/session, state machine, cache/proxy trust aur IDOR/privilege. Har NEEDS FIX row ke saath exact server-side fix copy karo.'
                : 'Verify discovered endpoints with live non-destructive probes: schema, JWT/session, state machine, cache/proxy trust and IDOR/privilege. Copy the exact server-side fix for every NEEDS FIX row.',
            style: const TextStyle(color: Colors.white70, fontSize: 11.5, height: 1.35),
          ),
          const SizedBox(height: 10),
          Row(
            children: [
              Expanded(
                child: ElevatedButton.icon(
                  onPressed: clientAuditRunning ? null : _runClientAudit,
                  icon: clientAuditRunning
                      ? const SizedBox(
                          width: 14,
                          height: 14,
                          child: CircularProgressIndicator(
                              strokeWidth: 2, color: kObsidianBg),
                        )
                      : const Icon(Icons.play_circle_fill_rounded, size: 17),
                  label: Text(
                    clientAuditRunning
                        ? (hi ? 'Verification chal rahi hai…' : 'Verifying…')
                        : (hi ? '▶ Run Live Verification' : '▶ Run Live Verification'),
                    style: const TextStyle(fontWeight: FontWeight.w900, fontSize: 12),
                  ),
                  style: ElevatedButton.styleFrom(
                    backgroundColor: kElectricEmerald,
                    foregroundColor: kObsidianBg,
                    shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(12)),
                  ),
                ),
              ),
            ],
          ),
          if (clientAuditError != null) ...[
            const SizedBox(height: 8),
            Text(clientAuditError!,
                style: const TextStyle(color: kAlertCrimson, fontSize: 11.5)),
          ],
          if (result != null) ...[
            const SizedBox(height: 10),
            Wrap(
              spacing: 6,
              runSpacing: 6,
              children: [
                _pocChip('Endpoints ${summary['total_endpoints'] ?? 0}', kCyberCyan),
                _pocChip('Protected ${summary['protected'] ?? 0}', kElectricEmerald),
                _pocChip('Needs Fix ${summary['needs_remediation'] ?? 0}',
                    kAlertCrimson),
                _pocChip('Risk $riskScore/100', postureColor),
              ],
            ),
            if ((scorecard['headline_en'] ?? '').toString().isNotEmpty) ...[
              const SizedBox(height: 8),
              Text(
                (hi ? (scorecard['headline_hi'] ?? scorecard['headline_en'])
                        : (scorecard['headline_en'] ?? scorecard['headline_hi']))
                    .toString(),
                style: const TextStyle(
                    color: Colors.white70, fontSize: 11, height: 1.35),
              ),
            ],
            const SizedBox(height: 10),
            if (items.isEmpty)
              Text(
                hi ? 'Matrix empty hai — dobara run karein.' : 'Matrix is empty — run again.',
                style: const TextStyle(color: Colors.white54, fontSize: 11),
              ),
            ...items.map((raw) {
              if (raw is! Map) return const SizedBox.shrink();
              final item = Map<String, dynamic>.from(raw);
              final status = (item['status'] ?? 'NOT_APPLICABLE').toString();
              final isFix = status == 'NEEDS_REMEDIATION';
              final isNa = status == 'NOT_APPLICABLE';
              final color = isFix
                  ? kAlertCrimson
                  : (isNa ? Colors.white38 : kElectricEmerald);
              final key = '${item['method']} ${item['path']}';
              final expanded = clientAuditExpanded.contains(key);
              final checks = ((item['checks'] as List?) ?? const []);
              final rem = item['remediation'] is Map
                  ? item['remediation'] as Map
                  : const {};
              return Container(
                margin: const EdgeInsets.only(bottom: 6),
                padding: const EdgeInsets.all(9),
                decoration: BoxDecoration(
                  color: kObsidianBg.withOpacity(0.55),
                  borderRadius: BorderRadius.circular(11),
                  border: Border.all(color: color.withOpacity(isFix ? 0.5 : 0.28)),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    InkWell(
                      onTap: () {
                        setState(() {
                          if (expanded) {
                            clientAuditExpanded.remove(key);
                          } else {
                            clientAuditExpanded.add(key);
                          }
                        });
                      },
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Row(
                            children: [
                              _pocChip(
                                  isFix
                                      ? 'NEEDS FIX'
                                      : (isNa ? 'N/A' : 'PROTECTED'),
                                  color),
                              const SizedBox(width: 6),
                              _pocChip((item['method'] ?? 'GET').toString(), kCyberCyan),
                              const Spacer(),
                              Text(
                                'HTTP ${item['http_status'] ?? 0}',
                                style: const TextStyle(
                                    color: Colors.white54,
                                    fontSize: 9.5,
                                    fontWeight: FontWeight.w700),
                              ),
                              const SizedBox(width: 4),
                              Icon(
                                expanded
                                    ? Icons.keyboard_arrow_up_rounded
                                    : Icons.keyboard_arrow_down_rounded,
                                color: Colors.white38,
                                size: 17,
                              ),
                            ],
                          ),
                          const SizedBox(height: 4),
                          Text(
                            (item['path'] ?? item['endpoint'] ?? '').toString(),
                            style: const TextStyle(
                                color: Colors.white,
                                fontSize: 11,
                                fontWeight: FontWeight.w700),
                          ),
                          const SizedBox(height: 3),
                          Text(
                            '${item['risk_category'] ?? ''} · baseline HTTP ${item['baseline_http_status'] ?? 0} → verify HTTP ${item['http_status'] ?? 0}',
                            style: const TextStyle(
                                color: Colors.white54, fontSize: 9.5, height: 1.3),
                          ),
                        ],
                      ),
                    ),
                    if (expanded) ...[
                      const SizedBox(height: 7),
                      ...checks.map((rawCheck) {
                        if (rawCheck is! Map) return const SizedBox.shrink();
                        final check = Map<String, dynamic>.from(rawCheck);
                        final cStatus = (check['status'] ?? '').toString();
                        final cColor = cStatus == 'NEEDS_REMEDIATION'
                            ? kAlertCrimson
                            : (cStatus == 'PROTECTED'
                                ? kElectricEmerald
                                : Colors.white38);
                        final detail = (hi
                                ? (check['detail_hi'] ?? check['detail_en'])
                                : (check['detail_en'] ?? check['detail_hi']))
                            .toString();
                        return Padding(
                          padding: const EdgeInsets.only(bottom: 5),
                          child: Row(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Icon(Icons.circle, size: 6, color: cColor),
                              const SizedBox(width: 5),
                              Expanded(
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: [
                                    Text(
                                      '${check['title_en'] ?? check['check'] ?? ''} · ${cStatus == 'NEEDS_REMEDIATION' ? 'NEEDS FIX' : cStatus}',
                                      style: TextStyle(
                                          color: cColor,
                                          fontSize: 10,
                                          fontWeight: FontWeight.w800),
                                    ),
                                    Text(detail,
                                        style: const TextStyle(
                                            color: Colors.white54,
                                            fontSize: 9.5,
                                            height: 1.3)),
                                  ],
                                ),
                              ),
                            ],
                          ),
                        );
                      }),
                      if (isFix && rem.isNotEmpty) ...[
                        const SizedBox(height: 4),
                        Container(
                          width: double.infinity,
                          padding: const EdgeInsets.all(8),
                          decoration: BoxDecoration(
                            color: kAlertCrimson.withOpacity(0.08),
                            borderRadius: BorderRadius.circular(9),
                            border: Border.all(
                                color: kAlertCrimson.withOpacity(0.32)),
                          ),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(
                                '📋 ${rem['title_en'] ?? 'Server-side fix'}',
                                style: const TextStyle(
                                    color: kAlertOrange,
                                    fontWeight: FontWeight.w800,
                                    fontSize: 10.5),
                              ),
                              const SizedBox(height: 5),
                              Container(
                                width: double.infinity,
                                padding: const EdgeInsets.all(7),
                                decoration: BoxDecoration(
                                  color: Colors.black.withOpacity(0.45),
                                  borderRadius: BorderRadius.circular(7),
                                ),
                                child: SelectableText(
                                  _auditRemediationText(item),
                                  style: const TextStyle(
                                      color: kElectricEmerald,
                                      fontSize: 8.5,
                                      height: 1.25,
                                      fontFamily: 'monospace'),
                                ),
                              ),
                              const SizedBox(height: 6),
                              Align(
                                alignment: Alignment.centerRight,
                                child: TextButton.icon(
                                  onPressed: () => _copyRemediation(item),
                                  icon: const Icon(Icons.copy_rounded, size: 14),
                                  label: const Text('Copy Remediation Code',
                                      style: TextStyle(fontSize: 10.5)),
                                  style: TextButton.styleFrom(
                                      foregroundColor: kElectricEmerald),
                                ),
                              ),
                            ],
                          ),
                        ),
                      ],
                    ],
                  ],
                ),
              );
            }),
            if (result['coverage_by_category'] is Map) ...[
              const SizedBox(height: 6),
              Text(
                hi ? '📊 Live Coverage Telemetry' : '📊 Live Coverage Telemetry',
                style: const TextStyle(
                    color: kCyberCyan,
                    fontWeight: FontWeight.w800,
                    fontSize: 11),
              ),
              const SizedBox(height: 3),
              ...(result['coverage_by_category'] as Map).entries.map((entry) {
                final bucket = entry.value is Map ? entry.value as Map : const {};
                return Padding(
                  padding: const EdgeInsets.only(bottom: 2),
                  child: Text(
                    '• ${entry.key}: ${bucket['protected'] ?? 0} protected · ${bucket['needs_remediation'] ?? 0} needs fix',
                    style: const TextStyle(
                        color: Colors.white54, fontSize: 9.3, height: 1.3),
                  ),
                );
              }),
            ],
            if (((matrix['priority_actions'] as List?) ?? const []).isNotEmpty) ...[
              const SizedBox(height: 6),
              Text(
                hi ? '⚡ Priority Remediation' : '⚡ Priority Remediation',
                style: const TextStyle(
                    color: kAlertOrange,
                    fontWeight: FontWeight.w800,
                    fontSize: 11),
              ),
              const SizedBox(height: 4),
              ...((matrix['priority_actions'] as List?) ?? const []).take(4).map((raw) {
                if (raw is! Map) return const SizedBox.shrink();
                return Padding(
                  padding: const EdgeInsets.only(bottom: 3),
                  child: Text(
                    '• ${raw['method']} ${raw['endpoint']} → ${raw['fix_title_en'] ?? raw['risk_category'] ?? ''}',
                    style: const TextStyle(
                        color: Colors.white60, fontSize: 9.5, height: 1.3),
                  ),
                );
              }),
            ],
          ],
        ],
      ),
    );
  }

  Widget _copilotCard() {
    final data = copilotResult ?? const <String, dynamic>{};
    final rec = data['recommendation'];
    final recMap = rec is Map ? rec : const <String, dynamic>{};
    final reply = (data['reply'] ?? '').toString();
    final mode = (data['mode'] ?? '').toString();
    final provider = (data['provider'] ?? '').toString();
    final rawChips = data['quick_chips'];
    final chips = (rawChips is List && rawChips.isNotEmpty)
        ? rawChips
        : _copilotQuickChips;
    return FrostedGlassCard(
      borderColor: kCyberCyan.withOpacity(0.65),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Expanded(
                child: Text(
                  hi ? '🤖 Kavach-Copilot AI (Hinglish + Voice)' : '🤖 Kavach-Copilot AI (Hinglish + Voice)',
                  style: const TextStyle(
                      color: kCyberCyan, fontWeight: FontWeight.w900, fontSize: 14.5),
                ),
              ),
              _pocChip(
                mode == 'ai' ? 'AI · ${provider.toUpperCase()}' : 'FAST · 0-KEY',
                mode == 'ai' ? kElectricEmerald : kCyberCyan,
              ),
            ],
          ),
          const SizedBox(height: 6),
          Text(
            hi
                ? 'Scan result ko simple Hinglish mein samjho, attack chain dekho aur ek tap mein agla live check chalao. Voice 🔊 se sun bhi sakte ho.'
                : 'Understand the current result in plain Hinglish, see the attack chain, and trigger the next live check in one tap. Tap 🔊 to hear it.',
            style: const TextStyle(color: Colors.white70, fontSize: 11.5, height: 1.35),
          ),
          const SizedBox(height: 10),
          TextField(
            controller: copilotCtrl,
            minLines: 1,
            maxLines: 3,
            style: const TextStyle(color: Colors.white, fontSize: 12.5),
            decoration: InputDecoration(
              hintText: hi ? 'Copilot se poochho…' : 'Ask Copilot…',
              hintStyle: const TextStyle(color: Colors.white38, fontSize: 12),
              prefixIcon: const Icon(Icons.auto_awesome_rounded, color: kCyberCyan, size: 18),
              filled: true,
              fillColor: kObsidianBg.withOpacity(0.6),
              border: OutlineInputBorder(
                borderRadius: BorderRadius.circular(12),
                borderSide: BorderSide(color: kCyberCyan.withOpacity(0.35)),
              ),
            ),
            onSubmitted: (_) => _askCopilot(),
          ),
          const SizedBox(height: 8),
          Wrap(
            spacing: 6,
            runSpacing: 6,
            children: chips.map((raw) {
              String label = '';
              String prompt = '';
              if (raw is Map) {
                label = (hi ? (raw['label_hi'] ?? raw['label_en']) : (raw['label_en'] ?? raw['label_hi']) ?? '').toString();
                prompt = (raw['prompt'] ?? label).toString();
              } else {
                label = raw.toString();
                prompt = label;
              }
              return ActionChip(
                backgroundColor: kObsidianBg.withOpacity(0.7),
                side: BorderSide(color: kCyberCyan.withOpacity(0.35)),
                label: Text(label,
                    style: const TextStyle(color: kCyberCyan, fontSize: 10.5)),
                onPressed: copilotLoading ? null : () => _askCopilot(prompt),
              );
            }).toList(),
          ),
          const SizedBox(height: 8),
          Row(
            children: [
              Expanded(
                child: ElevatedButton.icon(
                  onPressed: copilotLoading ? null : () => _askCopilot(),
                  icon: copilotLoading
                      ? const SizedBox(
                          width: 14,
                          height: 14,
                          child: CircularProgressIndicator(strokeWidth: 2, color: kObsidianBg),
                        )
                      : const Icon(Icons.auto_awesome_rounded, size: 16),
                  label: Text(
                    copilotLoading
                        ? (hi ? 'Soch raha hoon…' : 'Thinking…')
                        : (hi ? '💬 Copilot se poochho' : '💬 Ask Copilot'),
                    style: const TextStyle(fontWeight: FontWeight.w900, fontSize: 12),
                  ),
                  style: ElevatedButton.styleFrom(
                    backgroundColor: kCyberCyan,
                    foregroundColor: kObsidianBg,
                    shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
                  ),
                ),
              ),
              const SizedBox(width: 8),
              SizedBox(
                height: 40,
                child: OutlinedButton.icon(
                  onPressed: reply.isEmpty ? null : _speakCopilot,
                  icon: Icon(
                    copilotSpeaking ? Icons.graphic_eq_rounded : Icons.volume_up_rounded,
                    size: 17,
                  ),
                  label: const Text('🔊', style: TextStyle(fontSize: 13)),
                  style: OutlinedButton.styleFrom(
                    foregroundColor: kElectricEmerald,
                    side: BorderSide(color: kElectricEmerald.withOpacity(0.6)),
                  ),
                ),
              ),
            ],
          ),
          if (copilotError != null) ...[
            const SizedBox(height: 8),
            Text(copilotError!, style: const TextStyle(color: kAlertCrimson, fontSize: 11.5)),
          ],
          if (reply.isNotEmpty) ...[
            const SizedBox(height: 10),
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: kObsidianBg.withOpacity(0.6),
                borderRadius: BorderRadius.circular(12),
                border: Border.all(color: kElectricEmerald.withOpacity(0.3)),
              ),
              child: SelectableText(
                reply,
                style: const TextStyle(color: Colors.white70, fontSize: 11.5, height: 1.4),
              ),
            ),
          ],
          if (recMap.isNotEmpty) ...[
            const SizedBox(height: 10),
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: kAlertOrange.withOpacity(0.12),
                borderRadius: BorderRadius.circular(12),
                border: Border.all(color: kAlertOrange.withOpacity(0.45)),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    'Next: ${recMap['label'] ?? recMap['check_id'] ?? ''}',
                    style: const TextStyle(
                        color: kAlertOrange, fontWeight: FontWeight.w900, fontSize: 12),
                  ),
                  const SizedBox(height: 3),
                  Text(
                    (hi ? (recMap['reason_hi'] ?? recMap['reason_en']) : (recMap['reason_en'] ?? recMap['reason_hi']) ?? '').toString(),
                    style: const TextStyle(color: Colors.white60, fontSize: 10.5, height: 1.3),
                  ),
                  const SizedBox(height: 6),
                  ElevatedButton.icon(
                    onPressed: practicalRunning ? null : _runSuggestedCheck,
                    icon: const Icon(Icons.bolt_rounded, size: 16),
                    label: Text(hi ? '⚡ Suggested Check Chalao' : '⚡ Run Suggested Check',
                        style: const TextStyle(fontWeight: FontWeight.w900, fontSize: 11.5)),
                    style: ElevatedButton.styleFrom(
                      backgroundColor: kAlertOrange,
                      foregroundColor: kObsidianBg,
                    ),
                  ),
                ],
              ),
            ),
          ],
        ],
      ),
    );
  }

  Widget _practicalLabCard() {
    final wallet = practicalChecks['wallet_amount_tamper'];
    final before = wallet?['before_balance'];
    final after = wallet?['after_balance'];
    final diff = wallet?['balance_diff'];
    final tamperedValue = double.tryParse(tamperedCtrl.text.trim()) ?? 500;
    final matrixItems = ((practicalMatrix?['items'] as List?) ?? const []);
    final chainItems = ((practicalChains?['chains'] as List?) ?? const []);
    return FrostedGlassCard(
      borderColor: kAlertOrange.withOpacity(0.6),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            hi
                ? '🧪 Practical PoC Lab — 16 Live Checks'
                : '🧪 Practical PoC Lab — 16 Live Checks',
            style: const TextStyle(
                color: kAlertOrange, fontWeight: FontWeight.w900, fontSize: 14.5),
          ),
          const SizedBox(height: 6),
          Text(
            hi
                ? '16 checks — har ek ek tap par live. Sirf authorized test account par. Result, attack chain, before→tampered→after balance, raw request/response aur copy-ready cURL milta hai.'
                : '16 checks — each runs live on one tap, authorized test account only. You get the verdict, attack chain, before→tampered→after balance, raw request/response and a copy-ready cURL.',
            style: const TextStyle(color: Colors.white70, fontSize: 11.5, height: 1.35),
          ),
          const SizedBox(height: 12),
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
            decoration: BoxDecoration(
              color: kObsidianBg.withOpacity(0.6),
              borderRadius: BorderRadius.circular(12),
              border: Border.all(color: kElectricEmerald.withOpacity(0.35)),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    const Icon(Icons.account_balance_wallet_rounded,
                        color: kElectricEmerald, size: 20),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Text(
                        'Balance meter: Before → Tampered → After',
                        style: TextStyle(
                            color: Colors.white.withOpacity(0.75),
                            fontWeight: FontWeight.w700,
                            fontSize: 11),
                      ),
                    ),
                    _pocChip(
                      wallet == null
                          ? 'NOT RUN'
                          : (wallet['vulnerable'] == true ? 'VULNERABLE' : 'PROTECTED'),
                      wallet == null
                          ? Colors.white54
                          : (wallet['vulnerable'] == true ? kAlertCrimson : kElectricEmerald),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                Row(
                  children: [
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          const Text('BEFORE',
                              style: TextStyle(color: Colors.white38, fontSize: 8.5)),
                          Text(_money(before),
                              style: const TextStyle(
                                  color: Colors.white,
                                  fontWeight: FontWeight.w900,
                                  fontSize: 15)),
                        ],
                      ),
                    ),
                    const Icon(Icons.arrow_forward_rounded, color: Colors.white30, size: 15),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          const Text('TAMPERED',
                              style: TextStyle(color: kAlertOrange, fontSize: 8.5)),
                          Text(_money(tamperedValue),
                              style: const TextStyle(
                                  color: kAlertOrange,
                                  fontWeight: FontWeight.w900,
                                  fontSize: 15)),
                        ],
                      ),
                    ),
                    const Icon(Icons.arrow_forward_rounded, color: Colors.white30, size: 15),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          const Text('AFTER',
                              style: TextStyle(color: kElectricEmerald, fontSize: 8.5)),
                          Text(_money(after),
                              style: const TextStyle(
                                  color: kElectricEmerald,
                                  fontWeight: FontWeight.w900,
                                  fontSize: 15)),
                        ],
                      ),
                    ),
                    if (diff is num)
                      _pocChip(
                        '${diff >= 0 ? '+' : ''}${_money(diff)}',
                        diff.abs() > 0.00001 ? kAlertCrimson : Colors.white54,
                      ),
                  ],
                ),
              ],
            ),
          ),
          if (practicalSummary != null) ...[
            const SizedBox(height: 8),
            Text(
              '${practicalSummary!['vulnerable_count'] ?? 0} vulnerable  •  '
              '${practicalSummary!['protected_count'] ?? 0} protected  •  '
              '${practicalSummary!['not_tested_count'] ?? 0} not tested',
              style: const TextStyle(color: Colors.white54, fontSize: 10.5),
            ),
          ],
          const SizedBox(height: 10),
          SizedBox(
            width: double.infinity,
            height: 40,
            child: ElevatedButton.icon(
              onPressed: (practicalRunning || practicalRunningAll) ? null : _runAllPracticalChecks,
              icon: practicalRunningAll
                  ? const SizedBox(
                      width: 15,
                      height: 15,
                      child: CircularProgressIndicator(strokeWidth: 2, color: kObsidianBg),
                    )
                  : const Icon(Icons.playlist_play_rounded, size: 18),
              label: Text(
                practicalRunningAll
                    ? (hi ? '16 checks chal rahe hain…' : 'Running all 16 checks…')
                    : (hi ? '⚡ Run All 16 Live' : '⚡ Run All 16 Live'),
                style: const TextStyle(fontWeight: FontWeight.w900, fontSize: 12.5),
              ),
              style: ElevatedButton.styleFrom(
                backgroundColor: kElectricEmerald,
                foregroundColor: kObsidianBg,
                shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
              ),
            ),
          ),
          const SizedBox(height: 10),
          ..._practicalRows.map(_practicalRow),
          if (practicalError != null) ...[
            const SizedBox(height: 8),
            Text(practicalError!,
                style: const TextStyle(color: kAlertCrimson, fontSize: 11.5)),
          ],
          if (chainItems.isNotEmpty) ...[
            const SizedBox(height: 12),
            const Text('⛓ Synthesized Attack Chains',
                style: TextStyle(
                    color: kAlertOrange, fontWeight: FontWeight.w800, fontSize: 11.5)),
            const SizedBox(height: 6),
            ...chainItems.take(4).map((raw) {
              final chain = raw is Map ? raw : const {};
              final steps = ((chain['steps'] as List?) ?? const [])
                  .map((step) => step is Map ? (step['title'] ?? step['check_type'] ?? '') : step)
                  .where((e) => e.toString().isNotEmpty)
                  .join('  →  ');
              return Container(
                margin: const EdgeInsets.only(bottom: 6),
                padding: const EdgeInsets.all(8),
                decoration: BoxDecoration(
                  color: kObsidianBg.withOpacity(0.55),
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(color: kAlertOrange.withOpacity(0.35)),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      '${chain['id'] ?? 'CHAIN'} · ${chain['severity'] ?? 'HIGH'} · ${chain['entry_title'] ?? chain['entry_check'] ?? ''}',
                      style: const TextStyle(
                          color: kAlertOrange, fontWeight: FontWeight.w800, fontSize: 10.5),
                    ),
                    const SizedBox(height: 3),
                    Text(steps,
                        style: const TextStyle(
                            color: Colors.white60, fontSize: 9.5, height: 1.3)),
                  ],
                ),
              );
            }),
          ],
          if (matrixItems.isNotEmpty) ...[
            const SizedBox(height: 12),
            const Text('OWASP API Security Top 10 (2023)',
                style: TextStyle(
                    color: kCyberCyan, fontWeight: FontWeight.w800, fontSize: 11.5)),
            const SizedBox(height: 6),
            Wrap(
              spacing: 6,
              runSpacing: 6,
              children: matrixItems.map((raw) {
                final item = raw is Map ? raw : const {};
                final status = (item['status'] ?? 'NOT_TESTED').toString();
                final color = status == 'VULNERABLE'
                    ? kAlertCrimson
                    : status == 'PROTECTED'
                        ? kElectricEmerald
                        : Colors.white54;
                return _pocChip('${item['id'] ?? ''} $status', color);
              }).toList(),
            ),
          ],
        ],
      ),
    );
  }

  Widget _practicalRow(({String type, String label, String hint}) row) {
    final check = practicalChecks[row.type];
    final vulnerable = check?['vulnerable'] == true;
    final runningThis = practicalRunning && practicalActiveCheck == row.type;
    final statusColor = check == null
        ? Colors.white54
        : (vulnerable ? kAlertCrimson : kElectricEmerald);
    return Container(
      margin: const EdgeInsets.only(bottom: 8),
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
      decoration: BoxDecoration(
        color: kObsidianBg.withOpacity(0.5),
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: statusColor.withOpacity(0.3)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(row.label,
                        style: const TextStyle(
                            color: Colors.white, fontWeight: FontWeight.w700, fontSize: 12)),
                    Text(row.hint,
                        style: const TextStyle(color: Colors.white38, fontSize: 9.5)),
                  ],
                ),
              ),
              if (check != null)
                _pocChip(vulnerable ? 'VULNERABLE' : 'PROTECTED', statusColor),
              const SizedBox(width: 6),
              SizedBox(
                height: 30,
                child: ElevatedButton(
                  onPressed: practicalRunning ? null : () => _runPracticalCheck(row.type),
                  style: ElevatedButton.styleFrom(
                    backgroundColor: kAlertOrange,
                    foregroundColor: kObsidianBg,
                    padding: const EdgeInsets.symmetric(horizontal: 10),
                  ),
                  child: runningThis
                      ? const SizedBox(
                          width: 13,
                          height: 13,
                          child: CircularProgressIndicator(strokeWidth: 2, color: kObsidianBg),
                        )
                      : Text(hi ? '▶ Run Live' : '▶ Run Live',
                          style: const TextStyle(fontWeight: FontWeight.w900, fontSize: 10.5)),
                ),
              ),
            ],
          ),
          if (check != null) ...[
            const SizedBox(height: 6),
            Text(
              'HTTP ${check['http_status'] ?? '--'}  •  ${check['endpoint'] ?? ''}',
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(color: Colors.white54, fontSize: 9.5),
            ),
            if (check['explanation_hi'] != null || check['explanation_en'] != null)
              Padding(
                padding: const EdgeInsets.only(top: 3),
                child: Text(
                  (hi ? check['explanation_hi'] : check['explanation_en'])?.toString() ?? '',
                  style: const TextStyle(color: Colors.white60, fontSize: 10, height: 1.3),
                ),
              ),
            if ((hi ? check['attack_chain_hi'] : check['attack_chain_en']) != null)
              Padding(
                padding: const EdgeInsets.only(top: 3),
                child: Text(
                  '⛓ ${(hi ? check['attack_chain_hi'] : check['attack_chain_en'])?.toString() ?? ''}',
                  style: const TextStyle(color: kAlertOrange, fontSize: 9.5, height: 1.3),
                ),
              ),
            const SizedBox(height: 4),
            Theme(
              data: Theme.of(context).copyWith(dividerColor: Colors.transparent),
              child: ExpansionTile(
                tilePadding: EdgeInsets.zero,
                childrenPadding: const EdgeInsets.only(bottom: 6),
                title: const Text('Raw request / response',
                    style: TextStyle(color: kCyberCyan, fontSize: 10.5)),
                children: [
                  Align(
                    alignment: Alignment.centerLeft,
                    child: SelectableText(
                      'cURL:\n${check['raw_request_curl'] ?? '-'}\n\nResponse:\n${check['raw_response_json'] ?? '-'}',
                      style: const TextStyle(
                          color: Colors.white60, fontSize: 9, fontFamily: 'monospace'),
                    ),
                  ),
                  Align(
                    alignment: Alignment.centerRight,
                    child: TextButton.icon(
                      onPressed: () =>
                          _copy('cURL', check['raw_request_curl']?.toString()),
                      icon: const Icon(Icons.copy_rounded, size: 14, color: kCyberCyan),
                      label: const Text('Copy cURL',
                          style: TextStyle(color: kCyberCyan, fontSize: 10.5)),
                    ),
                  ),
                ],
              ),
            ),
          ],
        ],
      ),
    );
  }

  Widget _pocChip(String text, Color color) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 3),
      decoration: BoxDecoration(
        color: color.withOpacity(0.15),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: color.withOpacity(0.5)),
      ),
      child: Text(
        text,
        style: TextStyle(color: color, fontSize: 8.8, fontWeight: FontWeight.w800),
      ),
    );
  }

  Widget _inputCard() {
    return FrostedGlassCard(
      borderColor: kElectricEmerald.withOpacity(0.5),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          _scenarioSelector(),
          const SizedBox(height: 12),
          _apkPickerSection(),
          const SizedBox(height: 12),
          _webReconCard(),
          const SizedBox(height: 12),
          _label(hi ? 'Transaction / Add-Money / Claim Endpoint URL' : 'Transaction / Add-Money / Claim Endpoint URL'),
          _field(targetCtrl, 'https://api.client.com/api/wallet/credit'),
          const SizedBox(height: 12),
          _label(hi ? 'Wallet / Balance Check URL (optional)' : 'Wallet / Balance Check URL (optional)'),
          _field(balanceCtrl, 'https://api.client.com/api/wallet/balance'),
          const SizedBox(height: 12),
          _label(hi ? 'Test ID Bearer Token / Cookie' : 'Test ID Bearer Token / Cookie'),
          _field(tokenCtrl, 'eyJhbGci...  /  session=abc123', obscure: true),
          const SizedBox(height: 12),
          _label('HTTP Method'),
          Wrap(
            spacing: 8,
            children: ['POST', 'PUT', 'PATCH']
                .map((m) => ChoiceChip(
                      label: Text(m, style: const TextStyle(fontSize: 12)),
                      selected: method == m,
                      selectedColor: kElectricEmerald,
                      backgroundColor: kGlassSurface,
                      labelStyle: TextStyle(
                        color: method == m ? kObsidianBg : Colors.white70,
                        fontWeight: FontWeight.w800,
                      ),
                      onSelected: (_) => setState(() => method = m),
                    ))
                .toList(),
          ),
          const SizedBox(height: 12),
          Row(
            children: [
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    _label(hi ? 'Original Amount (₹10)' : 'Original Amount (₹10)'),
                    _field(originalCtrl, '10', keyboard: TextInputType.number),
                  ],
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    _label(hi ? 'Tampered Amount (₹500)' : 'Tampered Amount (₹500)'),
                    _field(tamperedCtrl, '500', keyboard: TextInputType.number),
                  ],
                ),
              ),
            ],
          ),
          const SizedBox(height: 12),
          _label(hi ? 'Custom JSON Body (optional)' : 'Custom JSON Body (optional)'),
          _field(
            payloadCtrl,
            '{"amount": 10}',
            maxLines: 3,
            keyboard: TextInputType.multiline,
          ),
          const SizedBox(height: 8),
          Wrap(
            spacing: 6,
            runSpacing: 6,
            children: [
              _preset('{"amount": 10}'),
              _preset('{"coins": 10, "win": true}'),
              _preset('{"bonus_amount": 10}'),
            ],
          ),
          const SizedBox(height: 6),
          CheckboxListTile(
            value: authorized,
            onChanged: (v) => setState(() => authorized = v ?? false),
            contentPadding: EdgeInsets.zero,
            controlAffinity: ListTileControlAffinity.leading,
            activeColor: kElectricEmerald,
            checkColor: kObsidianBg,
            title: Text(
              hi
                  ? 'Main confirm karta hoon ki yeh mera authorized test ID hai aur client permission hai.'
                  : 'I confirm I am testing on my own authorized test ID with client permission.',
              style: const TextStyle(color: Colors.white70, fontSize: 12),
            ),
          ),
        ],
      ),
    );
  }

  Widget _apkPickerSection() {
    final sizeMb = apkBytes == null ? 0.0 : apkBytes!.length / (1024 * 1024);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            Expanded(
              child: OutlinedButton.icon(
                onPressed: extracting ? null : _pickInstalledApp,
                icon: const Icon(Icons.phone_android_rounded, size: 16),
                label: Text(
                  hi ? '📱 Select Installed App' : '📱 Select Installed App',
                  style: const TextStyle(fontSize: 11, fontWeight: FontWeight.w800),
                ),
                style: OutlinedButton.styleFrom(
                  foregroundColor: kElectricEmerald,
                  side: BorderSide(color: kElectricEmerald.withOpacity(0.5)),
                  padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 10),
                ),
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: OutlinedButton.icon(
                onPressed: extracting ? null : _pickApkFile,
                icon: const Icon(Icons.folder_open_rounded, size: 16),
                label: Text(
                  hi ? '📂 Pick .APK File' : '📂 Pick .APK File',
                  style: const TextStyle(fontSize: 11, fontWeight: FontWeight.w800),
                ),
                style: OutlinedButton.styleFrom(
                  foregroundColor: kCyberCyan,
                  side: BorderSide(color: kCyberCyan.withOpacity(0.5)),
                  padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 10),
                ),
              ),
            ),
          ],
        ),
        const SizedBox(height: 8),
        SizedBox(
          width: double.infinity,
          child: ElevatedButton.icon(
            onPressed: _openSessionGrabber,
            icon: const Icon(Icons.login_rounded, size: 17),
            label: Text(
              hi ? '🔑 Login Test ID (Auto-Grab Session)' : '🔑 Login Test ID (Auto-Grab Session)',
              style: const TextStyle(fontSize: 11.5, fontWeight: FontWeight.w900),
            ),
            style: ElevatedButton.styleFrom(
              backgroundColor: kCyberCyan,
              foregroundColor: kObsidianBg,
              padding: const EdgeInsets.symmetric(vertical: 10),
            ),
          ),
        ),
        const SizedBox(height: 8),
        SizedBox(
          width: double.infinity,
          child: OutlinedButton.icon(
            onPressed: snifferStarting ? null : _toggleSniffer,
            icon: Icon(
              snifferRunning ? Icons.stop_circle_rounded : Icons.podcasts_rounded,
              size: 17,
            ),
            label: Text(
              snifferRunning
                  ? (hi
                      ? '📡 Live App Traffic Capture: ON (Tap to Stop)'
                      : '📡 Live App Traffic Capture: ON (Tap to Stop)')
                  : (hi
                      ? '📡 Capture Live App Traffic (Auto-Grab Token & Wallet API)'
                      : '📡 Capture Live App Traffic (Auto-Grab Token & Wallet API)'),
              style: const TextStyle(fontSize: 10.5, fontWeight: FontWeight.w900),
            ),
            style: OutlinedButton.styleFrom(
              foregroundColor: snifferRunning ? kAlertCrimson : kElectricEmerald,
              side: BorderSide(color: snifferRunning ? kAlertCrimson : kElectricEmerald),
              padding: const EdgeInsets.symmetric(vertical: 10),
            ),
          ),
        ),
        const SizedBox(height: 8),
        SizedBox(
          width: double.infinity,
          child: OutlinedButton.icon(
            onPressed: panelLoading ? null : _generateAdminPanel,
            icon: panelLoading
                ? const SizedBox(
                    width: 14,
                    height: 14,
                    child: CircularProgressIndicator(strokeWidth: 2, color: kElectricEmerald),
                  )
                : const Icon(Icons.admin_panel_settings_rounded, size: 17),
            label: Text(
              hi ? '⚡ Generate Live Target Admin Panel' : '⚡ Generate Live Target Admin Panel',
              style: const TextStyle(fontSize: 11.5, fontWeight: FontWeight.w900),
            ),
            style: OutlinedButton.styleFrom(
              foregroundColor: kElectricEmerald,
              side: const BorderSide(color: kElectricEmerald),
              padding: const EdgeInsets.symmetric(vertical: 10),
            ),
          ),
        ),
        const SizedBox(height: 8),
        SizedBox(
          width: double.infinity,
          child: ElevatedButton.icon(
            onPressed: autoAuditLoading ? null : _runAutoFullAudit,
            icon: autoAuditLoading
                ? const SizedBox(
                    width: 16,
                    height: 16,
                    child: CircularProgressIndicator(strokeWidth: 2, color: kObsidianBg),
                  )
                : const Icon(Icons.rocket_launch_rounded, size: 18),
            label: Text(
              autoAuditLoading
                  ? (hi ? 'Full Auto-Audit chal rahi hai...' : 'Running full auto-audit...')
                  : (hi
                      ? '⚡ 1-Click Full Auto-Audit (Discover + Tamper + AI + PDF)'
                      : '⚡ 1-Click Full Auto-Audit (Discover + Tamper + AI + PDF)'),
              style: const TextStyle(fontSize: 11, fontWeight: FontWeight.w900),
            ),
            style: ElevatedButton.styleFrom(
              backgroundColor: kElectricEmerald,
              foregroundColor: kObsidianBg,
              padding: const EdgeInsets.symmetric(vertical: 12),
              shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
            ),
          ),
        ),
        if (apkBytes != null) ...[
          const SizedBox(height: 8),
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
            decoration: BoxDecoration(
              color: kGlassSurface,
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: kElectricEmerald.withOpacity(0.35)),
            ),
            child: Row(
              children: [
                const Icon(Icons.android_rounded, color: kElectricEmerald, size: 16),
                const SizedBox(width: 6),
                Expanded(
                  child: Text(
                    '$apkName • ${sizeMb.toStringAsFixed(2)} MB',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(color: Colors.white70, fontSize: 10.5),
                  ),
                ),
                TextButton(
                  onPressed: _installSelectedApk,
                  child: const Text(
                    '📲 Install',
                    style: TextStyle(fontSize: 10.5, fontWeight: FontWeight.w900),
                  ),
                ),
              ],
            ),
          ),
        ],
        if (discoveredOrigins.isNotEmpty ||
            extractedEndpoints.isNotEmpty ||
            liveApiRoutes.isNotEmpty) ...[
          const SizedBox(height: 8),
          Text(
            hi
                ? '🌐 Discovered Real Target Servers (Tap to Select)'
                : '🌐 Discovered Real Target Servers (Tap to Select)',
            style: const TextStyle(
                color: kCyberCyan, fontSize: 10.5, fontWeight: FontWeight.w800),
          ),
          const SizedBox(height: 4),
          Wrap(
            spacing: 6,
            runSpacing: 6,
            children: [
              ...discoveredOrigins.toSet().take(6).map(
                    (origin) => ActionChip(
                      label: Text(_shortUrl(origin),
                          style: const TextStyle(fontSize: 9.5)),
                      backgroundColor: kGlassSurface,
                      side: BorderSide(color: kElectricEmerald.withOpacity(0.45)),
                      onPressed: () => setState(() {
                        targetCtrl.text = origin;
                        webReconCtrl.text = origin;
                      }),
                    ),
                  ),
              ...extractedEndpoints.take(5).map(
                    (endpoint) => ActionChip(
                      label: Text(_shortUrl(endpoint),
                          style: const TextStyle(fontSize: 9.5)),
                      backgroundColor: kGlassSurface,
                      side: BorderSide(color: kCyberCyan.withOpacity(0.4)),
                      onPressed: () => setState(() {
                        targetCtrl.text = endpoint;
                        webReconCtrl.text = endpoint;
                      }),
                    ),
                  ),
              ...liveApiRoutes.toSet().take(8).map(
                    (endpoint) => ActionChip(
                      avatar: const Icon(Icons.podcasts_rounded,
                          size: 12, color: kAlertOrange),
                      label: Text(
                        '${LiveTrafficSniffer.classifyEndpoint(endpoint)} • ${_shortUrl(endpoint)}',
                        style: const TextStyle(fontSize: 9.5),
                      ),
                      backgroundColor: kGlassSurface,
                      side: BorderSide(color: kAlertOrange.withOpacity(0.5)),
                      onPressed: () => setState(() {
                        targetCtrl.text = endpoint;
                        webReconCtrl.text = endpoint;
                      }),
                    ),
                  ),
            ],
          ),
          if (snifferRunning)
            Text(
              '📡 Live capture ON${liveApiRoutes.isEmpty ? ' • waiting for app traffic…' : ' • ${liveApiRoutes.length} routes captured'}'
              '${capturedEndpointHint == null ? '' : ' • ${_shortUrl(capturedEndpointHint!)}'}'
              '${liveTokenHint == null ? '' : ' • token $liveTokenHint'}',
              style: const TextStyle(color: kAlertOrange, fontSize: 9.5, height: 1.35),
            ),
          if (localExtractMs > 0)
            Text(
              'On-device extract: $localExtractMs ms • ${extractedEndpoints.length} endpoints',
              style: const TextStyle(color: Colors.white38, fontSize: 9.5),
            ),
        ],
        if (extracting) ...[
          const SizedBox(height: 8),
          const LinearProgressIndicator(minHeight: 2, color: kElectricEmerald),
        ],
        if (apkTokenHint != null) ...[
          const SizedBox(height: 6),
          Text(
            hi
                ? 'APK token auto-detected: $apkTokenHint (token field blank ho to server khud use karega)'
                : 'APK token auto-detected: $apkTokenHint (used automatically if the token field is blank)',
            style: const TextStyle(color: kAlertOrange, fontSize: 10.5, height: 1.35),
          ),
        ],
      ],
    );
  }

  Widget _label(String text) => Padding(
        padding: const EdgeInsets.only(bottom: 5),
        child: Text(
          text,
          style: const TextStyle(color: kCyberCyan, fontSize: 11.5, fontWeight: FontWeight.w700),
        ),
      );

  Widget _field(
    TextEditingController ctrl,
    String hint, {
    bool obscure = false,
    int maxLines = 1,
    TextInputType? keyboard,
  }) {
    return TextField(
      controller: ctrl,
      obscureText: obscure,
      maxLines: maxLines,
      keyboardType: keyboard,
      style: const TextStyle(color: Colors.white, fontSize: 12.5),
      decoration: InputDecoration(
        hintText: hint,
        hintStyle: const TextStyle(color: Colors.white38, fontSize: 11.5),
        filled: true,
        fillColor: kObsidianBg.withOpacity(0.55),
        contentPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 11),
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: BorderSide(color: kElectricEmerald.withOpacity(0.35)),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: BorderSide(color: kElectricEmerald.withOpacity(0.25)),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: const BorderSide(color: kElectricEmerald),
        ),
      ),
    );
  }

  Widget _preset(String value) {
    return ActionChip(
      label: Text(value, style: const TextStyle(fontSize: 10, color: Colors.white70)),
      backgroundColor: kGlassSurface,
      side: BorderSide(color: kCyberCyan.withOpacity(0.4)),
      onPressed: () => _applyPreset(value),
    );
  }

  Widget _resultCard() {
    final data = result!;
    final verdict = (data['verdict'] ?? '').toString();
    final vulnerable = verdict == 'VULNERABLE_AMOUNT_CREDITED';
    final partial = verdict == 'PARTIAL_OR_UNVALIDATED_2XX';
    final tokenCheckRaw = data['token_tamper_check'];
    final tokenCheck = tokenCheckRaw is Map
        ? Map<String, dynamic>.from(tokenCheckRaw)
        : <String, dynamic>{};
    final algNoneRaw = tokenCheck['alg_none'];
    final algNone = algNoneRaw is Map
        ? Map<String, dynamic>.from(algNoneRaw)
        : <String, dynamic>{};
    final badSigRaw = tokenCheck['tampered_signature'];
    final badSig = badSigRaw is Map
        ? Map<String, dynamic>.from(badSigRaw)
        : <String, dynamic>{};
    final strippedRaw = tokenCheck['stripped_auth'];
    final stripped = strippedRaw is Map
        ? Map<String, dynamic>.from(strippedRaw)
        : <String, dynamic>{};
    final tokenAccepted = algNone['accepted'] == true ||
        badSig['accepted'] == true ||
        stripped['accepted'] == true;
    final matrixRaw = data['capability_matrix'];
    final matrixGreen = matrixRaw is Map &&
        ((matrixRaw['manageable_vulnerable'] as List?)?.isNotEmpty ?? false);
    final overallVulnerable = vulnerable || tokenAccepted || matrixGreen;
    final accent = overallVulnerable
        ? kAlertCrimson
        : (partial ? kAlertOrange : kElectricEmerald);
    final banner = overallVulnerable
        ? (hi
            ? '🚨 VULNERABLE — Token Accepted / ₹500 Added!'
            : '🚨 VULNERABLE — token accepted / ₹500 added!')
        : partial
            ? (hi ? '⚠️ PARTIAL — 2xx mila, balance unchanged' : '⚠️ PARTIAL — 2xx returned, balance unchanged')
            : (hi ? '✅ PROTECTED — Server Blocked Tampering' : '✅ PROTECTED — server blocked tampering');

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Container(
          padding: const EdgeInsets.all(14),
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(16),
            color: accent.withOpacity(0.14),
            border: Border.all(color: accent.withOpacity(0.8), width: 1.4),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                banner,
                style: TextStyle(color: accent, fontSize: 16, fontWeight: FontWeight.w900),
              ),
              const SizedBox(height: 4),
              Text(
                (data['headline_en'] ?? data['verdict_label_en'] ?? '').toString(),
                style: const TextStyle(color: Colors.white70, fontSize: 11.5),
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        Row(
          children: [
            Expanded(
              child: _metric(
                hi ? 'Before Balance' : 'Before Balance',
                _money(data['before_balance']),
                kCyberCyan,
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: _metric(
                hi ? 'Sent (Tampered)' : 'Sent (Tampered)',
                _money(data['tampered_amount']),
                kAlertOrange,
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: _metric(
                hi ? 'After Balance' : 'After Balance',
                _money(data['after_balance']),
                accent,
              ),
            ),
          ],
        ),
        const SizedBox(height: 10),
        FrostedGlassCard(
          borderColor: accent.withOpacity(0.5),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                hi ? 'Kya hua (Hindi)' : 'What happened (English)',
                style: TextStyle(color: accent, fontWeight: FontWeight.w800, fontSize: 12.5),
              ),
              const SizedBox(height: 6),
              Text(
                (hi ? data['proof_summary_hi'] : data['proof_summary_en'] ?? '').toString(),
                style: const TextStyle(color: Colors.white70, fontSize: 11.5, height: 1.4),
              ),
              const SizedBox(height: 8),
              Text(
                'Balance diff: ${_money(data['diff_balance'])}  •  HTTP: ${data['tampered_request']?['status'] ?? '--'}',
                style: const TextStyle(color: kCyberCyan, fontSize: 11),
              ),
              const SizedBox(height: 4),
              Text(
                'Unauth: HTTP ${data['unauth_check']?['status'] ?? '--'}  •  Replay: HTTP ${data['replay_check']?['status'] ?? '--'}'
                '  •  Idempotency: ${(data['replay_check']?['guard_present'] == true) ? "present" : "missing"}',
                style: const TextStyle(color: Colors.white54, fontSize: 10.5),
              ),
              const SizedBox(height: 4),
              Text(
                'Token verdict: ${data['token_verdict'] ?? '--'}  •  alg=none: HTTP ${algNone['status'] ?? '--'}'
                '  •  bad signature: HTTP ${badSig['status'] ?? '--'}',
                style: TextStyle(
                  color: tokenAccepted ? kAlertCrimson : Colors.white54,
                  fontSize: 10.5,
                  fontWeight: tokenAccepted ? FontWeight.w800 : FontWeight.normal,
                ),
              ),
              const SizedBox(height: 4),
              Text(
                'Token: ${data['token_masked'] ?? '(none)'}  •  Engine: ${data['engine'] ?? 'rule-based'}',
                style: const TextStyle(color: Colors.white38, fontSize: 10.5),
              ),
              const SizedBox(height: 8),
              _matrixSection(data),
            ],
          ),
        ),
        const SizedBox(height: 12),
        SizedBox(
          width: double.infinity,
          child: OutlinedButton.icon(
            onPressed: () => _copy('Server fix', data['server_fix']?.toString()),
            icon: const Icon(Icons.copy_rounded, size: 16),
            label: Text(
              hi ? 'Copy Server Fix' : 'Copy Server Fix',
              style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w800),
            ),
            style: OutlinedButton.styleFrom(
              foregroundColor: kCyberCyan,
              side: const BorderSide(color: kCyberCyan),
            ),
          ),
        ),
        const SizedBox(height: 8),
        SizedBox(
          width: double.infinity,
          child: OutlinedButton.icon(
            onPressed: result?['scan_id'] == null ? null : _downloadPocBundle,
            icon: const Icon(Icons.download_rounded, size: 16),
            label: const Text(
              '🧾 Download Raw PoC Bundle (.json — not a PDF)',
              style: TextStyle(fontSize: 11.5, fontWeight: FontWeight.w800),
            ),
            style: OutlinedButton.styleFrom(
              foregroundColor: kAlertOrange,
              side: const BorderSide(color: kAlertOrange),
            ),
          ),
        ),
      ],
    );
  }

  Widget _matrixHeader(String text, Color color) => Padding(
        padding: const EdgeInsets.only(top: 8, bottom: 4),
        child: Text(
          text,
          style: TextStyle(color: color, fontSize: 11, fontWeight: FontWeight.w900),
        ),
      );

  Widget _matrixRow(Map<String, dynamic> item, Color color, bool green) {
    return Container(
      margin: const EdgeInsets.only(bottom: 4),
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 6),
      decoration: BoxDecoration(
        color: color.withOpacity(0.10),
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: color.withOpacity(0.5)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            '${green ? '🟢' : '🔴'} ${item['capability'] ?? item['id'] ?? ''}',
            style: TextStyle(color: color, fontSize: 10.5, fontWeight: FontWeight.w800),
          ),
          Text(
            'HTTP ${item['http_status'] ?? '--'}'
            '${green ? ' • before ${item['before'] ?? '--'} → after ${item['after'] ?? '--'}' : ' • ${item['reason'] ?? 'blocked'}'}'
            '${(item['endpoint'] ?? '').toString().isNotEmpty ? ' • ${item['endpoint']}' : ''}',
            maxLines: 2,
            overflow: TextOverflow.ellipsis,
            style: const TextStyle(color: Colors.white54, fontSize: 9.5),
          ),
        ],
      ),
    );
  }

  Widget _matrixSection(Map<String, dynamic> data) {
    final children = <Widget>[];
    final matrixRaw = data['capability_matrix'];
    if (matrixRaw is Map) {
      final green = (matrixRaw['manageable_vulnerable'] as List?) ?? const [];
      final red = (matrixRaw['blocked_protected'] as List?) ?? const [];
      if (green.isNotEmpty) {
        children.add(_matrixHeader('🟢 MANAGEABLE / VULNERABLE ON TEST ID', kElectricEmerald));
        for (final item in green.take(8)) {
          children.add(_matrixRow(item is Map ? Map<String, dynamic>.from(item) : {}, kElectricEmerald, true));
        }
      }
      if (red.isNotEmpty) {
        children.add(_matrixHeader('🔴 BLOCKED / PROTECTED BY SERVER', kAlertCrimson));
        for (final item in red.take(8)) {
          children.add(_matrixRow(item is Map ? Map<String, dynamic>.from(item) : {}, kAlertCrimson, false));
        }
      }
    }
    final exposedRaw = data['exposed_user_records'];
    if (exposedRaw is Map && ((exposedRaw['masked_preview_rows'] as List?)?.isNotEmpty ?? false)) {
      children.add(_matrixHeader('⚠️ Exposed User Data (Read-Only, Masked)', kAlertOrange));
      children.add(Text(
        'API: ${exposedRaw['endpoint']}  •  total ${exposedRaw['total_exposed_count']}',
        maxLines: 2,
        overflow: TextOverflow.ellipsis,
        style: const TextStyle(color: Colors.white70, fontSize: 9.5),
      ));
      for (final row in (exposedRaw['masked_preview_rows'] as List).take(10)) {
        final m = row is Map ? Map<String, dynamic>.from(row) : <String, dynamic>{};
        children.add(Text(
          '• ${m['user_id'] ?? '--'} | ${m['name'] ?? '--'} | ${m['masked_phone'] ?? '--'} | balance ${m['balance'] ?? '--'}',
          style: const TextStyle(color: Colors.white54, fontSize: 9.5),
        ));
      }
    }
    final actionsRaw = data['active_panel_actions'];
    if (actionsRaw is List && actionsRaw.isNotEmpty) {
      children.add(_matrixHeader('🎛️ Verified Test-ID Actions (Tap to Re-run)', kCyberCyan));
      for (final action in actionsRaw.take(6)) {
        final m = action is Map ? Map<String, dynamic>.from(action) : <String, dynamic>{};
        children.add(GestureDetector(
          onTap: _generateAdminPanel,
          child: Container(
            margin: const EdgeInsets.only(bottom: 4),
            padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 7),
            decoration: BoxDecoration(
              color: kCyberCyan.withOpacity(0.10),
              borderRadius: BorderRadius.circular(8),
              border: Border.all(color: kCyberCyan.withOpacity(0.5)),
            ),
            child: Row(
              children: [
                Expanded(
                  child: Text(
                    '${m['label'] ?? m['id'] ?? ''}  •  HTTP ${m['http_status'] ?? '--'}'
                    '${m['verified_diff'] != null ? '  •  diff ${m['verified_diff']}' : ''}',
                    style: const TextStyle(color: Colors.white70, fontSize: 9.8),
                  ),
                ),
                const Icon(Icons.replay_rounded, size: 14, color: kCyberCyan),
              ],
            ),
          ),
        ));
      }
    }
    if (children.isEmpty) return const SizedBox.shrink();
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: children);
  }

  Widget _metric(String label, String value, Color accent) {
    return Container(
      padding: const EdgeInsets.symmetric(vertical: 14, horizontal: 8),
      decoration: BoxDecoration(
        borderRadius: BorderRadius.circular(14),
        color: kGlassSurface,
        border: Border.all(color: accent.withOpacity(0.6)),
      ),
      child: Column(
        children: [
          Text(
            label,
            textAlign: TextAlign.center,
            style: const TextStyle(color: Colors.white54, fontSize: 10),
          ),
          const SizedBox(height: 5),
          Text(
            value,
            textAlign: TextAlign.center,
            style: TextStyle(color: accent, fontSize: 17, fontWeight: FontWeight.w900),
          ),
        ],
      ),
    );
  }
}

/// V2 - circular security score gauge painter.
class _ScoreGaugePainter extends CustomPainter {
  final double progress; // 0..1
  final Color color;

  const _ScoreGaugePainter({required this.progress, required this.color});

  @override
  void paint(Canvas canvas, Size size) {
    final center = Offset(size.width / 2, size.height / 2);
    final radius = (size.shortestSide - 12) / 2;
    final bgPaint = Paint()
      ..color = Colors.white.withOpacity(0.08)
      ..style = PaintingStyle.stroke
      ..strokeWidth = 9
      ..strokeCap = StrokeCap.round;
    canvas.drawCircle(center, radius, bgPaint);
    if (progress <= 0) return;
    final sweep = 2 * math.pi * progress.clamp(0.0, 1.0);
    final fgPaint = Paint()
      ..shader = SweepGradient(
        colors: [color.withOpacity(0.35), color],
        startAngle: -math.pi / 2,
        endAngle: 3 * math.pi / 2,
      ).createShader(Rect.fromCircle(center: center, radius: radius))
      ..style = PaintingStyle.stroke
      ..strokeWidth = 9
      ..strokeCap = StrokeCap.round;
    canvas.drawArc(
      Rect.fromCircle(center: center, radius: radius),
      -math.pi / 2,
      sweep,
      false,
      fgPaint,
    );
  }

  @override
  bool shouldRepaint(covariant _ScoreGaugePainter oldDelegate) =>
      oldDelegate.progress != progress || oldDelegate.color != color;
}
