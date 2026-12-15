// KavachScan-Pro v6.1.0 - automatic runtime self-armor.
//
// Additive, zero-setup guard used by main.dart and sensitive screens.
// Native checks are provided by the CI-generated MainActivity self-armor
// channel; pure-Dart fallbacks keep the guard functional everywhere.
//
// v6.1.0: FLAG_SECURE is permanently cleared, so screen recording and
// screenshots are allowed app-wide while anti-hook / debugger / signature
// protections stay active.
import 'dart:async';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

class SelfArmorReport {
  final bool debuggerAttached;
  final bool hookFrameworkDetected;
  final bool signatureTampered;
  final bool signatureVerified;
  final bool secureScreenEnabled;
  final bool tokensWiped;
  final int integrityScore;
  final String verdict;
  final String buildMode;
  final List<String> details;
  final DateTime checkedAt;

  const SelfArmorReport({
    required this.debuggerAttached,
    required this.hookFrameworkDetected,
    required this.signatureTampered,
    required this.signatureVerified,
    required this.secureScreenEnabled,
    required this.tokensWiped,
    required this.integrityScore,
    required this.verdict,
    required this.buildMode,
    required this.details,
    required this.checkedAt,
  });

  bool get tampered =>
      debuggerAttached || hookFrameworkDetected || signatureTampered;

  Map<String, dynamic> toJson() => {
        'debugger_attached': debuggerAttached,
        'hook_framework_detected': hookFrameworkDetected,
        'signature_tampered': signatureTampered,
        'signature_verified': signatureVerified,
        'secure_screen_enabled': secureScreenEnabled,
        'tokens_wiped': tokensWiped,
        'integrity_score': integrityScore,
        'verdict': verdict,
        'build_mode': buildMode,
        'details': details,
        'checked_at': checkedAt.toIso8601String(),
      };

  static final SelfArmorReport empty = SelfArmorReport(
    debuggerAttached: false,
    hookFrameworkDetected: false,
    signatureTampered: false,
    signatureVerified: false,
    secureScreenEnabled: false,
    tokensWiped: false,
    integrityScore: 0,
    verdict: 'PENDING',
    buildMode: 'unknown',
    details: const <String>[],
    checkedAt: DateTime.fromMillisecondsSinceEpoch(0),
  );
}

class SelfHardeningGuard extends ChangeNotifier {
  SelfHardeningGuard._();

  static final SelfHardeningGuard instance = SelfHardeningGuard._();

  static const MethodChannel _channel =
      MethodChannel('com.kavachscan/self_armor');

  // Stable release certificate SHA-256 (no colons). Override at build time with
  // --dart-define=KAVACH_EXPECTED_CERT_SHA256=...
  static const String _expectedCertSha256 = String.fromEnvironment(
    'KAVACH_EXPECTED_CERT_SHA256',
    defaultValue:
        'D78D8FC1E9348301396CB66AA37F09DEAB82B1B3FEA74773118D4888904BAD63',
  );

  static const List<String> _hookPaths = <String>[
    '/system/bin/frida-server',
    '/system/xbin/frida-server',
    '/data/local/tmp/frida-server',
    '/data/local/tmp/re.frida.server',
    '/sbin/magisk',
    '/system/xbin/magisk',
    '/system/bin/magisk',
    '/system/app/Superuser.apk',
    '/system/xbin/su',
    '/system/bin/su',
    '/su/bin/su',
  ];

  static const List<String> _hookMarkers = <String>[
    'frida',
    'xposed',
    'substrate',
    'magisk',
    'riru',
    'zygisk',
    'lsposed',
  ];

  final List<VoidCallback> _wipeCallbacks = <VoidCallback>[];
  final List<String> _registeredSecrets = <String>[];
  SelfArmorReport _report = SelfArmorReport.empty;
  Timer? _monitorTimer;
  bool _evaluating = false;

  SelfArmorReport get report => _report;
  int get integrityScore => _report.integrityScore;
  bool get isTampered => _report.tampered;

  void registerWipeCallback(VoidCallback callback) {
    if (!_wipeCallbacks.contains(callback)) _wipeCallbacks.add(callback);
  }

  void unregisterWipeCallback(VoidCallback callback) {
    _wipeCallbacks.remove(callback);
  }

  /// Registers a short-lived in-memory secret for emergency wiping.
  void registerSecret(String value) {
    if (value.trim().isEmpty) return;
    if (_registeredSecrets.length > 32) _registeredSecrets.removeAt(0);
    if (!_registeredSecrets.contains(value)) _registeredSecrets.add(value);
  }

  Future<SelfArmorReport> evaluate() async {
    if (_evaluating) return _report;
    _evaluating = true;
    try {
      final details = <String>[];
      final native = await _nativeFacts();
      final debuggerAttached = native['debugger'] == true ||
          (!native.containsKey('debugger') && await _dartDebuggerFallback());
      final hookDetected = native['hook'] == true || await _dartHookFallback();
      final actualSignature =
          (native['signature'] as String? ?? '').replaceAll(':', '').toUpperCase();
      final expected =
          _expectedCertSha256.replaceAll(':', '').toUpperCase();
      final signatureVerified = kReleaseMode &&
          actualSignature.isNotEmpty &&
          expected.isNotEmpty &&
          actualSignature == expected;
      final signatureTampered = kReleaseMode &&
          actualSignature.isNotEmpty &&
          expected.isNotEmpty &&
          actualSignature != expected;

      if (debuggerAttached) details.add('Debugger / tracing attachment detected.');
      if (hookDetected) {
        details.add('Hook framework artifact (frida/xposed/substrate/magisk).');
      }
      if (signatureTampered) {
        details.add('APK signing certificate does not match the release seal.');
      }
      if (kDebugMode) details.add('Debug build: release signature enforcement is staged.');
      if (signatureVerified) details.add('APK signature verified against the release seal.');
      if (actualSignature.isEmpty && kReleaseMode) {
        details.add('Signature probe unavailable on this platform build.');
      }

      var score = 100;
      if (debuggerAttached) score -= 35;
      if (hookDetected) score -= 30;
      if (signatureTampered) score -= 25;
      if (kDebugMode) score -= 10;
      if (score < 0) score = 0;
      final tamper = debuggerAttached || hookDetected || signatureTampered;
      final verdict = tamper
          ? 'AT_RISK'
          : (score >= 95 ? 'VERIFIED' : (score >= 80 ? 'GUARDED' : 'REVIEW'));
      var wiped = false;
      if (tamper && kReleaseMode) {
        wiped = _wipeAllSecrets();
        details.add('In-memory tokens/secrets wiped automatically.');
      }
      _report = SelfArmorReport(
        debuggerAttached: debuggerAttached,
        hookFrameworkDetected: hookDetected,
        signatureTampered: signatureTampered,
        signatureVerified: signatureVerified,
        secureScreenEnabled: _report.secureScreenEnabled,
        tokensWiped: wiped || _report.tokensWiped,
        integrityScore: score,
        verdict: verdict,
        buildMode: kReleaseMode ? 'release' : 'debug',
        details: details,
        checkedAt: DateTime.now(),
      );
      notifyListeners();
      return _report;
    } catch (error) {
      _report = SelfArmorReport(
        debuggerAttached: false,
        hookFrameworkDetected: false,
        signatureTampered: false,
        signatureVerified: false,
        secureScreenEnabled: _report.secureScreenEnabled,
        tokensWiped: _report.tokensWiped,
        integrityScore: 70,
        verdict: 'GUARDED',
        buildMode: kReleaseMode ? 'release' : 'debug',
        details: <String>['Self-armor probe recovered from: ${error.runtimeType}'],
        checkedAt: DateTime.now(),
      );
      notifyListeners();
      return _report;
    } finally {
      _evaluating = false;
    }
  }

  Future<Map<String, dynamic>> _nativeFacts() async {
    final facts = <String, dynamic>{};
    try {
      final debugger = await _channel.invokeMethod<bool>('isDebuggerAttached');
      if (debugger != null) facts['debugger'] = debugger;
    } catch (_) {}
    try {
      final hook = await _channel.invokeMethod<bool>('hasHookArtifacts');
      if (hook != null) facts['hook'] = hook;
    } catch (_) {}
    try {
      final signature =
          await _channel.invokeMethod<String>('getSignatureSha256');
      if (signature != null && signature.trim().isNotEmpty) {
        facts['signature'] = signature.trim();
      }
    } catch (_) {}
    return facts;
  }

  Future<bool> _dartDebuggerFallback() async {
    if (kIsWeb || !Platform.isAndroid) return false;
    try {
      final status = await File('/proc/self/status').readAsString();
      for (final line in status.split('\n')) {
        if (line.startsWith('TracerPid:')) {
          final pid = int.tryParse(line.split(':').last.trim()) ?? 0;
          return pid > 0;
        }
      }
    } catch (_) {}
    return false;
  }

  Future<bool> _dartHookFallback() async {
    if (kIsWeb || !Platform.isAndroid) return false;
    for (final path in _hookPaths) {
      try {
        if (await File(path).exists()) return true;
      } catch (_) {}
    }
    for (final path in const <String>[
      '/proc/self/maps',
      '/proc/self/status',
      '/proc/self/cmdline',
    ]) {
      try {
        final text = (await File(path).readAsString()).toLowerCase();
        if (text.length > 3000000) {
          // Avoid scanning a huge maps file twice; markers still appear early.
          final head = text.substring(0, 3000000);
          if (_hookMarkers.any(head.contains)) return true;
        } else if (_hookMarkers.any(text.contains)) {
          return true;
        }
      } catch (_) {}
    }
    return false;
  }

  bool _wipeAllSecrets() {
    var wiped = _registeredSecrets.isNotEmpty || _wipeCallbacks.isNotEmpty;
    _registeredSecrets.clear();
    for (final callback in List<VoidCallback>.from(_wipeCallbacks)) {
      try {
        callback();
      } catch (_) {}
    }
    return wiped;
  }

  /// v6.1.0 - screen recording and screenshots are intentionally ALLOWED.
  /// Compatibility shim: older callers still call this name, but it now
  /// guarantees FLAG_SECURE stays cleared instead of enabling it.
  Future<void> enableSecureScreen() async {
    await disableSecureScreen();
  }

  /// v6.1.0 - permanently clears FLAG_SECURE (native + state) so screen
  /// recording and screenshots work across the whole app with no black frames.
  Future<void> disableSecureScreen() async {
    try {
      await _channel.invokeMethod<bool>('clearSecureFlag');
    } catch (_) {}
    if (_report.secureScreenEnabled) {
      _report = SelfArmorReport(
        debuggerAttached: _report.debuggerAttached,
        hookFrameworkDetected: _report.hookFrameworkDetected,
        signatureTampered: _report.signatureTampered,
        signatureVerified: _report.signatureVerified,
        secureScreenEnabled: false,
        tokensWiped: _report.tokensWiped,
        integrityScore: _report.integrityScore,
        verdict: _report.verdict,
        buildMode: _report.buildMode,
        details: _report.details,
        checkedAt: _report.checkedAt ?? DateTime.now(),
      );
      notifyListeners();
    }
  }

  /// Keeps the armor live without any user action.
  void startAutoMonitor({Duration interval = const Duration(seconds: 30)}) {
    _monitorTimer?.cancel();
    _monitorTimer = Timer.periodic(interval, (_) {
      unawaited(evaluate());
      // v6.1.0 - keep recording/screenshots permitted on every tick.
      unawaited(disableSecureScreen());
    });
  }

  void stopAutoMonitor() {
    _monitorTimer?.cancel();
    _monitorTimer = null;
  }
}
