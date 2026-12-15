import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';

/// v5.0.0 — additive live app traffic + session token auto-capture.
///
/// The native side is an Android `VpnService` (`KavachPacketSnifferVpn`) that
/// observes outbound SNI hostnames / HTTP / WebSocket endpoints while the user
/// logs into their own authorized test account. No root is required and the
/// user must accept the Android VPN consent dialog.
///
/// This Dart wrapper also watches the clipboard for a copied `Bearer ...`,
/// `eyJ...` JWT or `session=...` token and auto-emits it so the tamper screen
/// can auto-fill the token / endpoint fields.
class CapturedTrafficEvent {
  final String host;
  final String url;
  final String method;
  final String kind;
  final int? port;
  final String? sni;
  final String? token;
  // v6.4.0 - custom signing headers captured from the request.
  final String? deviceId;
  final String? sign;
  final DateTime capturedAt;

  const CapturedTrafficEvent({
    required this.host,
    required this.url,
    this.method = 'GET',
    this.kind = 'api',
    this.port,
    this.sni,
    this.token,
    this.deviceId,
    this.sign,
    required this.capturedAt,
  });

  factory CapturedTrafficEvent.fromMap(Map<dynamic, dynamic> map) {
    final host = (map['host'] ?? map['sni'] ?? '').toString();
    final url = (map['url'] ?? (host.isNotEmpty ? 'https://$host' : '')).toString();
    final portRaw = map['port'];
    final port = portRaw is int ? portRaw : int.tryParse('${portRaw ?? ''}');
    return CapturedTrafficEvent(
      host: host,
      url: url,
      method: (map['method'] ?? 'GET').toString(),
      kind: (map['kind'] ?? LiveTrafficSniffer.classifyEndpoint(url)).toString(),
      port: port,
      sni: (map['sni'] ?? '').toString(),
      token: (map['token'] ?? '').toString(),
      deviceId: (map['device_id'] ?? '').toString(),
      sign: (map['sign'] ?? '').toString(),
      capturedAt: DateTime.now(),
    );
  }

  Map<String, dynamic> toJson() => {
        'host': host,
        'url': url,
        'method': method,
        'kind': kind,
        'port': port,
        'sni': sni,
        'device_id': deviceId,
        'sign': sign,
        'captured_at': capturedAt.toIso8601String(),
      };
}

class CapturedSessionToken {
  final String token;
  final String masked;
  final String source;
  final String? endpoint;

  const CapturedSessionToken({
    required this.token,
    required this.masked,
    required this.source,
    this.endpoint,
  });

  Map<String, dynamic> toJson() => {
        'token_masked': masked,
        'source': source,
        'endpoint': endpoint,
      };
}

class LiveTrafficSniffer {
  LiveTrafficSniffer._();

  static final LiveTrafficSniffer instance = LiveTrafficSniffer._();

  // v6.4.0 - primary channel; the v5 channel stays registered as a fallback.
  static const MethodChannel _channel =
      MethodChannel('com.kavachscan/traffic_sniffer');
  static const MethodChannel _legacyChannel =
      MethodChannel('com.kavachscan.pro/traffic_sniffer');

  final StreamController<CapturedTrafficEvent> _events =
      StreamController<CapturedTrafficEvent>.broadcast();
  final StreamController<CapturedSessionToken> _tokens =
      StreamController<CapturedSessionToken>.broadcast();

  bool _handlerInstalled = false;
  bool _running = false;
  Timer? _clipTimer;
  Timer? _pollTimer;
  String _lastClip = '';
  final Set<String> _emittedTokens = <String>{};

  bool get isSupported => Platform.isAndroid;
  bool get isRunning => _running;
  Stream<CapturedTrafficEvent> get events => _events.stream;
  Stream<CapturedSessionToken> get tokens => _tokens.stream;

  static final RegExp _bearerRegex =
      RegExp(r'Bearer\s+([A-Za-z0-9._\-]{16,})', caseSensitive: false);
  static final RegExp _jwtRegex = RegExp(
    r'eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{6,}',
  );
  static final RegExp _sessionRegex = RegExp(
    r'''(?:session|sessionid|access_token|auth_token|token)["'\s:=]+([A-Za-z0-9._\-]{16,})''',
    caseSensitive: false,
  );

  Future<dynamic> _handleNativeCall(MethodCall call) async {
    if (call.method == 'onTrafficEvent' || call.method == 'onVpnTraffic') {
      final raw = call.arguments;
      if (raw is Map) {
        final event = CapturedTrafficEvent.fromMap(raw);
        if (event.host.isNotEmpty || event.url.isNotEmpty) {
          _events.add(event);
        }
        final token = (event.token ?? '').trim();
        if (token.isNotEmpty) {
          _emitToken(token, 'traffic', event.url);
        }
      }
    } else if (call.method == 'onSessionToken') {
      final raw = call.arguments;
      if (raw is Map) {
        final token = (raw['token'] ?? '').toString().trim();
        if (token.isNotEmpty) {
          _emitToken(
            token,
            (raw['source'] ?? 'traffic').toString(),
            (raw['endpoint'] ?? '').toString(),
          );
        }
      }
    }
    return null;
  }

  void _installHandler() {
    if (_handlerInstalled) return;
    _handlerInstalled = true;
    _channel.setMethodCallHandler(_handleNativeCall);
    _legacyChannel.setMethodCallHandler(_handleNativeCall);
  }

  Future<Map<String, dynamic>> start({bool watchClipboard = true}) async {
    _installHandler();
    if (!Platform.isAndroid) {
      return {'ok': false, 'error': 'Android-only feature'};
    }
    final methods = <String>['startVpnSniffer', 'startSniffer'];
    for (final method in methods) {
      try {
        final res = await _channel.invokeMethod<dynamic>(method);
        final map = res is Map ? Map<dynamic, dynamic>.from(res) : const {};
        final needsConsent = map['needsConsent'] == true;
        _running = map['running'] == true;
        if (_running || needsConsent) {
          if (watchClipboard) startClipboardWatch();
          startTokenPolling();
        }
        return {
          'ok': _running || needsConsent,
          'running': _running,
          'needsConsent': needsConsent,
          'result': map,
        };
      } on MissingPluginException {
        continue;
      } catch (e) {
        return {'ok': false, 'error': e.toString().replaceAll('Exception: ', '')};
      }
    }
    // v5 channel fallback for an older installed native build.
    try {
      final res = await _legacyChannel.invokeMethod<dynamic>('startSniffer');
      final map = res is Map ? Map<dynamic, dynamic>.from(res) : const {};
      _running = map['running'] == true || map['ok'] == true;
      if (_running) {
        if (watchClipboard) startClipboardWatch();
        startTokenPolling();
      }
      return {'ok': _running, 'running': _running, 'result': map};
    } on MissingPluginException {
      return {'ok': false, 'error': 'Native traffic sniffer not available in this build'};
    } catch (e) {
      return {'ok': false, 'error': e.toString().replaceAll('Exception: ', '')};
    }
  }

  Future<Map<String, dynamic>> stop() async {
    stopClipboardWatch();
    stopTokenPolling();
    if (!Platform.isAndroid) {
      _running = false;
      return {'ok': false, 'error': 'Android-only feature'};
    }
    for (final channel in const [_channel, _legacyChannel]) {
      for (final method in const ['stopVpnSniffer', 'stopSniffer']) {
        try {
          await channel.invokeMethod<dynamic>(method);
          _running = false;
          return {'ok': true, 'running': false};
        } on MissingPluginException {
          continue;
        } catch (e) {
          _running = false;
          return {'ok': false, 'error': e.toString().replaceAll('Exception: ', '')};
        }
      }
    }
    _running = false;
    return {'ok': false, 'error': 'Native traffic sniffer not available in this build'};
  }

  /// Polls the native bridge for header-derived tokens / events that were
  /// captured while the Flutter engine was paused in the background.
  Future<void> pollCapturedTokens() async {
    if (!Platform.isAndroid) return;
    for (final channel in const [_channel, _legacyChannel]) {
      try {
        final res = await channel.invokeMethod<dynamic>('pollCapturedTokens');
        if (res is List) {
          for (final raw in res) {
            if (raw is! Map) continue;
            final token = (raw['token'] ?? '').toString().trim();
            if (token.isEmpty) continue;
            _emitToken(
              token,
              (raw['source'] ?? 'vpn').toString(),
              (raw['endpoint'] ?? '').toString(),
            );
          }
          return;
        }
      } on MissingPluginException {
        continue;
      } catch (_) {
        continue;
      }
    }
  }

  void startTokenPolling() {
    _pollTimer ??= Timer.periodic(const Duration(seconds: 4), (_) {
      pollCapturedTokens();
    });
  }

  void stopTokenPolling() {
    _pollTimer?.cancel();
    _pollTimer = null;
  }

  Future<Map<String, dynamic>> openCaInstallHelper() async {
    if (!Platform.isAndroid) {
      return {'ok': false, 'error': 'Android-only feature'};
    }
    for (final channel in const [_channel, _legacyChannel]) {
      try {
        final res = await channel.invokeMethod<dynamic>('openCaInstallSettings');
        final map = res is Map ? Map<dynamic, dynamic>.from(res) : const {};
        return {'ok': map['ok'] == true || map['opened'] == true, 'result': map};
      } on MissingPluginException {
        continue;
      } catch (e) {
        return {'ok': false, 'error': e.toString().replaceAll('Exception: ', '')};
      }
    }
    return {'ok': false, 'error': 'CA settings helper unavailable in this build'};
  }

  /// Polls the clipboard every 3 seconds for a copied session/bearer token.
  void startClipboardWatch() {
    if (_clipTimer != null) return;
    _clipTimer = Timer.periodic(const Duration(seconds: 3), (_) async {
      try {
        final data = await Clipboard.getData('text/plain');
        final text = (data?.text ?? '').trim();
        if (text.isEmpty || text == _lastClip) return;
        _lastClip = text;
        final token = extractToken(text);
        if (token != null && token.isNotEmpty) {
          _emitToken(token, 'clipboard', null);
        }
      } catch (_) {
        // Clipboard access can be denied in the background; simply retry.
      }
    });
  }

  void stopClipboardWatch() {
    _clipTimer?.cancel();
    _clipTimer = null;
  }

  void _emitToken(String token, String source, String? endpoint) {
    if (_emittedTokens.contains(token)) return;
    _emittedTokens.add(token);
    if (_emittedTokens.length > 50) {
      _emittedTokens.remove(_emittedTokens.first);
    }
    _tokens.add(CapturedSessionToken(
      token: token,
      masked: maskToken(token),
      source: source,
      endpoint: endpoint,
    ));
  }

  static String? extractToken(String text) {
    final raw = (text ?? '').trim();
    if (raw.isEmpty) return null;
    final bearer = _bearerRegex.firstMatch(raw);
    if (bearer != null) return bearer.group(1);
    final jwt = _jwtRegex.firstMatch(raw);
    if (jwt != null) return jwt.group(0);
    final session = _sessionRegex.firstMatch(raw);
    if (session != null) return session.group(1);
    return null;
  }

  static String maskToken(String token) {
    final value = (token ?? '').trim();
    if (value.isEmpty) return '';
    if (value.length <= 12) return '${value.substring(0, 2)}••••';
    return '${value.substring(0, 6)}••••••${value.substring(value.length - 4)}';
  }

  static String classifyEndpoint(String url) {
    final low = (url ?? '').toLowerCase();
    if (RegExp(r'login|signin|sign-in|/auth|/h5|#/login|otp').hasMatch(low)) {
      return 'login';
    }
    if (RegExp(r'recharge|deposit|credit|order|pay|claim|bonus|withdraw|payout|topup')
        .hasMatch(low)) {
      return 'payment';
    }
    if (RegExp(r'wallet|balance|userinfo|user-info|profile|coins|points')
        .hasMatch(low)) {
      return 'wallet';
    }
    if (RegExp(r'game|spin|bet|result|leaderboard').hasMatch(low)) {
      return 'game';
    }
    return 'api';
  }

  void dispose() {
    stopClipboardWatch();
    stopTokenPolling();
    _running = false;
  }
}
