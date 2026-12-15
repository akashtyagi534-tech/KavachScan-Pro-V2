import 'dart:convert';
import 'dart:typed_data';

import 'package:archive/archive.dart';

/// v6.4.0 - one masked secret discovered inside an APK.
class LocalApkSecret {
  final String kind;
  final String label;
  final String masked;
  final String source;
  final String confidence;
  final bool autoFillable;
  final int length;
  /// Raw value kept in memory only for 1-tap auto-fill; never serialized.
  final String rawValue;

  const LocalApkSecret({
    required this.kind,
    required this.label,
    required this.masked,
    required this.source,
    this.confidence = 'high',
    this.autoFillable = false,
    required this.length,
    this.rawValue = '',
  });

  Map<String, dynamic> toJson() => {
        'kind': kind,
        'label': label,
        'masked': masked,
        'source': source,
        'confidence': confidence,
        'auto_fillable': autoFillable,
        'length': length,
      };
}

/// v4.9.4 - instant on-device APK / DEX / JS / assets URL extractor.
///
/// Parses the APK ZIP locally (no 41 MB upload), pulls printable strings from
/// AndroidManifest.xml, classes*.dex, assets/** and strings.xml, filters SDK /
/// analytics noise, and ranks real game / payment / wallet endpoints.
class LocalApkExtraction {
  final List<String> urls;
  final List<String> hosts;
  final List<String> origins;
  final List<String> endpoints;
  final List<String> apiRoutes;
  final List<String> loginEndpoints;
  final List<String> walletEndpoints;
  final String transactionUrl;
  final String balanceUrl;
  final String loginUrl;
  final int elapsedMs;
  final int scannedEntries;
  // v6.4.0 - deep secret / token miner results (all values masked).
  final List<LocalApkSecret> secrets;
  final String autoTestToken;
  final List<String> stagingUrls;
  final List<String> mutationPaths;

  const LocalApkExtraction({
    required this.urls,
    required this.hosts,
    required this.origins,
    required this.endpoints,
    this.apiRoutes = const [],
    this.loginEndpoints = const [],
    this.walletEndpoints = const [],
    required this.transactionUrl,
    required this.balanceUrl,
    required this.loginUrl,
    required this.elapsedMs,
    required this.scannedEntries,
    this.secrets = const [],
    this.autoTestToken = '',
    this.stagingUrls = const [],
    this.mutationPaths = const [],
  });

  bool get hasUrls => urls.isNotEmpty || endpoints.isNotEmpty;
  bool get hasSecrets => secrets.isNotEmpty || autoTestToken.isNotEmpty;

  static const empty = LocalApkExtraction(
    urls: [],
    hosts: [],
    origins: [],
    endpoints: [],
    apiRoutes: [],
    loginEndpoints: [],
    walletEndpoints: [],
    transactionUrl: '',
    balanceUrl: '',
    loginUrl: '',
    elapsedMs: 0,
    scannedEntries: 0,
    secrets: [],
    autoTestToken: '',
    stagingUrls: [],
    mutationPaths: [],
  );

  Map<String, dynamic> toJson() => {
        'urls': urls,
        'hosts': hosts,
        'origins': origins,
        'endpoints': endpoints,
        'api_routes': apiRoutes,
        'login_endpoints': loginEndpoints,
        'wallet_endpoints': walletEndpoints,
        'suggested_transaction_url': transactionUrl,
        'suggested_balance_url': balanceUrl,
        'suggested_login_url': loginUrl,
        'elapsed_ms': elapsedMs,
        'scanned_entries': scannedEntries,
        'secrets': secrets.map((s) => s.toJson()).toList(),
        'secret_count': secrets.length,
        'auto_test_token_masked': maskToken(autoTestToken),
        'staging_urls': stagingUrls,
        'mutation_paths': mutationPaths,
        'extractor': 'on-device-dart-v6.4.0',
      };

  static String maskToken(String token) {
    final value = token.trim();
    if (value.isEmpty) return '';
    if (value.length <= 12) {
      return '${value.substring(0, 2)}••••';
    }
    return '${value.substring(0, 6)}••••••${value.substring(value.length - 4)}';
  }
}

class LocalApkExtractor {
  static const noiseSuffixes = [
    'adjust.net.in',
    'adjust.com',
    'adjust.io',
    'appsflyer.com',
    'branch.io',
    'onesignal.com',
    'umeng.com',
    'bugly.qq.com',
    'aliyuncs.com',
    'qcloud.com',
    'sentry.io',
    'crashlytics.com',
    'firebaseio.com',
    'googleapis.com',
    'gstatic.com',
    'google.com',
    'facebook.com',
    'cocos.com',
    'unity3d.com',
    'saxproject.org',
    'xmlpull.org',
    'apache.org',
    'w3.org',
    'android.com',
    'apple.com',
    'microsoft.com',
    'github.com',
    'cloudflare.com',
    'amazonaws.com',
    'openxmlformats.org',
    'xml.org',
    'doubleclick.net',
    'googletagmanager.com',
    'google-analytics.com',
    'openoffice.org',
    'oasis-open.org',
    'libreoffice.org',
    'mozilla.org',
    'w3c.org',
    'ietf.org',
    'iana.org',
    'ieee.org',
    'iso.org',
    'gnu.org',
    'linux.org',
    'python.org',
    'openjdk.org',
    'oracle.com',
    'sun.com',
    'jetbrains.com',
    'gradle.org',
    'maven.org',
    'npmjs.com',
    'reactjs.org',
    'vuejs.org',
    'flutter.dev',
    'dart.dev',
    'sqlite.org',
    'openssl.org',
    'curl.se',
    'eligrey.com',
    'adjust.cn',
    'adjust.world',
    'crbug.com',
    'chromium.org',
    'whatwg.org',
    'heycam.github.io',
    'github.io',
    'googlesource.com',
    'jsdelivr.net',
    'unpkg.com',
    'cdnjs.cloudflare.com',
    'khronos.org',
    'googlesyndication.com',
    'googleadservices.com',
  ];

  static const _assetExtensions = {
    '.js', '.json', '.jsc', '.lua', '.plist', '.xml', '.txt', '.config',
    '.dat', '.bin', '.csv', '.yaml', '.yml', '.html', '.properties',
  };

  static const _mutationHints = [
    'recharge', 'deposit', 'createorder', 'create-order', 'order', 'claim',
    'bonus', 'withdraw', 'payout', 'bet', 'spin', 'credit', 'pay', 'topup',
  ];
  static const _balanceHints = ['balance', 'userinfo', 'user-info', 'profile', 'wallet', 'coins'];
  static const _authHints = ['login', 'auth', 'signin', 'sign-in', 'token', 'otp'];
  static const _loginHints = [
    '/login', '/signin', '/sign-in', '/auth', '#/login', '/h5', '/otp',
  ];
  static const _routeHints = [
    'recharge', 'deposit', 'createorder', 'create-order', 'order', 'claim',
    'bonus', 'withdraw', 'payout', 'bet', 'spin', 'credit', 'pay', 'topup',
    'balance', 'userinfo', 'user-info', 'profile', 'wallet', 'coins',
    'login', 'auth', 'signin', 'sign-in', 'token', 'otp',
    'api', 'v1', 'v2', 'v3', 'app', 'h5', 'game', 'user', 'order', 'pay',
  ];

  static final _urlRegex =
      RegExp(r'https?://[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%\-]{4,300}');

  /// JS/HTML string literals and DEX printable-string lines that look like
  /// relative API / login / wallet routes.
  static final _routeRegex = RegExp(
    r'''["'`](/[A-Za-z0-9][A-Za-z0-9._~/?=&%\-]{2,140})["'`]'''
    r'''|(?:^|\n)(/[A-Za-z0-9][A-Za-z0-9._~/?=&%\-]{2,140})(?=\n|$)''',
    multiLine: true,
  );

  // v6.4.0 - deep APK secret miner patterns (mirrors the backend miner).
  static final _jwtRegex = RegExp(
    r'eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{6,}',
  );
  static final _bearerRegex = RegExp(
    r'\bBearer\s+([A-Za-z0-9._~+/\-]{16,400}=*)',
    caseSensitive: false,
  );
  static final _secretAssignRegex = RegExp(
    r'''(api[_-]?key|access[_-]?token|auth[_-]?token|id[_-]?token|refresh[_-]?token|bearer[_-]?token|token|client[_-]?secret|secret[_-]?key|hmac[_-]?salt|hmac[_-]?key|sign[_-]?key|signing[_-]?key|app[_-]?secret|private[_-]?key)\s*[:=]\s*["']([A-Za-z0-9+/=._~:\-]{12,400})["']''',
    caseSensitive: false,
  );
  static final _stagingHostRegex = RegExp(
    r'(?:^|[./\s"])((?:staging|stage|stg|dev|uat|qa|sandbox|preprod|test)[.-][A-Za-z0-9.-]{3,80})',
    caseSensitive: false,
  );

  static const _secretPlaceholders = [
    'your_', 'your-', 'example', 'placeholder', 'sample', 'dummy', 'xxxx',
    'insert_', 'changeme', 'todo', 'test_token', 'null', 'true', 'false',
    'firebase', 'googleapis', 'gstatic', 'androidx', 'kotlin', 'flutter',
  ];

  static bool _plausibleSecret(String raw) {
    final value = raw.trim();
    if (value.length < 12 || value.length > 400) return false;
    final low = value.toLowerCase();
    if (low.startsWith('http://') ||
        low.startsWith('https://') ||
        low.startsWith('bearer ')) {
      return false;
    }
    if (_secretPlaceholders.any(low.contains)) return false;
    if (_jwtRegex.hasMatch(value)) return true;
    if (low.startsWith('rzp_live_') ||
        low.startsWith('rzp_test_') ||
        low.startsWith('sk_live_') ||
        low.startsWith('aiza') ||
        low.startsWith('ghp_') ||
        low.startsWith('xoxb-')) {
      return true;
    }
    final hasDigit = RegExp(r'\d').hasMatch(value);
    final mixedCase = RegExp(r'[a-z]').hasMatch(value) &&
        RegExp(r'[A-Z]').hasMatch(value);
    return hasDigit &&
        (mixedCase ||
            value.contains('.') ||
            value.contains('_') ||
            value.contains('-'));
  }

  static String _secretLabel(String kind) {
    const labels = <String, String>{
      'jwt': 'JWT',
      'bearer': 'Bearer token',
      'access_token': 'Access token',
      'auth_token': 'Auth token',
      'id_token': 'ID token',
      'refresh_token': 'Refresh token',
      'token': 'API token',
      'api_key': 'API key',
      'hmac_salt': 'HMAC signing salt',
      'hmac_key': 'HMAC signing key',
      'sign_key': 'Request signing key',
      'signing_key': 'Request signing key',
      'client_secret': 'Client secret',
      'secret_key': 'Secret key',
      'app_secret': 'App secret',
      'private_key': 'Private key',
    };
    return labels[kind] ?? kind.replaceAll('_', ' ');
  }

  static const _autoFillKinds = [
    'jwt',
    'bearer',
    'access_token',
    'auth_token',
    'id_token',
    'refresh_token',
    'token',
  ];

  static const _ignoreExtensions = [
    '.dtd', '.xsd', '.xsl', '.xslt', '.svg', '.ttf', '.otf', '.png', '.jpg',
    '.jpeg', '.gif', '.webp', '.mp3', '.ogg', '.ico', '.woff', '.woff2',
  ];
  static const _ignorePathParts = ['/licenses/', '/schemas/', '/tr/', '/xml/', '/schema/'];
  static const _ignoreRoutePrefixes = [
    '/data/', '/storage/', '/system/', '/proc/', '/sdcard/', '/mnt/',
    '/assets/', '/res/', '/android_asset/', '/vendor/', '/apex/',
  ];

  static bool _ignoreUrl(String url) {
    final low = url.toLowerCase();
    final pathOnly = low.split('?').first;
    if (_ignoreExtensions.any((ext) => pathOnly.endsWith(ext))) return true;
    return _ignorePathParts.any((part) => low.contains(part));
  }

  static bool isNoiseHost(String host) {
    final h = host.toLowerCase().trim();
    if (h.isEmpty) return true;
    return noiseSuffixes.any((noise) => h == noise || h.endsWith('.$noise'));
  }

  static bool _isLocalHost(String host) {
    final h = host.toLowerCase();
    if (h == 'localhost' || h == '127.0.0.1' || h == '10.0.2.2') return true;
    if (h.startsWith('192.168.') || h.startsWith('10.')) return true;
    return RegExp(r'^172\.(1[6-9]|2\d|3[01])\.').hasMatch(h);
  }

  static String _normalizeUrl(String raw) {
    var text = raw.trim();
    text = text.replaceAll(RegExp(r'[),.;"\x27]+$'), '');
    if (!text.startsWith('http://') && !text.startsWith('https://')) {
      text = 'https://$text';
    }
    if (text.startsWith('http://')) {
      final uri = Uri.tryParse(text);
      if (uri != null && uri.host.isNotEmpty && !_isLocalHost(uri.host)) {
        text = 'https://${text.substring(7)}';
      }
    }
    return text;
  }

  static int _rankUrl(String url) {
    final low = url.toLowerCase();
    if (_mutationHints.any(low.contains)) return 0;
    if (_balanceHints.any(low.contains)) return 1;
    if (_authHints.any(low.contains)) return 2;
    if (low.contains('/api/') || low.contains('/v1/') || low.contains('/v2/')) return 3;
    if (low.contains('/user') || low.contains('/profile')) return 4;
    return 5;
  }

  static bool _looksRelevant(String name) {
    final n = name.toLowerCase();
    if (n == 'androidmanifest.xml') return true;
    if (n.endsWith('.dex')) return true;
    if (n.endsWith('/values/strings.xml') || n == 'res/values/strings.xml') return true;
    if (n.startsWith('lib/') && n.endsWith('.so')) return true;
    if (n.startsWith('assets/')) {
      return _assetExtensions.any((ext) => n.endsWith(ext));
    }
    return false;
  }

  static String _stringsFrom(List<int> data, String name) {
    final n = name.toLowerCase();
    final isTextAsset = n.endsWith('.js') ||
        n.endsWith('.json') ||
        n.endsWith('.xml') ||
        n.endsWith('.txt') ||
        n.endsWith('.html') ||
        n.endsWith('.csv') ||
        n.endsWith('.yaml') ||
        n.endsWith('.yml') ||
        n.endsWith('.plist') ||
        n.endsWith('.properties');
    if (isTextAsset) {
      return utf8.decode(data, allowMalformed: true);
    }

    final sb = StringBuffer();
    var start = -1;
    for (var i = 0; i < data.length; i++) {
      final b = data[i];
      if (b >= 32 && b < 127) {
        if (start < 0) start = i;
      } else {
        if (start >= 0 && i - start >= 5) {
          sb.write(latin1.decode(data.sublist(start, i)));
          sb.write('\n');
        }
        start = -1;
      }
    }
    // AndroidManifest.xml stores strings as UTF-16LE - pull the ASCII halves.
    if (n == 'androidmanifest.xml') {
      final u16 = StringBuffer();
      for (var i = 0; i + 1 < data.length; i += 2) {
        final lo = data[i];
        final hi = data[i + 1];
        if (hi == 0 && lo >= 32 && lo < 127) {
          u16.writeCharCode(lo);
        } else if (hi == 0) {
          u16.write('\n');
        }
      }
      sb.write('\n');
      sb.write(u16.toString());
    }
    return sb.toString();
  }

  static Future<LocalApkExtraction> extract(
    Uint8List bytes, {
    String filename = '',
  }) async {
    final watch = Stopwatch()..start();
    final found = <String>{};
    final routes = <String>{};
    final secretMap = <String, LocalApkSecret>{};
    final staging = <String>{};
    final mutation = <String>{};
    var scanned = 0;
    var processedBytes = 0;
    const maxProcessedBytes = 44 * 1024 * 1024;
    const maxEntryBytes = 8 * 1024 * 1024;
    const maxNativeEntryBytes = 24 * 1024 * 1024;

    Archive archive;
    try {
      archive = ZipDecoder().decodeBytes(bytes, verify: false);
    } catch (_) {
      return LocalApkExtraction.empty;
    }

    for (final file in archive.files) {
      if (!file.isFile || !_looksRelevant(file.name)) continue;
      final isNative = file.name.toLowerCase().endsWith('.so');
      if (file.size > (isNative ? maxNativeEntryBytes : maxEntryBytes)) continue;
      if (processedBytes > maxProcessedBytes) break;
      List<int>? data;
      try {
        final content = file.content;
        if (content is List<int>) data = content;
      } catch (_) {
        continue;
      }
      if (data == null || data.isEmpty) continue;
      processedBytes += data.length;
      scanned++;
      final text = _stringsFrom(data, file.name);
      for (final match in _urlRegex.allMatches(text)) {
        final url = _normalizeUrl(match.group(0) ?? '');
        if (url.isEmpty) continue;
        final host = Uri.tryParse(url)?.host ?? '';
        if (host.isEmpty || isNoiseHost(host) || _ignoreUrl(url)) continue;
        found.add(url);
        if (found.length >= 400) break;
      }
      // v5.0.0 - capture relative login / wallet / payment / game routes so a
      // root domain can be combined into a full callable endpoint chip.
      for (final match in _routeRegex.allMatches(text)) {
        final rawRoute = (match.group(1) ?? match.group(2) ?? '').trim();
        if (rawRoute.isEmpty) continue;
        final route = rawRoute.split('?').first.split('#').first;
        if (route.length < 3 || route.length > 140) continue;
        final low = route.toLowerCase();
        if (!_routeHints.any(low.contains)) continue;
        if (_ignoreUrl(route)) continue;
        if (_ignoreRoutePrefixes.any(low.startsWith)) continue;
        routes.add(route);
        if (routes.length >= 140) break;
      }
      // v6.4.0 - deep APK secret / JWT / HMAC-salt miner.
      for (final match in _jwtRegex.allMatches(text)) {
        final value = match.group(0) ?? '';
        if (!_plausibleSecret(value)) continue;
        secretMap.putIfAbsent(
          'jwt:$value',
          () => LocalApkSecret(
            kind: 'jwt',
            label: _secretLabel('jwt'),
            masked: LocalApkExtraction.maskToken(value),
            source: file.name,
            length: value.length,
            autoFillable: true,
            rawValue: value,
          ),
        );
      }
      for (final match in _bearerRegex.allMatches(text)) {
        final value = (match.group(1) ?? '').trim();
        if (!_plausibleSecret(value)) continue;
        secretMap.putIfAbsent(
          'bearer:$value',
          () => LocalApkSecret(
            kind: 'bearer',
            label: _secretLabel('bearer'),
            masked: LocalApkExtraction.maskToken(value),
            source: file.name,
            length: value.length,
            autoFillable: true,
            rawValue: value,
          ),
        );
      }
      for (final match in _secretAssignRegex.allMatches(text)) {
        final kindRaw = (match.group(1) ?? '').toLowerCase();
        final value = (match.group(2) ?? '').trim();
        if (!_plausibleSecret(value)) continue;
        final kind = kindRaw.replaceAll(RegExp(r'[^a-z0-9]+'), '_');
        final autoFill = _autoFillKinds.contains(kind);
        secretMap.putIfAbsent(
          '$kind:$value',
          () => LocalApkSecret(
            kind: kind,
            label: _secretLabel(kind),
            masked: LocalApkExtraction.maskToken(value),
            source: file.name,
            length: value.length,
            autoFillable: autoFill,
            rawValue: value,
          ),
        );
        if (secretMap.length >= 80) break;
      }
      for (final match in _stagingHostRegex.allMatches(text)) {
        final host = (match.group(1) ?? '').trim();
        if (host.length < 6) continue;
        staging.add('https://$host');
        if (staging.length >= 12) break;
      }
      for (final match in _routeRegex.allMatches(text)) {
        final route = (match.group(1) ?? match.group(2) ?? '').trim();
        if (route.isEmpty) continue;
        final low = route.toLowerCase();
        if (RegExp(r'wallet|withdraw|balance|deposit|claim|bonus|payment|payout|checkout|order|credit|topup|recharge')
            .hasMatch(low)) {
          mutation.add(route.split('?').first);
          if (mutation.length >= 20) break;
        }
      }
      if (found.length >= 400) break;
    }

    final secrets = secretMap.values.toList();
    String autoTestToken = '';
    for (final kind in _autoFillKinds) {
      for (final entry in secretMap.entries) {
        if (!entry.key.startsWith('$kind:')) continue;
        autoTestToken = entry.key.substring(kind.length + 1);
        break;
      }
      if (autoTestToken.isNotEmpty) break;
    }

    // v6.4.0 - merge deep-miner mutation routes into the callable pool.
    routes.addAll(mutation);

    final urls = found.toList()
      ..sort((a, b) {
        final rank = _rankUrl(a).compareTo(_rankUrl(b));
        return rank != 0 ? rank : a.length.compareTo(b.length);
      });

    final hostSet = <String>{};
    for (final url in urls) {
      final host = Uri.tryParse(url)?.host ?? '';
      if (host.isNotEmpty) hostSet.add(host);
    }
    final hosts = hostSet.toList()..sort();

    final origins = <String>[];
    for (final url in urls) {
      final uri = Uri.tryParse(url);
      if (uri == null || uri.host.isEmpty) continue;
      final origin =
          '${uri.scheme}://${uri.host}${uri.hasPort ? ':${uri.port}' : ''}';
      if (!origins.contains(origin)) origins.add(origin);
      if (origins.length >= 12) break;
    }
    // v6.4.0 - staging / QA hosts found by the deep miner become selectable.
    for (final stagingUrl in staging) {
      final uri = Uri.tryParse(stagingUrl);
      if (uri == null || uri.host.isEmpty) continue;
      final origin =
          '${uri.scheme}://${uri.host}${uri.hasPort ? ':${uri.port}' : ''}';
      if (!origins.contains(origin) && origins.length < 12) origins.add(origin);
    }

    // Combine each discovered root origin with the relative routes found in
    // assets/*.js|json|html, classes*.dex and lib/**/*.so.
    final callable = <String>[];
    for (final url in urls) {
      callable.add(url);
    }
    for (final origin in origins.take(8)) {
      for (final route in routes) {
        final full = '$origin$route';
        if (!callable.contains(full)) callable.add(full);
        if (callable.length >= 240) break;
      }
      if (callable.length >= 240) break;
    }
    callable.sort((a, b) {
      final rank = _rankUrl(a).compareTo(_rankUrl(b));
      return rank != 0 ? rank : a.length.compareTo(b.length);
    });

    final endpointSet = <String>{};
    for (final url in callable) {
      endpointSet.add(url);
    }
    final endpoints = endpointSet.take(80).toList();
    String pick(List<String> hints) {
      for (final hint in hints) {
        for (final url in endpoints) {
          if (url.toLowerCase().contains(hint)) return url;
        }
      }
      return '';
    }

    final apiRoutes = routes.toList()..sort();
    final loginEndpoints = endpoints
        .where((u) => _loginHints.any((hint) => u.toLowerCase().contains(hint)))
        .toSet()
        .take(10)
        .toList();
    final walletEndpoints = endpoints
        .where((u) {
          final low = u.toLowerCase();
          return _balanceHints.any(low.contains) || _mutationHints.any(low.contains);
        })
        .toSet()
        .take(12)
        .toList();

    final transactionUrl = pick(_mutationHints);
    final balanceUrl = pick(_balanceHints);
    final loginOrigin = origins.isNotEmpty ? origins.first : '';
    final loginUrl = loginEndpoints.isNotEmpty
        ? loginEndpoints.first
        : (loginOrigin.isEmpty ? '' : '$loginOrigin/');

    watch.stop();
    return LocalApkExtraction(
      urls: urls,
      hosts: hosts,
      origins: origins,
      endpoints: endpoints,
      apiRoutes: apiRoutes,
      loginEndpoints: loginEndpoints,
      walletEndpoints: walletEndpoints,
      transactionUrl: transactionUrl.isNotEmpty
          ? transactionUrl
          : (endpoints.isNotEmpty ? endpoints.first : ''),
      balanceUrl: balanceUrl,
      loginUrl: loginUrl,
      elapsedMs: watch.elapsedMilliseconds,
      scannedEntries: scanned,
      secrets: secrets,
      autoTestToken: autoTestToken,
      stagingUrls: staging.toList(),
      mutationPaths: mutation.toList(),
    );
  }
}
