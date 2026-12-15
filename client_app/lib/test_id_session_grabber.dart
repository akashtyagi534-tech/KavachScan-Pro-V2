import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:webview_flutter/webview_flutter.dart';

import 'theme.dart';

/// Session captured from an authorized test-ID login.
class GrabbedSession {
  final String? token;
  final String? cookie;
  final String? transactionUrl;
  final String? balanceUrl;
  final Map<String, dynamic>? payload;
  final String method;

  const GrabbedSession({
    this.token,
    this.cookie,
    this.transactionUrl,
    this.balanceUrl,
    this.payload,
    this.method = 'POST',
  });
}

/// v4.9.1 — In-app Test-ID login with a network/storage observer.
///
/// Opens the target H5 game / website inside a WebView, hooks fetch, XHR,
/// localStorage, sessionStorage and document.cookie, then returns the live
/// bearer token / cookie, recharge API + payload and balance API in one tap.
class TestIdSessionGrabber extends StatefulWidget {
  final String initialUrl;
  final bool isHindi;

  const TestIdSessionGrabber({
    super.key,
    required this.initialUrl,
    this.isHindi = true,
  });

  @override
  State<TestIdSessionGrabber> createState() => _TestIdSessionGrabberState();
}

class _TestIdSessionGrabberState extends State<TestIdSessionGrabber> {
  late final WebViewController _controller;
  final urlCtrl = TextEditingController();

  bool _loading = false;
  String? _pageError;
  String _currentUrl = '';
  String? _token;
  String? _cookie;
  String? _transactionUrl;
  String? _balanceUrl;
  Map<String, dynamic>? _payload;
  String _method = 'POST';
  int _capturedCount = 0;
  final List<Map<String, dynamic>> _capturedCalls = [];

  bool get hi => widget.isHindi;

  static const _amountKeys = [
    'rechargeAmount',
    'orderAmount',
    'depositAmount',
    'bonus_amount',
    'win_amount',
    'amount',
    'money',
    'coins',
    'gold',
    'price',
    'credit',
    'value',
  ];
  static const _moneyHints = [
    'recharge',
    'deposit',
    'createorder',
    'create-order',
    'order',
    'claim',
    'bonus',
    'withdraw',
    'payout',
    'bet',
    'spin',
    'credit',
    'pay',
  ];
  static const _balanceHints = ['balance', 'userinfo', 'user-info', 'profile', 'wallet'];
  static const _noiseHosts = [
    'saxproject.org',
    'xmlpull.org',
    'xml.org',
    'apache.org',
    'openxmlformats.org',
    'microsoft.com',
    'apple.com',
    'github.com',
    'cloudflare.com',
    'amazonaws.com',
    'cocos.com',
    'google.com',
    'googleapis.com',
    'gstatic.com',
    'facebook.com',
    'adjust.com',
    'appsflyer.com',
    'firebaseio.com',
    'unity3d.com',
    'sentry.io',
    'w3.org',
    'android.com',
  ];

  bool _isNoiseHost(String host) {
    final h = host.toLowerCase().trim();
    if (h.isEmpty) return true;
    return _noiseHosts.any((noise) => h == noise || h.endsWith('.$noise'));
  }

  bool _isLocalHost(String host) {
    final h = host.toLowerCase();
    if (h == 'localhost' || h == '127.0.0.1' || h == '0.0.0.0' || h == '::1') return true;
    if (h.startsWith('192.168.') || h.startsWith('10.')) return true;
    return RegExp(r'^172\.(1[6-9]|2\d|3[01])\.').hasMatch(h);
  }

  String _sanitizePrefill(String raw) {
    final text = raw.trim();
    if (text.isEmpty) return '';
    final withScheme = text.contains('://') ? text : 'https://$text';
    final uri = Uri.tryParse(withScheme);
    if (uri == null || uri.host.isEmpty || _isNoiseHost(uri.host)) return '';
    return _withScheme(withScheme);
  }

  @override
  void initState() {
    super.initState();
    final clean = _sanitizePrefill(widget.initialUrl);
    urlCtrl.text = clean;
    _controller = WebViewController()
      ..setJavaScriptMode(JavaScriptMode.unrestricted)
      ..setBackgroundColor(kObsidianBg)
      ..addJavaScriptChannel('KavachGrabber', onMessageReceived: _onJsMessage)
      ..setNavigationDelegate(
        NavigationDelegate(
          onPageStarted: (url) {
            _injectHooks();
            if (mounted) {
              setState(() {
                _loading = true;
                _pageError = null;
                _currentUrl = url;
              });
            }
          },
          onPageFinished: (_) async {
            await _injectHooks();
            if (mounted) setState(() => _loading = false);
          },
          onWebResourceError: (error) {
            if (!mounted) return;
            setState(() {
              _loading = false;
              _pageError =
                  '${error.description} (code ${error.errorCode}). Agar server sirf HTTP par chal raha hai to "Try HTTP" dabao.';
            });
          },
        ),
      );
    if (clean.isNotEmpty) {
      _controller.loadRequest(Uri.parse(clean));
    }
  }

  @override
  void dispose() {
    urlCtrl.dispose();
    super.dispose();
  }

  String _withScheme(String raw, {bool allowHttp = false}) {
    var text = raw.trim();
    if (text.isEmpty) return text;
    if (!text.contains('://')) {
      text = 'https://${text.replaceFirst(RegExp(r'^/+'), '')}';
    }
    final uri = Uri.tryParse(text);
    if (uri != null &&
        uri.scheme == 'http' &&
        !_isLocalHost(uri.host) &&
        !allowHttp) {
      return uri.replace(scheme: 'https').toString();
    }
    return text;
  }

  Future<void> _injectHooks() async {
    try {
      await _controller.runJavaScript(_hookJs);
    } catch (_) {}
  }

  void _go() {
    final candidate = _withScheme(urlCtrl.text);
    if (candidate.isEmpty) return;
    final uri = Uri.tryParse(candidate);
    if (uri == null || uri.host.isEmpty) {
      setState(() => _pageError = 'Valid URL daalo, e.g. https://client-game.com/login');
      return;
    }
    if (_isNoiseHost(uri.host)) {
      setState(() => _pageError =
          '${uri.host} ek SDK/schema domain hai, test target nahi. Real client game ya API URL daalo.');
      return;
    }
    urlCtrl.text = candidate;
    setState(() => _pageError = null);
    _controller.loadRequest(uri);
  }

  void _loadHttpCurrent() {
    final uri = Uri.tryParse(_currentUrl);
    if (uri == null || uri.host.isEmpty) return;
    final httpUri = uri.replace(scheme: 'http');
    urlCtrl.text = httpUri.toString();
    setState(() => _pageError = null);
    _controller.loadRequest(httpUri);
  }

  void _onJsMessage(JavaScriptMessage message) {
    dynamic decoded;
    try {
      decoded = jsonDecode(message.message);
    } catch (_) {
      return;
    }
    if (decoded is! Map) return;
    if (decoded['type'] == 'storage') {
      _handleStorage(decoded['data']);
    } else if (decoded['type'] == 'api') {
      _handleApi(decoded);
    }
  }

  void _handleStorage(dynamic raw) {
    if (raw is! Map) return;
    var changed = false;
    raw.forEach((key, value) {
      final k = key.toString().toLowerCase();
      final v = value?.toString() ?? '';
      if (v.isEmpty) return;
      if (k.contains('cookie')) {
        _cookie = v;
        changed = true;
      } else if ((k.contains('token') || k.contains('auth') || k.contains('jwt') || k.contains('session')) &&
          v.length >= 8) {
        final candidate = _cleanToken(v);
        if (candidate != null) {
          _token = candidate;
          changed = true;
        }
      }
    });
    if (changed) _bumpCount();
  }

  void _handleApi(Map<dynamic, dynamic> event) {
    final url = (event['url'] ?? '').toString();
    final method = (event['method'] ?? 'GET').toString().toUpperCase();
    final headersRaw = event['headers'];
    final headers = <String, String>{};
    if (headersRaw is Map) {
      headersRaw.forEach((k, v) => headers[k.toString().toLowerCase()] = v.toString());
    }
    final bodyRaw = (event['body'] ?? '').toString();
    final responseRaw = (event['response'] ?? '').toString();

    final bodyJson = _jsonOrQuery(bodyRaw);
    final respJson = _jsonOrQuery(responseRaw);

    final tokenCandidate = _tokenFromHeaders(headers) ??
        _tokenFromJson(bodyJson) ??
        _tokenFromJson(respJson);
    if (tokenCandidate != null) _token = tokenCandidate;

    final low = url.toLowerCase();
    final isMoney = _moneyHints.any(low.contains);
    final isBalance = _balanceHints.any(low.contains) || _hasBalanceKey(respJson);
    final extractedPayload = _extractPayload(bodyJson, respJson);

    if (isMoney && method != 'GET') {
      _transactionUrl = url;
      _method = method == 'WS' ? 'POST' : method;
      _payload = extractedPayload ?? _payload;
    }
    if (isBalance) {
      _balanceUrl = url;
    }

    final dedupeKey = '$url|$method|${bodyRaw.length}';
    if (!_capturedCalls.any((entry) => entry['key'] == dedupeKey) &&
        _capturedCalls.length < 40) {
      _capturedCalls.add({
        'key': dedupeKey,
        'url': url,
        'method': method,
        'token': tokenCandidate ?? '',
        'token_masked': _mask(tokenCandidate),
        'payload': extractedPayload,
        'body_preview': bodyRaw.length > 180 ? '${bodyRaw.substring(0, 180)}...' : bodyRaw,
        'response_preview':
            responseRaw.length > 180 ? '${responseRaw.substring(0, 180)}...' : responseRaw,
      });
    }
    if (isMoney || isBalance || tokenCandidate != null) {
      _bumpCount();
    }
  }

  void _bumpCount() {
    if (!mounted) return;
    setState(() => _capturedCount += 1);
  }

  String? _cleanToken(String raw) {
    var value = raw.trim();
    if (value.length < 8) return null;
    if (value.contains(' ')) {
      final first = value.split(' ').first.toLowerCase();
      if (first == 'bearer') return value;
    }
    if (value.toLowerCase().startsWith('token=')) {
      return value.substring(6);
    }
    if (value.startsWith('{') || value.startsWith('[')) return null;
    return value;
  }

  String? _tokenFromHeaders(Map<String, String> headers) {
    for (final key in const [
      'authorization',
      'token',
      'x-token',
      'x-auth-token',
      'access-token',
      'x-access-token',
    ]) {
      final value = headers[key];
      if (value != null && value.trim().isNotEmpty) return _cleanToken(value);
    }
    final cookie = headers['cookie'];
    if (cookie != null && cookie.trim().isNotEmpty) {
      _cookie = cookie;
      return null;
    }
    return null;
  }

  String? _tokenFromJson(dynamic obj) {
    if (obj is! Map) return null;
    for (final key in const ['access_token', 'accessToken', 'token', 'auth_token', 'authToken', 'jwt', 'session']) {
      final value = obj[key];
      if (value is String && value.trim().length >= 8) return _cleanToken(value);
    }
    for (final value in obj.values) {
      final nested = _tokenFromJson(value);
      if (nested != null) return nested;
    }
    return null;
  }

  dynamic _jsonOrQuery(String raw) {
    final text = raw.trim();
    if (text.isEmpty) return null;
    try {
      return jsonDecode(text);
    } catch (_) {}
    if (text.contains('=') && !text.contains('<')) {
      try {
        return Uri.splitQueryString(text);
      } catch (_) {}
    }
    return null;
  }

  Map<String, dynamic>? _extractPayload(dynamic body, dynamic response) {
    for (final source in [body, response]) {
      final found = _findAmount(source);
      if (found != null) return found;
    }
    return null;
  }

  Map<String, dynamic>? _findAmount(dynamic obj, [int depth = 0]) {
    if (depth > 4 || obj == null) return null;
    if (obj is Map) {
      for (final key in _amountKeys) {
        if (obj.containsKey(key)) {
          return {key: obj[key]};
        }
      }
      for (final value in obj.values) {
        final nested = _findAmount(value, depth + 1);
        if (nested != null) return nested;
      }
    } else if (obj is List) {
      for (final item in obj.take(20)) {
        final nested = _findAmount(item, depth + 1);
        if (nested != null) return nested;
      }
    }
    return null;
  }

  bool _hasBalanceKey(dynamic obj, [int depth = 0]) {
    if (depth > 3 || obj == null) return false;
    if (obj is Map) {
      for (final key in obj.keys) {
        if (const ['balance', 'wallet', 'coins', 'credits'].contains(key.toString().toLowerCase())) {
          return true;
        }
      }
      for (final value in obj.values) {
        if (_hasBalanceKey(value, depth + 1)) return true;
      }
    }
    return false;
  }

  String _mask(String? value) {
    if (value == null || value.isEmpty) return '--';
    if (value.length <= 10) return '*' * value.length;
    return '${value.substring(0, 6)}...${value.substring(value.length - 4)}';
  }

  bool get _hasCapture =>
      _token != null || _cookie != null || _transactionUrl != null || _balanceUrl != null;

  void _applyCaptured(Map<String, dynamic> call) {
    setState(() {
      final url = (call['url'] ?? '').toString();
      if (url.isNotEmpty) _transactionUrl = url;
      final method = (call['method'] ?? 'POST').toString();
      if (method != 'WS' && method != 'GET') _method = method;
      final token = (call['token'] ?? '').toString();
      if (token.isNotEmpty) _token = token;
      final payload = call['payload'];
      if (payload is Map) _payload = Map<String, dynamic>.from(payload);
    });
    _autoFill();
  }

  void _showCapturedDrawer() {
    showModalBottomSheet<void>(
      context: context,
      backgroundColor: kMidnightNavy,
      isScrollControlled: true,
      builder: (ctx) => SizedBox(
        height: MediaQuery.of(ctx).size.height * 0.70,
        child: Column(
          children: [
            Padding(
              padding: const EdgeInsets.all(14),
              child: Text(
                '📡 Captured Live APIs & WebSockets (${_capturedCalls.length})',
                style: const TextStyle(
                    color: kElectricEmerald, fontWeight: FontWeight.w900, fontSize: 14),
              ),
            ),
            Expanded(
              child: _capturedCalls.isEmpty
                  ? const Center(
                      child: Text(
                        'Abhi koi call capture nahi hui. Test ID login karke wallet page kholo.',
                        style: TextStyle(color: Colors.white54, fontSize: 12),
                        textAlign: TextAlign.center,
                      ),
                    )
                  : ListView.separated(
                      itemCount: _capturedCalls.length,
                      separatorBuilder: (_, __) =>
                          const Divider(height: 1, color: Colors.white12),
                      itemBuilder: (_, i) {
                        final call = _capturedCalls[i];
                        final method = (call['method'] ?? '').toString();
                        final payload = call['payload'];
                        return ListTile(
                          dense: true,
                          leading: Icon(
                            method == 'WS'
                                ? Icons.wifi_tethering_rounded
                                : Icons.api_rounded,
                            color: method == 'WS' ? kAlertOrange : kCyberCyan,
                            size: 20,
                          ),
                          title: Text(
                            '$method ${call['url']}',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(color: Colors.white, fontSize: 11.5),
                          ),
                          subtitle: Text(
                            'token ${call['token_masked'] ?? '--'}'
                            '${payload is Map && payload.isNotEmpty ? ' • ${jsonEncode(payload)}' : ''}',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(color: Colors.white54, fontSize: 10),
                          ),
                          trailing: const Icon(Icons.north_east_rounded,
                              size: 15, color: kElectricEmerald),
                          onTap: () {
                            Navigator.pop(ctx);
                            _applyCaptured(call);
                          },
                        );
                      },
                    ),
            ),
          ],
        ),
      ),
    );
  }

  void _autoFill() {
    Navigator.pop(
      context,
      GrabbedSession(
        token: _token,
        cookie: _cookie,
        transactionUrl: _transactionUrl,
        balanceUrl: _balanceUrl,
        payload: _payload,
        method: _method,
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: kObsidianBg,
      appBar: AppBar(
        backgroundColor: kMidnightNavy,
        foregroundColor: kElectricEmerald,
        title: Text(
          hi ? '🔑 Test ID Login & Session Grab' : '🔑 Test ID Login & Session Grab',
          style: const TextStyle(fontWeight: FontWeight.w900, fontSize: 15.5),
        ),
      ),
      body: Column(
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(12, 10, 12, 6),
            child: Row(
              children: [
                Expanded(
                  child: TextField(
                    controller: urlCtrl,
                    textInputAction: TextInputAction.go,
                    onSubmitted: (_) => _go(),
                    style: const TextStyle(color: Colors.white, fontSize: 12),
                    decoration: InputDecoration(
                      hintText: 'https://client-game-or-site.com/login',
                      hintStyle: const TextStyle(color: Colors.white38, fontSize: 11.5),
                      filled: true,
                      fillColor: kGlassSurface,
                      isDense: true,
                      contentPadding: const EdgeInsets.symmetric(horizontal: 10, vertical: 10),
                      border: OutlineInputBorder(borderRadius: BorderRadius.circular(10)),
                    ),
                  ),
                ),
                const SizedBox(width: 6),
                IconButton(
                  onPressed: _go,
                  icon: const Icon(Icons.arrow_forward_rounded, color: kElectricEmerald),
                  tooltip: 'Open',
                ),
                IconButton(
                  onPressed: () => _controller.reload(),
                  icon: const Icon(Icons.refresh_rounded, color: kCyberCyan),
                  tooltip: 'Reload',
                ),
                IconButton(
                  onPressed: _showCapturedDrawer,
                  icon: const Icon(Icons.dynamic_feed_rounded, color: kAlertOrange),
                  tooltip: 'Captured APIs & WebSockets',
                ),
              ],
            ),
          ),
          if (_loading) const LinearProgressIndicator(minHeight: 2, color: kElectricEmerald),
          if (_pageError != null)
            Container(
              margin: const EdgeInsets.fromLTRB(12, 8, 12, 0),
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: const Color(0xFF2A0E14),
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: kAlertCrimson),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      const Icon(Icons.error_outline_rounded,
                          color: kAlertCrimson, size: 18),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Text(
                          _pageError!,
                          style: const TextStyle(
                              color: Colors.white, fontSize: 11.5, height: 1.35),
                        ),
                      ),
                    ],
                  ),
                  Row(
                    mainAxisAlignment: MainAxisAlignment.end,
                    children: [
                      if (_currentUrl.startsWith('https://'))
                        TextButton(
                          onPressed: _loadHttpCurrent,
                          child: const Text('Try HTTP',
                              style: TextStyle(color: kCyberCyan, fontSize: 11)),
                        ),
                      TextButton(
                        onPressed: () => setState(() => _pageError = null),
                        child: const Text('Dismiss',
                            style: TextStyle(color: Colors.white54, fontSize: 11)),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          Expanded(
            child: Stack(
              children: [
                WebViewWidget(controller: _controller),
                if (_hasCapture)
                  Positioned(
                    left: 12,
                    right: 12,
                    bottom: 14,
                    child: GestureDetector(
                      onTap: _autoFill,
                      child: Container(
                        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
                        decoration: BoxDecoration(
                          color: kElectricEmerald,
                          borderRadius: BorderRadius.circular(16),
                          boxShadow: [
                            BoxShadow(
                              color: kElectricEmerald.withOpacity(0.35),
                              blurRadius: 18,
                              offset: const Offset(0, 4),
                            ),
                          ],
                        ),
                        child: Column(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            Text(
                              hi
                                  ? '✅ Test ID Session & Payment API Captured! Tap to Auto-Fill'
                                  : '✅ Test ID Session & Payment API captured! Tap to auto-fill',
                              textAlign: TextAlign.center,
                              style: const TextStyle(
                                color: kObsidianBg,
                                fontWeight: FontWeight.w900,
                                fontSize: 12.5,
                              ),
                            ),
                            const SizedBox(height: 4),
                            Text(
                              'token ${_mask(_token ?? _cookie)}'
                              '${_transactionUrl != null ? ' • recharge ✓' : ''}'
                              '${_balanceUrl != null ? ' • balance ✓' : ''}'
                              ' • events $_capturedCount',
                              textAlign: TextAlign.center,
                              style: const TextStyle(color: Color(0xFF06351F), fontSize: 10),
                            ),
                          ],
                        ),
                      ),
                    ),
                  ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  static const String _hookJs = r'''
(function(){
  if (window.__kavachHooked) { try { window.kavachSnap && window.kavachSnap(); } catch(e) {} return; }
  window.__kavachHooked = true;
  function post(obj){ try { KavachGrabber.postMessage(JSON.stringify(obj)); } catch(e) {} }
  function hdrToObj(h){
    var o = {};
    try {
      if (!h) return o;
      if (typeof h.forEach === 'function' && !Array.isArray(h)) { h.forEach(function(v,k){ o[k]=v; }); }
      else if (Array.isArray(h)) { h.forEach(function(p){ o[p[0]]=p[1]; }); }
      else { Object.keys(h).forEach(function(k){ o[k]=h[k]; }); }
    } catch(e) {}
    return o;
  }
  function bodyText(body){
    try {
      if (!body) return '';
      if (typeof body === 'string') return body;
      if (body.entries && typeof body.forEach === 'function') {
        var parts = [];
        body.forEach(function(v,k){ parts.push(k + '=' + v); });
        return parts.join('&');
      }
      return JSON.stringify(body);
    } catch(e) { return ''; }
  }
  function grabApi(url, method, body, headers, response){
    try {
      post({type:'api', url:String(url||''), method:String(method||'GET'),
            body: bodyText(body).slice(0,4000), headers: hdrToObj(headers),
            response: String(response||'').slice(0,4000)});
    } catch(e) {}
  }
  var origFetch = window.fetch;
  if (origFetch) {
    window.fetch = function(input, init){
      init = init || {};
      var url = (typeof input === 'string') ? input : ((input && input.url) || '');
      var method = (init.method || (input && input.method) || 'GET').toUpperCase();
      var body = init.body || '';
      var headers = init.headers || (input && input.headers) || {};
      return origFetch.apply(this, arguments).then(function(resp){
        try { resp.clone().text().then(function(t){ grabApi(url, method, body, headers, t); }); } catch(e) {}
        return resp;
      });
    };
  }
  var XO = XMLHttpRequest.prototype.open;
  var XS = XMLHttpRequest.prototype.send;
  var XH = XMLHttpRequest.prototype.setRequestHeader;
  XMLHttpRequest.prototype.open = function(m,u){ this.__k_m=m; this.__k_u=u; this.__k_h={}; return XO.apply(this, arguments); };
  XMLHttpRequest.prototype.setRequestHeader = function(k,v){ try { this.__k_h[k]=v; } catch(e) {} return XH.apply(this, arguments); };
  XMLHttpRequest.prototype.send = function(b){
    var self = this;
    try { self.addEventListener('load', function(){ grabApi(self.__k_u, self.__k_m, b, self.__k_h, self.responseText); }); } catch(e) {}
    return XS.apply(this, arguments);
  };
  if (window.WebSocket) {
    var OWS = window.WebSocket;
    window.WebSocket = function(url, protocols){
      var ws = protocols ? new OWS(url, protocols) : new OWS(url);
      try {
        post({type:'api', url:String(url), method:'WS', body:'', headers:{}, response:'websocket open'});
        ws.addEventListener('message', function(ev){
          try { post({type:'api', url:String(url), method:'WS', body:'', headers:{}, response:'WS IN: ' + String(ev.data).slice(0,2000)}); } catch(e) {}
        });
        var origSend = ws.send;
        ws.send = function(data){
          try { post({type:'api', url:String(url), method:'WS', body:'WS OUT: ' + String(data).slice(0,2000), headers:{}, response:''}); } catch(e) {}
          return origSend.apply(ws, arguments);
        };
      } catch(e) {}
      return ws;
    };
    window.WebSocket.prototype = OWS.prototype;
    window.WebSocket.CONNECTING = OWS.CONNECTING;
    window.WebSocket.OPEN = OWS.OPEN;
    window.WebSocket.CLOSING = OWS.CLOSING;
    window.WebSocket.CLOSED = OWS.CLOSED;
  }
  window.kavachSnap = function(){
    var st = {};
    try { for (var i=0;i<localStorage.length;i++){ var k=localStorage.key(i); st['localStorage.'+k]=localStorage.getItem(k); } } catch(e) {}
    try { for (var j=0;j<sessionStorage.length;j++){ var k2=sessionStorage.key(j); st['sessionStorage.'+k2]=sessionStorage.getItem(k2); } } catch(e) {}
    try { st['document.cookie']=document.cookie; } catch(e) {}
    post({type:'storage', data:st});
  };
  window.kavachSnap();
  setInterval(window.kavachSnap, 3000);
})();
''';
}
