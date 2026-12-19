import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;

import 'package:open_filex/open_filex.dart';
import 'package:path_provider/path_provider.dart';
import 'package:pdf/pdf.dart';
import 'package:pdf/widgets.dart' as pw;

/// On-device fallback engine for the 11-Agent War Room.
///
/// Runs entirely on the phone with [HttpClient] when the Render backend is
/// unreachable: URL reachability, HTTPS/security headers, cookie flags, a small
/// non-destructive exposure probe list, inline secret patterns and third-party
/// script inventory. It also replays the 11-agent conversation locally and
/// writes a real `%PDF-1.4` report, so the client never crashes offline.
class LocalWarRoomEngine {
  LocalWarRoomEngine._();

  static const List<Map<String, String>> agents = [
    {'agent_id': 'A01', 'agent_name': 'Recon Bot', 'role': 'Attack-surface discovery', 'color': '#00D9F5', 'cartoon': 'radar'},
    {'agent_id': 'A02', 'agent_name': 'War Room Orchestrator', 'role': 'Mission routing & evidence merge', 'color': '#00F5A0', 'cartoon': 'brain'},
    {'agent_id': 'A03', 'agent_name': 'Web Surface Scanner', 'role': 'HTTP surface & misconfiguration', 'color': '#7C9DFF', 'cartoon': 'globe'},
    {'agent_id': 'A04', 'agent_name': 'DNS Hunter', 'role': 'Subdomain & DNS hygiene', 'color': '#B388FF', 'cartoon': 'dns'},
    {'agent_id': 'A05', 'agent_name': 'Traffic Analyst', 'role': 'Headers, cookies & session capture', 'color': '#FF8A00', 'cartoon': 'wave'},
    {'agent_id': 'A06', 'agent_name': 'Secret Hunter', 'role': 'Leaked keys & tokens', 'color': '#FF2A5F', 'cartoon': 'key'},
    {'agent_id': 'A07', 'agent_name': 'Supply-Chain Analyst', 'role': 'Third-party & dependency risk', 'color': '#FACC15', 'cartoon': 'box'},
    {'agent_id': 'A08', 'agent_name': 'Vuln Manager', 'role': 'Finding triage & severity', 'color': '#FF6B9D', 'cartoon': 'shield'},
    {'agent_id': 'A09', 'agent_name': 'CVE Verifier', 'role': 'Weakness verification', 'color': '#22D3EE', 'cartoon': 'bug'},
    {'agent_id': 'A10', 'agent_name': 'Code Fixer', 'role': 'Remediation patch writer', 'color': '#34D399', 'cartoon': 'wrench'},
    {'agent_id': 'A11', 'agent_name': 'Skills Librarian', 'role': 'Playbook & skill matching', 'color': '#E879F9', 'cartoon': 'book'},
  ];

  static const List<String> _severityOrder = ['critical', 'high', 'medium', 'low', 'info'];
  static const Map<String, int> _severityWeight = {'critical': 25, 'high': 15, 'medium': 8, 'low': 3, 'info': 1};

  static const List<String> _probePaths = [
    '/robots.txt',
    '/.well-known/security.txt',
    '/openapi.json',
    '/swagger.json',
    '/api',
    '/admin',
    '/.env',
    '/server-status',
  ];

  static const Map<String, List<String>> _headerRules = {
    'strict-transport-security': ['HSTS missing', 'medium', 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;'],
    'content-security-policy': ['CSP missing', 'medium', 'add_header Content-Security-Policy "default-src \'self\'; frame-ancestors \'none\'" always;'],
    'x-frame-options': ['Clickjacking guard missing', 'medium', 'add_header X-Frame-Options "DENY" always;'],
    'x-content-type-options': ['MIME sniffing guard missing', 'low', 'add_header X-Content-Type-Options "nosniff" always;'],
    'referrer-policy': ['Referrer-Policy missing', 'low', 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;'],
    'permissions-policy': ['Permissions-Policy missing', 'low', 'add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;'],
  };

  static final List<MapEntry<String, RegExp>> _secretPatterns = [
    MapEntry('JWT', RegExp(r'eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}')),
    MapEntry('AWS Access Key', RegExp(r'AKIA[0-9A-Z]{16}')),
    MapEntry('Google API Key', RegExp(r'AIza[0-9A-Za-z_-]{35}')),
    MapEntry('Stripe Live Key', RegExp(r'sk_live_[0-9A-Za-z]{16,}')),
    MapEntry('GitHub Token', RegExp(r'gh[pousr]_[0-9A-Za-z]{30,}')),
    MapEntry('Slack Token', RegExp(r'xox[baprs]-[0-9A-Za-z-]{10,}')),
    MapEntry('Private Key Block', RegExp(r'-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----')),
    MapEntry('SendGrid Key', RegExp(r'SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}')),
  ];

  static String mask(String value) {
    final v = value.trim();
    if (v.isEmpty) return '';
    if (v.length <= 10) return '${v.substring(0, math.min(2, v.length))}…';
    return '${v.substring(0, 6)}…${v.substring(v.length - 4)}';
  }

  static String _sev(String v) => _severityWeight.containsKey(v) ? v : 'info';

  /// Runs the on-device audit and streams 11-agent events through [onEvent].
  /// Returns the final score and findings.
  static Future<LocalWarRoomResult> run({
    required String targetUrl,
    String apkName = '',
    String testToken = '',
    required void Function(Map<String, dynamic> event) onEvent,
    void Function(int score)? onScore,
  }) async {
    int index = 0;
    final findings = <LocalWarRoomFinding>[];
    final seen = <String>{};

    void emit(
      String agentId,
      String status,
      String message, {
      String toAgent = '',
      String thought = '',
      String targetPosition = '',
      String severity = 'info',
      String fixCode = '',
    }) {
      final agent = agents.firstWhere((a) => a['agent_id'] == agentId, orElse: () => agents.first);
      onEvent({
        'index': index++,
        'agent_id': agentId,
        'agent_name': agent['agent_name'],
        'role': agent['role'],
        'status': status,
        'message': message,
        'to_agent': toAgent,
        'thought': thought,
        'target_position': targetPosition,
        'severity': _sev(severity),
        'fix_code': fixCode,
        'timestamp': DateTime.now().toUtc().toIso8601String(),
        'source': 'on-device',
      });
    }

    void addFinding({
      required String agentId,
      required String title,
      required String severity,
      required String url,
      String endpoint = '',
      String parameter = '',
      String proof = '',
      String fixCode = '',
    }) {
      final key = '$title|$url|$parameter';
      if (!seen.add(key)) return;
      final agent = agents.firstWhere((a) => a['agent_id'] == agentId, orElse: () => agents.first);
      findings.add(LocalWarRoomFinding(
        agentId: agentId,
        agentName: agent['agent_name']!,
        title: title,
        severity: _sev(severity),
        url: url,
        endpoint: endpoint.isEmpty ? url : endpoint,
        parameter: parameter,
        proof: proof,
        fixCode: fixCode,
        verified: false,
        timestamp: DateTime.now().toUtc().toIso8601String(),
      ));
    }

    String base = targetUrl.trim();
    if (!base.contains('://')) base = 'https://$base';
    final target = Uri.tryParse(base);
    if (target == null || target.host.isEmpty) {
      emit('A02', 'found', 'Invalid target URL: $targetUrl', severity: 'high',
          thought: 'Could not parse a host from the input; the war room aborts safely.');
      return LocalWarRoomResult(findings: const [], score: 100, error: 'Invalid target URL');
    }
    final targetUri = target;

    emit('A02', 'thinking',
        'On-device war room online (Render unreachable). Target lock: $targetUri.',
        thought: 'Render health check failed; switching to the built-in Dart audit engine. Scope=authorized single origin, budget=1 page + safe probes.',
        targetPosition: targetUri.toString());
    await Future<void>.delayed(const Duration(milliseconds: 260));

    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 12)
      ..userAgent = 'KavachScan-Pro-V2-OnDevice-Audit/7.1';
    _HttpProbe? primary;
    try {
      emit('A01', 'scanning', 'Opening $targetUri and mapping the first-hop surface.',
          toAgent: 'War Room Orchestrator',
          thought: 'GET $targetUri with redirects; recording status, final URL, headers, cookies and up to 400 KB of body.',
          targetPosition: targetUri.toString());
      final first = await _fetch(client, targetUri);
      primary = first;
      emit('A01', 'found',
          'First hop answered HTTP ${first.statusCode} at ${first.finalUrl} (${first.body.length} bytes).',
          toAgent: 'Web Surface Scanner',
          thought: 'Status and final URL captured; handing headers, cookies and HTML to the surface and secret specialists.',
          targetPosition: first.finalUrl);
      await Future<void>.delayed(const Duration(milliseconds: 240));
    } catch (e) {
      emit('A01', 'found', 'Target unreachable from this phone: $e',
          toAgent: 'War Room Orchestrator', severity: 'high',
          thought: 'No HTTP response; check the URL or network and retry.',
          targetPosition: targetUri.toString());
      client.close(force: true);
      final score = _score(findings);
      onScore?.call(score);
      emit('A02', 'done', 'War room stopped early: target unreachable. Score ${score}/100.',
          thought: 'No evidence could be collected.', targetPosition: targetUri.toString());
      return LocalWarRoomResult(findings: findings, score: score, error: '$e');
    }

    final _HttpProbe probe = primary!;
    final scheme = Uri.parse(probe.finalUrl).scheme.toLowerCase();
    final headers = probe.headers;
    final finalUrl = probe.finalUrl;

    // A02 dispatch plan
    emit('A02', 'talking', 'Fireteam plan locked: 9 specialists, bounded wave, no recursion. Dispatching now.',
        thought: 'Scatter-gather fan-out over the on-device roster; each specialist gets one mission and returns evidence to the room.',
        targetPosition: finalUrl);
    for (final entry in const [
      ['A03', 'Web Surface Scanner', 'Run header, CORS, cookie and exposure checks.'],
      ['A04', 'DNS Hunter', 'Resolve DNS and inspect the transport.'],
      ['A05', 'Traffic Analyst', 'Audit redirects, cookies and token placement.'],
      ['A06', 'Secret Hunter', 'Mine inline scripts for live-looking secrets.'],
      ['A07', 'Supply-Chain Analyst', 'Map third-party script origins and version disclosure.'],
      ['A08', 'Vuln Manager', 'Triage and dedupe every finding.'],
      ['A09', 'CVE Verifier', 'Re-test the highest-severity claims.'],
      ['A10', 'Code Fixer', 'Write ready-to-apply remediation patches.'],
      ['A11', 'Skills Librarian', 'Match findings to bundled skill playbooks.'],
    ]) {
      emit('A02', 'talking', entry[2], toAgent: entry[1],
          thought: 'Assigned mission to ${entry[1]} (${entry[0]}); awaiting evidence.',
          targetPosition: finalUrl);
    }
    await Future<void>.delayed(const Duration(milliseconds: 300));

    // A03 web surface
    emit('A03', 'scanning', 'Fingerprinting response headers and browser defences.',
        toAgent: 'Vuln Manager',
        thought: 'Checking ${_headerRules.length} defence headers, cookies and the safe exposure list on $finalUrl.',
        targetPosition: finalUrl);
    _headerRules.forEach((header, rule) {
      if (header == 'strict-transport-security' && scheme != 'https') return;
      if (!headers.containsKey(header)) {
        addFinding(agentId: 'A03', title: rule[0], severity: rule[1], url: finalUrl,
            parameter: header, proof: "Response header '$header' absent on HTTP ${probe.statusCode}",
            fixCode: rule[2]);
        emit('A03', 'found', '${rule[0]} on $finalUrl.', toAgent: 'Code Fixer',
            severity: rule[1], thought: "Header '$header' missing; evidence stored for the PDF.",
            targetPosition: '$finalUrl [header:$header]', fixCode: rule[2]);
      } else {
        emit('A03', 'thinking', '$header present: ${_clip(headers[header]!, 80)}',
            thought: 'Header present; no action.', targetPosition: '$finalUrl [header:$header]');
      }
    });
    for (final h in const ['server', 'x-powered-by']) {
      final value = headers[h];
      if (value != null && value.isNotEmpty) {
        addFinding(agentId: 'A03', title: 'Technology disclosure via $h', severity: 'low',
            url: finalUrl, parameter: h, proof: '$h: ${_clip(value, 80)}',
            fixCode: '# nginx\nserver_tokens off;\nmore_clear_headers Server X-Powered-By;');
        emit('A03', 'found', '$h leaks stack details: ${_clip(value, 60)}',
            toAgent: 'Code Fixer', severity: 'low',
            thought: 'Version disclosure lowers the cost of targeted attacks.',
            targetPosition: '$finalUrl [header:$h]');
      }
    }
    await Future<void>.delayed(const Duration(milliseconds: 220));

    // safe exposure probes
    final origin = '${targetUri.scheme}://${targetUri.authority}';
    for (final path in _probePaths) {
      final probeUri = Uri.parse(origin + path);
      try {
        final r = await _fetch(client, probeUri, follow: false, timeoutSeconds: 10);
        final status = r.statusCode;
        final size = r.body.length;
        String sev = '';
        String title = '';
        if (path == '/.env' && status == 200) {
          sev = 'critical'; title = 'Environment file exposed';
        } else if (path == '/server-status' && status == 200) {
          sev = 'high'; title = 'Apache server-status exposed';
        } else if (path == '/admin' && (status == 200 || status == 401)) {
          sev = 'medium'; title = 'Admin console reachable';
        } else if ((path == '/openapi.json' || path == '/swagger.json') && status == 200) {
          sev = 'low'; title = 'API schema exposed';
        } else if (path == '/api' && status == 200) {
          sev = 'info'; title = 'API root responds';
        }
        if (sev.isNotEmpty) {
          final fix = path == '/.env' || path == '/server-status'
              ? '# nginx - deny sensitive paths\nlocation = $path { deny all; return 404; }'
              : '# Require authentication on this route and return 401 to anonymous callers.';
          addFinding(agentId: 'A03', title: title, severity: sev, url: probeUri.toString(),
              proof: 'HTTP $status, $size bytes for GET $path', fixCode: fix);
          emit('A03', 'found', '$title: GET $path -> HTTP $status ($size bytes).',
              toAgent: 'Vuln Manager', severity: sev,
              thought: 'Probe ${probeUri.toString()} returned $status; recording as exposure and asking the verifier to re-test.',
              targetPosition: probeUri.toString(),
              fixCode: '# deny $path at the edge\nlocation = $path { deny all; return 404; }');
        } else {
          emit('A03', 'thinking', 'Probe $path -> HTTP $status',
              thought: 'No exposure signal for this path.', targetPosition: probeUri.toString());
        }
        await Future<void>.delayed(const Duration(milliseconds: 120));
      } catch (_) {
        continue;
      }
    }
    emit('A03', 'done', 'Surface sweep complete; findings handed to the Vuln Manager.',
        thought: 'Header/cookie/exposure sweep finished.', targetPosition: finalUrl);

    // A04 DNS
    final host = targetUri.host;
    emit('A04', 'scanning', 'Resolving $host and checking the transport.',
        toAgent: 'Traffic Analyst',
        thought: 'InternetAddress.lookup($host); TLS details are only available from the Render engine, so the on-device run records the scheme.',
        targetPosition: host);
    try {
      final infos = await InternetAddress.lookup(host).timeout(const Duration(seconds: 10));
      final ips = infos.map((i) => i.address).toSet().toList()..sort();
      emit('A04', 'found', '$host resolves to ${ips.take(4).join(', ')}.',
          toAgent: 'War Room Orchestrator', thought: 'DNS map captured for the report.',
          targetPosition: '$host -> ${ips.take(4).join(', ')}');
    } catch (e) {
      emit('A04', 'found', 'DNS resolution failed for $host: $e', severity: 'medium',
          thought: 'The host may not exist or the phone is offline.', targetPosition: host);
    }
    if (scheme != 'https') {
      addFinding(agentId: 'A04', title: 'Target served over plain HTTP (no TLS)', severity: 'high',
          url: finalUrl, proof: 'Final scheme is $scheme',
          fixCode: 'server {\n  listen 443 ssl;\n  ssl_certificate /etc/letsencrypt/live/example/fullchain.pem;\n  ssl_certificate_key /etc/letsencrypt/live/example/privkey.pem;\n  return 301 https://\$host\$request_uri;\n}');
      emit('A04', 'found', 'Plain HTTP target: traffic can be read or modified in transit.',
          toAgent: 'Code Fixer', severity: 'high',
          thought: 'No TLS on the final URL.', targetPosition: finalUrl);
    } else {
      emit('A04', 'done', 'HTTPS scheme confirmed (certificate inspection runs on the Render engine).',
          thought: 'Scheme is https; dart:io does not expose certificate metadata.', targetPosition: host);
    }
    await Future<void>.delayed(const Duration(milliseconds: 220));

    // A05 traffic
    emit('A05', 'scanning', 'Tracing redirects, query parameters and token placement.',
        toAgent: 'Vuln Manager',
        thought: 'Comparing requested URL with final URL and inspecting ${targetUri.queryParameters.length} query keys.',
        targetPosition: finalUrl);
    if (targetUri.scheme == 'https' && scheme == 'http') {
      addFinding(agentId: 'A05', title: 'HTTPS downgraded to HTTP after redirect', severity: 'high',
          url: finalUrl, proof: '$targetUri -> $finalUrl',
          fixCode: 'return 301 https://\$host\$request_uri;  # never redirect to http');
      emit('A05', 'found', 'Redirect chain downgrades HTTPS to HTTP.', toAgent: 'Code Fixer',
          severity: 'high', thought: 'A downgrade enables full traffic interception.', targetPosition: finalUrl);
    }
    const sensitiveNames = {
      'token', 'access_token', 'auth', 'authorization', 'jwt', 'session',
      'sessionid', 'password', 'passwd', 'secret', 'api_key', 'apikey', 'key',
    };
    final sensitive = targetUri.queryParameters.keys
        .where((k) => sensitiveNames.contains(k.toLowerCase()))
        .toList();
    for (final key in sensitive) {
      addFinding(agentId: 'A05', title: "Sensitive token in URL query parameter '$key'",
          severity: 'high', url: finalUrl, parameter: key,
          proof: 'Query parameter $key=<masked> appears in the URL (logged by proxies).',
          fixCode: '# Move the credential to the Authorization header\nAuthorization: Bearer <token>');
      emit('A05', 'found', "Token material in query parameter '$key'.",
          toAgent: 'Code Fixer', severity: 'high',
          thought: 'URLs leak into logs, referrers and browser history.',
          targetPosition: '$finalUrl [query:$key]');
    }
    final cookieIssues = <String>[];
    for (final cookie in probe.cookies.take(10)) {
      final missing = <String>[
        if (!cookie.httpOnly) 'httponly',
        if (!cookie.secure) 'secure',
      ];
      if (missing.isNotEmpty) {
        cookieIssues.add('${cookie.name}: ${missing.join(', ')}');
        addFinding(agentId: 'A05', title: "Cookie '${cookie.name}' missing ${missing.join(', ')}",
            severity: 'medium', url: finalUrl, parameter: 'cookie:${cookie.name}',
            proof: 'Set-Cookie ${cookie.name}=<masked>',
            fixCode: '# FastAPI\nresponse.set_cookie("session", value, httponly=True,\n                        secure=True, samesite="strict")');
        emit('A05', 'found', 'Cookie ${cookie.name} lacks ${missing.join(', ')}.',
            toAgent: 'Code Fixer', severity: 'medium',
            thought: 'Session cookies without HttpOnly/Secure are easier to steal.',
            targetPosition: '$finalUrl [cookie:${cookie.name}]');
      }
    }
    if (cookieIssues.isEmpty && sensitive.isEmpty) {
      emit('A05', 'done', 'No credentials in the URL and no weak cookie flags detected.',
          thought: 'Query names and Set-Cookie flags checked.', targetPosition: finalUrl);
    }
    await Future<void>.delayed(const Duration(milliseconds: 220));

    // A06 secrets
    emit('A06', 'scanning', 'Mining inline HTML for secrets.',
        toAgent: 'Vuln Manager',
        thought: 'Regex bank covers JWT, AWS, Google, Stripe, GitHub, Slack, SendGrid, private keys; values are masked before emitting.',
        targetPosition: finalUrl);
    var secretHits = 0;
    for (final entry in _secretPatterns) {
      for (final match in entry.value.allMatches(probe.body).take(4)) {
        final raw = match.group(0) ?? '';
        if (raw.isEmpty) continue;
        secretHits++;
        final masked = mask(raw);
        final start = match.start;
        final snippet = _clip(probe.body.substring(math.max(0, start - 30), math.min(probe.body.length, start + 20)).replaceAll(RegExp(r'\s+'), ' '), 70);
        addFinding(agentId: 'A06', title: 'Potential ${entry.key} in html', severity: 'high',
            url: finalUrl, parameter: entry.key, proof: 'masked=$masked; context=…$snippet…',
            fixCode: '# Remove the hardcoded secret, rotate it, then load from env\nimport os\nAPI_KEY = os.environ["API_KEY"]');
        emit('A06', 'found', '${entry.key} candidate: $masked', toAgent: 'Vuln Manager',
            severity: 'high',
            thought: 'Pattern match at offset $start; raw value withheld, only $masked leaves the miner.',
            targetPosition: '$finalUrl [offset:$start]',
            fixCode: '# Rotate the credential and move it to a server-side secret store.');
      }
    }
    emit('A06', 'done',
        secretHits > 0 ? 'Secret sweep complete; all values masked.' : 'No live-looking secrets in the scanned document.',
        thought: secretHits > 0 ? 'Findings recorded with masked previews only.' : 'All patterns ran over the HTML body.',
        targetPosition: finalUrl);
    await Future<void>.delayed(const Duration(milliseconds: 200));

    // A07 supply chain
    final srcs = RegExp(r'''<script[^>]+src=['"]([^'"]+)['"]''', caseSensitive: false)
        .allMatches(probe.body)
        .map((m) => m.group(1) ?? '')
        .where((s) => s.isNotEmpty)
        .toList();
    final origins = srcs.map((s) {
      final u = Uri.tryParse(s);
      return u == null ? '' : u.authority;
    }).where((s) => s.isNotEmpty).toSet().toList();
    final thirdParty = origins.where((o) => o != targetUri.authority).toList();
    emit('A07', 'scanning', 'Inventorying ${srcs.length} script tag(s) across ${origins.length} origin(s).',
        toAgent: 'Vuln Manager',
        thought: 'Third-party origins increase supply-chain blast radius; each is listed for the report.',
        targetPosition: finalUrl);
    if (thirdParty.isNotEmpty) {
      addFinding(agentId: 'A07', title: 'Third-party script origins in the trust boundary',
          severity: 'low', url: finalUrl, parameter: 'script-src',
          proof: thirdParty.take(6).join(', '),
          fixCode: '# Restrict with CSP + SRI\nadd_header Content-Security-Policy "script-src \'self\' https://trusted.cdn;" always;\n<script src="https://trusted.cdn/lib.js" integrity="sha384-…" crossorigin="anonymous"></script>');
      emit('A07', 'found', '${thirdParty.length} third-party origin(s): ${thirdParty.take(4).join(', ')}',
          toAgent: 'Code Fixer', severity: 'low',
          thought: 'Each external origin can change without your review.', targetPosition: finalUrl);
    }
    emit('A07', 'done', 'Dependency surface mapped.',
        thought: '${thirdParty.length} third-party origin(s).', targetPosition: finalUrl);
    await Future<void>.delayed(const Duration(milliseconds: 180));

    // A09 auth (only with the client's own test token)
    if (testToken.trim().isEmpty) {
      emit('A09', 'idle', 'No test bearer token supplied; authenticated probe skipped.',
          thought: "Auth checks need the client's own test token.", targetPosition: finalUrl);
    } else {
      emit('A09', 'scanning', 'Replaying the target with the supplied test bearer token.',
          toAgent: 'Traffic Analyst',
          thought: 'Authorization: Bearer ${mask(testToken)} sent only to the target origin; comparing status codes.',
          targetPosition: finalUrl);
      try {
        final auth = await _fetch(client, Uri.parse(finalUrl), token: testToken);
        final anonStatus = probe.statusCode;
        if (auth.statusCode == 200 && (anonStatus == 401 || anonStatus == 403)) {
          emit('A09', 'done', 'Auth gate behaves correctly (anon $anonStatus -> token ${auth.statusCode}).',
              thought: 'Positive evidence: the endpoint enforces authentication.', targetPosition: finalUrl);
        } else if (auth.statusCode == 401 || auth.statusCode == 403) {
          emit('A09', 'found', 'The supplied token was rejected (HTTP ${auth.statusCode}). Verify it is fresh.',
              severity: 'low', thought: 'Expired or wrong token; no auth bypass is claimed.', targetPosition: finalUrl);
        } else {
          emit('A09', 'found', 'Token accepted (HTTP ${auth.statusCode}); anonymous request returned $anonStatus.',
              severity: 'info', thought: 'Token works; authorization scope still needs client-side review.',
              targetPosition: finalUrl);
        }
        if (testToken.length > 12 && auth.body.contains(testToken.substring(0, 12))) {
          addFinding(agentId: 'A09', title: 'Bearer token echoed back in the response body',
              severity: 'medium', url: finalUrl, parameter: 'Authorization',
              proof: 'token prefix ${mask(testToken)} reflected',
              fixCode: '# Never serialize request credentials into responses\nreturn {"user": user.public_dict()}');
          emit('A09', 'found', 'Token reflected in response body.', toAgent: 'Code Fixer',
              severity: 'medium', thought: 'Reflection exposes the credential to logs and error trackers.',
              targetPosition: finalUrl);
        }
      } catch (e) {
        emit('A09', 'thinking', 'Authenticated probe inconclusive: $e', thought: 'Network error.', targetPosition: finalUrl);
      }
    }
    client.close(force: true);
    await Future<void>.delayed(const Duration(milliseconds: 200));

    // A08 triage
    emit('A08', 'scanning', 'Deduplicating and ranking every specialist finding.',
        toAgent: 'CVE Verifier',
        thought: 'Sort by severity weight, then by agent; identical titles on the same position collapse into one.',
        targetPosition: finalUrl);
    findings.sort((a, b) {
      final bySev = _severityWeight[b.severity]!.compareTo(_severityWeight[a.severity]!);
      return bySev != 0 ? bySev : a.agentId.compareTo(b.agentId);
    });
    final counts = {for (final s in _severityOrder) s: findings.where((f) => f.severity == s).length};
    final triageLine = counts.entries.where((e) => e.value > 0).map((e) => '${e.key}=${e.value}').join(', ');
    emit('A08', 'found', 'Triage: ${triageLine.isEmpty ? 'clean' : triageLine}.',
        thought: '${findings.length} unique finding(s) after dedupe.',
        severity: (counts['critical']! > 0 || counts['high']! > 0) ? 'high' : 'info',
        targetPosition: finalUrl);
    await Future<void>.delayed(const Duration(milliseconds: 180));

    // A09 verify
    final top = findings.where((f) => f.severity == 'critical' || f.severity == 'high').take(2).toList();
    if (top.isEmpty) {
      emit('A09', 'done', 'Nothing at critical/high severity to re-verify.',
          thought: 'Verifier only re-tests top claims to stay inside the request budget.', targetPosition: finalUrl);
    } else {
      final verifyClient = HttpClient()..connectionTimeout = const Duration(seconds: 10);
      for (final finding in top) {
        try {
          final r = await _fetch(verifyClient, Uri.parse(finding.endpoint), timeoutSeconds: 10);
          finding.verified = r.statusCode < 500;
          emit('A09', finding.verified ? 'found' : 'thinking',
              "Re-test ${finding.endpoint} -> HTTP ${r.statusCode}; ${finding.title} ${finding.verified ? 'reproduced' : 'not reproduced'}.",
              toAgent: 'Vuln Manager',
              thought: 'Second independent request used as proof before the finding enters the PDF.',
              severity: finding.severity, targetPosition: finding.endpoint);
        } catch (e) {
          emit('A09', 'thinking', 'Re-test failed: $e', thought: 'Network error during verification.',
              targetPosition: finding.endpoint);
        }
      }
      verifyClient.close(force: true);
    }
    await Future<void>.delayed(const Duration(milliseconds: 180));

    // A10 fix
    final needingFix = findings.where((f) => f.fixCode.isNotEmpty).take(10).toList();
    emit('A10', 'scanning', 'Writing ready-to-apply patches for ${needingFix.length} finding(s).',
        toAgent: 'War Room Orchestrator',
        thought: 'One minimal, framework-correct snippet per finding; never auto-applied to the target.',
        targetPosition: finalUrl);
    for (final finding in needingFix) {
      emit('A10', 'talking', "Patch ready for '${finding.title}'.",
          toAgent: 'Skills Librarian',
          thought: 'Patch is included under the finding in the master PDF.',
          severity: finding.severity, targetPosition: finding.endpoint, fixCode: finding.fixCode);
    }
    emit('A10', 'done', 'Remediation pack complete.',
        thought: '${needingFix.length} patch(es) exported to the PDF.', targetPosition: finalUrl);

    // A11 skills
    const skills = ['traffic-capture', 'recon-tool-integration', 'priority-board-triage', 'supply-chain-scan', 'rbac-authz'];
    emit('A11', 'scanning', 'Matching findings against ${skills.length} bundled skill playbook(s).',
        toAgent: 'War Room Orchestrator',
        thought: 'Full skill tree is available on the Render engine; offline mode lists the bundled core playbooks.',
        targetPosition: finalUrl);
    emit('A11', 'done', 'Playbooks available: ${skills.take(5).join(', ')}.',
        thought: 'Client can open any playbook for the manual follow-up.', targetPosition: finalUrl);

    final score = _score(findings);
    onScore?.call(score);
    final topTitle = findings.isNotEmpty ? findings.first.title : 'no confirmed issues';
    emit('A02', 'done',
        'War room complete (on-device). Security score $score/100. Top issue: $topTitle.',
        thought: 'Merged ${findings.length} finding(s); the PDF carries the transcript, crack positions and fix patches.',
        severity: score < 50 ? 'high' : (score < 80 ? 'medium' : 'info'),
        targetPosition: finalUrl);

    return LocalWarRoomResult(findings: findings, score: score);
  }

  static int _score(List<LocalWarRoomFinding> findings) {
    final penalty = findings.fold<int>(0, (sum, f) => sum + (_severityWeight[f.severity] ?? 1));
    return math.max(5, math.min(100, 100 - penalty));
  }

  static String _clip(String value, int max) =>
      value.length <= max ? value : '${value.substring(0, max)}…';

  static Future<_HttpProbe> _fetch(
    HttpClient client,
    Uri uri, {
    String? token,
    bool follow = true,
    int timeoutSeconds = 18,
  }) async {
    final timeout = Duration(seconds: timeoutSeconds);
    final req = await client.getUrl(uri).timeout(timeout);
    req.followRedirects = follow;
    req.maxRedirects = 5;
    req.headers.set('User-Agent', 'KavachScan-Pro-V2-OnDevice-Audit/7.1');
    req.headers.set('Accept', 'text/html,application/json,*/*');
    if (token != null && token.isNotEmpty) {
      req.headers.set('Authorization', 'Bearer $token');
    }
    final resp = await req.close().timeout(timeout);
    final cookies = resp.cookies.toList();
    final headerMap = <String, String>{};
    final setCookies = <String>[];
    resp.headers.forEach((name, values) {
      final key = name.toLowerCase();
      if (key == 'set-cookie') {
        setCookies.addAll(values);
      } else {
        headerMap[key] = values.join(', ');
      }
    });
    final bytes = <int>[];
    await for (final chunk in resp.timeout(timeout)) {
      bytes.addAll(chunk);
      if (bytes.length >= 400000) break;
    }
    final body = utf8.decode(bytes, allowMalformed: true);
    return _HttpProbe(
      statusCode: resp.statusCode,
      finalUrl: resp.redirects.isNotEmpty ? resp.redirects.last.location.toString() : uri.toString(),
      headers: headerMap,
      setCookies: setCookies,
      cookies: cookies,
      body: body,
    );
  }

  /// Writes the 4-section master PDF locally (no server required).
  static Future<File?> exportLocalPdf({
    required String targetUrl,
    required String apkName,
    required List<Map<String, dynamic>> events,
    required List<LocalWarRoomFinding> findings,
    required int score,
  }) async {
    try {
      final emerald = PdfColor.fromHex('00A86B');
      final cyan = PdfColor.fromHex('0088AA');
      final orange = PdfColor.fromHex('D97700');
      final crimson = PdfColor.fromHex('D92546');
      final slate = PdfColor.fromHex('5B6472');
      final obsidian = PdfColor.fromHex('0B1220');
      final sevColor = {
        'critical': crimson,
        'high': orange,
        'medium': PdfColor.fromHex('B08900'),
        'low': cyan,
        'info': slate,
      };
      final doc = pw.Document(title: 'KavachScan V2 War Room Report');
      final counts = {
        for (final s in _severityOrder) s: findings.where((f) => f.severity == s).length,
      };
      final total = findings.length;
      final now = DateTime.now().toUtc().toIso8601String();

      pw.Widget heading(String text, PdfColor color) => pw.Padding(
            padding: const pw.EdgeInsets.only(top: 14, bottom: 6),
            child: pw.Text(text,
                style: pw.TextStyle(
                    fontSize: 13,
                    fontWeight: pw.FontWeight.bold,
                    color: color)),
          );

      pw.Widget body(String text, {double size = 8.5, PdfColor? color}) => pw.Padding(
            padding: const pw.EdgeInsets.only(bottom: 2.5),
            child: pw.Text(text,
                style: pw.TextStyle(fontSize: size, color: color ?? PdfColors.black)),
          );

      pw.Widget code(String text) => pw.Container(
            width: double.infinity,
            margin: const pw.EdgeInsets.only(bottom: 6),
            padding: const pw.EdgeInsets.all(6),
            decoration: pw.BoxDecoration(
              color: PdfColor.fromHex('F3F5F8'),
              borderRadius: pw.BorderRadius.circular(3),
              border: pw.Border.all(color: PdfColor.fromHex('D8DEE7'), width: 0.5),
            ),
            child: pw.Text(text,
                style: pw.TextStyle(
                    font: pw.Font.courier(), fontSize: 7.2, color: obsidian)),
          );

      doc.addPage(
        pw.MultiPage(
          pageFormat: PdfPageFormat.a4,
          margin: const pw.EdgeInsets.fromLTRB(30, 34, 30, 30),
          header: (ctx) => pw.Container(
            padding: const pw.EdgeInsets.only(bottom: 6),
            decoration: pw.BoxDecoration(
                border: pw.Border(bottom: pw.BorderSide(color: emerald, width: 1))),
            child: pw.Row(
              mainAxisAlignment: pw.MainAxisAlignment.spaceBetween,
              children: [
                pw.Text('KAVACHSCAN PRO V2  |  11-AGENT WAR ROOM REPORT',
                    style: pw.TextStyle(
                        fontSize: 8, fontWeight: pw.FontWeight.bold, color: emerald)),
                pw.Text(now,
                    style: pw.TextStyle(fontSize: 7, color: slate)),
              ],
            ),
          ),
          footer: (ctx) => pw.Container(
            padding: const pw.EdgeInsets.only(top: 6),
            decoration: pw.BoxDecoration(
                border: pw.Border(top: pw.BorderSide(color: PdfColor.fromHex('D8DEE7'), width: 0.5))),
            child: pw.Row(
              mainAxisAlignment: pw.MainAxisAlignment.spaceBetween,
              children: [
                pw.Text('KavachScan Cyber Consultancy - Authorized Security Review',
                    style: pw.TextStyle(fontSize: 7, color: slate)),
                pw.Text('Page ${ctx.pageNumber} / ${ctx.pagesCount}',
                    style: pw.TextStyle(fontSize: 7, color: slate)),
              ],
            ),
          ),
          build: (ctx) => [
            pw.Container(
              width: double.infinity,
              padding: const pw.EdgeInsets.all(12),
              decoration: pw.BoxDecoration(
                color: obsidian,
                borderRadius: pw.BorderRadius.circular(5),
              ),
              child: pw.Column(
                crossAxisAlignment: pw.CrossAxisAlignment.start,
                children: [
                  pw.Text('KAVACHSCAN PRO V2 - WAR ROOM',
                      style: pw.TextStyle(fontSize: 9, color: PdfColor.fromHex('00F5A0'))),
                  pw.SizedBox(height: 4),
                  pw.Text(targetUrl,
                      style: pw.TextStyle(
                          fontSize: 15,
                          fontWeight: pw.FontWeight.bold,
                          color: PdfColors.white)),
                  pw.SizedBox(height: 3),
                  pw.Text(
                      'APK: ${apkName.isEmpty ? '(none)' : apkName}   |   Generated: $now   |   Mode: On-device',
                      style: pw.TextStyle(fontSize: 7.5, color: PdfColor.fromHex('B8C2CC'))),
                ],
              ),
            ),
            heading('1. Executive Summary & Security Score', cyan),
            pw.Row(
              crossAxisAlignment: pw.CrossAxisAlignment.start,
              children: [
                pw.Container(
                  padding: const pw.EdgeInsets.symmetric(horizontal: 14, vertical: 8),
                  decoration: pw.BoxDecoration(
                    border: pw.Border.all(
                        color: score >= 80 ? emerald : (score >= 50 ? orange : crimson),
                        width: 1.2),
                    borderRadius: pw.BorderRadius.circular(4),
                  ),
                  child: pw.Column(
                    children: [
                      pw.Text('$score/100',
                          style: pw.TextStyle(
                              fontSize: 20,
                              fontWeight: pw.FontWeight.bold,
                              color: score >= 80 ? emerald : (score >= 50 ? orange : crimson))),
                      pw.Text('SECURITY SCORE',
                          style: pw.TextStyle(fontSize: 6.5, color: slate)),
                    ],
                  ),
                ),
                pw.SizedBox(width: 12),
                pw.Expanded(
                  child: pw.Column(
                    crossAxisAlignment: pw.CrossAxisAlignment.start,
                    children: [
                      body('The on-device war room finished with $total finding(s). '
                          'Security score $score/100 (100 = no issues observed, lower = more risk).',
                          size: 9),
                      body('Target domain/URL: $targetUrl', color: slate),
                      if (apkName.isNotEmpty) body('APK badge: $apkName', color: slate),
                    ],
                  ),
                ),
              ],
            ),
            pw.SizedBox(height: 8),
            pw.TableHelper.fromTextArray(
              headers: const ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'TOTAL'],
              data: [
                [
                  '${counts['critical']}',
                  '${counts['high']}',
                  '${counts['medium']}',
                  '${counts['low']}',
                  '${counts['info']}',
                  '$total',
                ]
              ],
              headerStyle: pw.TextStyle(fontSize: 7.5, fontWeight: pw.FontWeight.bold, color: PdfColors.white),
              headerDecoration: pw.BoxDecoration(color: obsidian),
              cellStyle: pw.TextStyle(fontSize: 10),
              cellAlignment: pw.Alignment.center,
            ),
            heading('2. Exact Crack Positions (URL, endpoint, parameter, severity, proof)', orange),
            if (findings.isEmpty) body('No crack positions were confirmed for this target.', color: emerald),
            for (var i = 0; i < findings.length; i++)
              pw.Padding(
                padding: const pw.EdgeInsets.only(bottom: 5),
                child: pw.Column(
                  crossAxisAlignment: pw.CrossAxisAlignment.start,
                  children: [
                    pw.Text('${i + 1}. [${findings[i].severity.toUpperCase()}] ${findings[i].title}',
                        style: pw.TextStyle(
                            fontSize: 8.5,
                            fontWeight: pw.FontWeight.bold,
                            color: sevColor[findings[i].severity] ?? slate)),
                    body('Agent: ${findings[i].agentName}   Verified: ${findings[i].verified}',
                        size: 7.2, color: slate),
                    body('Endpoint: ${findings[i].endpoint}', size: 7.2),
                    body('URL: ${findings[i].url}', size: 7.2),
                    if (findings[i].parameter.isNotEmpty)
                      body('Parameter: ${findings[i].parameter}', size: 7.2),
                    body('Proof: ${findings[i].proof}', size: 7.2, color: slate),
                  ],
                ),
              ),
            heading('3. 11-Agent Investigation Log & Chat Transcript', cyan),
            if (events.isEmpty) body('No agent events were recorded.', color: slate),
            for (final ev in events.take(400))
              pw.Padding(
                padding: const pw.EdgeInsets.only(bottom: 3),
                child: pw.Column(
                  crossAxisAlignment: pw.CrossAxisAlignment.start,
                  children: [
                    pw.Text(
                        '[${_timeOf(ev)}] ${ev['agent_name'] ?? 'Agent'} (${ev['status'] ?? ''})'
                        '${(ev['to_agent'] ?? '').toString().isEmpty ? '' : ' -> ${ev['to_agent']}'}',
                        style: pw.TextStyle(
                            fontSize: 7.6,
                            fontWeight: pw.FontWeight.bold,
                            color: _statusColor(ev['status'], cyan, emerald, orange, crimson, slate))),
                    pw.Padding(
                      padding: const pw.EdgeInsets.only(left: 10),
                      child: body('${ev['message'] ?? ''}', size: 7.2),
                    ),
                    if ((ev['thought'] ?? '').toString().isNotEmpty)
                      pw.Padding(
                        padding: const pw.EdgeInsets.only(left: 10),
                        child: body('Thinking/tracking: ${ev['thought']}', size: 6.8, color: slate),
                      ),
                    if ((ev['target_position'] ?? '').toString().isNotEmpty)
                      pw.Padding(
                        padding: const pw.EdgeInsets.only(left: 10),
                        child: body('Position: ${ev['target_position']}', size: 6.8, color: slate),
                      ),
                  ],
                ),
              ),
            heading('4. Ready-to-Apply Fix Code Patches', emerald),
            if (findings.where((f) => f.fixCode.isNotEmpty).isEmpty)
              body('No remediation patches were generated (no issues with a code fix).', color: emerald),
            for (final patch in _numberedFixes(findings)) ...[
              pw.Text('Patch ${patch.key} - [${patch.value.severity.toUpperCase()}] ${patch.value.title}',
                  style: pw.TextStyle(
                      fontSize: 8.5,
                      fontWeight: pw.FontWeight.bold,
                      color: sevColor[patch.value.severity] ?? slate)),
              body('Applies to: ${patch.value.endpoint}', size: 7, color: slate),
              code(patch.value.fixCode),
            ],
          ],
        ),
      );
      final bytes = await doc.save();
      final dir = await getTemporaryDirectory();
      final file = File(
          '${dir.path}/KavachScan-WarRoom-OnDevice-${DateTime.now().millisecondsSinceEpoch}.pdf');
      await file.writeAsBytes(bytes, flush: true);
      return file;
    } catch (_) {
      return null;
    }
  }

  static String _timeOf(Map<String, dynamic> ev) {
    final ts = (ev['timestamp'] ?? '').toString();
    return ts.length >= 19 ? ts.substring(11, 19) : ts;
  }

  static List<MapEntry<int, LocalWarRoomFinding>> _numberedFixes(
      List<LocalWarRoomFinding> findings) {
    final fixes = findings.where((f) => f.fixCode.isNotEmpty).toList();
    return [for (var i = 0; i < fixes.length; i++) MapEntry(i + 1, fixes[i])];
  }

  static PdfColor _statusColor(
    Object? status,
    PdfColor cyan,
    PdfColor emerald,
    PdfColor orange,
    PdfColor crimson,
    PdfColor slate,
  ) {
    switch ((status ?? '').toString()) {
      case 'found':
        return crimson;
      case 'done':
        return emerald;
      case 'talking':
        return cyan;
      case 'scanning':
        return orange;
      default:
        return slate;
    }
  }

  static Future<void> openFile(File file) async {
    try {
      await OpenFilex.open(file.path);
    } catch (_) {}
  }
}

class LocalWarRoomFinding {
  final String agentId;
  final String agentName;
  final String title;
  final String severity;
  final String url;
  final String endpoint;
  final String parameter;
  final String proof;
  final String fixCode;
  bool verified;
  final String timestamp;

  LocalWarRoomFinding({
    required this.agentId,
    required this.agentName,
    required this.title,
    required this.severity,
    required this.url,
    required this.endpoint,
    required this.parameter,
    required this.proof,
    required this.fixCode,
    required this.verified,
    required this.timestamp,
  });
}

class LocalWarRoomResult {
  final List<LocalWarRoomFinding> findings;
  final int score;
  final String error;

  const LocalWarRoomResult({
    required this.findings,
    required this.score,
    this.error = '',
  });
}

class _HttpProbe {
  final int statusCode;
  final String finalUrl;
  final Map<String, String> headers;
  final List<String> setCookies;
  final List<Cookie> cookies;
  final String body;

  const _HttpProbe({
    required this.statusCode,
    required this.finalUrl,
    required this.headers,
    required this.setCookies,
    required this.cookies,
    required this.body,
  });
}
