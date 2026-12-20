import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;
import 'package:open_filex/open_filex.dart';
import 'package:path_provider/path_provider.dart';

import 'local_war_room_engine.dart';
import 'request_inspector_screen.dart';
import 'theme.dart';

/// v7.1.0 - 11-Agent War Room.
///
/// Streams the Hacktool-all backed war-room engine from the Render backend over
/// SSE (with heartbeats), falls back to polling, and finally to the fully
/// on-device Dart engine if the server cannot be reached.
class AgentWarRoomScreen extends StatefulWidget {
  final String apiBase;
  final String targetUrl;
  final String testToken;
  final String apkName;
  final bool isHindi;

  const AgentWarRoomScreen({
    super.key,
    required this.apiBase,
    required this.targetUrl,
    this.testToken = '',
    this.apkName = '',
    this.isHindi = true,
  });

  @override
  State<AgentWarRoomScreen> createState() => _AgentWarRoomScreenState();
}

class _AgentWarRoomScreenState extends State<AgentWarRoomScreen> {
  final ScrollController _scroll = ScrollController();
  final List<WarRoomEvent> _events = [];
  final List<LocalWarRoomFinding> _localFindings = [];
  final Set<int> _expanded = {};

  late List<WarRoomAgent> _agents;
  final Map<String, String> _statusById = {};
  final Set<String> _alertIds = {};

  http.Client? _sseHttp;
  StreamSubscription<String>? _sseSub;
  Timer? _pollTimer;
  Timer? _watchdog;
  Timer? _retryTimer;

  String? _selectedAgent;
  String? _jobId;
  int _cursor = 0;
  int _score = 0;
  int _wakeAttempt = 0;
  int _reconnectCount = 0;
  int _pollMisses = 0;
  int _runSeq = 0;
  bool _serverJob = false;
  bool _waking = true;
  bool _running = false;
  bool _done = false;
  bool _pdfLoading = false;
  bool _polling = false;
  bool _autoScroll = true;
  DateTime _lastBeat = DateTime.now();
  String _mode = 'waking';
  String _statusError = '';

  @override
  void initState() {
    super.initState();
    _agents = LocalWarRoomEngine.agents
        .map((a) => WarRoomAgent(
              id: a['agent_id'] ?? '',
              name: a['agent_name'] ?? '',
              role: a['role'] ?? '',
              colorHex: a['color'] ?? '#00D9F5',
              cartoon: a['cartoon'] ?? 'shield',
              installed: true,
            ))
        .toList();
    _scroll.addListener(_onScroll);
    WidgetsBinding.instance.addPostFrameCallback((_) => _bootstrap());
  }

  @override
  void dispose() {
    _watchdog?.cancel();
    _pollTimer?.cancel();
    _retryTimer?.cancel();
    _sseSub?.cancel();
    _sseHttp?.close();
    _scroll.dispose();
    super.dispose();
  }

  // ---------------------------------------------------------------------------
  // Connection lifecycle: Render health -> start job -> SSE -> polling -> local
  // ---------------------------------------------------------------------------
  String get _base {
    var b = widget.apiBase.trim();
    while (b.endsWith('/')) {
      b = b.substring(0, b.length - 1);
    }
    return b;
  }

  Future<void> _bootstrap() async {
    if (!mounted) return;
    final seq = ++_runSeq;
    setState(() {
      _waking = true;
      _running = true;
      _done = false;
      _wakeAttempt = 0;
      _reconnectCount = 0;
      _pollMisses = 0;
      _statusError = '';
      _mode = 'waking';
      _events.clear();
      _statusById.clear();
      _alertIds.clear();
      _expanded.clear();
      _cursor = 0;
      _score = 0;
      _serverJob = false;
      _jobId = null;
    });
    if (_base.isEmpty) {
      await _runLocal();
      return;
    }
    final healthy = await _waitForBackend(seq);
    if (!mounted || seq != _runSeq) return;
    if (!healthy) {
      await _runLocal();
      return;
    }
    await _startServerJob(seq);
  }

  Future<bool> _waitForBackend(int seq) async {
    for (var attempt = 1; attempt <= 5; attempt++) {
      if (!mounted || seq != _runSeq) return false;
      setState(() => _wakeAttempt = attempt);
      try {
        final res = await http
            .get(Uri.parse('$_base/api/health'))
            .timeout(const Duration(seconds: 8));
        if (res.statusCode == 200) return true;
      } catch (_) {}
      if (attempt < 5) {
        await Future<void>.delayed(const Duration(seconds: 4));
      }
    }
    return false;
  }

  Future<void> _startServerJob(int seq) async {
    if (!mounted || seq != _runSeq) return;
    setState(() {
      _waking = true;
      _mode = 'waking';
      _statusError = '';
    });
    try {
      final res = await http
          .post(
            Uri.parse('$_base/api/warroom/start'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({
              'target_url': widget.targetUrl,
              'test_token': widget.testToken,
              'apk_name': widget.apkName,
              'authorized_test_account': true,
            }),
          )
          .timeout(const Duration(seconds: 90));
      final decoded = jsonDecode(res.body);
      if (res.statusCode >= 400) {
        final detail = decoded is Map
            ? (decoded['detail'] ?? 'HTTP ${res.statusCode}')
            : 'HTTP ${res.statusCode}';
        throw Exception(detail);
      }
      if (decoded is! Map<String, dynamic>) {
        throw Exception('Unexpected war room response');
      }
      final jobId = (decoded['job_id'] ?? '').toString();
      if (jobId.isEmpty) throw Exception('War room did not return a job id');
      if (!mounted || seq != _runSeq) return;
      setState(() {
        _jobId = jobId;
        _serverJob = true;
        _waking = false;
        _mode = 'sse';
      });
      await _connectStream();
    } catch (e) {
      if (!mounted || seq != _runSeq) return;
      setState(() => _statusError = e.toString().replaceAll('Exception: ', ''));
      await _runLocal();
    }
  }

  Future<void> _connectStream() async {
    if (_jobId == null || _done) return;
    _watchdog?.cancel();
    await _sseSub?.cancel();
    _sseSub = null;
    _sseHttp?.close();
    final client = http.Client();
    _sseHttp = client;
    try {
      final request = http.Request(
        'GET',
        Uri.parse('$_base/api/warroom/stream/$_jobId?since=$_cursor'),
      );
      request.headers['Accept'] = 'text/event-stream';
      request.headers['Cache-Control'] = 'no-cache';
      final response =
          await client.send(request).timeout(const Duration(seconds: 30));
      if (response.statusCode != 200) {
        throw Exception('SSE HTTP ${response.statusCode}');
      }
      _lastBeat = DateTime.now();
      _reconnectCount = 0;
      final buffer = StringBuffer();
      String? eventName;
      _sseSub = response.stream
          .transform(utf8.decoder)
          .transform(const LineSplitter())
          .listen(
        (line) {
          _lastBeat = DateTime.now();
          if (line.isEmpty) {
            final data = buffer.toString().trim();
            buffer.clear();
            final name = eventName;
            eventName = null;
            if (data.isNotEmpty) _handleSsePayload(name, data);
            return;
          }
          if (line.startsWith(':')) return; // heartbeat comment
          if (line.startsWith('event:')) {
            eventName = line.substring(6).trim();
            return;
          }
          if (line.startsWith('data:')) {
            buffer.writeln(line.substring(5).trim());
          }
        },
        onError: (_) => _onStreamLost(),
        onDone: _onStreamLost,
        cancelOnError: true,
      );
      _watchdog = Timer.periodic(const Duration(seconds: 10), (_) {
        if (_done) return;
        if (DateTime.now().difference(_lastBeat) >
            const Duration(seconds: 25)) {
          _onStreamLost();
        }
      });
      if (!mounted) return;
      setState(() {
        _mode = 'sse';
        _polling = false;
      });
    } catch (_) {
      _onStreamLost();
    }
  }

  void _handleSsePayload(String? name, String data) {
    try {
      final decoded = jsonDecode(data);
      if (decoded is Map<String, dynamic>) {
        if (decoded['agent_id'] != null) {
          _appendEvent(WarRoomEvent.fromJson(decoded));
          return;
        }
        if (name == 'done' || decoded.containsKey('job_id')) {
          _finishJob(decoded['score']);
        }
      }
    } catch (_) {}
  }

  void _onStreamLost() {
    if (!mounted || _done) return;
    _watchdog?.cancel();
    _sseSub?.cancel();
    _sseSub = null;
    _retryTimer?.cancel();
    _reconnectCount++;
    if (_reconnectCount <= 3) {
      setState(() => _mode = 'reconnecting');
      _retryTimer = Timer(Duration(seconds: math.min(8, _reconnectCount * 2)), () {
        if (mounted && !_done) _connectStream();
      });
    } else {
      _startPolling();
    }
  }

  void _startPolling() {
    if (_done) return;
    _pollTimer?.cancel();
    setState(() {
      _polling = true;
      _mode = 'polling';
    });
    _pollTick();
    _pollTimer = Timer.periodic(const Duration(seconds: 3), (_) => _pollTick());
  }

  Future<void> _pollTick() async {
    if (_jobId == null || _done) return;
    try {
      final res = await http
          .get(Uri.parse('$_base/api/warroom/events/$_jobId?since=$_cursor'))
          .timeout(const Duration(seconds: 12));
      if (res.statusCode == 404) {
        _pollMisses++;
        if (_pollMisses > 3) {
          _pollTimer?.cancel();
          await _runLocal();
        }
        return;
      }
      _pollMisses = 0;
      if (res.statusCode != 200) return;
      final decoded = jsonDecode(res.body);
      if (decoded is! Map<String, dynamic>) return;
      final events = decoded['events'];
      if (events is List) {
        for (final raw in events) {
          if (raw is Map<String, dynamic>) {
            _appendEvent(WarRoomEvent.fromJson(raw));
          }
        }
      }
      final status = (decoded['status'] ?? '').toString();
      if (status == 'completed' || status == 'failed') {
        _finishJob(decoded['score']);
      }
    } catch (_) {}
  }

  Future<void> _runLocal() async {
    if (!mounted) return;
    final seq = ++_runSeq;
    _watchdog?.cancel();
    _pollTimer?.cancel();
    _retryTimer?.cancel();
    _sseSub?.cancel();
    _sseSub = null;
    setState(() {
      _waking = false;
      _mode = 'local';
      _serverJob = false;
      _running = true;
      _done = false;
      _polling = false;
      _localFindings.clear();
      _events.clear();
      _statusById.clear();
      _alertIds.clear();
      _expanded.clear();
      _cursor = 0;
      _score = 0;
    });
    final result = await LocalWarRoomEngine.run(
      targetUrl: widget.targetUrl,
      apkName: widget.apkName,
      testToken: widget.testToken,
      onEvent: (raw) {
        if (!mounted || seq != _runSeq) return;
        _appendEvent(WarRoomEvent.fromJson(raw));
      },
      onScore: (score) {
        if (mounted && seq == _runSeq) setState(() => _score = score);
      },
    );
    if (!mounted || seq != _runSeq) return;
    setState(() {
      _localFindings
        ..clear()
        ..addAll(result.findings);
      _score = result.score;
      _done = true;
      _running = false;
    });
  }

  void _appendEvent(WarRoomEvent event) {
    if (_events.any((e) => e.index == event.index)) {
      _cursor = math.max(_cursor, event.index + 1);
      return;
    }
    _events.add(event);
    _cursor = math.max(_cursor, event.index + 1);
    _statusById[event.agentId] = event.status;
    if (event.status == 'found') _alertIds.add(event.agentId);
    if (!mounted) return;
    setState(() {});
    _autoScrollToBottom();
  }

  void _finishJob(dynamic score) {
    if (_done) return;
    _watchdog?.cancel();
    _pollTimer?.cancel();
    _sseSub?.cancel();
    _sseSub = null;
    if (!mounted) return;
    setState(() {
      _done = true;
      _running = false;
      if (score is num) _score = score.round();
    });
  }

  // ---------------------------------------------------------------------------
  // Layout helpers
  // ---------------------------------------------------------------------------
  void _onScroll() {
    if (!_scroll.hasClients) return;
    final atBottom =
        _scroll.offset >= _scroll.position.maxScrollExtent - 48;
    if (atBottom != _autoScroll) setState(() => _autoScroll = atBottom);
  }

  void _autoScrollToBottom() {
    if (!_autoScroll) return;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted || !_scroll.hasClients) return;
      _scroll.jumpTo(_scroll.position.maxScrollExtent);
    });
  }

  void _jumpToLive() {
    setState(() => _autoScroll = true);
    if (!_scroll.hasClients) return;
    _scroll.animateTo(
      _scroll.position.maxScrollExtent,
      duration: const Duration(milliseconds: 260),
      curve: Curves.easeOut,
    );
  }

  Color _agentColor(String agentId) {
    final match = _agents.where((a) => a.id == agentId);
    return match.isEmpty ? kCyberCyan : match.first.color;
  }

  // ---------------------------------------------------------------------------
  // v7.3.0 - War Room -> Authorized Request Inspector bridge
  // ---------------------------------------------------------------------------
  String? _endpointFromEvent(WarRoomEvent e) {
    final text = '${e.targetPosition} ${e.message}';
    final match = RegExp(r'https?://[^\s\]\)>,;]+').firstMatch(text);
    if (match == null) return null;
    final url = match
        .group(0)!
        .replaceAll(RegExp(r'[.,;:]+$'), '');
    final uri = Uri.tryParse(url);
    if (uri == null || uri.host.isEmpty) return null;
    return url;
  }

  List<String> _detectedParams(WarRoomEvent e, String url) {
    final out = <String>[];
    final marker =
        RegExp(r'\[(header|cookie|query|offset):([^\]]+)\]');
    for (final m in marker.allMatches(e.targetPosition)) {
      final kind = m.group(1)!;
      final name = m.group(2)!;
      if (kind != 'offset') out.add('$kind:$name');
    }
    final uri = Uri.tryParse(url);
    if (uri != null) {
      for (final key in uri.queryParameters.keys) {
        final tag = 'query:$key';
        if (!out.contains(tag)) out.add(tag);
      }
    }
    return out;
  }

  void _openRequestInspector(WarRoomEvent e) {
    final url = _endpointFromEvent(e);
    if (url == null) return;
    final detected = _detectedParams(e, url);
    final headers = <String, String>{'Accept': 'application/json, */*'};
    final token = widget.testToken.trim();
    if (token.isNotEmpty) headers['Authorization'] = 'Bearer $token';
    for (final param in detected) {
      if (param.startsWith('header:')) {
        headers.putIfAbsent(param.substring(7), () => '');
      } else if (param.startsWith('cookie:')) {
        final name = param.substring(7);
        final existing = headers['Cookie'] ?? '';
        headers['Cookie'] = existing.isEmpty ? '$name=' : '$existing; $name=';
      }
    }
    final query = <String, String>{};
    final uri = Uri.tryParse(url);
    if (uri != null) query.addAll(uri.queryParameters);
    Navigator.of(context).push(
      MaterialPageRoute(
        builder: (_) => RequestInspectorScreen(
          apiBase: widget.apiBase,
          targetUrl: url,
          method: 'GET',
          initialHeaders: headers,
          initialQuery: query,
          detectedParameters: detected,
          warRoomFix: e.fixCode,
          isHindi: widget.isHindi,
        ),
      ),
    );
  }

  int get _doneCount => _agents
      .where((a) => (_statusById[a.id] ?? '') == 'done')
      .length;
  double get _progress => _done
      ? 1.0
      : (_doneCount / math.max(1, _agents.length)).clamp(0.0, 1.0).toDouble();

  String get _modeLabel {
    switch (_mode) {
      case 'sse':
        return 'LIVE SSE';
      case 'polling':
        return 'POLLING FALLBACK';
      case 'local':
        return 'ON-DEVICE';
      case 'reconnecting':
        return 'RECONNECTING';
      default:
        return 'WAKING';
    }
  }

  Color get _modeColor {
    switch (_mode) {
      case 'sse':
        return kElectricEmerald;
      case 'polling':
        return kAlertOrange;
      case 'local':
        return kCyberCyan;
      case 'reconnecting':
        return kAlertOrange;
      default:
        return Colors.white54;
    }
  }

  // ---------------------------------------------------------------------------
  // Build
  // ---------------------------------------------------------------------------
  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: kObsidianBg,
      appBar: AppBar(
        backgroundColor: kMidnightNavy,
        foregroundColor: kElectricEmerald,
        title: const Text(
          '11-Agent War Room',
          style: TextStyle(fontWeight: FontWeight.w900, fontSize: 16),
        ),
        actions: [
          IconButton(
            tooltip: 'Master PoC PDF',
            onPressed: (_done && !_pdfLoading) ? _downloadPdf : null,
            icon: _pdfLoading
                ? const SizedBox(
                    width: 18,
                    height: 18,
                    child: CircularProgressIndicator(
                        strokeWidth: 2, color: kAlertOrange),
                  )
                : const Icon(Icons.picture_as_pdf_rounded),
          ),
        ],
      ),
      body: Column(
        children: [
          _topCard(),
          Expanded(
            child: Stack(
              children: [
                _chatFeed(),
                if (!_autoScroll)
                  Positioned(
                    right: 12,
                    bottom: 12,
                    child: _jumpPill(),
                  ),
              ],
            ),
          ),
          _bottomBar(),
        ],
      ),
    );
  }

  Widget _panel({required Widget child, Color? borderColor, EdgeInsets? padding}) {
    return Container(
      margin: const EdgeInsets.fromLTRB(10, 8, 10, 4),
      padding: padding ?? const EdgeInsets.all(11),
      decoration: BoxDecoration(
        gradient: const LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [Color(0x33142438), Color(0x1A09111C)],
        ),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: borderColor ?? kCyberCyan.withOpacity(0.35)),
      ),
      child: child,
    );
  }

  Widget _topCard() {
    return _panel(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              const Icon(Icons.hub_rounded, size: 16, color: kCyberCyan),
              const SizedBox(width: 6),
              const Expanded(
                child: Text(
                  'Fireteam · 11 Specialists',
                  style: TextStyle(
                      color: Colors.white,
                      fontWeight: FontWeight.w900,
                      fontSize: 12.5),
                ),
              ),
              _chip(_modeLabel, _modeColor),
            ],
          ),
          const SizedBox(height: 3),
          Text(
            widget.targetUrl,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: const TextStyle(
                color: Colors.white54, fontSize: 9.5, fontFamily: 'monospace'),
          ),
          const SizedBox(height: 8),
          if (_waking)
            _wakingBanner()
          else
            LayoutBuilder(
              builder: (context, constraints) {
                final tileWidth = (constraints.maxWidth - 18) / 4;
                return Wrap(
                  spacing: 6,
                  runSpacing: 8,
                  children: [
                    for (final agent in _agents)
                      SizedBox(
                        width: tileWidth,
                        child: _agentTile(agent),
                      ),
                  ],
                );
              },
            ),
          const SizedBox(height: 10),
          Row(
            children: [
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        Expanded(
                          child: ClipRRect(
                            borderRadius: BorderRadius.circular(8),
                            child: LinearProgressIndicator(
                              value: _progress,
                              minHeight: 6,
                              backgroundColor: kGlassSurface,
                              color: _done ? kElectricEmerald : kCyberCyan,
                            ),
                          ),
                        ),
                        const SizedBox(width: 8),
                        Text(
                          '$_doneCount/${_agents.length}',
                          style: const TextStyle(
                              color: Colors.white70,
                              fontSize: 9.5,
                              fontWeight: FontWeight.w800),
                        ),
                      ],
                    ),
                    const SizedBox(height: 5),
                    Text(
                      _selectedAgent == null
                          ? (_done
                              ? 'Audit complete · full transcript ready'
                              : 'Live inter-agent chat & thought stream')
                          : 'Filtered: ${_agentName(_selectedAgent!)} (tap again to clear)',
                      style: const TextStyle(color: Colors.white38, fontSize: 9),
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 12),
              _MiniScoreGauge(score: _score, done: _done),
            ],
          ),
          if (_statusError.isNotEmpty) ...[
            const SizedBox(height: 6),
            Text(
              _statusError,
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(color: kAlertOrange, fontSize: 8.8),
            ),
          ],
        ],
      ),
    );
  }

  String _agentName(String id) =>
      _agents.where((a) => a.id == id).map((a) => a.name).join();

  Widget _wakingBanner() {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 9),
      decoration: BoxDecoration(
        color: kCyberCyan.withOpacity(0.07),
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: kCyberCyan.withOpacity(0.4)),
      ),
      child: Row(
        children: [
          const SizedBox(
            width: 15,
            height: 15,
            child: CircularProgressIndicator(strokeWidth: 2, color: kCyberCyan),
          ),
          const SizedBox(width: 9),
          Expanded(
            child: Text(
              'Waking up Render 11-Agent Engine… (attempt $_wakeAttempt/5)',
              style: const TextStyle(
                  color: kCyberCyan, fontSize: 10, fontWeight: FontWeight.w700),
            ),
          ),
          TextButton(
            onPressed: _runLocal,
            style: TextButton.styleFrom(
              foregroundColor: kElectricEmerald,
              padding: const EdgeInsets.symmetric(horizontal: 6),
              minimumSize: const Size(0, 28),
            ),
            child: const Text('On-device',
                style: TextStyle(fontSize: 9.5, fontWeight: FontWeight.w800)),
          ),
        ],
      ),
    );
  }

  Widget _agentTile(WarRoomAgent agent) {
    final status = _statusById[agent.id] ?? 'idle';
    final active = status == 'thinking' ||
        status == 'scanning' ||
        status == 'talking';
    final selected = _selectedAgent == agent.id;
    final hasAlert = _alertIds.contains(agent.id);
    return GestureDetector(
      onTap: () => setState(() {
        _selectedAgent = selected ? null : agent.id;
      }),
      child: AnimatedContainer(
        duration: const Duration(milliseconds: 180),
        padding: const EdgeInsets.symmetric(vertical: 6, horizontal: 2),
        decoration: BoxDecoration(
          color: selected
              ? agent.color.withOpacity(0.16)
              : kGlassSurface.withOpacity(0.5),
          borderRadius: BorderRadius.circular(12),
          border: Border.all(
            color: selected ? agent.color : Colors.white12,
            width: selected ? 1.4 : 0.8,
          ),
        ),
        child: Column(
          children: [
            Stack(
              clipBehavior: Clip.none,
              children: [
                _PulsingCartoon(
                  color: agent.color,
                  cartoon: agent.cartoon,
                  active: active,
                  size: 38,
                ),
                if (hasAlert)
                  Positioned(
                    top: -3,
                    right: -3,
                    child: Container(
                      width: 15,
                      height: 15,
                      alignment: Alignment.center,
                      decoration: BoxDecoration(
                        color: kAlertCrimson,
                        shape: BoxShape.circle,
                        border: Border.all(color: kObsidianBg, width: 1.2),
                      ),
                      child: const Text(
                        '!',
                        style: TextStyle(
                            color: Colors.white,
                            fontSize: 9,
                            fontWeight: FontWeight.w900),
                      ),
                    ),
                  ),
              ],
            ),
            const SizedBox(height: 4),
            Text(
              agent.name,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              textAlign: TextAlign.center,
              style: const TextStyle(
                  color: Colors.white,
                  fontSize: 8.2,
                  fontWeight: FontWeight.w800),
            ),
            Text(
              agent.role,
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
              textAlign: TextAlign.center,
              style: const TextStyle(
                  color: Colors.white38, fontSize: 6.6, height: 1.15),
            ),
          ],
        ),
      ),
    );
  }

  Widget _chip(String text, Color color) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 3),
      decoration: BoxDecoration(
        color: color.withOpacity(0.15),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: color.withOpacity(0.5)),
      ),
      child: Text(
        text,
        style:
            TextStyle(color: color, fontSize: 8.2, fontWeight: FontWeight.w900),
      ),
    );
  }

  Widget _chatFeed() {
    final visible = _selectedAgent == null
        ? _events
        : _events.where((e) => e.agentId == _selectedAgent).toList();
    if (visible.isEmpty) {
      return Center(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            const Icon(Icons.forum_rounded, color: Colors.white24, size: 34),
            const SizedBox(height: 8),
            Text(
              _waking
                  ? 'Waking up Render 11-Agent Engine…'
                  : 'Agents are connecting. The live chat appears here.',
              style: const TextStyle(color: Colors.white38, fontSize: 10.5),
            ),
          ],
        ),
      );
    }
    return ListView.builder(
      controller: _scroll,
      padding: const EdgeInsets.fromLTRB(10, 6, 10, 16),
      itemCount: visible.length,
      itemBuilder: (context, i) => _bubble(visible[i]),
    );
  }

  Widget _bubble(WarRoomEvent e) {
    final color = _agentColor(e.agentId);
    final expanded = _expanded.contains(e.index);
    final hasDetail =
        e.thought.isNotEmpty || e.targetPosition.isNotEmpty || e.fixCode.isNotEmpty;
    return Container(
      margin: const EdgeInsets.only(bottom: 8),
      padding: const EdgeInsets.all(9),
      decoration: BoxDecoration(
        color: kGlassSurface.withOpacity(0.55),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: color.withOpacity(0.28), width: 0.8),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Container(
                width: 7,
                height: 7,
                decoration: BoxDecoration(color: color, shape: BoxShape.circle),
              ),
              const SizedBox(width: 5),
              Flexible(
                child: Text(
                  e.agentName,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                      color: color,
                      fontSize: 10,
                      fontWeight: FontWeight.w900),
                ),
              ),
              if (e.toAgent.isNotEmpty) ...[
                const SizedBox(width: 4),
                const Icon(Icons.arrow_forward_rounded,
                    size: 10, color: Colors.white38),
                const SizedBox(width: 3),
                Flexible(
                  child: Text(
                    e.toAgent,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                        color: Colors.white70,
                        fontSize: 9,
                        fontWeight: FontWeight.w700),
                  ),
                ),
              ],
              const Spacer(),
              if (e.severity != 'info') ...[
                _severityChip(e.severity),
                const SizedBox(width: 5),
              ],
              Text(
                _time(e.timestamp),
                style: const TextStyle(color: Colors.white30, fontSize: 8),
              ),
            ],
          ),
          const SizedBox(height: 4),
          Text(
            e.message,
            style: const TextStyle(
                color: Colors.white, fontSize: 11, height: 1.3),
          ),
          if (hasDetail) ...[
            const SizedBox(height: 5),
            InkWell(
              onTap: () => setState(() {
                if (!_expanded.remove(e.index)) _expanded.add(e.index);
              }),
              child: Row(
                children: [
                  Icon(
                    expanded
                        ? Icons.expand_less_rounded
                        : Icons.expand_more_rounded,
                    size: 14,
                    color: kCyberCyan,
                  ),
                  Text(
                    'Thinking / Tracking',
                    style: TextStyle(
                        color: kCyberCyan,
                        fontSize: 8.6,
                        fontWeight: FontWeight.w800),
                  ),
                ],
              ),
            ),
            if (expanded) ...[
              if (e.thought.isNotEmpty)
                Padding(
                  padding: const EdgeInsets.only(top: 3),
                  child: Text(
                    e.thought,
                    style: const TextStyle(
                        color: Colors.white60, fontSize: 9.2, height: 1.3),
                  ),
                ),
              if (e.targetPosition.isNotEmpty)
                Padding(
                  padding: const EdgeInsets.only(top: 3),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      const Icon(Icons.my_location_rounded,
                          size: 10, color: kAlertOrange),
                      const SizedBox(width: 3),
                      Expanded(
                        child: Text(
                          e.targetPosition,
                          style: const TextStyle(
                              color: kAlertOrange,
                              fontSize: 8.8,
                              fontFamily: 'monospace',
                              height: 1.3),
                        ),
                      ),
                    ],
                  ),
                ),
              if (e.fixCode.isNotEmpty)
                Container(
                  width: double.infinity,
                  margin: const EdgeInsets.only(top: 5),
                  padding: const EdgeInsets.all(7),
                  decoration: BoxDecoration(
                    color: kObsidianBg,
                    borderRadius: BorderRadius.circular(8),
                    border:
                        Border.all(color: kElectricEmerald.withOpacity(0.35)),
                  ),
                  child: Text(
                    e.fixCode,
                    style: const TextStyle(
                        fontFamily: 'monospace',
                        fontSize: 8.6,
                        color: kElectricEmerald,
                        height: 1.3),
                  ),
                ),
            ],
          ],
          // v7.3.0 - after the audit, every finding can jump into the
          // Authorized Request Inspector & Replay Lab with the URL prefilled.
          if (_done && e.status == 'found' && e.agentId != 'A08' && _endpointFromEvent(e) != null) ...[
            const SizedBox(height: 6),
            SizedBox(
              height: 30,
              child: OutlinedButton.icon(
                onPressed: () => _openRequestInspector(e),
                icon: const Icon(Icons.science_rounded, size: 14),
                label: const Text(
                  '🧪 Open in Tamper Test Lab',
                  style:
                      TextStyle(fontSize: 9.3, fontWeight: FontWeight.w900),
                ),
                style: OutlinedButton.styleFrom(
                  foregroundColor: kCyberCyan,
                  side: BorderSide(color: kCyberCyan.withOpacity(0.55)),
                  padding: const EdgeInsets.symmetric(horizontal: 8),
                ),
              ),
            ),
          ],
        ],
      ),
    );
  }

  Widget _severityChip(String severity) {
    final color = switch (severity) {
      'critical' || 'high' => kAlertCrimson,
      'medium' => kAlertOrange,
      'low' => kCyberCyan,
      _ => Colors.white38,
    };
    return _chip(severity.toUpperCase(), color);
  }

  String _time(String ts) => ts.length >= 19 ? ts.substring(11, 19) : ts;

  Widget _jumpPill() {
    return FilledButton.icon(
      onPressed: _jumpToLive,
      style: FilledButton.styleFrom(
        backgroundColor: kElectricEmerald,
        foregroundColor: kObsidianBg,
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
        minimumSize: const Size(0, 30),
      ),
      icon: const Icon(Icons.arrow_downward_rounded, size: 14),
      label: const Text(
        'Jump to Live',
        style: TextStyle(fontSize: 10, fontWeight: FontWeight.w900),
      ),
    );
  }

  Widget _bottomBar() {
    return Container(
      padding: const EdgeInsets.fromLTRB(10, 7, 10, 10),
      decoration: BoxDecoration(
        color: kMidnightNavy,
        border: Border(top: BorderSide(color: Colors.white.withOpacity(0.08))),
      ),
      child: SafeArea(
        top: false,
        child: SizedBox(
          width: double.infinity,
          height: 45,
          child: ElevatedButton.icon(
            onPressed: (_done && !_pdfLoading) ? _downloadPdf : null,
            icon: _pdfLoading
                ? const SizedBox(
                    width: 16,
                    height: 16,
                    child: CircularProgressIndicator(
                        strokeWidth: 2, color: kObsidianBg),
                  )
                : const Icon(Icons.picture_as_pdf_rounded, size: 18),
            label: Text(
              _pdfLoading
                  ? 'Building master PDF…'
                  : '📄 Download Complete Master PoC PDF',
              style:
                  const TextStyle(fontWeight: FontWeight.w900, fontSize: 12),
            ),
            style: ElevatedButton.styleFrom(
              backgroundColor: kAlertOrange,
              foregroundColor: kObsidianBg,
              disabledBackgroundColor: kAlertOrange.withOpacity(0.25),
              shape: RoundedRectangleBorder(
                  borderRadius: BorderRadius.circular(12)),
            ),
          ),
        ),
      ),
    );
  }

  // ---------------------------------------------------------------------------
  // PDF export
  // ---------------------------------------------------------------------------
  Future<void> _downloadPdf() async {
    if (_pdfLoading) return;
    setState(() => _pdfLoading = true);
    try {
      if (_serverJob && _jobId != null) {
        final res = await http
            .get(Uri.parse('$_base/api/warroom/report/$_jobId'))
            .timeout(const Duration(seconds: 150));
        if (res.statusCode == 200 && _isPdf(res.bodyBytes)) {
          await _saveAndOpen(res.bodyBytes);
          return;
        }
      }
      final file = await LocalWarRoomEngine.exportLocalPdf(
        targetUrl: widget.targetUrl,
        apkName: widget.apkName,
        events: _events.map((e) => e.toJson()).toList(),
        findings: _localFindings,
        score: _score,
      );
      if (file == null) {
        _snack('PDF generation failed on this device.', isError: true);
        return;
      }
      await OpenFilex.open(file.path);
    } catch (e) {
      _snack('PDF export failed: $e', isError: true);
    } finally {
      if (mounted) setState(() => _pdfLoading = false);
    }
  }

  bool _isPdf(Uint8List bytes) =>
      bytes.length > 4 &&
      bytes[0] == 0x25 &&
      bytes[1] == 0x50 &&
      bytes[2] == 0x44 &&
      bytes[3] == 0x46;

  Future<void> _saveAndOpen(Uint8List bytes) async {
    final dir = await getTemporaryDirectory();
    final file = File(
        '${dir.path}/KavachScan-WarRoom-${DateTime.now().millisecondsSinceEpoch}.pdf');
    await file.writeAsBytes(bytes, flush: true);
    await OpenFilex.open(file.path);
  }

  void _snack(String msg, {bool isError = false}) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        backgroundColor: kMidnightNavy,
        content: Text(
          msg,
          style: TextStyle(
              color: isError ? kAlertCrimson : kElectricEmerald, fontSize: 11),
        ),
      ),
    );
  }
}

// -----------------------------------------------------------------------------
// Models
// -----------------------------------------------------------------------------
class WarRoomAgent {
  final String id;
  final String name;
  final String role;
  final String colorHex;
  final String cartoon;
  final bool installed;

  const WarRoomAgent({
    required this.id,
    required this.name,
    required this.role,
    required this.colorHex,
    required this.cartoon,
    required this.installed,
  });

  Color get color {
    try {
      var hex = colorHex.replaceAll('#', '').trim();
      if (hex.length == 6) hex = 'FF$hex';
      return Color(int.parse(hex, radix: 16));
    } catch (_) {
      return kCyberCyan;
    }
  }
}

class WarRoomEvent {
  final int index;
  final String agentId;
  final String agentName;
  final String role;
  final String status;
  final String message;
  final String toAgent;
  final String thought;
  final String targetPosition;
  final String severity;
  final String fixCode;
  final String timestamp;

  const WarRoomEvent({
    required this.index,
    required this.agentId,
    required this.agentName,
    required this.role,
    required this.status,
    required this.message,
    required this.toAgent,
    required this.thought,
    required this.targetPosition,
    required this.severity,
    required this.fixCode,
    required this.timestamp,
  });

  factory WarRoomEvent.fromJson(Map<String, dynamic> json) {
    int idx = 0;
    final raw = json['index'];
    if (raw is int) {
      idx = raw;
    } else if (raw is num) {
      idx = raw.toInt();
    } else {
      idx = int.tryParse((raw ?? '').toString()) ?? 0;
    }
    String str(Object? value) => value == null ? '' : value.toString();
    return WarRoomEvent(
      index: idx,
      agentId: str(json['agent_id']),
      agentName: str(json['agent_name']),
      role: str(json['role']),
      status: str(json['status']),
      message: str(json['message']),
      toAgent: str(json['to_agent']),
      thought: str(json['thought']),
      targetPosition: str(json['target_position']),
      severity: str(json['severity']).isEmpty ? 'info' : str(json['severity']),
      fixCode: str(json['fix_code']),
      timestamp: str(json['timestamp']),
    );
  }

  Map<String, dynamic> toJson() => {
        'index': index,
        'agent_id': agentId,
        'agent_name': agentName,
        'role': role,
        'status': status,
        'message': message,
        'to_agent': toAgent,
        'thought': thought,
        'target_position': targetPosition,
        'severity': severity,
        'fix_code': fixCode,
        'timestamp': timestamp,
      };
}

// -----------------------------------------------------------------------------
// Cartoon agents
// -----------------------------------------------------------------------------
class _PulsingCartoon extends StatefulWidget {
  final Color color;
  final String cartoon;
  final bool active;
  final double size;

  const _PulsingCartoon({
    required this.color,
    required this.cartoon,
    required this.active,
    this.size = 38,
  });

  @override
  State<_PulsingCartoon> createState() => _PulsingCartoonState();
}

class _PulsingCartoonState extends State<_PulsingCartoon>
    with SingleTickerProviderStateMixin {
  late final AnimationController _c = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 1300),
  );

  @override
  void initState() {
    super.initState();
    if (widget.active) _c.repeat();
  }

  @override
  void didUpdateWidget(covariant _PulsingCartoon oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.active && !_c.isAnimating) {
      _c.repeat();
    } else if (!widget.active && _c.isAnimating) {
      _c.stop();
      _c.value = 0;
    }
  }

  @override
  void dispose() {
    _c.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final face = SizedBox(
      width: widget.size,
      height: widget.size,
      child: CustomPaint(
        painter: _CartoonFacePainter(color: widget.color, kind: widget.cartoon),
      ),
    );
    return SizedBox(
      width: widget.size + 12,
      height: widget.size + 12,
      child: AnimatedBuilder(
        animation: _c,
        builder: (context, child) {
          final t = _c.value;
          return Stack(
            alignment: Alignment.center,
            children: [
              if (widget.active)
                Container(
                  width: widget.size + 12 * t,
                  height: widget.size + 12 * t,
                  decoration: BoxDecoration(
                    shape: BoxShape.circle,
                    border: Border.all(
                      color: widget.color.withOpacity(0.65 * (1 - t)),
                      width: 1.5,
                    ),
                  ),
                ),
              child!,
            ],
          );
        },
        child: face,
      ),
    );
  }
}

class _CartoonFacePainter extends CustomPainter {
  final Color color;
  final String kind;

  const _CartoonFacePainter({required this.color, required this.kind});

  @override
  void paint(Canvas canvas, Size size) {
    final center = Offset(size.width / 2, size.height / 2);
    final r = size.width / 2;
    final rect = Rect.fromCircle(center: center, radius: r);

    final body = Paint()
      ..shader = RadialGradient(
        colors: [color.withOpacity(0.95), color.withOpacity(0.45)],
        center: const Alignment(-0.35, -0.4),
        radius: 0.95,
      ).createShader(rect);
    canvas.drawCircle(center, r, body);

    final outline = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = math.max(1.0, r * 0.07)
      ..color = Colors.white.withOpacity(0.75);
    canvas.drawCircle(center, r - 0.8, outline);

    // Eyes
    final eyeWhite = Paint()..color = Colors.white;
    final pupil = Paint()..color = const Color(0xFF06090F);
    final eyeDx = r * 0.34;
    final eyeY = center.dy - r * 0.10;
    canvas.drawCircle(Offset(center.dx - eyeDx, eyeY), r * 0.20, eyeWhite);
    canvas.drawCircle(Offset(center.dx + eyeDx, eyeY), r * 0.20, eyeWhite);
    canvas.drawCircle(Offset(center.dx - eyeDx + r * 0.03, eyeY + r * 0.03), r * 0.09, pupil);
    canvas.drawCircle(Offset(center.dx + eyeDx + r * 0.03, eyeY + r * 0.03), r * 0.09, pupil);

    // Smile
    final smile = Paint()
      ..color = Colors.white
      ..style = PaintingStyle.stroke
      ..strokeWidth = math.max(1.0, r * 0.08)
      ..strokeCap = StrokeCap.round;
    canvas.drawArc(
      Rect.fromCircle(center: center + Offset(0, r * 0.18), radius: r * 0.42),
      0.15 * math.pi,
      0.7 * math.pi,
      false,
      smile,
    );

    // Small role accessory so each cartoon is distinct.
    final accessory = Paint()
      ..color = Colors.white.withOpacity(0.9)
      ..style = PaintingStyle.stroke
      ..strokeWidth = math.max(0.9, r * 0.07)
      ..strokeCap = StrokeCap.round;
    final ax = center.dx;
    final ay = center.dy + r * 0.55;
    switch (kind) {
      case 'radar':
        canvas.drawArc(Rect.fromCircle(center: Offset(ax, ay), radius: r * 0.18), math.pi, math.pi, false, accessory);
        break;
      case 'brain':
        canvas.drawLine(Offset(ax - r * 0.14, ay), Offset(ax + r * 0.14, ay), accessory);
        canvas.drawLine(Offset(ax, ay - r * 0.12), Offset(ax, ay + r * 0.12), accessory);
        break;
      case 'globe':
        canvas.drawCircle(Offset(ax, ay), r * 0.15, accessory);
        canvas.drawLine(Offset(ax - r * 0.15, ay), Offset(ax + r * 0.15, ay), accessory);
        break;
      case 'dns':
        canvas.drawRect(Rect.fromCenter(center: Offset(ax, ay), width: r * 0.3, height: r * 0.1), accessory);
        canvas.drawRect(Rect.fromCenter(center: Offset(ax, ay + r * 0.13), width: r * 0.3, height: r * 0.1), accessory);
        break;
      case 'wave':
        final path = Path()..moveTo(ax - r * 0.18, ay);
        for (var i = 0; i < 4; i++) {
          path.relativeQuadraticBezierTo(r * 0.09, i.isEven ? -r * 0.14 : r * 0.14, r * 0.09, 0);
        }
        canvas.drawPath(path, accessory);
        break;
      case 'key':
        canvas.drawCircle(Offset(ax - r * 0.12, ay), r * 0.08, accessory);
        canvas.drawLine(Offset(ax - r * 0.04, ay), Offset(ax + r * 0.18, ay), accessory);
        canvas.drawLine(Offset(ax + r * 0.10, ay), Offset(ax + r * 0.10, ay + r * 0.07), accessory);
        break;
      case 'box':
        canvas.drawRect(Rect.fromCenter(center: Offset(ax, ay), width: r * 0.3, height: r * 0.24), accessory);
        canvas.drawLine(Offset(ax - r * 0.15, ay - r * 0.04), Offset(ax + r * 0.15, ay - r * 0.04), accessory);
        break;
      case 'shield':
        final path = Path()
          ..moveTo(ax, ay - r * 0.16)
          ..lineTo(ax + r * 0.16, ay - r * 0.08)
          ..lineTo(ax + r * 0.12, ay + r * 0.12)
          ..lineTo(ax, ay + r * 0.18)
          ..lineTo(ax - r * 0.12, ay + r * 0.12)
          ..lineTo(ax - r * 0.16, ay - r * 0.08)
          ..close();
        canvas.drawPath(path, accessory);
        break;
      case 'bug':
        canvas.drawCircle(Offset(ax, ay), r * 0.12, accessory);
        for (final side in [-1, 1]) {
          canvas.drawLine(Offset(ax + side * r * 0.12, ay - r * 0.05), Offset(ax + side * r * 0.2, ay - r * 0.12), accessory);
          canvas.drawLine(Offset(ax + side * r * 0.12, ay + r * 0.05), Offset(ax + side * r * 0.2, ay + r * 0.12), accessory);
        }
        break;
      case 'wrench':
        canvas.drawLine(Offset(ax - r * 0.14, ay + r * 0.12), Offset(ax + r * 0.12, ay - r * 0.12), accessory);
        canvas.drawCircle(Offset(ax + r * 0.14, ay - r * 0.14), r * 0.07, accessory);
        break;
      case 'book':
        canvas.drawRect(Rect.fromCenter(center: Offset(ax, ay), width: r * 0.3, height: r * 0.22), accessory);
        canvas.drawLine(Offset(ax, ay - r * 0.11), Offset(ax, ay + r * 0.11), accessory);
        break;
      default:
        canvas.drawCircle(Offset(ax, ay), r * 0.12, accessory);
    }
  }

  @override
  bool shouldRepaint(covariant _CartoonFacePainter oldDelegate) =>
      oldDelegate.color != color || oldDelegate.kind != kind;
}

// -----------------------------------------------------------------------------
// Circular score gauge
// -----------------------------------------------------------------------------
class _MiniScoreGauge extends StatelessWidget {
  final int score;
  final bool done;

  const _MiniScoreGauge({required this.score, required this.done});

  @override
  Widget build(BuildContext context) {
    final color = !done
        ? Colors.white24
        : (score >= 80
            ? kElectricEmerald
            : (score >= 50 ? kAlertOrange : kAlertCrimson));
    return SizedBox(
      width: 56,
      height: 56,
      child: CustomPaint(
        painter: _MiniGaugePainter(
            progress: done ? (score.clamp(0, 100)) / 100.0 : 0.0, color: color),
        child: Center(
          child: Text(
            done ? '$score' : '--',
            style: TextStyle(
                color: color, fontSize: 15, fontWeight: FontWeight.w900),
          ),
        ),
      ),
    );
  }
}

class _MiniGaugePainter extends CustomPainter {
  final double progress;
  final Color color;

  const _MiniGaugePainter({required this.progress, required this.color});

  @override
  void paint(Canvas canvas, Size size) {
    final center = Offset(size.width / 2, size.height / 2);
    final radius = (size.shortestSide - 6) / 2;
    canvas.drawCircle(
      center,
      radius,
      Paint()
        ..color = Colors.white.withOpacity(0.08)
        ..style = PaintingStyle.stroke
        ..strokeWidth = 5,
    );
    if (progress <= 0) return;
    canvas.drawArc(
      Rect.fromCircle(center: center, radius: radius),
      -math.pi / 2,
      2 * math.pi * progress.clamp(0.0, 1.0),
      false,
      Paint()
        ..color = color
        ..style = PaintingStyle.stroke
        ..strokeWidth = 5
        ..strokeCap = StrokeCap.round,
    );
  }

  @override
  bool shouldRepaint(covariant _MiniGaugePainter oldDelegate) =>
      oldDelegate.progress != progress || oldDelegate.color != color;
}
