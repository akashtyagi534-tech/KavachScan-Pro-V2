import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;

import 'theme.dart';

/// v7.3.0 - Authorized Request Inspector & Replay Lab.
///
/// Opened from a War Room finding. The user edits their own test request
/// (headers, JSON body, query parameters), replays it against the authorized
/// target and compares the original vs modified response. If the server
/// accepts a changed business value, the screen flags a potential server-side
/// validation gap and shows a ready-to-apply fix patch.
///
/// Guardrails: only http(s) targets, only the client's own token, an explicit
/// authorization checkbox before any modified replay, and no MITM/proxy hooks.
class RequestInspectorScreen extends StatefulWidget {
  final String apiBase;
  final String targetUrl;
  final String method;
  final Map<String, String> initialHeaders;
  final Map<String, String> initialQuery;
  final String initialBody;
  final List<String> detectedParameters;
  final String warRoomFix;
  final bool isHindi;

  const RequestInspectorScreen({
    super.key,
    required this.apiBase,
    required this.targetUrl,
    this.method = 'GET',
    this.initialHeaders = const {},
    this.initialQuery = const {},
    this.initialBody = '',
    this.detectedParameters = const [],
    this.warRoomFix = '',
    this.isHindi = true,
  });

  @override
  State<RequestInspectorScreen> createState() => _RequestInspectorScreenState();
}

class _RequestInspectorScreenState extends State<RequestInspectorScreen> {
  static const List<String> _methods = [
    'GET',
    'POST',
    'PUT',
    'PATCH',
    'DELETE',
    'HEAD',
    'OPTIONS',
  ];

  static const List<String> _sensitiveNames = [
    'price',
    'amount',
    'coins',
    'balance',
    'wallet',
    'credit',
    'discount',
    'quantity',
    'total',
    'role',
    'admin',
    'user_id',
    'userid',
    'is_admin',
    'permission',
  ];

  late final TextEditingController _urlCtrl;
  late final TextEditingController _bodyCtrl;
  late String _method;
  final List<_KVRow> _headerRows = [];
  final List<_KVRow> _queryRows = [];

  bool authorized = false;
  bool _sendingOriginal = false;
  late final String _originalUrl;
  late final String _originalMethod;
  late final Map<String, String> _originalHeaders;
  late final Map<String, String> _originalQuery;
  late final String _originalBody;
  bool _sendingModified = false;
  _ReplayResult? _original;
  _ReplayResult? _modified;
  List<String> _responseDiff = const [];
  bool _gapDetected = false;
  String _gapReason = '';
  List<String> _changedKeys = const [];
  Map<String, String> _originalSnapshot = const {};
  String? _editorError;

  bool get hi => widget.isHindi;

  @override
  void initState() {
    super.initState();
    _urlCtrl = TextEditingController(text: widget.targetUrl);
    _bodyCtrl = TextEditingController(text: widget.initialBody);
    _method = _methods.contains(widget.method.toUpperCase())
        ? widget.method.toUpperCase()
        : 'GET';
    widget.initialHeaders.forEach((k, v) {
      if (k.trim().isEmpty) return;
      _headerRows.add(_KVRow(k, v));
    });
    if (!_headerRows.any((r) => r.keyCtrl.text.toLowerCase() == 'accept')) {
      _headerRows.add(_KVRow('Accept', 'application/json, */*'));
    }
    widget.initialQuery.forEach((k, v) {
      if (k.trim().isEmpty) return;
      _queryRows.add(_KVRow(k, v));
    });
    _originalUrl = _urlCtrl.text.trim();
    _originalMethod = _method;
    _originalHeaders = _rowsToMap(_headerRows);
    _originalQuery = _rowsToMap(_queryRows);
    _originalBody = _bodyCtrl.text;
    _originalSnapshot = _snapshot();
    WidgetsBinding.instance.addPostFrameCallback((_) => _sendOriginal());
  }

  @override
  void dispose() {
    _urlCtrl.dispose();
    _bodyCtrl.dispose();
    for (final row in _headerRows) {
      row.dispose();
    }
    for (final row in _queryRows) {
      row.dispose();
    }
    super.dispose();
  }

  // ---------------------------------------------------------------------------
  // Request plumbing
  // ---------------------------------------------------------------------------
  Map<String, String> _rowsToMap(List<_KVRow> rows) {
    final out = <String, String>{};
    for (final row in rows) {
      final key = row.keyCtrl.text.trim();
      if (key.isEmpty) continue;
      out[key] = row.valueCtrl.text.trim();
    }
    return out;
  }

  Map<String, String> _snapshot() {
    final headers = _rowsToMap(_headerRows);
    final query = _rowsToMap(_queryRows);
    final body = _bodyCtrl.text;
    final out = <String, String>{};
    headers.forEach((k, v) => out['header:$k'] = v);
    query.forEach((k, v) => out['query:$k'] = v);
    final fields = _flattenBody(body);
    if (fields.isEmpty) {
      out['body'] = body.trim();
    } else {
      fields.forEach((k, v) => out['body:$k'] = v);
    }
    return out;
  }

  Map<String, String> _flattenBody(String body) {
    final text = body.trim();
    if (text.isEmpty) return {};
    try {
      final decoded = jsonDecode(text);
      final out = <String, String>{};
      _flatten('', decoded, out);
      return out;
    } catch (_) {
      return {};
    }
  }

  void _flatten(String prefix, Object? value, Map<String, String> out) {
    if (value is Map) {
      value.forEach((k, v) => _flatten(prefix.isEmpty ? '$k' : '$prefix.$k', v, out));
    } else if (value is List) {
      for (var i = 0; i < value.length; i++) {
        _flatten('$prefix[$i]', value[i], out);
      }
    } else {
      out[prefix] = value == null ? 'null' : value.toString();
    }
  }

  Uri _buildUri(String raw, Map<String, String> extraQuery) {
    var text = raw.trim();
    if (!text.contains('://')) text = 'https://$text';
    final base = Uri.parse(text);
    final merged = <String, String>{...base.queryParameters};
    extraQuery.forEach((k, v) {
      if (k.trim().isNotEmpty) merged[k.trim()] = v;
    });
    if (merged.isEmpty) return base;
    return base.replace(queryParameters: merged);
  }

  Future<_ReplayResult> _perform({
    required String url,
    required String method,
    required Map<String, String> headers,
    required Map<String, String> query,
    required String body,
  }) async {
    final watch = Stopwatch()..start();
    final client = http.Client();
    try {
      final uri = _buildUri(url, query);
      final request = http.Request(method, uri);
      headers.forEach((k, v) {
        if (k.trim().isNotEmpty) request.headers[k.trim()] = v;
      });
      if (body.trim().isNotEmpty) request.body = body;
      final streamed =
          await client.send(request).timeout(const Duration(seconds: 25));
      final response = await http.Response.fromStream(streamed)
          .timeout(const Duration(seconds: 25));
      watch.stop();
      return _ReplayResult(
        statusCode: response.statusCode,
        elapsedMs: watch.elapsedMilliseconds,
        headers: response.headers,
        body: response.body,
        sentUrl: uri.toString(),
        sentMethod: method,
      );
    } catch (e) {
      watch.stop();
      return _ReplayResult(
        statusCode: 0,
        elapsedMs: watch.elapsedMilliseconds,
        headers: const {},
        body: '',
        sentUrl: url,
        sentMethod: method,
        error: e.toString().replaceAll('Exception: ', ''),
      );
    } finally {
      client.close();
    }
  }

  Future<void> _sendOriginal() async {
    if (_sendingOriginal) return;
    setState(() {
      _sendingOriginal = true;
      _editorError = null;
    });
    final res = await _perform(
      url: _originalUrl,
      method: _originalMethod,
      headers: _originalHeaders,
      query: _originalQuery,
      body: _originalBody,
    );
    if (!mounted) return;
    setState(() {
      _original = res;
      _sendingOriginal = false;
    });
  }

  Future<void> _sendModified() async {
    if (!authorized) {
      setState(() => _editorError = hi
          ? 'Pehle authorization checkbox tick karein.'
          : 'Tick the authorization checkbox first.');
      return;
    }
    final rawUrl = _urlCtrl.text.trim();
    final parsedUrl =
        Uri.tryParse(rawUrl.contains('://') ? rawUrl : 'https://$rawUrl');
    if (parsedUrl == null ||
        parsedUrl.host.isEmpty ||
        !(parsedUrl.scheme == 'http' || parsedUrl.scheme == 'https')) {
      setState(() => _editorError = hi
          ? 'Sirf valid http(s) authorized target URL chalega.'
          : 'Only a valid http(s) authorized target URL is allowed.');
      return;
    }
    final body = _bodyCtrl.text.trim();
    if (body.isNotEmpty) {
      try {
        jsonDecode(body);
      } catch (_) {
        setState(() => _editorError = hi
            ? 'JSON body valid nahi hai - pehle sahi karein.'
            : 'The JSON body is invalid - fix it first.');
        return;
      }
    }
    setState(() {
      _sendingModified = true;
      _editorError = null;
      _modified = null;
      _gapDetected = false;
      _gapReason = '';
      _responseDiff = const [];
      _changedKeys = const [];
    });
    final res = await _perform(
      url: _urlCtrl.text.trim(),
      method: _method,
      headers: _rowsToMap(_headerRows),
      query: _rowsToMap(_queryRows),
      body: _bodyCtrl.text,
    );
    if (!mounted) return;
    final modifiedSnapshot = _snapshot();
    final changed = <String>[
      ..._originalSnapshot.keys,
      ...modifiedSnapshot.keys,
    ]
        .where((k) => (_originalSnapshot[k] ?? '') != (modifiedSnapshot[k] ?? ''))
        .toSet()
        .toList()
      ..sort();
    final diff = _diffResponses(_original?.body ?? '', res.body);
    final accepted = res.statusCode >= 200 && res.statusCode < 300;
    final originalFailed =
        _original == null || _original!.statusCode >= 400 || _original!.statusCode == 0;
    final sentValues = _changedValues(changed, modifiedSnapshot);
    final reflected = sentValues.any((v) =>
        v.trim().length >= 2 && res.body.toLowerCase().contains(v.trim().toLowerCase()));
    final sensitive = changed.any((k) => _sensitiveNames
        .any((name) => k.toLowerCase().contains(name)));
    final gap = accepted &&
        changed.isNotEmpty &&
        (_original == null || originalFailed || reflected || sensitive);
    setState(() {
      _modified = res;
      _sendingModified = false;
      _changedKeys = changed;
      _responseDiff = diff;
      _gapDetected = gap;
      if (gap) {
        final reasons = <String>[
          if (accepted) hi ? 'Server ne modified request accept ki (HTTP ${res.statusCode})' : 'Server accepted the modified request (HTTP ${res.statusCode})',
          if (reflected) hi ? 'Bheja hua value response me reflect hua' : 'The sent value is reflected in the response',
          if (sensitive) hi ? 'Business-critical field (price/coins/role) change hua' : 'A business-critical field (price/coins/role) changed',
          if (originalFailed) hi ? 'Original request fail ho raha tha par modified pass ho gaya' : 'The original request failed but the modified one passed',
        ];
        _gapReason = reasons.join(' • ');
      }
    });
  }

  List<String> _changedValues(List<String> changedKeys, Map<String, String> modified) {
    return [
      for (final key in changedKeys)
        if ((modified[key] ?? '').trim().isNotEmpty) modified[key]!,
    ];
  }

  List<String> _diffResponses(String original, String modified) {
    try {
      final a = jsonDecode(original);
      final b = jsonDecode(modified);
      final fa = <String, String>{};
      final fb = <String, String>{};
      _flatten('', a, fa);
      _flatten('', b, fb);
      final keys = <String>{...fa.keys, ...fb.keys}.toList()..sort();
      final out = <String>[];
      for (final key in keys) {
        if (!fa.containsKey(key)) {
          out.add('+ $key = ${fb[key]}');
        } else if (!fb.containsKey(key)) {
          out.add('- $key = ${fa[key]}');
        } else if (fa[key] != fb[key]) {
          out.add('~ $key: ${fa[key]} -> ${fb[key]}');
        }
      }
      return out;
    } catch (_) {
      if (original.trim() == modified.trim()) return const [];
      return [
        '~ response body changed (${original.length} -> ${modified.length} chars)',
      ];
    }
  }

  String _pretty(String body) {
    final text = body.trim();
    if (text.isEmpty) return '(empty)';
    try {
      final pretty =
          const JsonEncoder.withIndent('  ').convert(jsonDecode(text));
      return pretty.length > 20000
          ? '${pretty.substring(0, 20000)}\n…truncated'
          : pretty;
    } catch (_) {
      return body.length > 20000 ? '${body.substring(0, 20000)}\n…truncated' : body;
    }
  }

  String _fixCode() {
    final specific = widget.warRoomFix.trim();
    final generic = hi
        ? '''# FastAPI - client values par kabhi bharosa na karein
from pydantic import BaseModel, Field

class PurchaseIn(BaseModel):
    item_id: int
    amount: float = Field(gt=0)
    coins: int = Field(ge=0)

@app.post("/api/purchase")
def purchase(payload: PurchaseIn, user=Depends(current_user)):
    # Price server-side recompute karo, client ke amount ko ignore karo
    price = DB.item_price(payload.item_id)
    if abs(payload.amount - price) > 0.01:
        raise HTTPException(400, "amount mismatch")
    if payload.coins > user.coins:
        raise HTTPException(400, "insufficient coins")
    # Role/admin sirf server-side session se lo
    if not user.is_admin:
        raise HTTPException(403, "admin only")
    return DB.apply_purchase(user.id, payload.item_id, price)'''
        : '''# FastAPI - never trust client-supplied values
from pydantic import BaseModel, Field

class PurchaseIn(BaseModel):
    item_id: int
    amount: float = Field(gt=0)
    coins: int = Field(ge=0)

@app.post("/api/purchase")
def purchase(payload: PurchaseIn, user=Depends(current_user)):
    # Recompute the price server-side; ignore the client's amount
    price = DB.item_price(payload.item_id)
    if abs(payload.amount - price) > 0.01:
        raise HTTPException(400, "amount mismatch")
    if payload.coins > user.coins:
        raise HTTPException(400, "insufficient coins")
    # Role/admin always comes from the server-side session
    if not user.is_admin:
        raise HTTPException(403, "admin only")
    return DB.apply_purchase(user.id, payload.item_id, price)''';
    if (specific.isEmpty) return generic;
    return '$specific\n\n# --- Generic server-side validation patch ---\n$generic';
  }

  // ---------------------------------------------------------------------------
  // UI
  // ---------------------------------------------------------------------------
  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: kObsidianBg,
      appBar: AppBar(
        backgroundColor: kMidnightNavy,
        foregroundColor: kCyberCyan,
        title: const Text(
          '🧪 Tamper Test Lab',
          style: TextStyle(fontWeight: FontWeight.w900, fontSize: 16),
        ),
      ),
      body: ListView(
        padding: const EdgeInsets.fromLTRB(14, 12, 14, 30),
        children: [
          _guardrailBanner(),
          const SizedBox(height: 12),
          _editorCard(),
          const SizedBox(height: 12),
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Expanded(
                child: _responseCard(
                  'ORIGINAL',
                  _original,
                  kCyberCyan,
                  _sendingOriginal,
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: _responseCard(
                  'MODIFIED',
                  _modified,
                  kAlertOrange,
                  _sendingModified,
                ),
              ),
            ],
          ),
          if (_responseDiff.isNotEmpty) ...[
            const SizedBox(height: 12),
            _diffCard(),
          ],
          if (_gapDetected) ...[
            const SizedBox(height: 12),
            _gapCard(),
          ],
          const SizedBox(height: 12),
          _fixCard(),
        ],
      ),
    );
  }

  Widget _panel({
    required Widget child,
    Color border = kGlassSurface,
    EdgeInsets padding = const EdgeInsets.all(12),
  }) {
    return Container(
      width: double.infinity,
      padding: padding,
      decoration: BoxDecoration(
        gradient: const LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [Color(0x33142438), Color(0x1A09111C)],
        ),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: border, width: 1.0),
      ),
      child: child,
    );
  }

  Widget _sectionLabel(String text, Color color) => Padding(
        padding: const EdgeInsets.only(bottom: 6),
        child: Text(
          text,
          style: TextStyle(
              color: color, fontSize: 10.5, fontWeight: FontWeight.w900),
        ),
      );

  Widget _guardrailBanner() {
    return _panel(
      border: kAlertOrange.withOpacity(0.6),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Icon(Icons.gpp_good_rounded, color: kAlertOrange, size: 17),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              hi
                  ? 'Sirf apne authorized target aur apne khud ke test token/session par replay karein. Koi MITM hooking ya third-party app tampering nahi hoti.'
                  : 'Replay only against your authorized target and your own test token/session. No MITM hooking or third-party app tampering is performed.',
              style: const TextStyle(
                  color: Colors.white70, fontSize: 10, height: 1.35),
            ),
          ),
        ],
      ),
    );
  }

  Widget _editorCard() {
    return _panel(
      border: kCyberCyan.withOpacity(0.45),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              const Icon(Icons.edit_note_rounded, color: kCyberCyan, size: 18),
              const SizedBox(width: 6),
              const Expanded(
                child: Text(
                  'Request Editor (your test request)',
                  style: TextStyle(
                      color: Colors.white,
                      fontSize: 12.5,
                      fontWeight: FontWeight.w900),
                ),
              ),
              _chip(_method, kElectricEmerald),
            ],
          ),
          const SizedBox(height: 10),
          Row(
            children: [
              SizedBox(
                width: 104,
                child: DropdownButtonFormField<String>(
                  value: _method,
                  dropdownColor: kMidnightNavy,
                  style: const TextStyle(
                      fontSize: 11.5,
                      color: kElectricEmerald,
                      fontWeight: FontWeight.w800),
                  decoration: const InputDecoration(
                    isDense: true,
                    border: OutlineInputBorder(),
                    contentPadding:
                        EdgeInsets.symmetric(horizontal: 8, vertical: 10),
                  ),
                  items: _methods
                      .map((m) => DropdownMenuItem(
                            value: m,
                            child: Text(m),
                          ))
                      .toList(),
                  onChanged: (v) => setState(() => _method = v ?? 'GET'),
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: TextField(
                  controller: _urlCtrl,
                  keyboardType: TextInputType.url,
                  style: const TextStyle(fontSize: 11.5),
                  decoration: const InputDecoration(
                    labelText: 'Authorized target URL',
                    isDense: true,
                    border: OutlineInputBorder(),
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 12),
          Row(
            children: [
              Expanded(child: _sectionLabel('HEADERS (Bearer / Cookie)', kCyberCyan)),
              _addButton(onTap: () => setState(() => _headerRows.add(_KVRow('', '')))),
            ],
          ),
          for (final row in _headerRows)
            _kvEditor(
              row,
              keyHint: 'Header',
              valueHint: 'Value',
              onRemove: () => setState(() {
                _headerRows.remove(row);
                row.dispose();
              }),
            ),
          const SizedBox(height: 10),
          Row(
            children: [
              Expanded(child: _sectionLabel('QUERY PARAMETERS', kAlertOrange)),
              _addButton(onTap: () => setState(() => _queryRows.add(_KVRow('', '')))),
            ],
          ),
          for (final row in _queryRows)
            _kvEditor(
              row,
              keyHint: 'Param',
              valueHint: 'Value',
              onRemove: () => setState(() {
                _queryRows.remove(row);
                row.dispose();
              }),
            ),
          const SizedBox(height: 10),
          _sectionLabel('JSON BODY (optional)', kElectricEmerald),
          TextField(
            controller: _bodyCtrl,
            minLines: 4,
            maxLines: 10,
            style: const TextStyle(
                fontSize: 11, fontFamily: 'monospace', height: 1.3),
            decoration: const InputDecoration(
              hintText: '{\n  "amount": 1,\n  "coins": 500\n}',
              border: OutlineInputBorder(),
              isDense: true,
            ),
          ),
          if (widget.detectedParameters.isNotEmpty) ...[
            const SizedBox(height: 8),
            Wrap(
              spacing: 5,
              runSpacing: 5,
              children: [
                for (final p in widget.detectedParameters.take(8))
                  _chip(p, kCyberCyan),
              ],
            ),
          ],
          const SizedBox(height: 10),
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
              style: const TextStyle(color: Colors.white70, fontSize: 10.5),
            ),
          ),
          if (_editorError != null) ...[
            const SizedBox(height: 4),
            Text(_editorError!,
                style: const TextStyle(color: kAlertCrimson, fontSize: 10)),
          ],
          const SizedBox(height: 8),
          SizedBox(
            width: double.infinity,
            height: 46,
            child: ElevatedButton.icon(
              onPressed: _sendingModified ? null : _sendModified,
              style: ElevatedButton.styleFrom(
                backgroundColor: kAlertOrange,
                foregroundColor: kObsidianBg,
                shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(12)),
              ),
              icon: _sendingModified
                  ? const SizedBox(
                      width: 16,
                      height: 16,
                      child: CircularProgressIndicator(
                          strokeWidth: 2, color: kObsidianBg),
                    )
                  : const Icon(Icons.send_rounded, size: 17),
              label: Text(
                _sendingModified
                    ? 'SENDING…'
                    : 'Send Modified Request',
                style: const TextStyle(
                    fontWeight: FontWeight.w900, fontSize: 12.5),
              ),
            ),
          ),
          const SizedBox(height: 6),
          TextButton.icon(
            onPressed: _sendingOriginal ? null : _sendOriginal,
            icon: const Icon(Icons.refresh_rounded, size: 15),
            label: const Text('Re-capture Original Response',
                style: TextStyle(fontSize: 10)),
            style: TextButton.styleFrom(foregroundColor: kCyberCyan),
          ),
        ],
      ),
    );
  }

  Widget _addButton({required VoidCallback onTap}) {
    return InkWell(
      onTap: onTap,
      borderRadius: BorderRadius.circular(8),
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 3),
        decoration: BoxDecoration(
          borderRadius: BorderRadius.circular(8),
          border: Border.all(color: kElectricEmerald.withOpacity(0.6)),
        ),
        child: const Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(Icons.add_rounded, size: 12, color: kElectricEmerald),
            Text('Add',
                style: TextStyle(
                    color: kElectricEmerald,
                    fontSize: 9,
                    fontWeight: FontWeight.w800)),
          ],
        ),
      ),
    );
  }

  Widget _kvEditor(
    _KVRow row, {
    required String keyHint,
    required String valueHint,
    required VoidCallback onRemove,
  }) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 6),
      child: Row(
        children: [
          Expanded(
            flex: 4,
            child: TextField(
              controller: row.keyCtrl,
              style: const TextStyle(fontSize: 11, fontFamily: 'monospace'),
              decoration: InputDecoration(
                hintText: keyHint,
                isDense: true,
                border: const OutlineInputBorder(),
                contentPadding:
                    const EdgeInsets.symmetric(horizontal: 8, vertical: 9),
              ),
            ),
          ),
          const SizedBox(width: 6),
          Expanded(
            flex: 6,
            child: TextField(
              controller: row.valueCtrl,
              style: const TextStyle(fontSize: 11, fontFamily: 'monospace'),
              decoration: InputDecoration(
                hintText: valueHint,
                isDense: true,
                border: const OutlineInputBorder(),
                contentPadding:
                    const EdgeInsets.symmetric(horizontal: 8, vertical: 9),
              ),
            ),
          ),
          IconButton(
            onPressed: onRemove,
            icon: const Icon(Icons.close_rounded,
                size: 15, color: Colors.white38),
            padding: EdgeInsets.zero,
            constraints: const BoxConstraints(minWidth: 28, minHeight: 28),
          ),
        ],
      ),
    );
  }

  Widget _responseCard(
      String title, _ReplayResult? res, Color color, bool loading) {
    final statusColor = res == null
        ? Colors.white24
        : (res.statusCode >= 200 && res.statusCode < 300
            ? kElectricEmerald
            : (res.statusCode >= 300 && res.statusCode < 400
                ? kCyberCyan
                : (res.statusCode >= 400 && res.statusCode < 500
                    ? kAlertOrange
                    : kAlertCrimson)));
    return _panel(
      border: color.withOpacity(0.45),
      padding: const EdgeInsets.all(9),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Text(title,
                  style: TextStyle(
                      color: color, fontSize: 9.5, fontWeight: FontWeight.w900)),
              const Spacer(),
              if (res != null)
                Text('${res.elapsedMs} ms',
                    style:
                        const TextStyle(color: Colors.white38, fontSize: 8)),
            ],
          ),
          const SizedBox(height: 5),
          if (loading)
            const Padding(
              padding: EdgeInsets.symmetric(vertical: 18),
              child: Center(
                child: SizedBox(
                  width: 16,
                  height: 16,
                  child: CircularProgressIndicator(
                      strokeWidth: 2, color: kCyberCyan),
                ),
              ),
            )
          else if (res == null)
            const Padding(
              padding: EdgeInsets.symmetric(vertical: 18),
              child: Text('Not sent yet',
                  style: TextStyle(color: Colors.white30, fontSize: 9.5)),
            )
          else ...[
            Wrap(
              spacing: 4,
              runSpacing: 4,
              children: [
                _chip(
                  res.statusCode == 0 ? 'ERROR' : 'HTTP ${res.statusCode}',
                  statusColor,
                ),
                _chip('${res.elapsedMs} ms', Colors.white38),
              ],
            ),
            const SizedBox(height: 6),
            SizedBox(
              height: 190,
              child: SingleChildScrollView(
                child: SelectableText(
                  res.error.isNotEmpty ? res.error : _pretty(res.body),
                  style: const TextStyle(
                      color: Colors.white70,
                      fontSize: 8.6,
                      fontFamily: 'monospace',
                      height: 1.3),
                ),
              ),
            ),
          ],
        ],
      ),
    );
  }

  Widget _diffCard() {
    return _panel(
      border: kCyberCyan.withOpacity(0.45),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              const Icon(Icons.compare_arrows_rounded,
                  size: 16, color: kCyberCyan),
              const SizedBox(width: 6),
              const Text('JSON Response Diff (original vs modified)',
                  style: TextStyle(
                      color: kCyberCyan,
                      fontSize: 10.5,
                      fontWeight: FontWeight.w900)),
            ],
          ),
          const SizedBox(height: 6),
          Container(
            width: double.infinity,
            constraints: const BoxConstraints(maxHeight: 160),
            padding: const EdgeInsets.all(8),
            decoration: BoxDecoration(
              color: kObsidianBg,
              borderRadius: BorderRadius.circular(8),
              border: Border.all(color: Colors.white12),
            ),
            child: SingleChildScrollView(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  for (final line in _responseDiff.take(80))
                    Text(
                      line,
                      style: TextStyle(
                        fontFamily: 'monospace',
                        fontSize: 8.6,
                        height: 1.3,
                        color: line.startsWith('+')
                            ? kElectricEmerald
                            : (line.startsWith('-')
                                ? kAlertCrimson
                                : kAlertOrange),
                      ),
                    ),
                ],
              ),
            ),
          ),
          if (_changedKeys.isNotEmpty) ...[
            const SizedBox(height: 6),
            Text('Changed request fields: ${_changedKeys.take(6).join(', ')}',
                style:
                    const TextStyle(color: Colors.white38, fontSize: 8.6)),
          ],
        ],
      ),
    );
  }

  Widget _gapCard() {
    return _panel(
      border: kAlertCrimson,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              const Icon(Icons.warning_amber_rounded,
                  color: kAlertCrimson, size: 18),
              const SizedBox(width: 6),
              Expanded(
                child: Text(
                  'Potential Server-Side Validation Gap',
                  style: TextStyle(
                      color: kAlertCrimson,
                      fontSize: 12.5,
                      fontWeight: FontWeight.w900),
                ),
              ),
            ],
          ),
          const SizedBox(height: 6),
          Text(
            _gapReason.isEmpty
                ? (hi
                    ? 'Server ne modified value accept ki.'
                    : 'The server accepted a modified value.')
                : _gapReason,
            style: const TextStyle(
                color: Colors.white70, fontSize: 10, height: 1.35),
          ),
        ],
      ),
    );
  }

  Widget _fixCard() {
    return _panel(
      border: kElectricEmerald.withOpacity(0.5),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              const Icon(Icons.build_rounded,
                  size: 16, color: kElectricEmerald),
              const SizedBox(width: 6),
              Text(
                _gapDetected ? 'Fix Code Patch (apply server-side)' : 'Suggested Fix Patch',
                style: const TextStyle(
                    color: kElectricEmerald,
                    fontSize: 10.5,
                    fontWeight: FontWeight.w900),
              ),
            ],
          ),
          const SizedBox(height: 6),
          Container(
            width: double.infinity,
            padding: const EdgeInsets.all(8),
            decoration: BoxDecoration(
              color: kObsidianBg,
              borderRadius: BorderRadius.circular(8),
              border: Border.all(color: kElectricEmerald.withOpacity(0.35)),
            ),
            child: SelectableText(
              _fixCode(),
              style: const TextStyle(
                  fontFamily: 'monospace',
                  fontSize: 8.6,
                  height: 1.35,
                  color: kElectricEmerald),
            ),
          ),
        ],
      ),
    );
  }

  Widget _chip(String text, Color color) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
      decoration: BoxDecoration(
        color: color.withOpacity(0.14),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: color.withOpacity(0.5)),
      ),
      child: Text(
        text,
        style: TextStyle(
            color: color, fontSize: 8, fontWeight: FontWeight.w800),
      ),
    );
  }
}

class _KVRow {
  final TextEditingController keyCtrl;
  final TextEditingController valueCtrl;

  _KVRow([String key = '', String value = ''])
      : keyCtrl = TextEditingController(text: key),
        valueCtrl = TextEditingController(text: value);

  void dispose() {
    keyCtrl.dispose();
    valueCtrl.dispose();
  }
}

class _ReplayResult {
  final int statusCode;
  final int elapsedMs;
  final Map<String, String> headers;
  final String body;
  final String sentUrl;
  final String sentMethod;
  final String error;

  const _ReplayResult({
    required this.statusCode,
    required this.elapsedMs,
    required this.headers,
    required this.body,
    required this.sentUrl,
    required this.sentMethod,
    this.error = '',
  });
}
