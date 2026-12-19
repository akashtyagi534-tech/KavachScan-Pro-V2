import 'dart:convert';
import 'dart:io';

import 'package:path_provider/path_provider.dart';

/// Persists the user's Backend URL (Render, local server or Termux IP) so the
/// client reconnects to the same endpoint after a restart.
class BackendConfig {
  BackendConfig._();

  static const String _fileName = 'kavach_backend.json';

  static Future<File?> _file() async {
    try {
      final dir = await getApplicationSupportDirectory();
      return File('${dir.path}/$_fileName');
    } catch (_) {
      return null;
    }
  }

  static Future<String?> load() async {
    try {
      final file = await _file();
      if (file == null || !await file.exists()) return null;
      final decoded = jsonDecode(await file.readAsString());
      if (decoded is Map && decoded['backend_url'] is String) {
        final url = (decoded['backend_url'] as String).trim();
        return url.isEmpty ? null : url;
      }
    } catch (_) {}
    return null;
  }

  static Future<void> save(String url) async {
    try {
      final file = await _file();
      if (file == null) return;
      final clean = url.trim();
      await file.writeAsString(jsonEncode({'backend_url': clean}));
    } catch (_) {}
  }
}
