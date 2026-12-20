import 'dart:async';
import 'dart:typed_data';

import 'package:flutter/foundation.dart' show compute;

import 'local_apk_extractor.dart';

/// Top-level isolate entry point for the APK audit flow.
///
/// It lives outside every Widget/State/Controller class, takes only a plain
/// `Map<String, dynamic>` of primitives (a `Uint8List` plus a `String`) and
/// returns only a plain `Map<String, dynamic>`. Nothing from `dart:ui`, no
/// `BuildContext`, `State`, controller or callback can be captured here.
Future<Map<String, dynamic>> apkAuditIsolateEntry(
    Map<String, dynamic> input) async {
  final rawBytes = input['bytes'];
  final Uint8List bytes = rawBytes is Uint8List
      ? rawBytes
      : Uint8List.fromList(((rawBytes as List?) ?? const []).cast<int>());
  final filename = (input['filename'] ?? '').toString();

  final local = await LocalApkExtractor.extract(bytes, filename: filename);

  // Pure primitives only - custom objects never cross the isolate boundary.
  return <String, dynamic>{
    'origins': List<String>.from(local.origins),
    'urls': List<String>.from(local.urls),
    'hosts': List<String>.from(local.hosts),
    'endpoints': List<String>.from(local.endpoints),
    'api_routes': List<String>.from(local.apiRoutes),
    'login_endpoints': List<String>.from(local.loginEndpoints),
    'wallet_endpoints': List<String>.from(local.walletEndpoints),
    'transaction_url': local.transactionUrl,
    'balance_url': local.balanceUrl,
    'login_url': local.loginUrl,
    'staging_urls': List<String>.from(local.stagingUrls),
    'mutation_paths': List<String>.from(local.mutationPaths),
    'auto_test_token': local.autoTestToken,
    'secret_count': local.secrets.length,
    'secret_labels': local.secrets.map((s) => '${s.label} ${s.masked}').toList(),
    'elapsed_ms': local.elapsedMs,
    'scanned_entries': local.scannedEntries,
  };
}

/// Runs the bounded APK parse on a background isolate with a hard 30s cap.
///
/// `compute` handles the platform split: a real isolate on Android/iOS, and a
/// direct call on web (where isolates do not exist).
Future<Map<String, dynamic>> extractApkForAudit(
    Uint8List bytes, String filename) {
  return compute(apkAuditIsolateEntry, <String, dynamic>{
    'bytes': bytes,
    'filename': filename,
  }).timeout(const Duration(seconds: 30));
}
