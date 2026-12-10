import 'dart:convert';

import 'package:http/http.dart' as http;

import '../models/scan_response.dart';
import '../models/settings.dart';

/// Thin client over the Argus FastAPI backend (POST /api/v1/scan, GET /health).
class ApiService {
  final http.Client client;
  final AppSettings settings;

  ApiService({required this.client, required this.settings});

  Uri _scanUri() {
    return Uri.parse(
      '${settings.backendUrl.replaceAll(RegExp(r'/+$'), '')}/api/v1/scan',
    ).replace(
      queryParameters: {
        'max_events': settings.maxEvents.toString(),
        'min_events': settings.minEvents.toString(),
        'max_events_per_process': settings.maxEventsPerProcess.toString(),
        'etw_capture_seconds': settings.etwCaptureSeconds.toString(),
      },
    );
  }

  Uri _healthUri() {
    return Uri.parse(
      '${settings.backendUrl.replaceAll(RegExp(r'/+$'), '')}/health',
    );
  }

  /// Perform a scan and return the parsed response.
  /// Throws [SocketException] if the backend is unreachable,
  /// [FormatException] if the response is not valid JSON,
  /// and [Exception] for non-200 status codes.
  Future<ScanResponse> scan({
    Duration? timeout,
    Future<void>? abortTrigger,
  }) async {
    final uri = _scanUri();
    final request = http.AbortableRequest(
      'POST',
      uri,
      abortTrigger: abortTrigger,
    );
    final response = await client
        .send(request)
        .then(http.Response.fromStream)
        .timeout(timeout ?? const Duration(seconds: 30));

    if (response.statusCode != 200) {
      throw Exception(
        'Backend returned status ${response.statusCode}: ${response.body}',
      );
    }

    final decoded = jsonDecode(response.body) as Map<String, dynamic>;
    return ScanResponse.fromJson(decoded);
  }

  /// Ping the backend health endpoint. Returns true if the service is reachable.
  Future<bool> isReachable({
    Duration timeout = const Duration(seconds: 2),
  }) async {
    try {
      final response = await client
          .get(_healthUri(), headers: {'Connection': 'close'})
          .timeout(timeout);
      // Any HTTP response means the service is listening; a 503 still proves
      // reachability while the model is loading.
      return response.statusCode < 600;
    } catch (_) {
      return false;
    }
  }
}
