import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:http/http.dart' as http;

import '../services/api_service.dart';
import '../models/scan_history.dart';
import '../models/scan_response.dart';
import '../models/settings.dart';
import 'history_provider.dart';

/// State of a scan operation.
enum ScanStatus { idle, running, success, error, cancelled }

class ScanState {
  final ScanStatus status;
  final ScanResponse? scan;
  final String? error;
  final bool backendReachable;
  final bool mockMode;

  ScanState({
    this.status = ScanStatus.idle,
    this.scan,
    this.error,
    this.backendReachable = false,
    this.mockMode = false,
  });

  ScanState copyWith({
    ScanStatus? status,
    ScanResponse? scan,
    String? error,
    bool? backendReachable,
    bool? mockMode,
  }) {
    return ScanState(
      status: status ?? this.status,
      scan: scan ?? this.scan,
      error: error,
      backendReachable: backendReachable ?? this.backendReachable,
      mockMode: mockMode ?? this.mockMode,
    );
  }
}

/// Notifier for scan status.
class ScanNotifier extends StateNotifier<ScanState> {
  final ApiService api;
  final Future<void> Function(ScanResponse scan)? onScanComplete;
  Timer? _pollTimer;
  Completer<void>? _activeScanAbort;

  ScanNotifier(this.api, {this.onScanComplete}) : super(ScanState());

  Future<void> checkReachability() async {
    state = state.copyWith(backendReachable: await api.isReachable());
  }

  Future<void> scan(AppSettings settings) async {
    if (settings.mockMode) {
      _runMockScan(settings);
      return;
    }
    // Do not restart a scan while one is already running. This prevents the
    // UI from briefly flickering back to the loading state after results are
    // already shown (e.g. from a duplicate trigger or a race condition).
    if (state.status == ScanStatus.running) return;

    _pollTimer?.cancel();
    final abort = Completer<void>();
    _activeScanAbort = abort;
    state = state.copyWith(status: ScanStatus.running, error: null);
    try {
      final result = await api.scan(abortTrigger: abort.future);
      if (!identical(_activeScanAbort, abort)) return;
      _activeScanAbort = null;
      state = state.copyWith(
        status: ScanStatus.success,
        scan: result,
        backendReachable: true,
      );
      try {
        await onScanComplete?.call(result);
      } catch (_) {
        // History persistence must never turn a successful scan into a failure.
      }
    } on http.RequestAbortedException {
      if (!identical(_activeScanAbort, abort)) return;
      _activeScanAbort = null;
      state = state.copyWith(status: ScanStatus.cancelled, error: null);
    } catch (e) {
      if (!identical(_activeScanAbort, abort)) return;
      _activeScanAbort = null;
      state = state.copyWith(status: ScanStatus.error, error: e.toString());
    }
  }

  bool cancelScan() {
    final abort = _activeScanAbort;
    if (abort == null) return false;

    _activeScanAbort = null;
    if (!abort.isCompleted) abort.complete();
    state = state.copyWith(status: ScanStatus.cancelled, error: null);
    return true;
  }

  /// Generates a deterministic-but-varied mock scan so the UI works offline.
  void _runMockScan(AppSettings settings) {
    state = state.copyWith(status: ScanStatus.running, error: null);
    final random = DateTime.now().millisecondsSinceEpoch % 97;
    final flaggedCount = (random % 4);
    final total = 12 + (random % 8);
    final processes = <Map<String, dynamic>>[];
    for (var i = 0; i < total; i++) {
      final isFlagged = i < flaggedCount;
      processes.add({
        'pid': 1000 + i * 7,
        'process_name': [
          'svchost.exe',
          'lsass.exe',
          'spoolsv.exe',
          'explorer.exe',
          'chrome.exe',
          'python.exe',
          'dwm.exe',
          'services.exe',
          'searchindexer.exe',
          'fontdrvhost.exe',
          'conhost.exe',
          'taskhostw.exe',
        ][i % 12],
        'process_path': 'C:\\\\Windows\\\\System32\\\\',
        'parent_pid': i == 0 ? null : 500,
        'parent_name': i == 0 ? null : 'services.exe',
        'process_start_time': DateTime.now()
            .subtract(Duration(minutes: i + 1))
            .toIso8601String(),
        'num_events': 50 + (i * 13),
        'sequence_length': 50 + (i * 13),
        'anomaly_score': isFlagged ? 0.72 + (i * 0.05) : 0.12 + (i * 0.02),
        'prediction': isFlagged ? 1 : 0,
        'verdict': isFlagged ? 'malware' : 'benign',
      });
    }
    final scan = ScanResponse.fromJson({
      'host': {'hostname': 'DESKTOP-MOCK', 'platform': 'Windows-10-10.0.19045'},
      'extraction': {
        'sysmon': {
          'source': 'sysmon',
          'channel': 'Microsoft-Windows-Sysmon/Operational',
          'status': 'ok',
          'method': 'win32evtlog',
          'events_extracted': 0,
          'output_file': '',
          'errors': <String>[],
        },
        'etw': {
          'source': 'etw',
          'status': 'ok',
          'events_extracted': 0,
          'kernel_etw_events': 0,
          'kernel_etw_error': null,
          'kernel_etw_at_limit': false,
          'channels': <dynamic>[],
          'output_file': '',
        },
      },
      'pipeline': {
        'raw_events_read': 1250,
        'normalized_events': 1180,
        'processes_grouped': total,
        'min_events': settings.minEvents,
      },
      'model': {
        'artifact_path': 'models/best_model.joblib',
        'selection_reason': 'Highest held-out F1 (mock)',
        'name': 'SemiSupervised_HMM',
        'threshold': 0.5,
        'benchmark_f1': {'hmm': 0.91, 'dbscan': 0.78},
      },
      'summary': {
        'total_processes': total,
        'anomalous_processes': flaggedCount,
        'benign_processes': total - flaggedCount,
        'any_malware': flaggedCount > 0,
      },
      'processes': processes,
    });
    state = state.copyWith(status: ScanStatus.success, scan: scan);
  }

  void setMockMode(bool value) {
    state = state.copyWith(mockMode: value);
  }

  @override
  void dispose() {
    _pollTimer?.cancel();
    cancelScan();
    super.dispose();
  }
}

/// Notifier for app settings.
class SettingsNotifier extends StateNotifier<AppSettings> {
  SettingsNotifier(super.state);

  void update(AppSettings updated) {
    state = updated;
  }
}

// Providers
final settingsProvider = StateNotifierProvider<SettingsNotifier, AppSettings>((
  ref,
) {
  return SettingsNotifier(AppSettings());
});

final apiServiceProvider = Provider<ApiService>((ref) {
  final settings = ref.watch(settingsProvider);
  return ApiService(client: http.Client(), settings: settings);
});

final scanProvider = StateNotifierProvider<ScanNotifier, ScanState>((ref) {
  // Watch the API provider so a settings change (backend URL, event limits)
  // rebuilds the notifier with the new configuration.
  final api = ref.watch(apiServiceProvider);
  return ScanNotifier(
    api,
    onScanComplete: (scan) async {
      final now = DateTime.now();
      await ref.read(historySaverProvider).save(
        ScanHistoryEntry(
          id: now.microsecondsSinceEpoch.toString(),
          scannedAt: now,
          response: scan,
        ),
      );
    },
  );
});
