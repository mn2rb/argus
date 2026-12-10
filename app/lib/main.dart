import 'dart:async';
import 'dart:io';

import 'package:http/http.dart' as http;

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:window_manager/window_manager.dart';

import 'theme.dart';
import 'services/storage_service.dart';
import 'services/api_service.dart';
import 'services/backend_service.dart';
import 'providers/storage_provider.dart';
import 'providers/scan_provider.dart';
import 'screens/dashboard_screen.dart';
import 'screens/results_screen.dart';
import 'screens/history_screen.dart';
import 'screens/settings_screen.dart';

enum AppScreen { dashboard, results, history, settings }

void main() async {
  WidgetsFlutterBinding.ensureInitialized();

  if (Platform.isWindows || Platform.isLinux || Platform.isMacOS) {
    await windowManager.ensureInitialized();
    await windowManager.setMinimumSize(const Size(1100, 700));
    await windowManager.setTitle('Argus — Process Anomaly Detector');
  }

  final storage = await createStorageService();
  final settings = storage.loadSettings();

  runApp(
    ProviderScope(
      overrides: [
        storageServiceProvider.overrideWith((ref) async => storage),
        settingsProvider.overrideWith((ref) => SettingsNotifier(settings)),
        apiServiceProvider.overrideWith((ref) {
          final s = ref.watch(settingsProvider);
          return ApiService(client: http.Client(), settings: s);
        }),
      ],
      child: const ArgusApp(),
    ),
  );
}

class ArgusApp extends ConsumerWidget {
  const ArgusApp({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    return MaterialApp(
      title: 'Argus',
      debugShowCheckedModeBanner: false,
      theme: ArgusTheme().theme,
      darkTheme: ArgusTheme().theme,
      home: const Shell(),
    );
  }
}

class Shell extends ConsumerStatefulWidget {
  const Shell({super.key});

  @override
  ConsumerState<Shell> createState() => _ShellState();
}

class _ShellState extends ConsumerState<Shell> {
  AppScreen _selected = AppScreen.dashboard;
  bool _backendInitialized = false;
  Timer? _autoScanTimer;
  DateTime? _lastAutoScanAt;

  @override
  void initState() {
    super.initState();
    // Automatically start the local backend and run a scan once the first
    // frame is rendered. The backend is launched with its working directory
    // set to the `argus/` folder so `models/best_model.joblib` and `.env`
    // resolve correctly.
    WidgetsBinding.instance.addPostFrameCallback((_) => _initializeBackend());
    _autoScanTimer = Timer.periodic(
      const Duration(seconds: 30),
      (_) => _runAutoScanIfDue(),
    );
  }

  @override
  void dispose() {
    _autoScanTimer?.cancel();
    super.dispose();
  }

  void _runAutoScanIfDue() {
    if (!_backendInitialized || !mounted) return;
    final settings = ref.read(settingsProvider);
    if (settings.autoScanMinutes <= 0) return;
    if (ref.read(scanProvider).status == ScanStatus.running) return;
    final now = DateTime.now();
    final last = _lastAutoScanAt;
    if (last != null &&
        now.difference(last) < Duration(minutes: settings.autoScanMinutes)) {
      return;
    }
    _lastAutoScanAt = now;
    ref.read(scanProvider.notifier).scan(settings);
  }

  /// Starts the local Argus backend (python main.py) and triggers a scan.
  Future<void> _initializeBackend() async {
    if (!mounted || _backendInitialized) return;
    _backendInitialized = true;

    final settings = ref.read(settingsProvider);

    // The backend repository root is the parent of the Flutter app directory.
    final backendPath = (settings.backendPythonPath ?? '').isNotEmpty
        ? settings.backendPythonPath!
        : BackendService.defaultMainScriptPath;

    final result = await BackendService.start(
      backendPath,
      onStatus: (message) {
        if (mounted) {
          ScaffoldMessenger.of(context).showSnackBar(
            SnackBar(
              content: Text(message),
              duration: const Duration(minutes: 5),
            ),
          );
        }
      },
    );
    if (!result.started) {
      if (mounted) {
        ScaffoldMessenger.of(context).hideCurrentSnackBar();
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text(result.message),
            backgroundColor: Colors.redAccent,
            duration: const Duration(seconds: 10),
          ),
        );
      }
      return;
    }

    if (mounted) {
      ScaffoldMessenger.of(context).hideCurrentSnackBar();
      _lastAutoScanAt = DateTime.now();
      ref.read(scanProvider.notifier).scan(settings);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: ArgusTheme.background,
      body: Row(
        children: [
          Container(
            width: 232,
            decoration: const BoxDecoration(
              color: Color(0xFF24103A),
              border: Border(
                right: BorderSide(color: ArgusTheme.border, width: 1),
              ),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Padding(
                  padding: const EdgeInsets.fromLTRB(22, 28, 22, 34),
                  child: Row(
                    children: [
                      Container(
                        width: 42,
                        height: 42,
                        decoration: BoxDecoration(
                          gradient: const LinearGradient(
                            colors: [ArgusTheme.accent, Color(0xFF8A65D6)],
                            begin: Alignment.topLeft,
                            end: Alignment.bottomRight,
                          ),
                          borderRadius: BorderRadius.circular(14),
                          boxShadow: [
                            BoxShadow(
                              color: ArgusTheme.accent.withValues(alpha: 0.22),
                              blurRadius: 22,
                              offset: const Offset(0, 7),
                            ),
                          ],
                        ),
                        child: ClipRRect(
                          borderRadius: BorderRadius.circular(14),
                          child: Image.asset(
                            'assets/logo/logo.png',
                            fit: BoxFit.contain,
                          ),
                        ),
                      ),
                      const SizedBox(width: 12),
                      Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            'ARGUS',
                            style: ArgusTheme.spaceGrotesk(
                              fontSize: 18,
                              fontWeight: FontWeight.w800,
                              color: ArgusTheme.primary,
                            ),
                          ),
                          Text(
                            'THREAT MONITOR',
                            style: ArgusTheme.inter(
                              fontSize: 9,
                              fontWeight: FontWeight.w600,
                              color: ArgusTheme.secondary,
                            ).copyWith(letterSpacing: 1.3),
                          ),
                        ],
                      ),
                    ],
                  ),
                ),
                Padding(
                  padding: const EdgeInsets.fromLTRB(22, 0, 16, 10),
                  child: Text(
                    'WORKSPACE',
                    style: ArgusTheme.inter(
                      fontSize: 10,
                      fontWeight: FontWeight.w700,
                      color: ArgusTheme.secondary,
                    ).copyWith(letterSpacing: 1.2),
                  ),
                ),
                _navigationItem(
                  AppScreen.dashboard,
                  'Dashboard',
                  Icons.grid_view_rounded,
                ),
                _navigationItem(
                  AppScreen.results,
                  'Scan results',
                  Icons.radar_rounded,
                ),
                _navigationItem(
                  AppScreen.history,
                  'History',
                  Icons.history_rounded,
                ),
                const Spacer(),
                Container(
                  margin: const EdgeInsets.fromLTRB(14, 0, 14, 18),
                  padding: const EdgeInsets.all(14),
                  decoration: BoxDecoration(
                    color: ArgusTheme.card.withValues(alpha: 0.62),
                    borderRadius: BorderRadius.circular(16),
                    border: Border.all(
                      color: ArgusTheme.border.withValues(alpha: 0.65),
                    ),
                  ),
                  child: Row(
                    children: [
                      Container(
                        width: 34,
                        height: 34,
                        decoration: BoxDecoration(
                          color: ArgusTheme.accent.withValues(alpha: 0.12),
                          borderRadius: BorderRadius.circular(11),
                        ),
                        child: const Icon(
                          Icons.tune_rounded,
                          color: ArgusTheme.accent,
                          size: 18,
                        ),
                      ),
                      const SizedBox(width: 10),
                      Expanded(
                        child: Text(
                          'Preferences',
                          style: ArgusTheme.inter(
                            fontSize: 13,
                            fontWeight: FontWeight.w600,
                            color: ArgusTheme.primary,
                          ),
                        ),
                      ),
                      IconButton(
                        tooltip: 'Settings',
                        visualDensity: VisualDensity.compact,
                        onPressed: () =>
                            setState(() => _selected = AppScreen.settings),
                        icon: const Icon(
                          Icons.chevron_right_rounded,
                          color: ArgusTheme.secondary,
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
          Expanded(
            child: AnimatedSwitcher(
              duration: const Duration(milliseconds: 260),
              switchInCurve: Curves.easeOutCubic,
              switchOutCurve: Curves.easeInCubic,
              transitionBuilder: (child, animation) => FadeTransition(
                opacity: animation,
                child: SlideTransition(
                  position: Tween<Offset>(
                    begin: const Offset(0.012, 0),
                    end: Offset.zero,
                  ).animate(animation),
                  child: child,
                ),
              ),
              child: KeyedSubtree(
                key: ValueKey(_selected),
                child: _bodyFor(_selected),
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _navigationItem(AppScreen screen, String label, IconData icon) {
    final selected = _selected == screen;
    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 3),
      child: AnimatedContainer(
        duration: const Duration(milliseconds: 180),
        decoration: BoxDecoration(
          color: selected
              ? ArgusTheme.accent.withValues(alpha: 0.13)
              : Colors.transparent,
          borderRadius: BorderRadius.circular(13),
          border: Border.all(
            color: selected
                ? ArgusTheme.accent.withValues(alpha: 0.20)
                : Colors.transparent,
          ),
        ),
        child: ListTile(
          dense: true,
          minLeadingWidth: 22,
          horizontalTitleGap: 12,
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(13),
          ),
          leading: Icon(
            icon,
            size: 19,
            color: selected ? ArgusTheme.accent : ArgusTheme.secondary,
          ),
          title: Text(
            label,
            style: ArgusTheme.inter(
              fontSize: 13,
              fontWeight: selected ? FontWeight.w600 : FontWeight.w500,
              color: selected ? ArgusTheme.primary : ArgusTheme.secondary,
            ),
          ),
          trailing: selected
              ? Container(
                  width: 5,
                  height: 5,
                  decoration: const BoxDecoration(
                    color: ArgusTheme.accent,
                    shape: BoxShape.circle,
                  ),
                )
              : null,
          onTap: () => setState(() => _selected = screen),
        ),
      ),
    );
  }

  Widget _bodyFor(AppScreen screen) {
    switch (screen) {
      case AppScreen.dashboard:
        return const DashboardScreen();
      case AppScreen.results:
        return const ResultsScreen();
      case AppScreen.history:
        return const HistoryScreen();
      case AppScreen.settings:
        return const SettingsScreen();
    }
  }
}
