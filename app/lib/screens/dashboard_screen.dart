import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../theme.dart';
import '../providers/scan_provider.dart';
import '../models/settings.dart';
import '../models/scan_response.dart';
import '../widgets/error_state.dart';
import '../widgets/empty_state.dart';

class DashboardScreen extends ConsumerStatefulWidget {
  const DashboardScreen({super.key});

  @override
  ConsumerState<DashboardScreen> createState() => _DashboardScreenState();
}

class _DashboardScreenState extends ConsumerState<DashboardScreen>
    with SingleTickerProviderStateMixin {
  Timer? _reachabilityTimer;
  late final AnimationController _pulseController;

  @override
  void initState() {
    super.initState();
    _pulseController = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 1800),
    )..repeat(reverse: true);
    ref.read(scanProvider.notifier).checkReachability();
    _reachabilityTimer = Timer.periodic(const Duration(seconds: 15), (_) {
      ref.read(scanProvider.notifier).checkReachability();
    });
  }

  @override
  void dispose() {
    _reachabilityTimer?.cancel();
    _pulseController.dispose();
    super.dispose();
  }

  void _scan() {
    final settings = ref.read(settingsProvider);
    ref.read(scanProvider.notifier).scan(settings);
  }

  void _cancelScan() {
    if (ref.read(scanProvider.notifier).cancelScan()) {
      ScaffoldMessenger.of(context)
          .showSnackBar(const SnackBar(content: Text('Scan cancelled.')));
    }
  }

  @override
  Widget build(BuildContext context) {
    final scanState = ref.watch(scanProvider);
    final settings = ref.read(settingsProvider);

    return LayoutBuilder(
      builder: (context, constraints) => SingleChildScrollView(
        padding: const EdgeInsets.symmetric(horizontal: 36, vertical: 30),
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 1120),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            'SECURITY OVERVIEW',
                            style: ArgusTheme.inter(
                              fontSize: 10,
                              fontWeight: FontWeight.w700,
                              color: ArgusTheme.secondary,
                            ).copyWith(letterSpacing: 1.6),
                          ),
                          const SizedBox(height: 7),
                          Text(
                            'Good to see you.',
                            style: ArgusTheme.spaceGrotesk(
                              fontSize: 27,
                              fontWeight: FontWeight.w700,
                              color: ArgusTheme.primary,
                            ),
                          ),
                        ],
                      ),
                    ),
                    _liveIndicator(scanState.backendReachable),
                  ],
                ),
                const SizedBox(height: 24),
                _heroCard(scanState),
                const SizedBox(height: 18),
                _statusBar(scanState, settings),
                if (scanState.scan != null) ...[
                  const SizedBox(height: 24),
                  _summaryRow(scanState.scan!),
                  const SizedBox(height: 30),
                  Row(
                    children: [
                      Text(
                        'Latest scan',
                        style: ArgusTheme.spaceGrotesk(
                          fontSize: 18,
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                      const Spacer(),
                      Text(
                        _fmt(scanState.scan!.scannedAt),
                        style: ArgusTheme.inter(
                          fontSize: 12,
                          color: ArgusTheme.secondary,
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 12),
                  _lastScanPreview(scanState.scan!),
                ] else if (scanState.status == ScanStatus.error) ...[
                  const SizedBox(height: 24),
                  ErrorState(
                    message: scanState.error ?? 'Scan failed',
                    onRetry: _scan,
                    showStartBackend: true,
                  ),
                ] else ...[
                  const SizedBox(height: 24),
                  const EmptyState(
                    message:
                        'Your overview will appear here after your first scan.',
                  ),
                ],
                SizedBox(height: constraints.maxHeight < 700 ? 20 : 34),
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _liveIndicator(bool reachable) {
    final color = reachable ? const Color(0xFF72D7B3) : ArgusTheme.flagged;
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 9),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.09),
        borderRadius: BorderRadius.circular(30),
        border: Border.all(color: color.withValues(alpha: 0.24)),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Container(
            width: 7,
            height: 7,
            decoration: BoxDecoration(color: color, shape: BoxShape.circle),
          ),
          const SizedBox(width: 8),
          Text(
            reachable ? 'System online' : 'Backend offline',
            style: ArgusTheme.inter(
              fontSize: 11,
              fontWeight: FontWeight.w600,
              color: color,
            ),
          ),
        ],
      ),
    );
  }

  Widget _heroCard(ScanState state) {
    final running = state.status == ScanStatus.running;
    return Container(
      width: double.infinity,
      constraints: const BoxConstraints(minHeight: 236),
      decoration: BoxDecoration(
        gradient: const LinearGradient(
          colors: [Color(0xFF47236C), Color(0xFF351650), Color(0xFF301347)],
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
        ),
        borderRadius: BorderRadius.circular(22),
        border: Border.all(color: ArgusTheme.accent.withValues(alpha: 0.25)),
        boxShadow: [
          BoxShadow(
            color: const Color(0xFF12091D).withValues(alpha: 0.24),
            blurRadius: 28,
            offset: const Offset(0, 14),
          ),
        ],
      ),
      child: Stack(
        children: [
          Positioned(
            right: 68,
            top: -88,
            child: _glowCircle(250, ArgusTheme.accent.withValues(alpha: 0.07)),
          ),
          Positioned(
            right: 142,
            top: -22,
            child: _glowCircle(118, ArgusTheme.accent.withValues(alpha: 0.055)),
          ),
          Padding(
            padding: const EdgeInsets.fromLTRB(30, 28, 30, 28),
            child: Row(
              children: [
                Expanded(
                  flex: 7,
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    mainAxisAlignment: MainAxisAlignment.center,
                    children: [
                      Container(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 10,
                          vertical: 6,
                        ),
                        decoration: BoxDecoration(
                          color: ArgusTheme.accent.withValues(alpha: 0.13),
                          borderRadius: BorderRadius.circular(30),
                        ),
                        child: Text(
                          'PROCESS INTELLIGENCE',
                          style: ArgusTheme.inter(
                            fontSize: 9,
                            fontWeight: FontWeight.w700,
                            color: ArgusTheme.accent,
                          ).copyWith(letterSpacing: 1.2),
                        ),
                      ),
                      const SizedBox(height: 16),
                      Text(
                        'Keep an eye on\nwhat’s running.',
                        style: ArgusTheme.spaceGrotesk(
                          fontSize: 30,
                          fontWeight: FontWeight.w700,
                          color: ArgusTheme.primary,
                        ).copyWith(height: 1.12),
                      ),
                      const SizedBox(height: 10),
                      Text(
                        'Scan process behavior and surface unusual activity.',
                        style: ArgusTheme.inter(
                          fontSize: 13,
                          color: ArgusTheme.primary.withValues(alpha: 0.68),
                        ),
                      ),
                      const SizedBox(height: 20),
                      SizedBox(
                        height: 44,
                        child: running
                            ? OutlinedButton.icon(
                                onPressed: _cancelScan,
                                icon: const Icon(Icons.close_rounded, size: 18),
                                label: const Text('Cancel scan'),
                              )
                            : FilledButton.icon(
                                onPressed: _scan,
                                icon: const Icon(Icons.radar_rounded, size: 18),
                                label: const Text('Start a scan'),
                                style: FilledButton.styleFrom(
                                  padding: const EdgeInsets.symmetric(
                                    horizontal: 18,
                                  ),
                                  backgroundColor: ArgusTheme.accent,
                                ),
                              ),
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 12),
                Expanded(
                  flex: 4,
                  child: Center(
                    child: AnimatedBuilder(
                      animation: _pulseController,
                      child: SizedBox(
                        width: 190,
                        height: 190,
                        child: Stack(
                          alignment: Alignment.center,
                          children: [
                            _orbit(190, 1),
                            _orbit(144, 0.72),
                            _orbit(94, 0.48),
                            Container(
                              width: 62,
                              height: 62,
                              decoration: BoxDecoration(
                                color: ArgusTheme.accent.withValues(
                                  alpha: 0.15,
                                ),
                                shape: BoxShape.circle,
                                boxShadow: [
                                  BoxShadow(
                                    color: ArgusTheme.accent.withValues(
                                      alpha: 0.12,
                                    ),
                                    blurRadius: 26,
                                    spreadRadius: 8,
                                  ),
                                ],
                              ),
                              child: const Icon(
                                Icons.remove_red_eye_rounded,
                                color: ArgusTheme.accent,
                                size: 29,
                              ),
                            ),
                            Positioned(
                              right: 21,
                              top: 41,
                              child: _signalDot(ArgusTheme.flagged),
                            ),
                            Positioned(
                              left: 28,
                              bottom: 36,
                              child: _signalDot(const Color(0xFF72D7B3)),
                            ),
                          ],
                        ),
                      ),
                      builder: (context, child) => Transform.scale(
                        scale: 0.97 + _pulseController.value * 0.03,
                        child: child,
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

  Widget _glowCircle(double size, Color color) {
    return Container(
      width: size,
      height: size,
      decoration: BoxDecoration(color: color, shape: BoxShape.circle),
    );
  }

  Widget _orbit(double size, double opacity) {
    return AnimatedContainer(
      duration: const Duration(milliseconds: 900),
      width: size,
      height: size,
      decoration: BoxDecoration(
        shape: BoxShape.circle,
        border: Border.all(
          color: ArgusTheme.accent.withValues(alpha: 0.17 * opacity),
        ),
      ),
    );
  }

  Widget _signalDot(Color color) {
    return Container(
      width: 9,
      height: 9,
      decoration: BoxDecoration(
        color: color,
        shape: BoxShape.circle,
        boxShadow: [
          BoxShadow(color: color.withValues(alpha: 0.55), blurRadius: 12),
        ],
      ),
    );
  }

  Widget _statusBar(ScanState state, AppSettings settings) {
    final reachable = state.backendReachable;
    final mode = settings.mockMode ? 'Mock mode' : 'Live mode';
    final color = reachable ? const Color(0xFF72D7B3) : ArgusTheme.flagged;
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 13),
      decoration: BoxDecoration(
        color: ArgusTheme.card.withValues(alpha: 0.7),
        border: Border.all(color: ArgusTheme.border.withValues(alpha: 0.8)),
        borderRadius: BorderRadius.circular(15),
      ),
      child: Row(
        children: [
          Icon(
            reachable ? Icons.cloud_done_outlined : Icons.cloud_off_outlined,
            size: 18,
            color: color,
          ),
          const SizedBox(width: 10),
          Text(
            'Backend ${reachable ? 'connected' : 'not reachable'}',
            style: ArgusTheme.inter(
              fontSize: 12,
              fontWeight: FontWeight.w600,
              color: ArgusTheme.primary,
            ),
          ),
          const SizedBox(width: 12),
          Container(
            width: 3,
            height: 3,
            decoration: const BoxDecoration(
              color: ArgusTheme.secondary,
              shape: BoxShape.circle,
            ),
          ),
          const SizedBox(width: 12),
          Expanded(
            child: Text(
              '$mode  ·  ${settings.backendUrl}',
              overflow: TextOverflow.ellipsis,
              style: ArgusTheme.inter(
                fontSize: 11,
                color: ArgusTheme.secondary,
              ),
            ),
          ),
          if (!reachable)
            TextButton(
              onPressed: () =>
                  ref.read(scanProvider.notifier).checkReachability(),
              child: const Text('Retry'),
            ),
        ],
      ),
    );
  }

  Widget _summaryRow(ScanResponse scan) {
    return LayoutBuilder(
      builder: (context, constraints) {
        final width = (constraints.maxWidth - 36) / 4;
        return Wrap(
          spacing: 12,
          runSpacing: 12,
          children: [
            SizedBox(
              width: width,
              child: _summaryCard(
                'PROCESSES SCORED',
                '${scan.summary.totalProcesses}',
                Icons.memory_rounded,
              ),
            ),
            SizedBox(
              width: width,
              child: _summaryCard(
                'FLAGGED',
                '${scan.summary.anomalousProcesses}',
                Icons.warning_amber_rounded,
                accent: ArgusTheme.flagged,
              ),
            ),
            SizedBox(
              width: width,
              child: _summaryCard(
                'EVENTS READ',
                '${scan.pipeline.rawEventsRead}',
                Icons.bolt_rounded,
              ),
            ),
            SizedBox(
              width: width,
              child: _summaryCard(
                'DETECTOR',
                scan.model.detectorName,
                Icons.auto_awesome_outlined,
                compact: true,
              ),
            ),
          ],
        );
      },
    );
  }

  Widget _summaryCard(
    String label,
    String value,
    IconData icon, {
    Color? accent,
    bool compact = false,
  }) {
    final color = accent ?? ArgusTheme.accent;
    return Container(
      height: 100,
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: ArgusTheme.card.withValues(alpha: 0.78),
        borderRadius: BorderRadius.circular(17),
        border: Border.all(color: ArgusTheme.border.withValues(alpha: 0.8)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(icon, size: 15, color: color),
              const SizedBox(width: 7),
              Expanded(
                child: Text(
                  label,
                  overflow: TextOverflow.ellipsis,
                  style: ArgusTheme.inter(
                    fontSize: 9,
                    fontWeight: FontWeight.w700,
                    color: ArgusTheme.secondary,
                  ).copyWith(letterSpacing: 0.8),
                ),
              ),
            ],
          ),
          const Spacer(),
          Text(
            value,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: ArgusTheme.spaceGrotesk(
              fontSize: compact ? 17 : 23,
              fontWeight: FontWeight.w700,
              color: color,
            ),
          ),
        ],
      ),
    );
  }

  Widget _lastScanPreview(ScanResponse scan) {
    final flagged = scan.processes.where((p) => p.isFlagged).toList();
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(18),
      decoration: BoxDecoration(
        color: ArgusTheme.card.withValues(alpha: 0.68),
        borderRadius: BorderRadius.circular(17),
        border: Border.all(color: ArgusTheme.border.withValues(alpha: 0.8)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Container(
                width: 34,
                height: 34,
                decoration: BoxDecoration(
                  color: ArgusTheme.accent.withValues(alpha: 0.12),
                  borderRadius: BorderRadius.circular(11),
                ),
                child: const Icon(
                  Icons.list_alt_rounded,
                  color: ArgusTheme.accent,
                  size: 18,
                ),
              ),
              const SizedBox(width: 10),
              Text(
                '${scan.processes.length} processes',
                style: ArgusTheme.inter(
                  fontSize: 13,
                  fontWeight: FontWeight.w600,
                ),
              ),
              const Spacer(),
              if (flagged.isEmpty)
                Text(
                  'No flagged processes',
                  style: ArgusTheme.inter(
                    fontSize: 12,
                    color: ArgusTheme.secondary,
                  ),
                ),
            ],
          ),
          if (flagged.isNotEmpty) ...[
            const SizedBox(height: 16),
            Wrap(
              spacing: 9,
              runSpacing: 8,
              children: flagged
                  .take(6)
                  .map(
                    (p) => Container(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 11,
                        vertical: 7,
                      ),
                      decoration: BoxDecoration(
                        color: ArgusTheme.flagged.withValues(alpha: 0.1),
                        borderRadius: BorderRadius.circular(9),
                        border: Border.all(
                          color: ArgusTheme.flagged.withValues(alpha: 0.28),
                        ),
                      ),
                      child: Text(
                        '${p.processName}  ·  PID ${p.pid}',
                        style: ArgusTheme.inter(
                          fontSize: 11,
                          color: ArgusTheme.flagged,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                    ),
                  )
                  .toList(),
            ),
          ],
        ],
      ),
    );
  }

  String _fmt(DateTime d) {
    return '${d.month}/${d.day}  ${d.hour.toString().padLeft(2, '0')}:${d.minute.toString().padLeft(2, '0')}';
  }
}
