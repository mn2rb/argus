import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:intl/intl.dart';

import '../theme.dart';
import '../providers/history_provider.dart';
import '../models/scan_history.dart';
import '../models/process_result.dart';
import 'process_detail_screen.dart';

class HistoryScreen extends ConsumerWidget {
  const HistoryScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final historyAsync = ref.watch(historyProvider);

    return Center(
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 700),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const SizedBox(height: 28),
            Row(
              children: [
                Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'ACTIVITY',
                      style: ArgusTheme.inter(
                        fontSize: 10,
                        fontWeight: FontWeight.w700,
                        color: ArgusTheme.secondary,
                      ).copyWith(letterSpacing: 1.4),
                    ),
                    const SizedBox(height: 5),
                    Text(
                      'Scan history',
                      style: ArgusTheme.spaceGrotesk(
                        fontSize: 25,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                  ],
                ),
                const Spacer(),
                TextButton.icon(
                  icon: const Icon(
                    Icons.delete_outline_rounded,
                    size: 17,
                    color: Color(0xFF8CA4AC),
                  ),
                  label: const Text(
                    'Clear all',
                    style: TextStyle(color: Color(0xFF8CA4AC), fontSize: 13),
                  ),
                  onPressed: () async {
                    await ref.read(historySaverProvider).clear();
                  },
                ),
              ],
            ),
            const SizedBox(height: 22),
            Expanded(
              child: historyAsync.when(
                data: (entries) {
                  if (entries.isEmpty) {
                    return const Center(
                      child: Column(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          Icon(
                            Icons.history_rounded,
                            color: ArgusTheme.accent,
                            size: 34,
                          ),
                          SizedBox(height: 12),
                          Text(
                            'No scans in your history yet.',
                            style: TextStyle(color: ArgusTheme.secondary),
                          ),
                        ],
                      ),
                    );
                  }
                  return ListView.separated(
                    itemCount: entries.length,
                    separatorBuilder: (_, _) => const SizedBox(height: 10),
                    itemBuilder: (context, i) {
                      final e = entries[i];
                      return _entryTile(context, ref, e);
                    },
                  );
                },
                loading: () => const Center(child: CircularProgressIndicator()),
                error: (e, _) => Center(
                  child: Text(
                    'Error loading history: $e',
                    style: const TextStyle(color: Color(0xFFF59E0B)),
                  ),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _entryTile(BuildContext context, WidgetRef ref, ScanHistoryEntry e) {
    final scan = e.response;
    final flagged = scan.summary.anomalousProcesses;
    return Card(
      child: InkWell(
        borderRadius: ArgusTheme.radius,
        onTap: () {
          Navigator.of(context).push(
            MaterialPageRoute(
              builder: (_) => ProcessDetailScreen(
                process: scan.processes.isNotEmpty
                    ? scan.processes.first
                    : _blank(),
                scan: scan,
              ),
            ),
          );
        },
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
          child: Row(
            children: [
              Container(
                width: 42,
                height: 42,
                decoration: BoxDecoration(
                  color: ArgusTheme.accent.withValues(alpha: 0.11),
                  borderRadius: BorderRadius.circular(13),
                ),
                child: const Icon(
                  Icons.radar_rounded,
                  color: ArgusTheme.accent,
                  size: 20,
                ),
              ),
              const SizedBox(width: 14),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      '${scan.processes.length} processes · $flagged flagged',
                      style: ArgusTheme.inter(
                        fontSize: 13,
                        color: ArgusTheme.primary,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                    const SizedBox(height: 5),
                    Text(
                      DateFormat('yyyy-MM-dd HH:mm').format(e.scannedAt),
                      style: ArgusTheme.inter(
                        fontSize: 11,
                        color: ArgusTheme.secondary,
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 12),
              Container(
                padding: const EdgeInsets.symmetric(
                  horizontal: 10,
                  vertical: 6,
                ),
                decoration: BoxDecoration(
                  color: flagged > 0
                      ? ArgusTheme.flagged.withValues(alpha: 0.12)
                      : const Color(0xFF4A1E70),
                  borderRadius: BorderRadius.circular(8),
                  border: Border.all(
                    color: flagged > 0
                        ? ArgusTheme.flagged.withValues(alpha: 0.35)
                        : ArgusTheme.border,
                  ),
                ),
                child: Text(
                  flagged > 0 ? 'FLAGGED' : 'CLEAR',
                  style: TextStyle(
                    color: flagged > 0
                        ? ArgusTheme.flagged
                        : const Color(0xFF72D7B3),
                    fontSize: 10,
                    fontWeight: FontWeight.w700,
                    letterSpacing: 0.4,
                  ),
                ),
              ),
              const SizedBox(width: 6),
              const Icon(
                Icons.chevron_right_rounded,
                color: ArgusTheme.secondary,
                size: 20,
              ),
            ],
          ),
        ),
      ),
    );
  }

  ProcessResult _blank() {
    return ProcessResult(
      pid: 0,
      processName: '(no process data)',
      numEvents: 0,
      sequenceLength: 0,
      anomalyScore: 0,
      prediction: 0,
      verdict: 'unknown',
    );
  }
}
