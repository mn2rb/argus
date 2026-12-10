import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:file_picker/file_picker.dart';

import '../theme.dart';
import '../providers/scan_provider.dart';
import '../models/scan_response.dart';
import '../models/process_result.dart';
import '../services/report_service.dart';
import '../widgets/flagged_badge.dart';
import '../widgets/empty_state.dart';
import '../widgets/error_state.dart';
import 'process_detail_screen.dart';

class ResultsScreen extends ConsumerStatefulWidget {
  const ResultsScreen({super.key});

  @override
  ConsumerState<ResultsScreen> createState() => _ResultsScreenState();
}

class _ResultsScreenState extends ConsumerState<ResultsScreen> {
  String _query = '';
  bool _flaggedOnly = false;
  int _sortColumn = 0; // 0=pid,1=name,2=score
  bool _sortAscending = false;

  List<ProcessResult> _filtered(ScanResponse scan) {
    var list = scan.processes;
    if (_flaggedOnly) {
      list = list.where((p) => p.isFlagged).toList();
    }
    if (_query.isNotEmpty) {
      final q = _query.toLowerCase();
      list = list.where((p) {
        return p.processName.toLowerCase().contains(q) ||
            p.pid.toString().contains(q);
      }).toList();
    }
    list = List.of(list);
    list.sort((a, b) {
      int c;
      switch (_sortColumn) {
        case 0:
          c = a.pid.compareTo(b.pid);
          break;
        case 1:
          c = a.processName.toLowerCase().compareTo(
            b.processName.toLowerCase(),
          );
          break;
        case 2:
          c = a.anomalyScore.compareTo(b.anomalyScore);
          break;
        default:
          c = 0;
      }
      return _sortAscending ? c : -c;
    });
    return list;
  }

  Future<void> _export(ScanResponse scan) async {
    final format = await showDialog<String>(
      context: context,
      builder: (context) => AlertDialog(
        backgroundColor: ArgusTheme.card,
        title: const Text(
          'Export report',
          style: TextStyle(color: ArgusTheme.primary),
        ),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            ListTile(
              leading: const Icon(
                Icons.picture_as_pdf,
                color: ArgusTheme.secondary,
              ),
              title: const Text(
                'PDF',
                style: TextStyle(color: ArgusTheme.primary),
              ),
              onTap: () => Navigator.pop(context, 'pdf'),
            ),
            ListTile(
              leading: const Icon(
                Icons.table_view,
                color: ArgusTheme.secondary,
              ),
              title: const Text(
                'CSV',
                style: TextStyle(color: ArgusTheme.primary),
              ),
              onTap: () => Navigator.pop(context, 'csv'),
            ),
          ],
        ),
      ),
    );
    if (format == null) return;

    try {
      final bytes = format == 'pdf'
          ? await ReportService.buildPdf(scan)
          : ReportService.buildCsv(scan);
      final name = ReportService.fileName(format);
      final settings = ref.read(settingsProvider);
      final configured = settings.reportFolder.trim();
      final dir = configured.isNotEmpty
          ? Directory(configured)
          : await ReportService.defaultReportsDir();
      if (!await dir.exists()) await dir.create(recursive: true);

      final picked = await _pickFolder(dir.path);
      final targetDir = picked ?? dir.path;
      final file = File('$targetDir/$name');
      await file.writeAsBytes(bytes);

      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text(
              'Report saved to $file',
              style: const TextStyle(color: ArgusTheme.primary),
            ),
            backgroundColor: ArgusTheme.card,
          ),
        );
      }
    } catch (error) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text('Could not export report: $error'),
            backgroundColor: const Color(0xFFF59E0B),
          ),
        );
      }
    }
  }

  Future<String?> _pickFolder(String initial) async {
    try {
      final result = await FilePicker.platform.getDirectoryPath(
        dialogTitle: 'Select report folder',
        initialDirectory: initial,
      );
      return result;
    } catch (_) {
      return null;
    }
  }

  @override
  Widget build(BuildContext context) {
    final scanState = ref.watch(scanProvider);

    return Center(
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 1100),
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
                      'ANALYSIS',
                      style: ArgusTheme.inter(
                        fontSize: 10,
                        fontWeight: FontWeight.w700,
                        color: ArgusTheme.secondary,
                      ).copyWith(letterSpacing: 1.4),
                    ),
                    const SizedBox(height: 5),
                    Text(
                      'Scan results',
                      style: ArgusTheme.spaceGrotesk(
                        fontSize: 25,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                  ],
                ),
                const Spacer(),
                if (scanState.status == ScanStatus.running)
                  OutlinedButton.icon(
                    onPressed: () {
                      if (ref.read(scanProvider.notifier).cancelScan()) {
                        ScaffoldMessenger.of(context).showSnackBar(
                          const SnackBar(content: Text('Scan cancelled.')),
                        );
                      }
                    },
                    icon: const Icon(Icons.close_rounded, size: 17),
                    label: const Text('Cancel scan'),
                  ),
                if (scanState.status == ScanStatus.running &&
                    scanState.scan != null)
                  const SizedBox(width: 12),
                if (scanState.scan != null)
                  Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 12,
                      vertical: 8,
                    ),
                    decoration: BoxDecoration(
                      color: ArgusTheme.accent.withValues(alpha: 0.1),
                      borderRadius: BorderRadius.circular(30),
                      border: Border.all(
                        color: ArgusTheme.accent.withValues(alpha: 0.2),
                      ),
                    ),
                    child: Text(
                      '${scanState.scan!.processes.length} processes',
                      style: ArgusTheme.inter(
                        fontSize: 11,
                        color: ArgusTheme.accent,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ),
                const SizedBox(width: 12),
                if (scanState.scan != null)
                  SizedBox(
                    height: 42,
                    child: OutlinedButton.icon(
                      icon: const Icon(Icons.file_download_outlined, size: 17),
                      label: const Text('Export'),
                      onPressed: () => _export(scanState.scan!),
                    ),
                  ),
              ],
            ),
            const SizedBox(height: 22),

            // Controls: search + flagged filter + mock toggle
            Row(
              children: [
                Expanded(
                  flex: 3,
                  child: TextField(
                    style: const TextStyle(color: Color(0xFFF2F2F3)),
                    decoration: InputDecoration(
                      hintText: 'Search by process name or PID',
                      hintStyle: const TextStyle(
                        color: Color(0xFF8CA4AC),
                        fontSize: 13,
                      ),
                      prefixIcon: const Icon(
                        Icons.search_rounded,
                        color: Color(0xFF8CA4AC),
                        size: 19,
                      ),
                      filled: true,
                      fillColor: const Color(0xFF3A1760),
                      border: OutlineInputBorder(
                        borderRadius: BorderRadius.circular(12),
                        borderSide: const BorderSide(color: ArgusTheme.border),
                      ),
                      enabledBorder: OutlineInputBorder(
                        borderRadius: BorderRadius.circular(12),
                        borderSide: BorderSide(
                          color: ArgusTheme.border.withValues(alpha: 0.8),
                        ),
                      ),
                      contentPadding: const EdgeInsets.symmetric(
                        horizontal: 14,
                        vertical: 12,
                      ),
                    ),
                    onChanged: (v) => setState(() => _query = v),
                  ),
                ),
                const SizedBox(width: 12),
                SizedBox(
                  width: 170,
                  child: Row(
                    children: [
                      Checkbox(
                        value: _flaggedOnly,
                        onChanged: (v) =>
                            setState(() => _flaggedOnly = v ?? false),
                        activeColor: ArgusTheme.flagged,
                      ),
                      const Flexible(
                        child: Text(
                          'Flagged only',
                          style: TextStyle(
                            color: Color(0xFFF2F2F3),
                            fontSize: 12,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
            const SizedBox(height: 16),

            if (scanState.status == ScanStatus.error)
              ErrorState(
                message: scanState.error ?? 'Scan failed',
                onRetry: () => ref
                    .read(scanProvider.notifier)
                    .scan(ref.read(settingsProvider)),
              ),
            if (scanState.scan == null && scanState.status != ScanStatus.error)
              const EmptyState(
                message: 'No results. Run a scan from the Dashboard.',
              ),
            if (scanState.scan != null) ...[
              Expanded(child: _buildTable(scanState.scan!)),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildTable(ScanResponse scan) {
    final rows = _filtered(scan);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Padding(
          padding: const EdgeInsets.only(bottom: 9),
          child: Text(
            '${rows.length} of ${scan.processes.length} processes',
            style: const TextStyle(color: Color(0xFF8CA4AC), fontSize: 11),
          ),
        ),
        Expanded(
          child: Card(
            child: Column(
              children: [
                _headerRow(),
                const Divider(height: 1, color: Color(0xFF5B2D8F)),
                Expanded(
                  child: ListView.builder(
                    itemCount: rows.length,
                    itemBuilder: (context, i) {
                      final p = rows[i];
                      return _row(p, scan);
                    },
                  ),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }

  Widget _headerRow() {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
      color: const Color(0xFF32164E),
      child: Row(
        children: [
          Expanded(flex: 2, child: _sortHeader('PID', 0)),
          Expanded(flex: 3, child: _sortHeader('Process', 1)),
          Expanded(
            flex: 3,
            child: _sortHeader('Start Identity', 1),
          ), // name used as identity
          Expanded(child: _sortHeader('Score', 2)),
          const SizedBox(width: 80),
          const Text(
            'Verdict',
            style: TextStyle(
              color: Color(0xFF8CA4AC),
              fontSize: 11,
              fontWeight: FontWeight.w600,
            ),
          ),
        ],
      ),
    );
  }

  Widget _sortHeader(String label, int column) {
    final active = _sortColumn == column;
    return GestureDetector(
      onTap: () {
        if (_sortColumn == column) {
          setState(() => _sortAscending = !_sortAscending);
        } else {
          setState(() {
            _sortColumn = column;
            _sortAscending = false;
          });
        }
      },
      child: Row(
        children: [
          Text(
            label,
            style: TextStyle(
              color: active ? ArgusTheme.accent : Color(0xFF8CA4AC),
              fontSize: 11,
              fontWeight: FontWeight.w600,
            ),
          ),
          if (active)
            Icon(
              _sortAscending ? Icons.arrow_drop_up : Icons.arrow_drop_down,
              size: 16,
              color: ArgusTheme.accent,
            ),
        ],
      ),
    );
  }

  Widget _row(ProcessResult p, ScanResponse scan) {
    final flagged = p.isFlagged;
    return InkWell(
      onTap: () {
        Navigator.of(context).push(
          MaterialPageRoute(
            builder: (_) => ProcessDetailScreen(process: p, scan: scan),
          ),
        );
      },
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
        decoration: BoxDecoration(
          color: flagged ? ArgusTheme.flagged.withValues(alpha: 0.08) : null,
          border: Border(
            bottom: BorderSide(color: const Color(0xFF5B2D8F), width: 0.5),
          ),
        ),
        child: Row(
          children: [
            Expanded(
              flex: 2,
              child: Text(
                '${p.pid}',
                style: const TextStyle(
                  color: Color(0xFFF2F2F3),
                  fontFamily: 'monospace',
                  fontSize: 13,
                ),
              ),
            ),
            Expanded(
              flex: 3,
              child: Text(
                p.processName,
                style: const TextStyle(color: Color(0xFFF2F2F3), fontSize: 13),
              ),
            ),
            Expanded(
              flex: 3,
              child: Text(
                p.processStartTime ?? '—',
                style: const TextStyle(color: Color(0xFFF2F2F3), fontSize: 13),
              ),
            ),
            Expanded(
              child: Text(
                p.anomalyScore.toStringAsFixed(4),
                style: const TextStyle(color: Color(0xFFF2F2F3), fontSize: 13),
              ),
            ),
            const SizedBox(width: 8),
            FlaggedBadge(flagged: flagged),
          ],
        ),
      ),
    );
  }
}
