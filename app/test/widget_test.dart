import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/testing.dart';
import 'package:http/http.dart' as http;

import 'package:argus_app/models/settings.dart';
import 'package:argus_app/providers/scan_provider.dart';
import 'package:argus_app/services/api_service.dart';
import 'package:argus_app/widgets/flagged_badge.dart';

void main() {
  testWidgets('flagged badge renders its verdict', (WidgetTester tester) async {
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(body: const FlaggedBadge(flagged: true)),
      ),
    );

    expect(find.text('FLAGGED'), findsOneWidget);
  });

  test('settings survive a JSON round trip', () {
    final settings = AppSettings(
      backendUrl: 'http://127.0.0.1:9000',
      maxEvents: 2500,
      minEvents: 4,
      autoScanMinutes: 30,
      mockMode: true,
    );

    final restored = AppSettings.fromJson(settings.toJson());

    expect(restored.backendUrl, 'http://127.0.0.1:9000');
    expect(restored.maxEvents, 2500);
    expect(restored.minEvents, 4);
    expect(restored.autoScanMinutes, 30);
    expect(restored.mockMode, isTrue);
  });

  test('cancelScan aborts the in-flight backend request', () async {
    final requestStarted = Completer<void>();
    final client = MockClient.streaming((request, _) async {
      requestStarted.complete();
      final abortable = request as http.AbortableRequest;
      await abortable.abortTrigger;
      throw http.RequestAbortedException(request.url);
    });
    final notifier = ScanNotifier(
      ApiService(client: client, settings: AppSettings()),
    );

    final scan = notifier.scan(AppSettings());
    await requestStarted.future;

    expect(notifier.state.status, ScanStatus.running);
    expect(notifier.cancelScan(), isTrue);
    await scan;
    expect(notifier.state.status, ScanStatus.cancelled);

    notifier.dispose();
    client.close();
  });
}
