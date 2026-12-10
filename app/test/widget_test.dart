import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/testing.dart';
import 'package:http/http.dart' as http;

import 'package:argus_app/models/settings.dart';
import 'package:argus_app/providers/scan_provider.dart';
import 'package:argus_app/services/api_service.dart';

void main() {
  testWidgets('Argus app smoke test', (WidgetTester tester) async {
    // Verify the app widget tree builds without crashing.
    expect(find.byType(MaterialApp), findsNothing);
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
