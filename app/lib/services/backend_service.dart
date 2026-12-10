import 'dart:async';
import 'dart:convert';
import 'dart:io';

class BackendStartResult {
  final bool started;
  final String message;

  const BackendStartResult({required this.started, required this.message});
}

/// Launches the local Argus backend and waits until its API is ready.
class BackendService {
  static const defaultMainScriptPath = '../main.py';
  static const _apiReadyUrl = 'http://127.0.0.1:8000/openapi.json';
  static const _startupTimeout = Duration(seconds: 30);

  static Future<BackendStartResult> start(String mainScriptPath) async {
    final script = await _resolveScript(mainScriptPath);
    if (!await script.exists()) {
      return BackendStartResult(
        started: false,
        message: 'Backend script not found: ${script.path}',
      );
    }

    if (await _isBackendReady()) {
      return const BackendStartResult(
        started: true,
        message: 'Backend is already running.',
      );
    }

    final output = StringBuffer();
    Process process;
    try {
      process = await _launch(script, output);
    } on ProcessException catch (error) {
      return BackendStartResult(
        started: false,
        message: 'Could not launch Python: ${error.message}',
      );
    }

    var processExited = false;
    var processExitCode = 0;
    unawaited(
      process.exitCode.then((code) {
        processExited = true;
        processExitCode = code;
      }),
    );
    final deadline = DateTime.now().add(_startupTimeout);
    while (DateTime.now().isBefore(deadline)) {
      if (await _isBackendReady()) {
        return const BackendStartResult(
          started: true,
          message: 'Backend is ready.',
        );
      }

      if (processExited) {
        await Future<void>.delayed(const Duration(milliseconds: 100));
        return BackendStartResult(
          started: false,
          message: _startupError(output.toString(), processExitCode),
        );
      }

      await Future<void>.delayed(const Duration(milliseconds: 300));
    }

    return BackendStartResult(
      started: false,
      message: _startupError(output.toString(), null, timedOut: true),
    );
  }

  static Future<File> _resolveScript(String path) async {
    final configuredPath = File(path);
    if (configuredPath.isAbsolute) return configuredPath;

    final currentDirectoryPath = configuredPath.absolute;
    if (await currentDirectoryPath.exists()) return currentDirectoryPath;

    var directory = File(Platform.resolvedExecutable).parent;
    while (true) {
      final candidate = File('${directory.path}${Platform.pathSeparator}$path')
          .absolute;
      if (await candidate.exists()) return candidate;

      final parent = directory.parent;
      if (parent.path == directory.path) break;
      directory = parent;
    }

    return currentDirectoryPath;
  }

  static Future<Process> _launch(File script, StringBuffer output) async {
    final launchers = Platform.isWindows
        ? <(String, List<String>)>[
            ('python', const []),
            ('py', const ['-3']),
          ]
        : <(String, List<String>)>[('python3', const []), ('python', const [])];
    ProcessException? lastError;

    for (final (executable, prefixArguments) in launchers) {
      try {
        final process = await Process.start(executable, [
          ...prefixArguments,
          '-u',
          script.path,
        ], workingDirectory: script.parent.path);
        process.stdout
            .transform(utf8.decoder)
            .listen((chunk) => _appendOutput(output, chunk));
        process.stderr
            .transform(utf8.decoder)
            .listen((chunk) => _appendOutput(output, chunk));
        return process;
      } on ProcessException catch (error) {
        lastError = error;
      }
    }

    throw lastError ??
        const ProcessException('python', [], 'No Python launcher available.');
  }

  static void _appendOutput(StringBuffer output, String chunk) {
    output.write(chunk);
    if (output.length > 8192) {
      final tail = output.toString();
      output
        ..clear()
        ..write(tail.substring(tail.length - 8192));
    }
  }

  static Future<bool> _isBackendReady() async {
    final client = HttpClient()..connectionTimeout = const Duration(seconds: 1);
    try {
      final request = await client
          .getUrl(Uri.parse(_apiReadyUrl))
          .timeout(const Duration(seconds: 1));
      final response = await request.close().timeout(
        const Duration(seconds: 1),
      );
      await response.drain<void>();
      return response.statusCode == HttpStatus.ok;
    } on SocketException {
      return false;
    } on TimeoutException {
      return false;
    } on HttpException {
      return false;
    } finally {
      client.close(force: true);
    }
  }

  static String _startupError(
    String output,
    int? exitCode, {
    bool timedOut = false,
  }) {
    final detail = output.trim();
    if (detail.isNotEmpty) {
      final lines = detail
          .split('\n')
          .map((line) => line.trim())
          .where((line) => line.isNotEmpty)
          .toList();
      final visibleDetail = lines.last.length > 500
          ? lines.last.substring(lines.last.length - 500)
          : lines.last;
      final missingModule = RegExp(r"""No module named ['"]([^'"]+)['"]""")
          .firstMatch(visibleDetail);
      if (missingModule != null) {
        return 'Backend Python is missing "${missingModule.group(1)}". '
            'Install requirements from the backend folder using the same '
            'interpreter: `python -m pip install -r requirements.txt` '
            '(or `py -3 -m pip install -r requirements.txt`).';
      }
      return 'Backend failed to become ready${exitCode == null ? '' : ' (exit code $exitCode)'}:\n$visibleDetail';
    }
    if (timedOut) {
      return 'Backend did not become ready within '
          '${_startupTimeout.inSeconds} seconds.';
    }
    return 'Backend exited with code $exitCode before becoming ready.';
  }
}
