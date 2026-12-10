import 'dart:async';
import 'dart:convert';
import 'dart:io';

class BackendStartResult {
  final bool started;
  final String message;

  const BackendStartResult({required this.started, required this.message});
}

class _PythonPreparation {
  final String? executable;
  final List<String> arguments;
  final String? error;

  const _PythonPreparation(this.executable, this.arguments) : error = null;

  const _PythonPreparation.error(this.error)
    : executable = null,
      arguments = const [];
}

/// Launches the local Argus backend and waits until its API is ready.
class BackendService {
  static const defaultMainScriptPath = '../main.py';
  static const _apiReadyUrl = 'http://127.0.0.1:8000/openapi.json';
  static const _startupTimeout = Duration(seconds: 30);
  static const _requiredModules = [
    'fastapi',
    'uvicorn',
    'pydantic',
    'dotenv',
    'requests',
    'numpy',
    'scipy',
    'sklearn',
    'joblib',
  ];

  static Future<BackendStartResult> start(
    String mainScriptPath, {
    void Function(String message)? onStatus,
  }) async {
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

    final requirements = File(
      '${script.parent.path}${Platform.pathSeparator}requirements.txt',
    );
    final python = await _preparePython(requirements, onStatus);
    if (python.error != null) {
      return BackendStartResult(started: false, message: python.error!);
    }

    final output = StringBuffer();
    Process process;
    try {
      process = await Process.start(python.executable!, [
        ...python.arguments,
        '-u',
        script.path,
      ], workingDirectory: script.parent.path);
      process.stdout
          .transform(utf8.decoder)
          .listen((chunk) => _appendOutput(output, chunk));
      process.stderr
          .transform(utf8.decoder)
          .listen((chunk) => _appendOutput(output, chunk));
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

  static Future<_PythonPreparation> _preparePython(
    File requirements,
    void Function(String message)? onStatus,
  ) async {
    final launchers = Platform.isWindows
        ? <(String, List<String>)>[
            ('python', const []),
            ('py', const ['-3']),
          ]
        : <(String, List<String>)>[('python3', const []), ('python', const [])];
    ProcessException? lastError;

    for (final (executable, arguments) in launchers) {
      ProcessResult check;
      try {
        check = await Process.run(executable, [
          ...arguments,
          '-c',
          'import importlib.util; modules = ${_requiredModuleList()}; '
              'print(",".join(name for name in modules '
              'if importlib.util.find_spec(name) is None))',
        ]);
      } on ProcessException catch (error) {
        lastError = error;
        continue;
      }

      if (check.exitCode != 0) {
        lastError = ProcessException(
          executable,
          arguments,
          _processOutput(check),
        );
        continue;
      }

      final missing = check.stdout.toString().trim();
      if (missing.isEmpty) {
        return _PythonPreparation(executable, arguments);
      }

      if (!await requirements.exists()) {
        return _PythonPreparation.error(
          'Backend dependencies are missing ($missing), and '
          '${requirements.path} was not found.',
        );
      }

      onStatus?.call(
        'Installing missing Python dependencies ($missing). '
        'This may take a few minutes.',
      );
      ProcessResult install;
      try {
        install = await Process.run(executable, [
          ...arguments,
          '-m',
          'pip',
          'install',
          '-r',
          requirements.path,
        ], workingDirectory: requirements.parent.path);
      } on ProcessException catch (error) {
        return _PythonPreparation.error(
          'Could not install backend requirements: ${error.message}',
        );
      }
      if (install.exitCode != 0) {
        return _PythonPreparation.error(
          'Could not install backend requirements:\n'
          '${_processOutput(install)}',
        );
      }

      ProcessResult verify;
      try {
        verify = await Process.run(executable, [
          ...arguments,
          '-c',
          'import importlib.util; modules = ${_requiredModuleList()}; '
              'print(",".join(name for name in modules '
              'if importlib.util.find_spec(name) is None))',
        ]);
      } on ProcessException catch (error) {
        return _PythonPreparation.error(
          'Could not verify the installed backend requirements: '
          '${error.message}',
        );
      }
      final stillMissing = verify.stdout.toString().trim();
      if (verify.exitCode != 0 || stillMissing.isNotEmpty) {
        return _PythonPreparation.error(
          'Python requirements installed, but these modules are still '
          'unavailable: ${stillMissing.isEmpty ? _processOutput(verify) : stillMissing}.',
        );
      }

      return _PythonPreparation(executable, arguments);
    }

    return _PythonPreparation.error(
      lastError == null
          ? 'No Python interpreter could be started.'
          : 'Could not check Python dependencies: ${lastError.message}',
    );
  }

  static String _requiredModuleList() {
    final modules = [..._requiredModules];
    if (Platform.isWindows) modules.add('win32evtlog');
    return '[${modules.map((module) => "'$module'").join(', ')}]';
  }

  static String _processOutput(ProcessResult result) {
    final output = [
      result.stderr.toString().trim(),
      result.stdout.toString().trim(),
    ].where((part) => part.isNotEmpty).join('\n');
    if (output.isEmpty) return 'Process exited with code ${result.exitCode}.';
    return output.length > 1200
        ? output.substring(output.length - 1200)
        : output;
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
