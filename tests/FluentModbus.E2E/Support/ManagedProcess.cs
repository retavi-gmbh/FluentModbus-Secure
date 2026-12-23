using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;

namespace FluentModbus.E2E;

/// <summary>
/// A child process whose standard output is collected line by line, so that a test can wait for
/// a specific answer. Disposing kills the process.
/// </summary>
internal sealed class ManagedProcess : IDisposable
{
    private readonly Process _process;
    private readonly BlockingCollection<string> _lines = new();
    private readonly StringBuilder _allOutput = new();
    private readonly StringBuilder _allError = new();

    private ManagedProcess(Process process)
    {
        _process = process;

        _process.OutputDataReceived += (_, e) =>
        {
            if (e.Data is null)
                return;

            lock (_allOutput)
                _allOutput.AppendLine(e.Data);

            _lines.Add(e.Data);
        };

        _process.ErrorDataReceived += (_, e) =>
        {
            if (e.Data is null)
                return;

            lock (_allError)
                _allError.AppendLine(e.Data);
        };

        _process.BeginOutputReadLine();
        _process.BeginErrorReadLine();
    }

    public string StandardOutput { get { lock (_allOutput) return _allOutput.ToString(); } }

    public string StandardError { get { lock (_allError) return _allError.ToString(); } }

    public bool HasExited => _process.HasExited;

    public int ExitCode => _process.ExitCode;

    public static ManagedProcess Start(string fileName, IEnumerable<string> arguments, IDictionary<string, string>? environment = null)
    {
        var startInfo = new ProcessStartInfo(fileName)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        };

        foreach (var argument in arguments)
            startInfo.ArgumentList.Add(argument);

        if (environment is not null)
        {
            foreach (var pair in environment)
                startInfo.Environment[pair.Key] = pair.Value;
        }

        var process = Process.Start(startInfo) ?? throw new InvalidOperationException($"Could not start '{fileName}'.");

        return new ManagedProcess(process);
    }

    /// <summary>Returns the next output line, or <see langword="null"/> if none arrives in time.</summary>
    public string? ReadLine(TimeSpan timeout)
        => _lines.TryTake(out var line, timeout) ? line : null;

    /// <summary>Returns the next output line and fails with the collected output if none arrives.</summary>
    public string ExpectLine(TimeSpan? timeout = null)
    {
        return ReadLine(timeout ?? TimeSpan.FromSeconds(20))
            ?? throw new TimeoutException($"No output line in time.\n--- stdout ---\n{StandardOutput}\n--- stderr ---\n{StandardError}");
    }

    public void SendLine(string line)
    {
        _process.StandardInput.WriteLine(line);
        _process.StandardInput.Flush();
    }

    public string Command(string line)
    {
        SendLine(line);
        return ExpectLine();
    }

    public void WriteBinary(byte[] data)
    {
        _process.StandardInput.BaseStream.Write(data, 0, data.Length);
        _process.StandardInput.BaseStream.Flush();
    }

    public void CloseInput() => _process.StandardInput.Close();

    public bool WaitForExit(TimeSpan timeout)
    {
        if (!_process.WaitForExit((int)timeout.TotalMilliseconds))
            return false;

        // flush the asynchronous output readers
        _process.WaitForExit();
        return true;
    }

    public void Dispose()
    {
        try
        {
            if (!_process.HasExited)
                _process.Kill(entireProcessTree: true);

            _process.WaitForExit(5000);
        }
        catch
        {
            // the process is already gone
        }

        _process.Dispose();
        _lines.Dispose();
    }
}
