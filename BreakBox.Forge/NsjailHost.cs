// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

using System.Globalization;

namespace BreakBox.Forge;

// Runs one forged target inside nsjail, the CTF-grade sandbox. Everything the target can reach is taken
// away: a fresh mount namespace with only the one static ELF bind-mounted read-only (no shell, no libc on
// disk, no /etc), the default private network/pid/ipc/uts/user namespaces, no /proc, an address-space
// rlimit, a wall-clock kill, and a seccomp allowlist that KILLs any syscall the target does not need.
// These are the exact flags proven to both permit the intended pwn and confine everything else. This is
// the only place that knows nsjail; callers hold INativeHost. The spawn sits behind ISandboxRunner, so
// the argv built here is testable without nsjail.
public sealed class NsjailHost : INativeHost
{
    private const string TargetPath = "/target";    // where the one static ELF is mounted inside the jail
    private const int WallClockGraceMs = 1000;       // the runner's outer kill sits just past nsjail's -t

    private readonly ISandboxRunner _runner;
    private readonly NsjailOptions _options;

    public NsjailHost() : this(new SystemSandboxRunner()) { }

    public NsjailHost(ISandboxRunner runner) : this(runner, NsjailOptions.Default) { }

    public NsjailHost(ISandboxRunner runner, NsjailOptions options)
    {
        _runner = runner;
        _options = options;
    }

    public HostResult Run(string elfPath, byte[] stdin)
    {
        var args = new List<string>
        {
            "-Mo",                 // run the command once, standalone, then exit
            "-q",                  // quiet, so nsjail's own logging never lands on the target's stdout
            "--disable_proc",      // no /proc inside the jail
            "-t", _options.WallSeconds.ToString(CultureInfo.InvariantCulture),
            "--rlimit_as", _options.AddressSpaceMb.ToString(CultureInfo.InvariantCulture),
            "-R", $"{elfPath}:{TargetPath}",       // the one static ELF, read-only; nothing else on the fs
            "--seccomp_string", _options.SeccompPolicy,
            "--", TargetPath,
        };

        // nsjail's own -t kills the target in the normal case; the runner's wall clock is the outer safety
        // net, a second longer, in case nsjail itself wedges.
        var wallClockMs = _options.WallSeconds * 1000 + WallClockGraceMs;
        var outcome = _runner.Run("nsjail", args, stdin, wallClockMs);
        return new HostResult(outcome.ExitCode, outcome.StdOut, outcome.TimedOut);
    }
}

// The sandbox limits and the seccomp allowlist handed to nsjail. The defaults are the proven set: a
// 2-second wall clock, a 512 MB address-space cap, and an allowlist of exactly the syscalls a forged
// static target makes across every rung (the write()-only ret2win path and the printf() leak path), plus
// execve, because nsjail's own launch of the target runs under the filter. Everything else is KILLed.
// "newfstat" is kafel's amd64 name for syscall 5 (fstat), which glibc's buffered stdio calls to size the
// output stream.
public sealed record NsjailOptions(int WallSeconds, int AddressSpaceMb, string SeccompPolicy)
{
    public const string DefaultSeccompPolicy =
        "POLICY bb { ALLOW { execve, read, write, exit, exit_group, arch_prctl, brk, getrandom, " +
        "mprotect, prlimit64, readlinkat, rseq, set_robust_list, set_tid_address, newfstat } } " +
        "USE bb DEFAULT KILL";

    public static NsjailOptions Default { get; } = new(2, 512, DefaultSeccompPolicy);
}
