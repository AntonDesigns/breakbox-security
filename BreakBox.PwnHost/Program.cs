// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

using System.Net;
using BreakBox.Forge;

// The deployable Level 5 pwn host. Usage:
//   dotnet BreakBox.PwnHost.dll <elf-path> [port]
// It serves ONE forged target (the real one, with the real flag, not the study copy) behind nsjail, one run
// per connection: a player connects, sends their exploit, and gets back whatever the target printed. Put it
// on a privileged Linux host (nsjail needs unprivileged user namespaces + seccomp); point the web arena's
// "fire at the hosted target" at <host>:<port>; the player submits the flag it prints to the API, which
// judges it by hash exactly as every other level. The toolchain and nsjail stay here, off the deployed API.

var elfPath = args.Length > 0 ? args[0] : null;
if (elfPath is null || !File.Exists(elfPath))
{
    await Console.Error.WriteLineAsync(
        "usage: BreakBox.PwnHost <elf-path> [port]   (the ELF must exist and be the forged Level 5 target)");
    return 1;
}

var port = args.Length > 1 && int.TryParse(args[1], out var parsed) ? parsed : 31555;

using var cts = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;      // let the server shut down cleanly instead of being torn down
    cts.Cancel();
};

// The real nsjail host: NsjailHost() wires SystemSandboxRunner and the proven confinement flags.
var server = new PwnServer(new NsjailHost(), elfPath);
Console.WriteLine($"BreakBox pwn host: serving '{elfPath}' behind nsjail, one run per connection. Ctrl+C to stop.");

await server.RunAsync(
    new IPEndPoint(IPAddress.Any, port),
    cts.Token,
    boundPort => Console.WriteLine($"listening on 0.0.0.0:{boundPort}"));

return 0;
