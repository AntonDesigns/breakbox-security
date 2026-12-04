// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

namespace BreakBox.Forge;

// Serves one pwn connection: it reads the player's exploit from the connection (bounded, so a client can
// never stream unbounded bytes), runs the forged target behind the host with those bytes as its stdin, and
// writes back whatever the target printed. One connection is one run, which matches the host's bytes-in /
// bytes-out model, so the flag the target prints is the proof the player then submits to the API. This is
// the network front for INativeHost and knows nothing of nsjail; all the confinement is in the host it is
// handed.
public sealed class PwnConnection
{
    // A real ret2win / ROP payload is well under this; the cap only stops a client holding the host's memory.
    public const int DefaultMaxInputBytes = 64 * 1024;

    private readonly INativeHost _host;
    private readonly string _elfPath;
    private readonly int _maxInputBytes;

    public PwnConnection(INativeHost host, string elfPath, int maxInputBytes = DefaultMaxInputBytes)
    {
        _host = host;
        _elfPath = elfPath;
        _maxInputBytes = maxInputBytes;
    }

    public async Task ServeAsync(Stream input, Stream output, CancellationToken cancellationToken = default)
    {
        var exploit = await ReadBoundedAsync(input, _maxInputBytes, cancellationToken).ConfigureAwait(false);
        var result = _host.Run(_elfPath, exploit);
        await output.WriteAsync(result.StdOut, cancellationToken).ConfigureAwait(false);
        await output.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    // Read up to max bytes, stopping at end of input. The target itself decides how much of its stdin to
    // consume (the vulnerable read is inside the binary); this only needs to hand it the whole payload, so
    // anything past the cap is dropped rather than held, and a real exploit is far under the cap.
    private static async Task<byte[]> ReadBoundedAsync(Stream input, int max, CancellationToken cancellationToken)
    {
        using var buffer = new MemoryStream();
        var chunk = new byte[4096];
        while (buffer.Length < max)
        {
            var want = (int)Math.Min(chunk.Length, max - buffer.Length);
            var read = await input.ReadAsync(chunk.AsMemory(0, want), cancellationToken).ConfigureAwait(false);
            if (read == 0) break;
            await buffer.WriteAsync(chunk.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
        }
        return buffer.ToArray();
    }
}
