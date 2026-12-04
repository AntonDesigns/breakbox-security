// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

using System.Net;
using System.Net.Sockets;

namespace BreakBox.Forge;

// A tiny TCP front for the pwn host: it listens, and for every connection serves exactly one run through a
// PwnConnection (read the exploit, run the target behind nsjail, write back what it printed). This is the
// deployable piece that turns the host into a remote, CTF-style target a player fires pwntools at. It is
// deliberately thin: all the confinement lives in the host it is given and the per-connection read/run/write
// logic lives in PwnConnection, so this only owns accepting sockets and bounding each connection by a clock.
public sealed class PwnServer
{
    private readonly INativeHost _host;
    private readonly string _elfPath;
    private readonly int _maxInputBytes;
    private readonly int _connectionTimeoutMs;

    public PwnServer(
        INativeHost host,
        string elfPath,
        int maxInputBytes = PwnConnection.DefaultMaxInputBytes,
        int connectionTimeoutMs = 10_000)
    {
        _host = host;
        _elfPath = elfPath;
        _maxInputBytes = maxInputBytes;
        _connectionTimeoutMs = connectionTimeoutMs;
    }

    // Serve connections until the token is cancelled. onListening reports the port actually bound, which lets
    // a caller pass port 0 and discover the chosen port (a test does this on loopback). Connections are served
    // one at a time: a run is bounded to a couple of seconds and each connection has its own timeout, so a
    // single teaching target stays simple rather than juggling concurrency it does not need.
    public async Task RunAsync(IPEndPoint endpoint, CancellationToken cancellationToken, Action<int>? onListening = null)
    {
        var listener = new TcpListener(endpoint);
        listener.Start();
        onListening?.Invoke(((IPEndPoint)listener.LocalEndpoint).Port);
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await listener.AcceptTcpClientAsync(cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }

                await ServeOneAsync(client, cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            listener.Stop();
        }
    }

    private async Task ServeOneAsync(TcpClient client, CancellationToken cancellationToken)
    {
        using (client)
        using (var perConnection = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
        {
            perConnection.CancelAfter(_connectionTimeoutMs);
            try
            {
                using var stream = client.GetStream();
                await new PwnConnection(_host, _elfPath, _maxInputBytes)
                    .ServeAsync(stream, stream, perConnection.Token)
                    .ConfigureAwait(false);
            }
            catch (Exception) when (!cancellationToken.IsCancellationRequested)
            {
                // One bad or hostile connection (a client that drops mid-write, a target that crashes, a
                // client that stalls past the per-connection clock) must never take the whole host down.
                // Drop it and go back to accepting the next player.
            }
        }
    }
}
