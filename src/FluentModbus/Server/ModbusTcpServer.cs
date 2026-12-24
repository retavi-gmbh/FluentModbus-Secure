using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using System.Net;
using System.Net.Sockets;

namespace FluentModbus;

/// <summary>
/// A Modbus TCP server.
/// </summary>
public partial class ModbusTcpServer : ModbusServer
{
    #region Types

    // What belongs to one call of Start(). The loops of a start and every connection they accept
    // keep their own state, also when the server has been started again in the meantime.
    private sealed class StartState
    {
        public StartState(
            ITcpClientProvider? provider,
            bool leaveOpen,
            Func<TcpClient, CancellationToken, Task<(Stream Stream, object? Session)>>? secureUpgrade,
            int maxPendingHandshakes,
            int maxPendingHandshakesPerAddress,
            CancellationToken token)
        {
            Provider = provider;
            LeaveOpen = leaveOpen;
            SecureUpgrade = secureUpgrade;
            MaxPendingHandshakes = maxPendingHandshakes;
            MaxPendingHandshakesPerAddress = maxPendingHandshakesPerAddress;
            Token = token;
        }

        public ITcpClientProvider? Provider { get; }

        public bool LeaveOpen { get; }

        // When set (via StartSecure), each accepted TcpClient is upgraded to a TLS-secured stream
        // (Modbus/TCP Security) before a request handler is created. The returned 'Session'
        // object carries the negotiated certificate role. Null for plain Modbus TCP.
        public Func<TcpClient, CancellationToken, Task<(Stream Stream, object? Session)>>? SecureUpgrade { get; }

        // Limits for TLS handshakes that are still running (0 = no limit).
        public int MaxPendingHandshakes { get; }

        public int MaxPendingHandshakesPerAddress { get; }

        public CancellationToken Token { get; }
    }

    // An accepted connection that is not served yet (its TLS handshake is in progress).
    private sealed class PendingConnection
    {
        public PendingConnection(TcpClient tcpClient, IPAddress? addressKey)
        {
            TcpClient = tcpClient;
            AddressKey = addressKey;
        }

        public TcpClient TcpClient { get; }

        public IPAddress? AddressKey { get; }

        // The position in the list of pending connections; null once the place has been given
        // back. Guarded by 'Lock'.
        public LinkedListNode<PendingConnection>? Node { get; set; }

        // Whether the connection had to make room for a newer one. Guarded by 'Lock'.
        public bool IsEvicted { get; set; }
    }

    #endregion

    #region Fields

    // Guarded by 'Lock'.
    private StartState? _start;

    // The connections that are accepted but not served yet, oldest first. A place is counted
    // against MaxConnections and the handshake limits until the connection gives it back; that
    // is why the list is not emptied when the server is started again. Guarded by 'Lock'.
    private readonly LinkedList<PendingConnection> _pending = new();
    private readonly Dictionary<IPAddress, int> _pendingByAddress = new();

    // Entries a peer can cause without proving anything are limited in number.
    private readonly LogRateLimiter _handshakeFailedLog = new(burst: 20, TimeSpan.FromSeconds(10));
    private readonly LogRateLimiter _connectionRejectedLog = new(burst: 20, TimeSpan.FromSeconds(10));
    private readonly LogRateLimiter _connectionCountLog = new(burst: 20, TimeSpan.FromSeconds(10));
    private readonly LogRateLimiter _acceptFailedLog = new(burst: 5, TimeSpan.FromSeconds(10));

    #endregion

    #region Constructors

    /// <summary>
    /// Creates a Modbus TCP server with support for holding registers (read and write, 16 bit), input registers (read-only, 16 bit), coils (read and write, 1 bit) and discete inputs (read-only, 1 bit).
    /// </summary>
    /// <param name="isAsynchronous">Enables or disables the asynchronous operation, where each client request is processed immediately using a locking mechanism. Use synchronuous operation to avoid locks in the hosting application. See the <see href="https://github.com/Apollo3zehn/FluentModbus">documentation</see> for more details.</param>
    public ModbusTcpServer(bool isAsynchronous = true) : base(isAsynchronous, logger: NullLogger.Instance)
    {
        AddUnit(0);
    }

    /// <summary>
    /// Creates a Modbus TCP server with support for holding registers (read and write, 16 bit), input registers (read-only, 16 bit), coils (read and write, 1 bit) and discete inputs (read-only, 1 bit).
    /// </summary>
    /// <param name="logger">The logger to use.</param>
    /// <param name="isAsynchronous">Enables or disables the asynchronous operation, where each client request is processed immediately using a locking mechanism. Use synchronuous operation to avoid locks in the hosting application. See the <see href="https://github.com/Apollo3zehn/FluentModbus">documentation</see> for more details.</param>
    public ModbusTcpServer(ILogger logger, bool isAsynchronous = true) : base(isAsynchronous, logger)
    {
        AddUnit(0);
    }

    #endregion

    #region Properties

    /// <summary>
    /// Gets or sets the timeout for each client connection. When the client does not send any request within the specified period of time, the connection will be reset. Default is 1 minute.
    /// </summary>
    public TimeSpan ConnectionTimeout { get; set; } = DefaultConnectionTimeout;

    /// <summary>
    /// Gets or sets the time a client is given to accept a response. A client that sends requests
    /// but does not read the responses loses its connection after this time. Default is 5 seconds.
    /// </summary>
    public TimeSpan SendTimeout { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>
    /// Gets or sets the maximum number of concurrent client connections. A value of zero means there is no limit. Default is 100.
    /// </summary>
    public int MaxConnections { get; set; } = 100;

    /// <summary>
    /// Gets or sets the maximum number of concurrent connections from one remote address. For
    /// IPv6 all addresses of a /64 network count as one. A value of zero (default) means there is
    /// no limit. Mind clients that share one address (NAT, gateways) when setting this.
    /// </summary>
    public int MaxConnectionsPerAddress { get; set; } = 0;

    /// <summary>
    /// Gets the number of currently connected clients.
    /// </summary>
    public int ConnectionCount => RequestHandlers.Count;
    
    internal static TimeSpan DefaultConnectionTimeout { get; set; } = TimeSpan.FromMinutes(1);

    internal List<ModbusTcpRequestHandler> RequestHandlers { get; private set; } = new List<ModbusTcpRequestHandler>();

    #endregion

    #region Methods

    /// <summary>
    /// Starts the server. It will listen on any IP address on port 502.
    /// </summary>
    public void Start()
    {
        Start(new IPEndPoint(IPAddress.Any, 502));
    }

    /// <summary>
    /// Starts the server. It will listen on the provided <paramref name="ipAddress"/> on port 502.
    /// </summary>
    public void Start(IPAddress ipAddress)
    {
        Start(new IPEndPoint(ipAddress, 502));
    }

    /// <summary>
    /// Starts the server. It will listen on the provided <paramref name="localEndpoint"/>.
    /// </summary>
    public void Start(IPEndPoint localEndpoint)
    {
        // A server that is started again gives up its listener first: the new one may use the
        // same endpoint.
        Stop();

        Start(new DefaultTcpClientProvider(localEndpoint));
    }

    /// <summary>
    /// Starts the server. It will accept all TCP clients provided by the provided <see cref="ITcpClientProvider"/>.
    /// </summary>
    /// <param name="tcpClientProvider">The TCP client provider.</param>
    /// <param name="leaveOpen"><see langword="true"/> to leave the TCP client provider open after the <see cref="ModbusTcpServer"/> object is stopped or disposed; otherwise, <see langword="false"/>.</param>
    public void Start(ITcpClientProvider tcpClientProvider, bool leaveOpen = false)
    {
        Start(tcpClientProvider, leaveOpen, secureUpgrade: null, maxPendingHandshakes: 0, maxPendingHandshakesPerAddress: 0);
    }

    private void Start(
        ITcpClientProvider tcpClientProvider,
        bool leaveOpen,
        Func<TcpClient, CancellationToken, Task<(Stream Stream, object? Session)>>? secureUpgrade,
        int maxPendingHandshakes,
        int maxPendingHandshakesPerAddress)
    {
        // ends the previous start: its loops, its connections and - unless it is the provider
        // that is used again or was to be left open - its listener
        StopCore(nextProvider: tcpClientProvider);

        base.StartProcessing();

        // The token of this start. 'CTS' itself is replaced when the server is started again.
        var start = new StartState(tcpClientProvider, leaveOpen, secureUpgrade, maxPendingHandshakes, maxPendingHandshakesPerAddress, CTS.Token);

        lock (Lock)
            _start = start;

        /* https://stackoverflow.com/questions/2782802/can-net-task-instances-go-out-of-scope-during-run */
        _ = Task.Run(() => AcceptClientsAsync(start));
        _ = Task.Run(() => RemoveClientsAsync(start));
    }

    // accept clients asynchronously
    private async Task AcceptClientsAsync(StartState start)
    {
        var token = start.Token;
        var consecutiveFailures = 0;

        while (true)
        {
            TcpClient tcpClient;

            try
            {
                // There are no default timeouts (SendTimeout and ReceiveTimeout = 0),
                // use ConnectionTimeout instead.
                tcpClient = await start.Provider!.AcceptTcpClientAsync().ConfigureAwait(false);
                consecutiveFailures = 0;
            }
            catch (Exception) when (token.IsCancellationRequested)
            {
                // the listener was closed because the server stops
                return;
            }
            catch (ObjectDisposedException)
            {
                return;
            }
            catch (Exception ex)
            {
                // A failed accept (for example a connection that was reset while it waited in
                // the backlog) must not end the loop: the server would stay up but deaf.
                consecutiveFailures++;

                if (_acceptFailedLog.TryAcquire(out var suppressed))
                    Logger.LogWarning(ex, "Accepting a client connection failed ({SuppressedCount} further failures were not logged)", suppressed);

                // A single failure costs nothing, so that a peer cannot slow down the acceptance
                // of others. Only a listener that fails again and again is given a pause.
                if (consecutiveFailures > 1)
                {
                    var pause = TimeSpan.FromMilliseconds(Math.Min(1000, 10 << Math.Min(consecutiveFailures - 2, 7)));

                    try { await Task.Delay(pause, token).ConfigureAwait(false); }
                    catch (OperationCanceledException) { return; }
                }

                continue;
            }

            if (token.IsCancellationRequested)
            {
                // This loop belongs to a start that has ended; its last accept only returned
                // now. If the server runs again on the same provider, the connection belongs
                // to that start. Otherwise nobody serves it.
                StartState? current;

                lock (Lock)
                    current = _start;

                if (current is not null && ReferenceEquals(current.Provider, start.Provider) && !current.Token.IsCancellationRequested)
                    _ = HandleAcceptedClientAsync(tcpClient, current);

                else
                    CloseQuietly(tcpClient);

                return;
            }

            // Handle each accepted client on its own task so that a slow (or hostile) TLS
            // handshake cannot block the acceptance of other clients.
            _ = HandleAcceptedClientAsync(tcpClient, start);
        }
    }

    // remove clients asynchronously
    private async Task RemoveClientsAsync(StartState start)
    {
        var token = start.Token;

        while (!token.IsCancellationRequested)
        {
            // Collect the handlers to remove under the lock, but dispose them OUTSIDE the lock.
            // Dispose() waits for the handler's task, which may itself be waiting for 'Lock' -
            // waiting for it while holding 'Lock' would deadlock. The log entries are written
            // outside the lock, too: a slow log must not hold up the requests.
            List<(ModbusTcpRequestHandler Handler, int Reason)>? removed = null;
            var remaining = 0;

            lock (Lock)
            {
                if (token.IsCancellationRequested)
                    return;

                // see remarks to "TcpClient.Connected" property
                // https://docs.microsoft.com/en-us/dotnet/api/system.net.sockets.tcpclient.connected?redirectedfrom=MSDN&view=netframework-4.8#System_Net_Sockets_TcpClient_Connected
                foreach (var requestHandler in RequestHandlers.ToList())
                {
                    int reason;

                    // The connection has ended: the client closed it, an error occurred, or the
                    // client did not accept a response in time.
                    if (requestHandler.CancellationToken.IsCancellationRequested)
                        reason = 0;

                    // the secure session has reached its end (certificate expiry, maximum lifetime)
                    else if (requestHandler.IsSessionExpired)
                        reason = 1;

                    // there was no request received within the specified timeout
                    // (a negative timeout, like Timeout.InfiniteTimeSpan, means that there is none)
                    else if (ConnectionTimeout >= TimeSpan.Zero && requestHandler.LastRequest.Elapsed > ConnectionTimeout)
                        reason = 2;

                    else
                        continue;

                    RequestHandlers.Remove(requestHandler);
                    (removed ??= new List<(ModbusTcpRequestHandler, int)>()).Add((requestHandler, reason));
                }

                remaining = RequestHandlers.Count;
            }

            if (removed is not null)
            {
                foreach (var (requestHandler, reason) in removed)
                {
                    try { requestHandler.Dispose(); }
                    catch { /* ignore error */ }

                    if (reason == 1)
                        Logger.LogInformation(ModbusSecurityEventIds.SessionExpired, "Connection {ConnectionName} was closed because its secure session expired", requestHandler.DisplayName);

                    else if (_connectionCountLog.TryAcquire(out _))
                        Logger.LogInformation(reason == 0 ? "Connection {ConnectionName} has ended" : "Connection {ConnectionName} timed out", requestHandler.DisplayName);
                }

                LogConnectionCount(remaining);
            }

            try { await Task.Delay(TimeSpan.FromSeconds(1), token).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
        }
    }

    private void LogConnectionCount(int count)
    {
        if (_connectionCountLog.TryAcquire(out _))
            Logger.LogInformation("{ConnectionCount} {Clients} connected", count, count == 1 ? "client is" : "clients are");
    }

    private async Task HandleAcceptedClientAsync(TcpClient tcpClient, StartState start)
    {
        var token = start.Token;
        var isSecure = start.SecureUpgrade is not null;
        var remoteAddress = TryGetRemoteAddress(tcpClient);
        var addressKey = remoteAddress is null ? null : GetAddressKey(remoteAddress);

        // Reserve a place BEFORE creating the request handler. A handler starts receiving (and
        // processing) requests as soon as it is constructed, so an over-limit client must be
        // rejected here - otherwise it could get a response before the limit check runs.
        PendingConnection? pending;
        List<PendingConnection>? evicted = null;
        string? rejection;
        int pendingCount;
        int connectionCount;

        lock (Lock)
        {
            pending = TryReserve(tcpClient, addressKey, start, ref evicted, out rejection);
            pendingCount = _pending.Count;
            connectionCount = RequestHandlers.Count;
        }

        // Closing the socket ends the handshake of a connection that had to make room.
        if (evicted is not null)
        {
            foreach (var connection in evicted)
                CloseQuietly(connection.TcpClient);
        }

        if (pending is null)
        {
            CloseQuietly(tcpClient);

            if (rejection is not null && _connectionRejectedLog.TryAcquire(out var suppressed))
            {
                Logger.LogWarning(
                    ModbusSecurityEventIds.HandshakeRejected,
                    "Connection from {RemoteAddress} closed without being served: {Reason} ({PendingHandshakes} handshakes in progress, {Connections} connections; {SuppressedCount} similar entries were not logged)",
                    remoteAddress,
                    rejection,
                    pendingCount,
                    connectionCount,
                    suppressed);
            }

            return;
        }

        Stream? stream = null;
        object? session = null;
        Exception? failure = null;

        try
        {
            // Perform the TLS handshake (Modbus/TCP Security) and extract the certificate role.
            if (isSecure)
                (stream, session) = await start.SecureUpgrade!(tcpClient, token).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            // e.g. a failed TLS handshake or a client that disconnected mid-handshake
            failure = ex;
        }

        // The handler is created and registered in one step under the lock, and only if this start
        // of the server is still running. Stop() cancels the token before it collects the handlers
        // under the same lock, so a handshake that finishes late can never leave a connection
        // behind that is served after the server has stopped.
        ModbusTcpRequestHandler? requestHandler = null;
        var wasEvicted = false;

        try
        {
            lock (Lock)
            {
                // The place is given back here in every case; nothing that can fail (and no log
                // entry) comes before it.
                wasEvicted = pending.IsEvicted;
                Release(pending);

                if (failure is null && !wasEvicted && !token.IsCancellationRequested)
                {
                    requestHandler = stream is null
                        ? new ModbusTcpRequestHandler(tcpClient, this, Logger)
                        : new ModbusTcpRequestHandler(tcpClient, stream, this, Logger, session);

                    RequestHandlers.Add(requestHandler);
                    connectionCount = RequestHandlers.Count;
                }
            }
        }
        catch (Exception ex)
        {
            // for example a client that is already gone
            failure = ex;
        }

        if (requestHandler is not null)
        {
            LogConnectionCount(connectionCount);
            return;
        }

        // The handler owns the stream/session once constructed; otherwise they are released here.
        try { stream?.Dispose(); }
        catch { /* ignore */ }

        try { (session as IDisposable)?.Dispose(); }
        catch { /* ignore */ }

        CloseQuietly(tcpClient);

        // A server that stops ends its handshakes itself; that is not worth an entry.
        if (token.IsCancellationRequested)
            return;

        if (wasEvicted)
        {
            if (_connectionRejectedLog.TryAcquire(out var suppressed))
            {
                Logger.LogWarning(
                    ModbusSecurityEventIds.HandshakeRejected,
                    "TLS handshake with {RemoteAddress} ended to make room for a newer connection: connection or handshake limit reached ({SuppressedCount} similar entries were not logged)",
                    remoteAddress,
                    suppressed);
            }
        }
        else if (failure is not null && isSecure)
        {
            if (_handshakeFailedLog.TryAcquire(out var suppressed))
            {
                // The entry carries the description only. The exception object goes into a
                // separate entry for diagnosis: its text is not under the control of this library.
                Logger.LogWarning(
                    ModbusSecurityEventIds.HandshakeFailed,
                    "TLS handshake with {RemoteAddress} failed: {Reason} ({SuppressedCount} further failures were not logged)",
                    remoteAddress,
                    LogText.Describe(failure),
                    suppressed);

                Logger.LogDebug(failure, "TLS handshake with {RemoteAddress} failed", remoteAddress);
            }
        }
        else if (failure is not null)
        {
            Logger.LogDebug(failure, "The client connection could not be registered");
        }
    }

    // Decides whether an accepted connection gets a place. Handshakes are work for peers that
    // have not proven anything yet, so their number is limited in total and per remote address.
    // When a limit is reached, the OLDEST handshake in progress makes room: an honest client
    // finishes its handshake within milliseconds, so the oldest one is most likely a connection
    // that is only held open. Rejecting the new connection instead would let such connections
    // lock everyone else out. Connections that are already served never make room.
    // Must be called while holding 'Lock'.
    private PendingConnection? TryReserve(TcpClient tcpClient, IPAddress? addressKey, StartState start, ref List<PendingConnection>? evicted, out string? rejection)
    {
        rejection = null;

        if (start.Token.IsCancellationRequested)
            return null;

        var isSecure = start.SecureUpgrade is not null;
        var maxConnections = MaxConnections;
        var maxConnectionsPerAddress = MaxConnectionsPerAddress;

        var servedOfAddress = 0;

        if (maxConnectionsPerAddress > 0 && addressKey is not null)
        {
            foreach (var requestHandler in RequestHandlers)
            {
                if (addressKey.Equals(requestHandler.RemoteAddressKey))
                    servedOfAddress++;
            }
        }

        while (true)
        {
            var pendingOfAddress = addressKey is not null && _pendingByAddress.TryGetValue(addressKey, out var count) ? count : 0;
            PendingConnection victim;

            if (isSecure && start.MaxPendingHandshakesPerAddress > 0 && pendingOfAddress >= start.MaxPendingHandshakesPerAddress)
            {
                victim = FindOldestPending(addressKey);
            }
            else if (maxConnectionsPerAddress > 0 && addressKey is not null && servedOfAddress + pendingOfAddress >= maxConnectionsPerAddress)
            {
                if (pendingOfAddress == 0)
                {
                    rejection = "the connection limit per address is reached";
                    return null;
                }

                victim = FindOldestPending(addressKey);
            }
            else if (isSecure && start.MaxPendingHandshakes > 0 && _pending.Count >= start.MaxPendingHandshakes)
            {
                victim = _pending.First!.Value;
            }
            else if (maxConnections > 0 && RequestHandlers.Count + _pending.Count >= maxConnections)
            {
                if (_pending.Count == 0)
                {
                    rejection = "the connection limit is reached";
                    return null;
                }

                victim = _pending.First!.Value;
            }
            else
            {
                break;
            }

            victim.IsEvicted = true;
            Release(victim);
            (evicted ??= new List<PendingConnection>()).Add(victim);
        }

        var pending = new PendingConnection(tcpClient, addressKey);
        pending.Node = _pending.AddLast(pending);

        if (addressKey is not null)
            _pendingByAddress[addressKey] = _pendingByAddress.TryGetValue(addressKey, out var current) ? current + 1 : 1;

        return pending;
    }

    // must be called while holding 'Lock'
    private PendingConnection FindOldestPending(IPAddress? addressKey)
    {
        for (var node = _pending.First; node is not null; node = node.Next)
        {
            if (Equals(node.Value.AddressKey, addressKey))
                return node.Value;
        }

        // cannot happen: the caller has counted at least one
        return _pending.First!.Value;
    }

    // Gives the place of a pending connection back. Giving it back twice has no effect, so the
    // count can never become wrong. Must be called while holding 'Lock'.
    private void Release(PendingConnection pending)
    {
        if (pending.Node is null)
            return;

        _pending.Remove(pending.Node);
        pending.Node = null;

        if (pending.AddressKey is not null && _pendingByAddress.TryGetValue(pending.AddressKey, out var count))
        {
            if (count <= 1)
                _pendingByAddress.Remove(pending.AddressKey);

            else
                _pendingByAddress[pending.AddressKey] = count - 1;
        }
    }

    private static IPAddress? TryGetRemoteAddress(TcpClient tcpClient)
    {
        try
        {
            return (tcpClient.Client.RemoteEndPoint as IPEndPoint)?.Address;
        }
        catch (Exception)
        {
            // the client is already gone
            return null;
        }
    }

    /// <summary>
    /// What counts as one remote address for the limits per address. A host with an IPv6 network
    /// has 2^64 addresses or more at its disposal, so for IPv6 the /64 network is the unit. An
    /// IPv4 address that arrives in its IPv6 form is the same host as in its IPv4 form.
    /// </summary>
    internal static IPAddress GetAddressKey(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetworkV6)
            return address;

        var bytes = address.GetAddressBytes();

        // ::ffff:a.b.c.d
        var isMappedIPv4 = bytes[10] == 0xFF && bytes[11] == 0xFF;

        for (var i = 0; i < 10 && isMappedIPv4; i++)
            isMappedIPv4 = bytes[i] == 0;

        if (isMappedIPv4)
            return new IPAddress(new[] { bytes[12], bytes[13], bytes[14], bytes[15] });

        Array.Clear(bytes, 8, 8);

        return new IPAddress(bytes);
    }

    private static void CloseQuietly(TcpClient tcpClient)
    {
        try { tcpClient.Close(); }
        catch { /* ignore */ }
    }

    // Takes the handlers out of the list under the lock and disposes them outside of it (Dispose()
    // waits for the handler's task, which may itself wait for 'Lock').
    private void DisposeRequestHandlers()
    {
        List<ModbusTcpRequestHandler> handlers;

        lock (Lock)
        {
            handlers = RequestHandlers;
            RequestHandlers = new List<ModbusTcpRequestHandler>();
        }

        foreach (var requestHandler in handlers)
        {
            try { requestHandler.Dispose(); }
            catch { /* ignore error */ }
        }
    }

    /// <summary>
    /// Starts the server. It will use only the provided <see cref="TcpClient"/>.
    /// </summary>
    /// <param name="tcpClient">The TCP client to communicate with.</param>
    public void Start(TcpClient tcpClient)
    {
        StopCore(nextProvider: null);

        base.StartProcessing();

        var start = new StartState(provider: null, leaveOpen: true, secureUpgrade: null, maxPendingHandshakes: 0, maxPendingHandshakesPerAddress: 0, CTS.Token);

        lock (Lock)
        {
            _start = start;
            RequestHandlers.Add(new ModbusTcpRequestHandler(tcpClient, this, Logger));
        }

        // Also this one connection ends when its client is gone or has been silent for longer
        // than the connection timeout, and is taken out of the count then.
        _ = Task.Run(() => RemoveClientsAsync(start));
    }

    /// <summary>
    /// Stops the server and closes all open TCP connections.
    /// </summary>
    public override void Stop()
    {
        StopCore(nextProvider: null);
    }

    // called while holding 'Lock'
    partial void OnStopped();

    private void StopCore(ITcpClientProvider? nextProvider)
    {
        // cancels the token of the current start: its loops end, handshakes in progress are
        // aborted and no connection is added anymore
        base.StopProcessing();

        StartState? start;

        lock (Lock)
        {
            start = _start;
            _start = null;
            OnStopped();
        }

        if (start?.Provider is not null && !start.LeaveOpen && !ReferenceEquals(start.Provider, nextProvider))
        {
            try { start.Provider.Dispose(); }
            catch { /* ignore error */ }
        }

        DisposeRequestHandlers();
    }

    ///<inheritdoc/>
    protected override void ProcessRequests()
    {
        lock (Lock)
        {
            // Only the processing of the requests happens here, under the lock. Each handler
            // sends its response and receives its next request on another thread, so that a
            // client that does not read cannot hold up the other connections.
            foreach (var requestHandler in RequestHandlers)
            {
                if (requestHandler.IsReady && !requestHandler.CancellationToken.IsCancellationRequested)
                    requestHandler.ProcessRequestAndContinue();
            }
        }
    }

    #endregion
}