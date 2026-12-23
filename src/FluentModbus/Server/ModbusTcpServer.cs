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
    #region Fields

    private bool _leaveOpen;
    private ITcpClientProvider? _tcpClientProvider;

    // When set (via StartSecure), each accepted TcpClient is upgraded to a TLS-secured stream
    // (Modbus/TCP Security) before a request handler is created. The returned 'Session' object
    // carries the negotiated certificate role. Null for plain Modbus TCP.
    private Func<TcpClient, CancellationToken, Task<(Stream Stream, object? Session)>>? _secureUpgrade;

    // Limits for TLS handshakes that are still running (0 = no limit). Guarded by 'Lock'.
    private int _maxPendingHandshakes;
    private int _maxPendingHandshakesPerAddress;
    private readonly Dictionary<IPAddress, int> _pendingByAddress = new();

    // Number of accepted connections that have been reserved against MaxConnections but not yet
    // added to RequestHandlers (e.g. still performing the TLS handshake). Guarded by 'Lock'.
    private int _pendingConnectionCount;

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
        base.StopProcessing();
        DisposeRequestHandlers();

        _tcpClientProvider = tcpClientProvider;
        _leaveOpen = leaveOpen;
        _secureUpgrade = secureUpgrade;
        _maxPendingHandshakes = maxPendingHandshakes;
        _maxPendingHandshakesPerAddress = maxPendingHandshakesPerAddress;

        base.StartProcessing();

        lock (Lock)
        {
            _pendingConnectionCount = 0;
            _pendingByAddress.Clear();
        }

        // The token of this start. The loops below and every connection they accept belong to it;
        // 'CTS' itself is replaced when the server is started again.
        var token = CTS.Token;

        // accept clients asynchronously
        /* https://stackoverflow.com/questions/2782802/can-net-task-instances-go-out-of-scope-during-run */
        Task.Run(async () =>
        {
            while (!token.IsCancellationRequested)
            {
                TcpClient tcpClient;

                try
                {
                    // There are no default timeouts (SendTimeout and ReceiveTimeout = 0),
                    // use ConnectionTimeout instead.
                    tcpClient = await tcpClientProvider.AcceptTcpClientAsync().ConfigureAwait(false);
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
                    Logger.LogWarning(ex, "Accepting a client connection failed");

                    try { await Task.Delay(TimeSpan.FromSeconds(1), token).ConfigureAwait(false); }
                    catch (OperationCanceledException) { return; }

                    continue;
                }

                // Handle each accepted client on its own task so that a slow (or hostile) TLS
                // handshake cannot block the acceptance of other clients.
                _ = HandleAcceptedClientAsync(tcpClient, token);
            }
        }, token);

        // remove clients asynchronously
        /* https://stackoverflow.com/questions/2782802/can-net-task-instances-go-out-of-scope-during-run */
        Task.Run(async () =>
        {
            while (!token.IsCancellationRequested)
            {
                // Collect the handlers to remove under the lock, but dispose them OUTSIDE the lock.
                // Dispose() waits for the handler's receive task, which may itself be blocking on
                // 'Lock' inside WriteResponse - waiting for it while holding 'Lock' would deadlock.
                List<ModbusTcpRequestHandler>? handlersToDispose = null;

                lock (Lock)
                {
                    if (token.IsCancellationRequested)
                        return;

                    // see remarks to "TcpClient.Connected" property
                    // https://docs.microsoft.com/en-us/dotnet/api/system.net.sockets.tcpclient.connected?redirectedfrom=MSDN&view=netframework-4.8#System_Net_Sockets_TcpClient_Connected
                    foreach (var requestHandler in RequestHandlers.ToList())
                    {
                        var isExpired = requestHandler.IsSessionExpired;

                        if (// This condition may become true if an external TcpClientProvider is used
                            // and the user set a custom read timeout on the provided TcpClient.
                            // This should be the only cause but since "ReceiveRequestAsync" is never
                            // awaited, the actual cause may be different.
                            requestHandler.CancellationToken.IsCancellationRequested ||
                            // or there was no request received within the specified timeout
                            requestHandler.LastRequest.Elapsed > ConnectionTimeout ||
                            // or the secure session has reached its end (certificate expiry, maximum lifetime)
                            isExpired)
                        {
                            if (requestHandler.CancellationToken.IsCancellationRequested)
                                Logger.LogInformation($"Connection {requestHandler.DisplayName} was closed due to an error");

                            else if (isExpired)
                                Logger.LogInformation(ModbusSecurityEventIds.SessionExpired, "Connection {ConnectionName} was closed because its secure session expired", requestHandler.DisplayName);

                            else
                                Logger.LogInformation($"Connection {requestHandler.DisplayName} timed out");

                            // remove request handler
                            RequestHandlers.Remove(requestHandler);
                            Logger.LogInformation($"{RequestHandlers.Count} {(RequestHandlers.Count == 1 ? "client is" : "clients are")} connected");

                            (handlersToDispose ??= new List<ModbusTcpRequestHandler>()).Add(requestHandler);
                        }
                    }
                }

                if (handlersToDispose is not null)
                {
                    foreach (var requestHandler in handlersToDispose)
                    {
                        try { requestHandler.Dispose(); }
                        catch { /* ignore error */ }
                    }
                }

                try { await Task.Delay(TimeSpan.FromSeconds(1), token).ConfigureAwait(false); }
                catch (OperationCanceledException) { return; }
            }
        }, token);
    }

    private async Task HandleAcceptedClientAsync(TcpClient tcpClient, CancellationToken token)
    {
        var isSecure = _secureUpgrade is not null;
        var remoteAddress = isSecure ? TryGetRemoteAddress(tcpClient) : null;

        // Reserve a connection slot BEFORE creating the request handler. A handler starts receiving
        // (and processing) requests as soon as it is constructed, so an over-limit client must be
        // rejected here - otherwise it could get a response before the limit check runs. The pending
        // counter accounts for connections that are reserved but not yet added (e.g. still doing the
        // TLS handshake).
        lock (Lock)
        {
            var isRejected =
                token.IsCancellationRequested ||
                MaxConnections > 0 && RequestHandlers.Count + _pendingConnectionCount >= MaxConnections;

            // Handshakes are work for peers that have not proven anything yet. Their number is
            // limited in total and per remote address, so that one host cannot occupy all of them.
            if (!isRejected && isSecure)
            {
                if (_maxPendingHandshakes > 0 && _pendingConnectionCount >= _maxPendingHandshakes)
                    isRejected = true;

                else if (_maxPendingHandshakesPerAddress > 0 && remoteAddress is not null &&
                    _pendingByAddress.TryGetValue(remoteAddress, out var pendingOfAddress) &&
                    pendingOfAddress >= _maxPendingHandshakesPerAddress)
                    isRejected = true;
            }

            if (isRejected)
            {
                if (isSecure && !token.IsCancellationRequested)
                {
                    Logger.LogWarning(
                        ModbusSecurityEventIds.HandshakeRejected,
                        "Connection from {RemoteAddress} closed before the TLS handshake: connection or handshake limit reached ({PendingHandshakes} handshakes in progress, {Connections} connections)",
                        remoteAddress,
                        _pendingConnectionCount,
                        RequestHandlers.Count);
                }

                try { tcpClient.Close(); }
                catch { /* ignore */ }

                return;
            }

            _pendingConnectionCount++;

            if (remoteAddress is not null)
                _pendingByAddress[remoteAddress] = _pendingByAddress.TryGetValue(remoteAddress, out var count) ? count + 1 : 1;
        }

        Stream? stream = null;
        object? session = null;

        try
        {
            // Perform the TLS handshake (Modbus/TCP Security) and extract the certificate role.
            if (isSecure)
                (stream, session) = await _secureUpgrade!(tcpClient, token).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            // e.g. a failed TLS handshake or a client that disconnected mid-handshake. A server
            // that stops ends its handshakes itself; that is not worth an entry.
            if (!token.IsCancellationRequested)
            {
                Logger.LogWarning(
                    ModbusSecurityEventIds.HandshakeFailed,
                    ex,
                    "TLS handshake with {RemoteAddress} failed: {Reason}",
                    remoteAddress,
                    DescribeException(ex));
            }

            try { tcpClient.Close(); }
            catch { /* ignore */ }

            lock (Lock)
                ReleasePendingSlot(remoteAddress);

            return;
        }

        // The handler is created and registered in one step under the lock, and only if this start
        // of the server is still running. Stop() cancels the token before it collects the handlers
        // under the same lock, so a handshake that finishes late can never leave a connection
        // behind that is served after the server has stopped.
        ModbusTcpRequestHandler? requestHandler = null;

        try
        {
            lock (Lock)
            {
                ReleasePendingSlot(remoteAddress);

                if (!token.IsCancellationRequested)
                {
                    requestHandler = stream is null
                        ? new ModbusTcpRequestHandler(tcpClient, this, Logger)
                        : new ModbusTcpRequestHandler(tcpClient, stream, this, Logger, session);

                    RequestHandlers.Add(requestHandler);
                    Logger.LogInformation($"{RequestHandlers.Count} {(RequestHandlers.Count == 1 ? "client is" : "clients are")} connected");
                }
            }
        }
        catch (Exception ex)
        {
            // This method runs as a fire-and-forget task, so make sure no exception escapes unobserved.
            Logger.LogDebug(ex, "The client connection could not be registered");
        }

        if (requestHandler is null)
        {
            // The handler owns the stream/session once constructed; otherwise they are released here.
            try { stream?.Dispose(); }
            catch { /* ignore */ }

            (session as IDisposable)?.Dispose();

            try { tcpClient.Close(); }
            catch { /* ignore */ }
        }
    }

    // the messages of the exception and its causes, in one line
    private static string DescribeException(Exception exception)
    {
        var description = exception.Message;

        for (var inner = exception.InnerException; inner is not null; inner = inner.InnerException)
            description += " <- " + inner.Message;

        return description.Replace('\r', ' ').Replace('\n', ' ');
    }

    // must be called while holding 'Lock'
    private void ReleasePendingSlot(IPAddress? remoteAddress)
    {
        _pendingConnectionCount--;

        if (remoteAddress is not null && _pendingByAddress.TryGetValue(remoteAddress, out var count))
        {
            if (count <= 1)
                _pendingByAddress.Remove(remoteAddress);

            else
                _pendingByAddress[remoteAddress] = count - 1;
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

    // Takes the handlers out of the list under the lock and disposes them outside of it (Dispose()
    // waits for the handler's receive task, which may itself wait for 'Lock').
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
        base.StopProcessing();
        DisposeRequestHandlers();

        _secureUpgrade = null;

        base.StartProcessing();

        lock (Lock)
            RequestHandlers.Add(new ModbusTcpRequestHandler(tcpClient, this, Logger));
    }

    /// <summary>
    /// Stops the server and closes all open TCP connections.
    /// </summary>
    public override void Stop()
    {
        base.StopProcessing();

        if (!_leaveOpen)
            _tcpClientProvider?.Dispose();

        // StopProcessing() has cancelled the token of this start, so no connection is added anymore.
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