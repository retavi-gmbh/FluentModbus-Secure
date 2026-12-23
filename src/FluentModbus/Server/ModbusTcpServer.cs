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
    private Func<TcpClient, Task<(Stream Stream, object? Session)>>? _secureUpgrade;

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
    /// Gets or sets the maximum number of concurrent client connections. A value of zero means there is no limit.
    /// </summary>
    public int MaxConnections { get; set; } = 0;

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
        Start(tcpClientProvider, leaveOpen, secureUpgrade: null);
    }

    private void Start(ITcpClientProvider tcpClientProvider, bool leaveOpen, Func<TcpClient, Task<(Stream Stream, object? Session)>>? secureUpgrade)
    {
        _tcpClientProvider = tcpClientProvider;
        _leaveOpen = leaveOpen;
        _secureUpgrade = secureUpgrade;

        base.StopProcessing();
        base.StartProcessing();

        RequestHandlers = new List<ModbusTcpRequestHandler>();

        lock (Lock)
            _pendingConnectionCount = 0;

        // accept clients asynchronously
        /* https://stackoverflow.com/questions/2782802/can-net-task-instances-go-out-of-scope-during-run */
        Task.Run(async () =>
        {
            while (!CTS.IsCancellationRequested)
            {
                // There are no default timeouts (SendTimeout and ReceiveTimeout = 0),
                // use ConnectionTimeout instead.
                var tcpClient = await _tcpClientProvider.AcceptTcpClientAsync();

                // Handle each accepted client on its own task so that a slow (or hostile) TLS
                // handshake cannot block the acceptance of other clients.
                _ = HandleAcceptedClientAsync(tcpClient);
            }
        }, CTS.Token);

        // remove clients asynchronously
        /* https://stackoverflow.com/questions/2782802/can-net-task-instances-go-out-of-scope-during-run */
        Task.Run(async () =>
        {
            while (!CTS.IsCancellationRequested)
            {
                // Collect the handlers to remove under the lock, but dispose them OUTSIDE the lock.
                // Dispose() waits for the handler's receive task, which may itself be blocking on
                // 'Lock' inside WriteResponse - waiting for it while holding 'Lock' would deadlock.
                List<ModbusTcpRequestHandler>? handlersToDispose = null;

                lock (Lock)
                {
                    // see remarks to "TcpClient.Connected" property
                    // https://docs.microsoft.com/en-us/dotnet/api/system.net.sockets.tcpclient.connected?redirectedfrom=MSDN&view=netframework-4.8#System_Net_Sockets_TcpClient_Connected
                    foreach (var requestHandler in RequestHandlers.ToList())
                    {
                        if (// This condition may become true if an external TcpClientProvider is used
                            // and the user set a custom read timeout on the provided TcpClient.
                            // This should be the only cause but since "ReceiveRequestAsync" is never
                            // awaited, the actual cause may be different.
                            requestHandler.CancellationToken.IsCancellationRequested ||
                            // or there was no request received within the specified timeout
                            requestHandler.LastRequest.Elapsed > ConnectionTimeout)
                        {
                            if (requestHandler.CancellationToken.IsCancellationRequested)
                                Logger.LogInformation($"Connection {requestHandler.DisplayName} was closed due to an error");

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

                await Task.Delay(TimeSpan.FromSeconds(1));
            }
        }, CTS.Token);
    }

    private async Task HandleAcceptedClientAsync(TcpClient tcpClient)
    {
        // Reserve a connection slot BEFORE creating the request handler. A handler starts receiving
        // (and processing) requests as soon as it is constructed, so an over-limit client must be
        // rejected here - otherwise it could get a response before the limit check runs. The pending
        // counter accounts for connections that are reserved but not yet added (e.g. still doing the
        // TLS handshake).
        lock (Lock)
        {
            if (MaxConnections > 0 && RequestHandlers.Count + _pendingConnectionCount >= MaxConnections)
            {
                try { tcpClient.Close(); }
                catch { /* ignore */ }

                return;
            }

            _pendingConnectionCount++;
        }

        ModbusTcpRequestHandler requestHandler;

        try
        {
            if (_secureUpgrade is not null)
            {
                // Perform the TLS handshake (Modbus/TCP Security) and extract the certificate role.
                var (stream, session) = await _secureUpgrade(tcpClient).ConfigureAwait(false);

                try
                {
                    requestHandler = new ModbusTcpRequestHandler(tcpClient, stream, this, Logger, session);
                }
                catch
                {
                    // The handler owns the stream/session once constructed; on ctor failure we must
                    // release them here to avoid leaking the SslStream and the client certificate.
                    try { stream.Dispose(); }
                    catch { /* ignore */ }

                    (session as IDisposable)?.Dispose();
                    throw;
                }
            }

            else
            {
                requestHandler = new ModbusTcpRequestHandler(tcpClient, this, Logger);
            }
        }
        catch (Exception ex)
        {
            // e.g. a failed TLS handshake or a client that disconnected mid-handshake.
            Logger.LogDebug(ex, "The client connection could not be established");

            try { tcpClient.Close(); }
            catch { /* ignore */ }

            lock (Lock)
                _pendingConnectionCount--;

            return;
        }

        // This method runs as a fire-and-forget task, so make sure no exception escapes unobserved.
        try
        {
            lock (Lock)
            {
                _pendingConnectionCount--;
                RequestHandlers.Add(requestHandler);
                Logger.LogInformation($"{RequestHandlers.Count} {(RequestHandlers.Count == 1 ? "client is" : "clients are")} connected");
            }
        }
        catch (Exception ex)
        {
            Logger.LogDebug(ex, "The client connection could not be registered");
            requestHandler.Dispose();
        }
    }

    /// <summary>
    /// Starts the server. It will use only the provided <see cref="TcpClient"/>.
    /// </summary>
    /// <param name="tcpClient">The TCP client to communicate with.</param>
    public void Start(TcpClient tcpClient)
    {
        base.StopProcessing();
        base.StartProcessing();

        RequestHandlers = new List<ModbusTcpRequestHandler>()
        {
            new ModbusTcpRequestHandler(tcpClient, this, Logger)
        };
    }

    /// <summary>
    /// Stops the server and closes all open TCP connections.
    /// </summary>
    public override void Stop()
    {
        base.StopProcessing();

        if (!_leaveOpen)
            _tcpClientProvider?.Dispose();

        RequestHandlers.ForEach(requestHandler => requestHandler.Dispose());
    }

    ///<inheritdoc/>
    protected override void ProcessRequests()
    {
        lock (Lock)
        {
            foreach (var requestHandler in RequestHandlers)
            {
                if (requestHandler.IsReady)
                {
                    try
                    {
                        if (requestHandler.Length > 0)
                            requestHandler.WriteResponse();

                        _ = requestHandler.ReceiveRequestAsync();
                    }
                    catch (Exception ex)
                    {
                        // For example the client is gone and the response cannot be sent. Only
                        // this connection ends; the other connections keep being served.
                        Logger.LogDebug(ex, "The connection will be closed");
                        requestHandler.CancelToken();
                    }
                }
            }
        }
    }

    #endregion
}