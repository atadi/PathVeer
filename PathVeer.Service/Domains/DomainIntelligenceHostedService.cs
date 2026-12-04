using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using System.Net;
using System.Net.Sockets;
using PathVeer.Core.Domains;
using PathVeer.Core.Domains.DnsServer;

namespace PathVeer.Service.Domains;

/// <summary>
/// Hosted wrapper for the domain-intelligence DNS forwarder.
/// Registered ONLY when <c>DomainIntelligence:Enabled</c> is true; the
/// feature is disabled by default so the production Service never binds
/// a DNS socket unless explicitly configured.
///
/// Recursion prevention is enforced at startup: the resolved upstream
/// must not equal the listen endpoint.
///
/// Cleanup on shutdown: listeners cancelled and disposed; Windows NRPT
/// rules and DNS settings are NOT touched by this component (NRPT
/// lifecycle is a Phase 3E.2B concern).
/// </summary>
public sealed class DomainIntelligenceHostedService : IHostedService
{
    private readonly DomainIntelligenceOptions _options;
    private readonly DomainClassificationPipeline? _pipeline;
    private readonly Func<IPEndPoint?> _upstreamResolver;
    private readonly ILogger<DomainIntelligenceHostedService> _logger;
    private DnsForwarderServer? _forwarder;

    public DomainIntelligenceHostedService(
        DomainIntelligenceOptions options,
        ILogger<DomainIntelligenceHostedService> logger)
    {
        _options = options;
        _logger = logger;
        _upstreamResolver = () => null; // Replaced by composition wiring.
    }

    public DomainIntelligenceHostedService(
        DomainIntelligenceOptions options,
        Func<IPEndPoint?> upstreamResolver,
        DomainClassificationPipeline pipeline,
        ILogger<DomainIntelligenceHostedService> logger)
    {
        _options = options;
        _upstreamResolver = upstreamResolver;
        _pipeline = pipeline;
        _logger = logger;
    }

    public Task StartAsync(CancellationToken cancellationToken)
    {
        if (!_options.Enabled)
        {
            _logger.LogInformation(
                "Domain intelligence is disabled; DNS forwarder not started.");
            return Task.CompletedTask;
        }

        _forwarder = new DnsForwarderServer(
            _options,
            _upstreamResolver,
            _pipeline,
            null);

        try
        {
            _forwarder.Start();
            _logger.LogInformation(
                "Domain-intelligence DNS forwarder started on {Endpoint}.",
                _forwarder.BoundEndPoint);
        }
        catch (Exception exception)
        {
            _logger.LogError(
                exception,
                "Domain-intelligence DNS forwarder failed to start. The " +
                "feature stays disabled for this run; DNS settings were " +
                "not modified.");

            _forwarder.DisposeAsync().AsTask().GetAwaiter().GetResult();
            _forwarder = null;

            // Not thrown: a failed auxiliary feature must not prevent the
            // Service from starting (routing/IPC stay fully operational).
        }

        return Task.CompletedTask;
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        if (_forwarder is not null)
        {
            await _forwarder.DisposeAsync();
            _forwarder = null;
            _logger.LogInformation("Domain-intelligence DNS forwarder stopped.");
        }
    }
}
