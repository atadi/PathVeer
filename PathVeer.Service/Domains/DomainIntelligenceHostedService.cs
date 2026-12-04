using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using PathVeer.Core.Domains;
using PathVeer.Core.Domains.DnsServer;
using PathVeer.Core.Domains.Nrpt;
using PathVeer.Service.Domains;

namespace PathVeer.Service.Domains;

/// <summary>
/// Full lifecycle for the domain-intelligence feature (Phase 3E.2B).
///
/// Start sequence (activation ordering):
///   1. bind the loopback DNS forwarder (UDP+TCP; port conflict → the
///      feature stays off for this run and Windows DNS is untouched);
///   2. health-verify both listeners are bound;
///   3. activate NRPT (only when NrptEnabled) — the catch-all rule is
///      added AFTER the resolver is confirmed healthy.
///
/// Stop sequence (deactivation ordering):
///   1. remove owned NRPT rules (DNS returns to the previous resolver
///      BEFORE the listener stops);
///   2. stop the forwarder;
///   3. clear the activation-state marker.
///
/// Recovery: the activation-state store records owned NRPT policy. On
/// every service start (enabled or disabled) a recovery pass removes
/// orphaned owned rules when the feature is disabled — so an unexpected
/// termination, failed restart or host crash cannot leave Windows name
/// resolution broken: the NRPT rule additionally carries the operator's
/// previous DNS server as a FALLBACK nameserver, so Windows fails over
/// to the real resolver even while PathVeer is down.
///
/// The forwarder itself NEVER mutates routes: route decisions go through
/// <see cref="RouteDecisionCoordinator"/> (Service-owned
/// IRouteManager authority).
/// </summary>
public sealed class DomainIntelligenceHostedService : IHostedService
{
    private readonly DomainIntelligenceOptions _options;
    private readonly DomainClassificationPipeline? _pipeline;
    private readonly Func<IPEndPoint?> _upstreamResolver;
    private readonly NrptPolicyManager? _nrptManager;
    private readonly DomainIntelligenceStateStore _stateStore;
    private readonly RouteDecisionCoordinator? _routeCoordinator;
    private readonly ILogger<DomainIntelligenceHostedService> _logger;
    private DnsForwarderServer? _forwarder;
    private bool _nrptActivated;

    public DomainIntelligenceHostedService(
        DomainIntelligenceOptions options,
        DomainIntelligenceStateStore stateStore,
        ILogger<DomainIntelligenceHostedService> logger)
    {
        _options = options;
        _stateStore = stateStore;
        _logger = logger;
        _upstreamResolver = () => null;
    }

    public DomainIntelligenceHostedService(
        DomainIntelligenceOptions options,
        DomainIntelligenceStateStore stateStore,
        DomainClassificationPipeline pipeline,
        NrptPolicyManager nrptManager,
        RouteDecisionCoordinator routeCoordinator,
        Func<IPEndPoint?> upstreamResolver,
        ILogger<DomainIntelligenceHostedService> logger)
    {
        _options = options;
        _stateStore = stateStore;
        _pipeline = pipeline;
        _nrptManager = nrptManager;
        _routeCoordinator = routeCoordinator;
        _upstreamResolver = upstreamResolver;
        _logger = logger;
    }

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        // RECOVERY PASS: if the feature is disabled but the state store
        // says NRPT was active (crash/uninstall/disable while active),
        // remove orphaned owned rules so Windows name resolution is
        // restored. Runs BEFORE anything else.
        DomainIntelligenceState state = _stateStore.Load();

        if (!_options.Enabled && state.NrptActive)
        {
            await RecoverOrphanedPolicyAsync(cancellationToken);
            return;
        }

        if (!_options.Enabled)
        {
            _logger.LogInformation(
                "Domain intelligence is disabled; DNS forwarder not started.");
            return;
        }

        // If a previous crash left state while we are re-enabling: the
        // activation below is idempotent (owned rules are reused).
        if (state.NrptActive)
        {
            _logger.LogInformation(
                "Recovering from an interrupted activation (owned NRPT " +
                "policy present); re-activating idempotently.");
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
                "Domain-intelligence DNS forwarder started on {Endpoint} " +
                "(UDP+TCP).",
                _forwarder.BoundEndPoint);
        }
        catch (Exception exception)
        {
            _logger.LogError(
                exception,
                "Domain-intelligence DNS forwarder failed to start (port " +
                "conflict or binding failure). The feature stays disabled " +
                "for this run; Windows DNS was not modified.");

            _forwarder.DisposeAsync().AsTask().GetAwaiter().GetResult();
            _forwarder = null;
            return;
        }

        // Activation ordering: NRPT only AFTER the resolver is healthy.
        if (_options.NrptEnabled && _nrptManager is not null)
        {
            // Crash-recovery fallback: when no fallback DNS server is
            // configured, capture the CURRENT adapter DNS (the operator's
            // previous resolver) so the NRPT rule can fail over to it if
            // PathVeer terminates unexpectedly. NRPT never changes
            // adapter DNS, so this snapshot stays valid.
            if (string.IsNullOrWhiteSpace(_options.NrptFallbackDnsServer))
            {
                string? previousDns = DetectAdapterDnsServer();

                if (previousDns is not null)
                {
                    _options.NrptFallbackDnsServer = previousDns;

                    _logger.LogInformation(
                        "NRPT fallback DNS captured from current adapter " +
                        "configuration: {FallbackDns}.",
                        previousDns);
                }
            }

            try
            {
                NrptActivationResult activation = await _nrptManager.ActivateAsync(
                    _forwarder.BoundEndPoint.Address,
                    cancellationToken);

                if (activation.Success)
                {
                    _nrptActivated = true;
                    _stateStore.Save(new DomainIntelligenceState
                    {
                        NrptActive = true,
                        ActivatedAtUtc = DateTimeOffset.UtcNow,
                        OwnedNamespaces = activation.OwnedNamespaces
                    });

                    _logger.LogInformation(
                        "NRPT catch-all policy active (alreadyActive={Already}).",
                        activation.AlreadyActive);
                }
                else
                {
                    // Leave the forwarder running (loopback-only, tests and
                    // manual mode) but Windows DNS policy stays untouched.
                    _logger.LogError(
                        "NRPT activation failed: {Reason}. The forwarder " +
                        "keeps running without NRPT; Windows DNS policy was " +
                        "not modified.",
                        activation.FailureReason);
                }
            }
            catch (Exception exception)
            {
                _logger.LogError(
                    exception,
                    "NRPT activation failed unexpectedly. Windows DNS " +
                    "policy was not modified by PathVeer.");
            }
        }
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        if (!_options.Enabled)
        {
            return;
        }

        // Deactivation ordering: NRPT removed BEFORE the listener stops.
        if (_nrptActivated && _nrptManager is not null)
        {
            try
            {
                NrptDeactivationResult deactivation =
                    await _nrptManager.DeactivateAsync(cancellationToken);

                if (deactivation.Success)
                {
                    _stateStore.Clear();
                    _logger.LogInformation(
                        "Owned NRPT rules removed ({Count}).",
                        deactivation.RemovedRules);
                }
                else
                {
                    _logger.LogError(
                        "NRPT deactivation FAILED: {Reason}. Windows DNS " +
                        "may still route through PathVeer; run the " +
                        "recovery procedure or re-enable the feature.",
                        deactivation.FailureReason);
                }
            }
            catch (Exception exception)
            {
                _logger.LogError(
                    exception,
                    "NRPT deactivation failed unexpectedly. Windows DNS " +
                    "may still route through PathVeer.");
            }

            _nrptActivated = false;
        }

        if (_routeCoordinator is not null)
        {
            await _routeCoordinator.RemoveExpiredAsync();
        }

        if (_forwarder is not null)
        {
            await _forwarder.DisposeAsync();
            _forwarder = null;
            _logger.LogInformation("Domain-intelligence DNS forwarder stopped.");
        }
    }

    private static string? DetectAdapterDnsServer()
    {
        return System.Net.NetworkInformation.NetworkInterface
            .GetAllNetworkInterfaces()
            .Where(i => i.OperationalStatus ==
                System.Net.NetworkInformation.OperationalStatus.Up)
            .SelectMany(i => i.GetIPProperties().DnsAddresses)
            .Where(a => a.AddressFamily == AddressFamily.InterNetwork)
            .Where(a => !IPAddress.IsLoopback(a))
            .Select(a => a.ToString())
            .FirstOrDefault();
    }

    private async Task RecoverOrphanedPolicyAsync(
        CancellationToken cancellationToken)
    {
        if (_nrptManager is null)
        {
            return;
        }

        try
        {
            NrptDeactivationResult result =
                await _nrptManager.DeactivateAsync(cancellationToken);

            if (result.RemovedRules > 0)
            {
                _logger.LogWarning(
                    "RECOVERY: removed {Count} orphaned PathVeer-owned " +
                    "NRPT rule(s) after the feature was disabled.",
                    result.RemovedRules);
            }

            _stateStore.Clear();
        }
        catch (Exception exception)
        {
            _logger.LogError(
                exception,
                "RECOVERY: orphaned NRPT cleanup failed. Windows DNS may " +
                "still route through the dead PathVeer resolver — remove " +
                "the rule manually (see docs emergency procedure).");
        }
    }
}

