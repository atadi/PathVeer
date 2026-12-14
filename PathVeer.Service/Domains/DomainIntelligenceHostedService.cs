using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using PathVeer.Core.Domains;
using PathVeer.Core.Domains.DnsServer;
using PathVeer.Core.Domains.DnsWire;
using PathVeer.Core.Domains.Nrpt;
using PathVeer.Service.Domains;

namespace PathVeer.Service.Domains;

/// <summary>
/// Full lifecycle for the domain-intelligence feature (Phase 3E.3B.2).
///
/// Start sequence (activation ordering):
///   1. bind the loopback DNS forwarder (UDP+TCP; port conflict → the
///      feature stays off for this run and Windows DNS is untouched);
///   2. health-verify both listeners are bound;
///   3. gate NRPT on: watchdog readiness (fresh independent heartbeat),
///      no watchdog quarantine lock, and a genuine local health-probe
///      answer proving loopback:53 reaches OUR resolver (rejects
///      third-party DNS interception);
///   4. activate NRPT (single nameserver 127.0.0.1) only after all gates.
///
/// Stop sequence (deactivation ordering):
///   1. remove owned NRPT rules BEFORE the listener stops;
///   2. remove owned learned routes;
///   3. clear the activation-state marker (quarantine is NOT cleared).
///
/// Crash safety is provided by the independent Task Scheduler watchdog,
/// not by an NRPT fallback nameserver (which could silently bypass the
/// classification pipeline). The watchdog probes the resolver locally,
/// removes ONLY marker-matched owned rules on verified failure and
/// quarantines the policy against uncontrolled reactivation (see
/// docs/networking/domain-intelligence-recovery.md).
///
/// While running, a bounded sweep (ExpirySweepSeconds) expires family
/// store entries, removes coordinator-owned routes past their TTL and
/// invalidates cached confirmations after a gateway change — never a
/// full reconciliation cycle.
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
    private CancellationTokenSource? _sweepCts;
    private Task? _sweepLoop;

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
        // STARTUP ROUTE RECOVERY (independent of the feature flag): a
        // previous run may have left coordinator-owned learned routes
        // behind (crash, failed restart, disable while active). The
        // family store is in-memory and empty here, so every recorded
        // route is stale unless re-learned. Runs BEFORE anything else.
        DomainIntelligenceState state = _stateStore.Load();

        if (_routeCoordinator is not null && state.OwnedRouteIdentities.Count > 0)
        {
            await _routeCoordinator.RecoverOwnedRoutesAsync(cancellationToken);
        }

        // NRPT RECOVERY PASS: if the feature is disabled but the state
        // store says NRPT was active (crash/uninstall/disable while
        // active), remove orphaned owned rules so Windows name
        // resolution is restored.
        if (!_options.Enabled)
        {
            if (state.NrptActive)
            {
                await RecoverOrphanedPolicyAsync(cancellationToken);
                return;
            }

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

        // Bounded expiry sweep: family-store TTL expiration,
        // coordinator-owned route cleanup and gateway-change
        // invalidation — never a full reconcile cycle.
        if (_routeCoordinator is not null)
        {
            _sweepCts = new CancellationTokenSource();
            _sweepLoop = Task.Run(
                () => SweepLoopAsync(_sweepCts.Token));
        }

        // Activation ordering: NRPT only AFTER the resolver is healthy,
        // the independent watchdog is proven ready, and loopback DNS
        // transport is proven to reach OUR resolver.
        if (_options.NrptEnabled && _nrptManager is not null)
        {
            // Gate 1: quarantine lock written by the independent watchdog
            // after a verified resolver failure. No uncontrolled
            // reactivation until the operator clears it explicitly.
            DomainIntelligenceRecoveryLock? quarantine =
                _stateStore.LoadRecoveryLock();

            if (quarantine is not null)
            {
                _logger.LogError(
                    "Domain Intelligence DNS policy is QUARANTINED by the " +
                    "independent watchdog (reason: {Reason}, at {Time}). " +
                    "Refusing NRPT activation; Windows DNS was not modified. " +
                    "Clear the quarantine lock explicitly to reactivate.",
                    quarantine.Reason,
                    quarantine.RecoveredAtUtc);
                return;
            }

            // Gate 2: the watchdog must be actually RUNNING (fresh
            // heartbeat), not merely registered in Task Scheduler.
            if (!_stateStore.IsWatchdogReady(TimeSpan.FromSeconds(10)))
            {
                _logger.LogError(
                    "Independent DNS watchdog is NOT ready (no fresh " +
                    "heartbeat). Refusing NRPT activation; Windows DNS " +
                    "was not modified.");
                return;
            }

            // Gate 3: prove loopback DNS requests reach OUR resolver and
            // are not intercepted by third-party protections (the
            // ZoltVPN/sing-box hijack-dns configuration observed in
            // 3E.3B.1). The probe is answered locally by the forwarder,
            // without upstream DNS or classification.
            bool compatible = await DnsResolverHealthProbe.ProbeAsync(
                _forwarder.BoundEndPoint,
                TimeSpan.FromSeconds(2),
                cancellationToken);

            if (!compatible)
            {
                _logger.LogError(
                    "Loopback DNS transport is incompatible (third-party " +
                    "interception or unresponsive local resolver). " +
                    "Refusing NRPT activation; Windows DNS was not modified.");
                return;
            }

            try
            {
                NrptActivationResult activation = await _nrptManager.ActivateAsync(
                    _forwarder.BoundEndPoint.Address,
                    cancellationToken);

                if (activation.Success)
                {
                    _nrptActivated = true;

                    // Concurrent activation/recovery: if the watchdog
                    // quarantined while we were activating, remove the
                    // owned rule and do not record an active marker.
                    if (_stateStore.LoadRecoveryLock() is not null)
                    {
                        _logger.LogWarning(
                            "Recovery quarantined DNS policy during " +
                            "activation; removing the owned rule.");
                        await _nrptManager.DeactivateAsync(cancellationToken);
                        _nrptActivated = false;
                        return;
                    }

                    // Preserve the coordinator's persisted owned-route
                    // identities: constructing a fresh record without them
                    // clobbered route ownership at every (re)activation and
                    // orphaned the previous run's learned routes (Phase
                    // 3E.3B live finding).
                    DomainIntelligenceState current = _stateStore.Load();

                    _stateStore.Save(new DomainIntelligenceState
                    {
                        NrptActive = true,
                        ActivatedAtUtc = DateTimeOffset.UtcNow,
                        OwnedNamespaces = activation.OwnedNamespaces,
                        OwnedRouteIdentities = current.OwnedRouteIdentities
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
        // Stop the sweep loop first so it cannot race the teardown.
        if (_sweepCts is not null)
        {
            _sweepCts.Cancel();

            if (_sweepLoop is not null)
            {
                try { await _sweepLoop.WaitAsync(TimeSpan.FromSeconds(5)); }
                catch { /* sweep termination is best-effort */ }
            }

            _sweepCts.Dispose();
            _sweepCts = null;
            _sweepLoop = null;
        }

        if (!_options.Enabled)
        {
            return;
        }

        // Deactivation ordering: NRPT removed BEFORE the listener stops.
        bool deactivationSucceeded = false;

        if (_nrptActivated && _nrptManager is not null)
        {
            try
            {
                NrptDeactivationResult deactivation =
                    await _nrptManager.DeactivateAsync(cancellationToken);

                if (deactivation.Success)
                {
                    deactivationSucceeded = true;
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

        // Learned-route cleanup BEFORE the state file is cleared: the
        // family store is memory-only, so owned learned routes cannot be
        // maintained after this process is gone. Persisted identities
        // make the next start's recovery pass retry on failure.
        if (_routeCoordinator is not null)
        {
            await _routeCoordinator.RemoveAllOwnedRoutesAsync(cancellationToken);
            await _routeCoordinator.RemoveExpiredAsync();
        }

        if (deactivationSucceeded)
        {
            _stateStore.Clear();
        }

        if (_forwarder is not null)
        {
            await _forwarder.DisposeAsync();
            _forwarder = null;
            _logger.LogInformation("Domain-intelligence DNS forwarder stopped.");
        }
    }

    private async Task SweepLoopAsync(CancellationToken stopping)
    {
        int sweepSeconds = _options.ExpirySweepSeconds > 0
            ? _options.ExpirySweepSeconds
            : 60;

        using PeriodicTimer timer =
            new(TimeSpan.FromSeconds(sweepSeconds));

        try
        {
            while (await timer.WaitForNextTickAsync(stopping))
            {
                await _routeCoordinator!.RemoveExpiredAsync();
            }
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown.
        }
        catch (ObjectDisposedException)
        {
            // Timer disposed during teardown.
        }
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

