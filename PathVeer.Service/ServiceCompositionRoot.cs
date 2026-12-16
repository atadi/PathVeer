using System.Net;
using PathVeer.Core;
using PathVeer.Core.Installation;
using PathVeer.Core.Configuration;
using PathVeer.Core.CustomRoutes;
using PathVeer.Core.Domains;
using PathVeer.Core.Domains.Nrpt;
using PathVeer.Core.Diagnostics;
using PathVeer.Core.Diagnostics.Configuration;
using PathVeer.Core.Diagnostics.Routing;
using PathVeer.Core.Diagnostics.Runtime;
using PathVeer.Core.Ipc;
using PathVeer.Core.Networking;
using PathVeer.Core.Observability;
using PathVeer.Core.Observability.Telemetry;
using PathVeer.Core.Planning;
using PathVeer.Core.Prefixes;
using PathVeer.Core.Routing;
using PathVeer.Core.Runtime;
using PathVeer.Core.Runtime.Execution;
using PathVeer.Core.Runtime.Profiling;
using PathVeer.Core.Runtime.Reconciliation;
using PathVeer.Core.Persistence;
using PathVeer.Core.State;
using PathVeer.Core.Support;
using PathVeer.Core.SystemTools;
using PathVeer.Core.Vpn;
using PathVeer.Core.Cloud;
using PathVeer.Service.Ipc;
using PathVeer.Service.Domains;
using PathVeer.Service.Operations;
using PathVeer.Service.Persistence;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace PathVeer.Service;

/// <summary>
/// The IranDirect Service composition root.
///
/// This is the single definition of the Service's dependency graph. Both
/// <c>Program.cs</c> and the Service composition tests call
/// <see cref="AddPathVeerServiceComposition"/>, so a registration defect
/// cannot exist in the shipped host without also failing the tests.
///
/// Host-specific concerns (Windows Service lifetime, telemetry export
/// hosting) stay in <c>Program.cs</c>; only the application graph lives here.
/// </summary>
public static class ServiceCompositionRoot
{
    /// <summary>
    /// Registers the full IranDirect Service dependency graph.
    /// </summary>
    /// <param name="services">The service collection to populate.</param>
    /// <param name="configuration">Host configuration.</param>
    /// <param name="dataDirectory">
    /// Directory holding IranDirect state files. The caller owns creating it.
    /// </param>
    public static IServiceCollection AddPathVeerServiceComposition(
        this IServiceCollection services,
        IConfiguration configuration,
        string dataDirectory)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentException.ThrowIfNullOrWhiteSpace(dataDirectory);

        services.AddHttpClient<OfficialCountryPrefixSource>(client =>
        {
            client.Timeout = TimeSpan.FromSeconds(30);
            client.DefaultRequestHeaders.UserAgent.ParseAdd(
                ProductIdentity.UserAgent);
        })
        .ConfigurePrimaryHttpMessageHandler(serviceProvider =>
            serviceProvider.GetRequiredService<
                UpstreamProxyTransportPolicy>()
            .CreateHandler());
        services.AddSingleton<ICountryPrefixSource>(
            serviceProvider =>
                serviceProvider.GetRequiredService<
                    OfficialCountryPrefixSource>());
        services.AddSingleton(
            serviceProvider =>
                new CountryPrefixProvider(
                    serviceProvider.GetRequiredService<
                        ICountryPrefixSource>()));

        // Country-scoped prefix persistence. Legacy Iran root files are
        // migrated into the IR-scoped location on first read.
        services.AddSingleton(
            new CountryPrefixStore(dataDirectory));

        // Resolves the currently selected direct country from the
        // authoritative desired configuration.
        services.AddSingleton<Func<DirectCountryCode>>(
            serviceProvider => () =>
            {
                DesiredConfigurationService configurationService =
                    serviceProvider.GetRequiredService<
                        DesiredConfigurationService>();

                try
                {
                    return configurationService
                        .GetAsync(CancellationToken.None)
                        .GetAwaiter()
                        .GetResult()
                        .DirectCountryCode
                        ?? DirectCountryCode.IR;
                }
                catch (DesiredConfigurationException)
                {
                    return DirectCountryCode.IR;
                }
            });

        services.AddSingleton<
            IPrefixSourceMetadataService>(
            serviceProvider =>
                new PrefixSourceMetadataService(
                    serviceProvider.GetRequiredService<
                        CountryPrefixStore>(),
                    serviceProvider.GetRequiredService<
                        TimeProvider>()));

        PrefixUpdateCheckOptions prefixUpdateCheckOptions = new();
        configuration.GetSection(
            "PrefixUpdateCheck").Bind(prefixUpdateCheckOptions);
        PrefixUpdateCheckOptions.Validate(prefixUpdateCheckOptions);
        services.AddSingleton(prefixUpdateCheckOptions);

        // Domain intelligence (Phase 3E.2A/3E.2B): DNS-aware routing pipeline.
        // DISABLED by default — no DNS socket, NRPT rules or interception
        // exists unless explicitly enabled. Registered for composition
        // validation regardless (the hosted service no-ops when disabled).
        DomainIntelligenceOptions domainIntelligenceOptions = new();
        configuration.GetSection(
            "DomainIntelligence").Bind(domainIntelligenceOptions);
        domainIntelligenceOptions.Validate();
        services.AddSingleton(domainIntelligenceOptions);
        services.AddSingleton<DomainFamilyStore>(
            serviceProvider => new DomainFamilyStore(
                serviceProvider.GetRequiredService<DomainIntelligenceOptions>()));
        services.AddSingleton<DomainIntelligenceStateStore>(
            serviceProvider => new DomainIntelligenceStateStore(
                Path.Combine(dataDirectory, "domain-intelligence-state.json")));
        services.AddSingleton<PublicSuffixList>(PublicSuffixList.LoadEmbedded());

        // Concrete registration REQUIRED: the hosted service's full
        // constructor takes the concrete coordinator; registering only
        // the interface would make MS DI silently fall back to the
        // no-coordinator constructor (no sweep, no route recovery).
        services.AddSingleton<RouteDecisionCoordinator>();
        services.AddSingleton<IRouteDecisionCoordinator>(
            serviceProvider =>
                serviceProvider.GetRequiredService<RouteDecisionCoordinator>());
        services.AddSingleton<IDomainRoutePolicySource, DomainRoutePolicySource>();
        services.AddSingleton<IManualDomainOverrideSource>(new EmptyManualDomainOverrideSource());
        services.AddSingleton<INrptCommandRunner, WindowsNrptCommandRunner>();
        services.AddSingleton<NrptPolicyManager>();

        // LIVE safety context (Phase 3E.3A activation-safety correction):
        // the previous static EMPTY context could never establish
        // domestic trust (every domestic public answer was treated as a
        // foreign answer and invalidated the family) and protected no
        // LAN/VPN subnets. This context reads the same country-prefix
        // dataset the runtime observation merge uses and derives the
        // protected subnets from the live on-link IPv4 subnets.
        services.AddSingleton<IDomainRoutingSafetyContext>(serviceProvider =>
            new RuntimeDomainRoutingSafetyContext(
                serviceProvider.GetRequiredService<CountryPrefixStore>(),
                serviceProvider.GetRequiredService<Func<DirectCountryCode>>(),
                serviceProvider.GetService<
                    ILogger<RuntimeDomainRoutingSafetyContext>>()));
        services.AddSingleton<DomainClassificationPipeline>();

        // The production upstream resolver: null → the forwarder follows
        // its own priority (explicit config → adapter DNS, so
        // WireGuard-provided DNS is picked up automatically).
        services.AddSingleton<Func<IPEndPoint?>>(new Func<IPEndPoint?>(() => null));

        // Hosted-service registration (Phase 3E.3B live finding): a bare
        // AddSingleton does NOT surface IHostedService, so the host never
        // started the domain-intelligence lifecycle (activation silently
        // no-op'd on the first live attempt). Register the SAME instance
        // under IHostedService as well; the concrete registration stays
        // for composition tests and the hosted service's own diagnostics.
        services.AddSingleton<
            PathVeer.Service.Domains.DomainIntelligenceHostedService>();
        services.AddSingleton<IHostedService>(
            serviceProvider => serviceProvider.GetRequiredService<
                PathVeer.Service.Domains.DomainIntelligenceHostedService>());

        // Explicit upstream proxy policy for PathVeer's own outbound HTTP        // clients (prefix downloads, prefix update checks, Cloud
        // enrollment/heartbeat). Absent configuration means System mode —
        // the exact pre-existing behavior. INVALID configuration does NOT
        // terminate the Service (Phase 3B failure isolation): local
        // routing, IPC, CLI, and Tray stay fully operational while the
        // affected outbound requests fail with actionable diagnostics and
        // no direct or system fallback. The policy is created lazily so
        // binding/validation runs inside the provider (with logging).
        services.AddSingleton<UpstreamProxyTransportPolicy>(
            serviceProvider =>
            {
                ILogger<UpstreamProxyTransportPolicy> policyLogger =
                    serviceProvider.GetService<
                        ILogger<UpstreamProxyTransportPolicy>>()!;

                try
                {
                    UpstreamProxyOptions upstreamProxyOptions = new();
                    configuration.GetSection(
                        "UpstreamProxy").Bind(upstreamProxyOptions);
                    upstreamProxyOptions.Validate();

                    return UpstreamProxyTransportPolicy.CreateValid(
                        upstreamProxyOptions,
                        policyLogger);
                }
                catch (Exception exception)
                    when (exception is FormatException
                        or InvalidOperationException
                        or ArgumentException)
                {
                    return UpstreamProxyTransportPolicy.CreateInvalid(
                        exception.Message,
                        policyLogger);
                }
            });

        services.AddHttpClient("prefix-update-check", client =>
        {
            client.Timeout = TimeSpan.FromSeconds(30);
            client.DefaultRequestHeaders.UserAgent.ParseAdd(
                ProductIdentity.UserAgent);
        })
        .ConfigurePrimaryHttpMessageHandler(serviceProvider =>
            serviceProvider.GetRequiredService<
                UpstreamProxyTransportPolicy>()
            .CreateHandler());
        services.AddSingleton(
            serviceProvider =>
                new CountryPrefixUpdateChecker(
                    serviceProvider.GetRequiredService<
                        ICountryPrefixSource>(),
                    serviceProvider.GetRequiredService<
                        IPrefixSourceMetadataService>(),
                    serviceProvider.GetRequiredService<
                        PrefixUpdateCheckOptions>(),
                    serviceProvider
                        .GetRequiredService<IHttpClientFactory>()
                        .CreateClient("prefix-update-check"),
                    serviceProvider.GetRequiredService<
                        Func<DirectCountryCode>>(),
                    serviceProvider.GetRequiredService<
                        TimeProvider>()));
        services.AddSingleton<ICountryPrefixUpdateChecker>(
            serviceProvider =>
                serviceProvider.GetRequiredService<
                    CountryPrefixUpdateChecker>());
        services.AddSingleton<IPrefixUpdateChecker>(
            serviceProvider =>
                serviceProvider.GetRequiredService<
                    CountryPrefixUpdateChecker>());

        PrefixUpdateMonitorOptions prefixUpdateMonitorOptions =
            new();
        configuration.GetSection(
            "PrefixUpdateMonitor").Bind(prefixUpdateMonitorOptions);
        PrefixUpdateMonitorOptions.Validate(
            prefixUpdateMonitorOptions);
        services.AddSingleton(
            prefixUpdateMonitorOptions);

        services.AddSingleton<PrefixUpdateMonitor>();
        services.AddSingleton<IPrefixUpdateMonitor>(
            serviceProvider =>
                serviceProvider.GetRequiredService<
                    PrefixUpdateMonitor>());
        services.AddHostedService<
            PrefixUpdateMonitorHostedService>();

        PrefixSourceHistoryOptions historyOptions = new();
        configuration.GetSection(
            "PrefixSourceHistory").Bind(historyOptions);
        PrefixSourceHistoryOptions.Validate(historyOptions);
        services.AddSingleton(historyOptions);

        services.AddSingleton<
            IPrefixSourceUpdateHistoryService>(
            serviceProvider =>
                new PrefixSourceUpdateHistoryService(
                    serviceProvider.GetRequiredService<
                        CountryPrefixStore>(),
                    serviceProvider.GetRequiredService<
                        PrefixSourceHistoryOptions>(),
                    serviceProvider.GetRequiredService<
                        TimeProvider>()));

        services.AddSingleton(
            serviceProvider =>
            {
                JsonStoreRecoveryDiagnostics recoveryDiagnostics =
                    new(serviceProvider.GetRequiredService<
                        ILogger<StateRepository>>());

                return new StateRepository(
                    Path.Combine(dataDirectory, "state.json"),
                    new JsonStoreRecoveryOptions
                    {
                        OnRecovery = recoveryDiagnostics.OnRecovery
                    });
            });

        RouteInventoryStore routeInventoryStore = new(
            Path.Combine(dataDirectory, "route-inventory.json"));
        services.AddSingleton(routeInventoryStore);
        services.AddSingleton<IRouteInventoryPersistence>(routeInventoryStore);

        VpnEndpointInventoryStore endpointInventoryStore = new(
            Path.Combine(dataDirectory, "endpoint-inventory.json"));
        services.AddSingleton(endpointInventoryStore);
        services.AddSingleton<IEndpointInventoryPersistence>(endpointInventoryStore);

        // Durable write-ahead journal for crash-consistent route-ownership
        // recovery. Survives process death between a native mutation and the
        // authoritative inventory persist, so recovery can prove IranDirect
        // initiated an interrupted mutation instead of guessing from route shape.
        RouteMutationJournalStore routeMutationJournalStore = new(
            Path.Combine(dataDirectory, "route-mutation-journal.json"));
        services.AddSingleton(routeMutationJournalStore);
        services.AddSingleton<IRouteMutationJournal>(routeMutationJournalStore);

        services.AddSingleton<RouteMutationRecovery>();

        services.AddSingleton<DesiredConfigurationValidator>();
        services.AddSingleton(
            serviceProvider =>
                new DesiredConfigurationStore(
                    Path.Combine(
                        dataDirectory,
                        "desired-configuration.json"),
                    serviceProvider.GetRequiredService<
                        DesiredConfigurationValidator>()));
        services.AddSingleton<DesiredConfigurationService>();

        // DesiredConfigurationService is consumed through its interface by
        // SupportSnapshotProvider. Forward to the existing singleton rather
        // than registering the concrete type twice, so both the concrete and
        // interface resolutions share one instance (and therefore one store).
        services.AddSingleton<IDesiredConfigurationService>(
            serviceProvider =>
                serviceProvider.GetRequiredService<
                    DesiredConfigurationService>());

        services.AddSingleton(
            new CustomRouteStore(
                Path.Combine(
                    dataDirectory,
                    "custom-routes.json")));
        services.AddSingleton<ICustomRouteRepository>(
            serviceProvider =>
                new CustomRouteRepository(
                    serviceProvider.GetRequiredService<
                        CustomRouteStore>()));
        services.AddSingleton<CustomRouteEntryValidator>();
        services.AddSingleton<CustomRouteService>();

        services.AddSingleton(
            serviceProvider =>
            {
                JsonStoreRecoveryDiagnostics recoveryDiagnostics =
                    new(serviceProvider.GetRequiredService<
                        ILogger<CustomRouteDnsCacheStore>>());

                return new CustomRouteDnsCacheStore(
                    Path.Combine(
                        dataDirectory,
                        "custom-route-dns-cache.json"),
                    new JsonStoreRecoveryOptions
                    {
                        OnRecovery = recoveryDiagnostics.OnRecovery
                    });
            });
        services.AddSingleton<ICustomRouteDnsCacheRepository>(
            serviceProvider =>
                new CustomRouteDnsCacheRepository(
                    serviceProvider.GetRequiredService<
                        CustomRouteDnsCacheStore>(),
                    serviceProvider.GetRequiredService<TimeProvider>()));

        CustomRouteDnsCacheOptions dnsCacheOptions = new();
        configuration.GetSection("CustomRoutes").Bind(dnsCacheOptions);
        CustomRouteDnsCacheOptions.Validate(dnsCacheOptions);
        services.AddSingleton(dnsCacheOptions);

        services.AddSingleton<ICustomRouteResolver, CustomRouteResolver>();
        services.AddSingleton<CustomRouteDnsCacheService>();

        // Same instance-sharing rule as IDesiredConfigurationService: the
        // cache service is stateful, so the interface must resolve to the
        // already-registered singleton.
        services.AddSingleton<ICustomRouteDnsCacheService>(
            serviceProvider =>
                serviceProvider.GetRequiredService<
                    CustomRouteDnsCacheService>());

        services.AddSingleton<CustomRouteCommandHandler>();
        services.AddSingleton<OpenVpnProfileParser>();
        services.AddSingleton<VpnEndpointResolver>();
        services.AddSingleton(
            serviceProvider =>
                new OpenVpnEndpointProvider(
                    Path.Combine(
                        dataDirectory,
                        "vpn-profile.ovpn"),
                    serviceProvider.GetRequiredService<
                        OpenVpnProfileParser>(),
                    serviceProvider.GetRequiredService<
                        VpnEndpointResolver>()));

        services.AddSingleton<GatewayDetector>();
        services.AddSingleton<CommandRunner>();

        // The native route boundary (WindowsRouteApi -> powershell.exe /
        // netsh.exe) is wrapped with the telemetry decorator so every
        // enumerate/create/delete system call emits one Routes.* activity and
        // one set of route-operation measurements. WindowsRouteApi stays
        // native-only; the decorator lives in the Observability.Telemetry
        // namespace and is a legitimate composition-root seam.
        services.AddSingleton<IRouteManager>(serviceProvider =>
        {
            var commandRunner =
                serviceProvider.GetRequiredService<CommandRunner>();
            var windowsApi = new WindowsRouteApi(commandRunner);
            var telemetryApi = new TelemetryRouteApi(windowsApi);
            return new WindowsRouteManager(commandRunner, telemetryApi);
        });

        services.AddSingleton<VpnEndpointRouteManager>();
        services.AddSingleton<PathVeerController>();
        services.AddSingleton<IPathVeerStatusProvider>(
            serviceProvider =>
                serviceProvider.GetRequiredService<PathVeerController>());

        services.AddSingleton<
            DesiredConfigurationDiagnosticCheck>();
        services.AddSingleton<
            PrefixConfigurationDiagnosticCheck>();
        services.AddSingleton<
            PrefixMetadataDiagnosticCheck>();
        services.AddSingleton<
            PrefixHistoryDiagnosticCheck>();
        services.AddSingleton<
            CustomRoutesDiagnosticCheck>();
        services.AddSingleton<
            RuntimeStateDiagnosticCheck>();
        services.AddSingleton<
            RuntimeOperationDiagnosticCheck>();
        services.AddSingleton<
            RouteInventoryDiagnosticCheck>();
        services.AddSingleton<
            RuntimeSnapshotDiagnosticCheck>();
        services.AddSingleton<
            WindowsRouteTableDiagnosticCheck>();
        services.AddSingleton<
            RouteOwnershipDiagnosticCheck>();
        services.AddSingleton<
            ManagedRouteConsistencyDiagnosticCheck>();
        services.AddSingleton<IDiagnosticRunner>(
            serviceProvider =>
                new DiagnosticRunner(
                    new List<IDiagnosticCheck>
                    {
                        serviceProvider.GetRequiredService<
                            DesiredConfigurationDiagnosticCheck>(),
                        serviceProvider.GetRequiredService<
                            PrefixConfigurationDiagnosticCheck>(),
                        serviceProvider.GetRequiredService<
                            PrefixMetadataDiagnosticCheck>(),
                        serviceProvider.GetRequiredService<
                            PrefixHistoryDiagnosticCheck>(),
                        serviceProvider.GetRequiredService<
                            CustomRoutesDiagnosticCheck>(),
                        serviceProvider.GetRequiredService<
                            RuntimeStateDiagnosticCheck>(),
                        serviceProvider.GetRequiredService<
                            RuntimeOperationDiagnosticCheck>(),
                        serviceProvider.GetRequiredService<
                            RouteInventoryDiagnosticCheck>(),
                        serviceProvider.GetRequiredService<
                            RuntimeSnapshotDiagnosticCheck>(),
                        serviceProvider.GetRequiredService<
                            WindowsRouteTableDiagnosticCheck>(),
                        serviceProvider.GetRequiredService<
                            RouteOwnershipDiagnosticCheck>(),
                        serviceProvider.GetRequiredService<
                            ManagedRouteConsistencyDiagnosticCheck>()
                    }));

        services.AddSingleton(
            serviceProvider =>
                new PathVeerDiagnosticsService(
                    Path.Combine(
                        dataDirectory,
                        "vpn-profile.ovpn"),
                    serviceProvider.GetRequiredService<
                        CountryPrefixStore>(),
                    serviceProvider.GetRequiredService<
                        Func<DirectCountryCode>>(),
                    serviceProvider.GetRequiredService<
                        StateRepository>(),
                    serviceProvider.GetRequiredService<
                        RouteInventoryStore>(),
                    serviceProvider.GetRequiredService<
                        VpnEndpointInventoryStore>(),
                    serviceProvider.GetRequiredService<
                        GatewayDetector>(),
                    serviceProvider.GetRequiredService<
                        OpenVpnEndpointProvider>(),
                    serviceProvider.GetRequiredService<
                        VpnEndpointRouteManager>()));
        services.AddSingleton<IRuntimeObservationSource>(
            serviceProvider =>
                new PathVeerRuntimeObservationSource(
                    Path.Combine(
                        dataDirectory,
                        "vpn-profile.ovpn"),
                    serviceProvider.GetRequiredService<
                        OpenVpnEndpointProvider>(),
                    serviceProvider.GetRequiredService<
                        GatewayDetector>(),
                    serviceProvider.GetRequiredService<
                        CountryPrefixStore>(),
                    serviceProvider.GetRequiredService<
                        Func<DirectCountryCode>>(),
                    serviceProvider.GetRequiredService<
                        IRouteManager>(),
                    customRouteResolver:
                        serviceProvider.GetRequiredService<
                            ICustomRouteResolver>()));

        services.AddSingleton<RuntimeObserver>();
        services.AddSingleton<RuntimePlanner>();
        services.AddSingleton<RuntimeCoordinator>();
        services.AddSingleton<IRuntimePlanCoordinator>(
            sp => sp.GetRequiredService<RuntimeCoordinator>());
        services.AddSingleton<
            IRuntimeRouteOwnershipSource,
            InventoryRouteOwnershipSource>();
        services.AddSingleton<RuntimeRouteOwnershipProvider>();
        services.AddSingleton<RuntimeChangeSetPlanner>();
        services.AddSingleton<IRuntimeChangeSetPlanner>(
            sp => sp.GetRequiredService<RuntimeChangeSetPlanner>());
        services.AddSingleton<
            IRuntimeReconciler,
            RuntimeReconciler>();
        services.AddSingleton<RuntimeExecutionPlanner>();
        services.AddSingleton(TimeProvider.System);
        services.AddSingleton<
            IRuntimeDecisionBuilder, RuntimeDecisionBuilder>();
        services.AddSingleton<IRuntimeExecutionStepHandler>(
            serviceProvider =>
                new WindowsRuntimeExecutionStepHandler(
                    serviceProvider.GetRequiredService<IRouteManager>(),
                    serviceProvider.GetRequiredService<IRouteInventoryPersistence>(),
                    serviceProvider.GetRequiredService<IEndpointInventoryPersistence>(),
                    serviceProvider.GetRequiredService<RuntimeCycleProfiler>(),
                    serviceProvider.GetRequiredService<IRouteMutationJournal>()));
        services.AddSingleton<
            IRuntimeExecutor, RuntimeExecutor>();
        services.AddSingleton<RuntimeOperationStatus>();
        services.AddSingleton(
            _ => new RuntimePerfReportStore(
                RuntimePerfReportStore.DefaultDirectory));
        services.AddSingleton(
            serviceProvider => new RuntimeCycleProfiler(
                configuration.GetValue(
                    "Profiling:Enabled", defaultValue: true),
                serviceProvider.GetRequiredService<
                    RuntimePerfReportStore>()));
        services.AddSingleton<RuntimeCycleCoordinator>();
        services.AddSingleton<OperationCoordinator>();
        services.AddSingleton<
            IRuntimeSnapshotProvider, RuntimeSnapshotProvider>();
        services.AddSingleton<RuntimeSnapshotCommandHandler>();
        services.AddSingleton<
            PrefixUpdateCheckCommandHandler>();
        services.AddSingleton<DiagnosticCommandHandler>();
        services.AddSingleton<
            IExecutionPreviewBuilder,
            ExecutionPreviewBuilder>();
        services.AddSingleton<
            IRuntimePreviewPlanner, RuntimePreviewPlanner>();
        services.AddSingleton<
            ExecutionPreviewCommandHandler>();
        services.AddSingleton<SupportSnapshotSerializer>();

        // SupportSnapshotExporter consumes the serializer through its
        // interface; forward to the registered singleton.
        services.AddSingleton<ISupportSnapshotUtf8Serializer>(
            serviceProvider =>
                serviceProvider.GetRequiredService<
                    SupportSnapshotSerializer>());

        services.AddSingleton<SupportSnapshotProvider>();

        // SupportSnapshotExporter consumes the provider through its
        // interface; forward to the registered singleton.
        services.AddSingleton<ISupportSnapshotProvider>(
            serviceProvider =>
                serviceProvider.GetRequiredService<
                    SupportSnapshotProvider>());

        services.AddSingleton<SupportSnapshotExporter>();
        services.AddSingleton<ISupportBundleExporter>(
            serviceProvider =>
                new SupportBundleExporter(
                    serviceProvider.GetRequiredService<
                        SupportSnapshotExporter>()));
        services.AddSingleton<SupportBundleCommandHandler>();

        // ---- PathVeer Cloud (device enrollment + heartbeat) ----
        // All Cloud state is machine-scoped and owned by the Service.
        // The Tray/UI only forwards operator input; the Service performs
        // the authoritative network exchange, protects the credential with
        // user-scoped DPAPI (CurrentUser under LocalSystem) into an
        // ACL-hardened dedicated directory, and persists it. Cloud NEVER
        // mutates routing or desired configuration.
        CloudOptions cloudOptions = new();
        configuration.GetSection("Cloud").Bind(cloudOptions);
        services.AddSingleton(cloudOptions);

        services.AddSingleton<ICloudSecretProtector, PathVeer.Service.Cloud.WindowsDpapiCloudSecretProtector>();
        services.AddSingleton(serviceProvider =>
        {
            // Dedicated, ACL-hardened subdirectory for the Cloud credential so
            // the secret never shares the permissive %ProgramData%\PathVeer ACL.
            // The directory is hardened at startup (Program.cs) and every
            // persisted file is hardened via the onFilePersisted hook below.
            string cloudDirectory = Path.Combine(dataDirectory, "cloud");

            return new CloudRegistrationStore(
                Path.Combine(cloudDirectory, "cloud-registration.json"),
                serviceProvider.GetRequiredService<ICloudSecretProtector>(),
                onDirectoryPrepared:
                    PathVeer.Service.Cloud.CloudStateSecurity.HardenDirectory,
                onFilePersisted:
                    PathVeer.Service.Cloud.CloudStateSecurity.HardenFile);
        });

        services.AddHttpClient("pathveer-cloud")
            // Apply the configured per-request timeout to the production
            // Cloud transport. Without this the validated
            // CloudOptions.RequestTimeout never reached the HttpClient
            // (Phase 4A/4B finding). This is the only timeout setting on the
            // named client; the upstream proxy handler is unchanged.
            .ConfigureHttpClient((serviceProvider, httpClient) =>
            {
                CloudOptions cloudOpts =
                    serviceProvider.GetRequiredService<CloudOptions>();
                httpClient.Timeout = cloudOpts.RequestTimeout;
            })
            .ConfigurePrimaryHttpMessageHandler(serviceProvider =>
                serviceProvider.GetRequiredService<
                    UpstreamProxyTransportPolicy>()
                // Never follow redirects: the Bearer device credential
                // must not be forwarded to a redirected host.
                .CreateHandler(allowAutoRedirect: false));
        services.AddSingleton(serviceProvider =>
        {
            CloudOptions opts = serviceProvider.GetRequiredService<CloudOptions>();
            HttpClient httpClient =
                serviceProvider.GetRequiredService<IHttpClientFactory>()
                    .CreateClient("pathveer-cloud");
            // When Cloud is not configured, point at an unreachable https
            // placeholder. The client still enforces https at construction;
            // the heartbeat worker idles when BaseUrl is empty, and enroll
            // calls surface a clear connectivity error instead of silently
            // using staging.
            string baseUrl = string.IsNullOrWhiteSpace(opts.BaseUrl)
                ? "https://cloud.pathveer.invalid"
                : opts.BaseUrl;
            return new PathVeerCloudClient(baseUrl, httpClient);
        });
        services.AddSingleton<CloudEnrollmentCoordinator>();
        services.AddSingleton<CloudCommandHandler>();
        services.AddHostedService<PathVeer.Service.Cloud.CloudHeartbeatService>();

        services.AddSingleton<NamedPipeCommandServer>();
        services.AddHostedService<PathVeerWorker>();

        return services;
    }
}




