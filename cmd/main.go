// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"crypto/tls"
	"flag"
	"os"
	"time"

	// Import all Kubernetes client auth plugins (e.g. Azure, GCP, OIDC, etc.)
	// to ensure that exec-entrypoint and run can make use of them.
	_ "k8s.io/client-go/plugin/pkg/client/auth"

	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

	iamv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
	identityv1alpha1 "go.miloapis.com/milo/pkg/apis/identity/v1alpha1"
	notificationv1alpha1 "go.miloapis.com/milo/pkg/apis/notification/v1alpha1"
	resourcemanagerv1alpha1 "go.miloapis.com/milo/pkg/apis/resourcemanager/v1alpha1"

	fraudv1alpha1 "go.miloapis.com/fraud/api/v1alpha1"
	"go.miloapis.com/fraud/internal/controller"
	"go.miloapis.com/fraud/internal/datasource"
	"go.miloapis.com/fraud/internal/provider"
	webhookv1alpha1 "go.miloapis.com/fraud/internal/webhook/v1alpha1"
	// +kubebuilder:scaffold:imports
)

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(fraudv1alpha1.AddToScheme(scheme))
	utilruntime.Must(iamv1alpha1.AddToScheme(scheme))
	utilruntime.Must(resourcemanagerv1alpha1.AddToScheme(scheme))
	utilruntime.Must(identityv1alpha1.AddToScheme(scheme))
	utilruntime.Must(notificationv1alpha1.AddToScheme(scheme))
	// +kubebuilder:scaffold:scheme
}

// nolint:gocyclo
func main() {
	var metricsAddr string
	var metricsCertPath, metricsCertName, metricsCertKey string
	var webhookCertPath, webhookCertName, webhookCertKey string
	var enableLeaderElection bool
	var probeAddr string
	var secureMetrics bool
	var enableHTTP2 bool
	var enableWebhooks bool
	var platformKubeconfig string
	var notificationSupportEmail, reviewEmailTemplate, rejectionEmailTemplate, emailNamespace, staffPortalURL string
	var notificationMaxAge time.Duration
	var firstSessionWait time.Duration
	var tlsOpts []func(*tls.Config)
	flag.StringVar(&platformKubeconfig, "milo-kubeconfig", "",
		"Path to a kubeconfig file for the Milo API server. "+
			"If empty, the in-cluster client is used.")
	flag.StringVar(&notificationSupportEmail, "notification-support-email", "",
		"Email address told about each user held for review or automatically rejected. Empty sends no email.")
	flag.StringVar(&reviewEmailTemplate, "review-email-template",
		"emailtemplates.notification.miloapis.com-userfraudreviewemailtemplate",
		"EmailTemplate the email about a user held for review is rendered from.")
	flag.StringVar(&rejectionEmailTemplate, "rejection-email-template",
		"emailtemplates.notification.miloapis.com-userfraudrejectedemailtemplate",
		"EmailTemplate the email about an automatically rejected user is rendered from.")
	flag.StringVar(&emailNamespace, "email-namespace", "milo-system",
		"Namespace in the Milo API server where Email resources are created.")
	flag.StringVar(&staffPortalURL, "staff-portal-url", "https://staff.datum.net",
		"Base URL of the staff portal, used for links to users.")
	flag.DurationVar(&firstSessionWait, "first-session-wait", controller.DefaultFirstSessionWait,
		"How long after creation a user with no sessions, such as an email sign-up that hasn't "+
			"verified yet, is waited on before being scored without session data, when the policy "+
			"uses a recaptcha provider. 0 turns the wait off.")
	flag.DurationVar(&notificationMaxAge, "notification-max-age", 24*time.Hour,
		"How long after a review or rejection decision staff may still be notified about it.")
	flag.StringVar(&metricsAddr, "metrics-bind-address", "0", "The address the metrics endpoint binds to. "+
		"Use :8443 for HTTPS or :8080 for HTTP, or leave as 0 to disable the metrics service.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	flag.BoolVar(&enableLeaderElection, "leader-elect", false,
		"Enable leader election for controller manager. "+
			"Enabling this will ensure there is only one active controller manager.")
	flag.BoolVar(&secureMetrics, "metrics-secure", true,
		"If set, the metrics endpoint is served securely via HTTPS. Use --metrics-secure=false to use HTTP instead.")
	flag.BoolVar(&enableWebhooks, "enable-webhooks", false,
		"Serve the admission webhooks, which record who created and edited each TrustedDomain. "+
			"Needs a serving certificate in --webhook-cert-path.")
	flag.StringVar(&webhookCertPath, "webhook-cert-path", "", "The directory that contains the webhook certificate.")
	flag.StringVar(&webhookCertName, "webhook-cert-name", "tls.crt", "The name of the webhook certificate file.")
	flag.StringVar(&webhookCertKey, "webhook-cert-key", "tls.key", "The name of the webhook key file.")
	flag.StringVar(&metricsCertPath, "metrics-cert-path", "",
		"The directory that contains the metrics server certificate.")
	flag.StringVar(&metricsCertName, "metrics-cert-name", "tls.crt", "The name of the metrics server certificate file.")
	flag.StringVar(&metricsCertKey, "metrics-cert-key", "tls.key", "The name of the metrics server key file.")
	flag.BoolVar(&enableHTTP2, "enable-http2", false,
		"If set, HTTP/2 will be enabled for the metrics and webhook servers")
	opts := zap.Options{
		Development: true,
	}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))

	// if the enable-http2 flag is false (the default), http/2 should be disabled
	// due to its vulnerabilities. More specifically, disabling http/2 will
	// prevent from being vulnerable to the HTTP/2 Stream Cancellation and
	// Rapid Reset CVEs. For more information see:
	// - https://github.com/advisories/GHSA-qppj-fm5r-hxr3
	// - https://github.com/advisories/GHSA-4374-p667-p6c8
	disableHTTP2 := func(c *tls.Config) {
		setupLog.Info("disabling http/2")
		c.NextProtos = []string{"http/1.1"}
	}

	if !enableHTTP2 {
		tlsOpts = append(tlsOpts, disableHTTP2)
	}

	// Initial webhook TLS options
	webhookTLSOpts := tlsOpts
	webhookServerOptions := webhook.Options{
		TLSOpts: webhookTLSOpts,
	}

	if len(webhookCertPath) > 0 {
		setupLog.Info("Initializing webhook certificate watcher using provided certificates",
			"webhook-cert-path", webhookCertPath, "webhook-cert-name", webhookCertName, "webhook-cert-key", webhookCertKey)

		webhookServerOptions.CertDir = webhookCertPath
		webhookServerOptions.CertName = webhookCertName
		webhookServerOptions.KeyName = webhookCertKey
	}

	webhookServer := webhook.NewServer(webhookServerOptions)

	// Metrics endpoint is enabled in 'config/default/kustomization.yaml'. The Metrics options configure the server.
	// More info:
	// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.22.1/pkg/metrics/server
	// - https://book.kubebuilder.io/reference/metrics.html
	metricsServerOptions := metricsserver.Options{
		BindAddress:   metricsAddr,
		SecureServing: secureMetrics,
		TLSOpts:       tlsOpts,
	}

	if secureMetrics {
		// FilterProvider is used to protect the metrics endpoint with authn/authz.
		// These configurations ensure that only authorized users and service accounts
		// can access the metrics endpoint. The RBAC are configured in 'config/rbac/kustomization.yaml'. More info:
		// https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.22.1/pkg/metrics/filters#WithAuthenticationAndAuthorization
		metricsServerOptions.FilterProvider = filters.WithAuthenticationAndAuthorization
	}

	// If the certificate is not specified, controller-runtime will automatically
	// generate self-signed certificates for the metrics server. While convenient for development and testing,
	// this setup is not recommended for production.
	//
	// TODO(user): If you enable certManager, uncomment the following lines:
	// - [METRICS-WITH-CERTS] at config/default/kustomization.yaml to generate and use certificates
	// managed by cert-manager for the metrics server.
	// - [PROMETHEUS-WITH-CERTS] at config/prometheus/kustomization.yaml for TLS certification.
	if len(metricsCertPath) > 0 {
		setupLog.Info("Initializing metrics certificate watcher using provided certificates",
			"metrics-cert-path", metricsCertPath, "metrics-cert-name", metricsCertName, "metrics-cert-key", metricsCertKey)

		metricsServerOptions.CertDir = metricsCertPath
		metricsServerOptions.CertName = metricsCertName
		metricsServerOptions.KeyName = metricsCertKey
	}

	// Build the REST config. When --milo-kubeconfig is provided the manager
	// talks directly to the Milo API server (where the CRDs are installed).
	// Otherwise fall back to the in-cluster config for local development.
	var (
		restCfg *rest.Config
		err     error
	)
	if platformKubeconfig != "" {
		restCfg, err = clientcmd.BuildConfigFromFlags("", platformKubeconfig)
		if err != nil {
			setupLog.Error(err, "unable to build milo kubeconfig", "path", platformKubeconfig)
			os.Exit(1)
		}

		setupLog.Info("using milo kubeconfig", "path", platformKubeconfig)
	} else {
		restCfg = ctrl.GetConfigOrDie()
		setupLog.Info("using in-cluster config")
	}

	// Leader election leases live in the local cluster, not milo.
	var leaderElectionCfg *rest.Config
	if platformKubeconfig != "" {
		leaderElectionCfg = ctrl.GetConfigOrDie()
	}

	mgr, err := ctrl.NewManager(restCfg, ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsServerOptions,
		WebhookServer:          webhookServer,
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         enableLeaderElection,
		LeaderElectionID:       "3f838346.miloapis.com",
		LeaderElectionConfig:   leaderElectionCfg,
		Client: client.Options{
			Cache: &client.CacheOptions{
				// Sessions is served by the auth-provider-zitadel aggregated
				// apiserver, which does not implement Watch. Bypass the cache
				// for this type so List goes straight to the API server.
				DisableFor: []client.Object{
					&identityv1alpha1.Session{},
					// Emails are only ever read by name to avoid sending
					// twice; caching every Email in Milo isn't worth it.
					&notificationv1alpha1.Email{},
				},
			},
		},
		// LeaderElectionReleaseOnCancel defines if the leader should step down voluntarily
		// when the Manager ends. This requires the binary to immediately end when the
		// Manager is stopped, otherwise, this setting is unsafe. Setting this significantly
		// speeds up voluntary leader transitions as the new leader don't have to wait
		// LeaseDuration time first.
		//
		// In the default scaffold provided, the program ends immediately after
		// the manager stops, so would be fine to enable this option. However,
		// if you are doing or is intended to do any operation such as perform cleanups
		// after the manager stops then its usage might be unsafe.
		// LeaderElectionReleaseOnCancel: true,
	})
	if err != nil {
		setupLog.Error(err, "unable to start manager")
		os.Exit(1)
	}

	// Shared provider registry: the FraudProvider controller populates it,
	// the FraudEvaluation controller reads from it.
	registry := provider.NewRegistry()

	if err := (&controller.FraudProviderReconciler{
		Client:   mgr.GetClient(),
		Scheme:   mgr.GetScheme(),
		Registry: registry,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "FraudProvider")
		os.Exit(1)
	}
	if err := (&controller.FraudPolicyReconciler{
		Client: mgr.GetClient(),
		Scheme: mgr.GetScheme(),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "FraudPolicy")
		os.Exit(1)
	}
	if err := (&controller.FraudEvaluationReconciler{
		Client:   mgr.GetClient(),
		Scheme:   mgr.GetScheme(),
		Recorder: mgr.GetEventRecorder("fraudevaluation-controller"),
		Registry: registry,
		Resolver: datasource.NewResolver(mgr.GetClient()),

		FirstSessionWait: firstSessionWait,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "FraudEvaluation")
		os.Exit(1)
	}
	if err := (&controller.UserFraudTriggerReconciler{
		Client: mgr.GetClient(),
		Scheme: mgr.GetScheme(),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "UserFraudTrigger")
		os.Exit(1)
	}

	// The Slack webhook URL is a secret, so it comes from the environment
	// rather than a flag that would show up in the pod spec.
	notificationSlackWebhookURL := os.Getenv("FRAUD_NOTIFICATION_SLACK_WEBHOOK_URL")
	if notificationSupportEmail == "" && notificationSlackWebhookURL == "" {
		setupLog.Info("no notification email or FRAUD_NOTIFICATION_SLACK_WEBHOOK_URL set; decision notifications disabled")
	} else if err := (&controller.DecisionNotificationReconciler{
		Client:                 mgr.GetClient(),
		EmailNamespace:         emailNamespace,
		ReviewEmailTemplate:    reviewEmailTemplate,
		RejectionEmailTemplate: rejectionEmailTemplate,
		SupportEmailAddress:    notificationSupportEmail,
		SlackWebhookURL:        notificationSlackWebhookURL,
		StaffPortalURL:         staffPortalURL,
		MaxEventAge:            notificationMaxAge,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "DecisionNotification")
		os.Exit(1)
	}
	if enableWebhooks {
		if err := (&webhookv1alpha1.Editors{Reader: mgr.GetClient()}).SetupWithManager(mgr); err != nil {
			setupLog.Error(err, "unable to create webhooks", "webhook", "Editors")
			os.Exit(1)
		}
	}
	// +kubebuilder:scaffold:builder

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up health check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up ready check")
		os.Exit(1)
	}

	setupLog.Info("starting manager")
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		setupLog.Error(err, "problem running manager")
		os.Exit(1)
	}
}
