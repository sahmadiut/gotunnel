package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/sahmadiut/gotunnel/internal/config"
	gtcrypto "github.com/sahmadiut/gotunnel/internal/crypto"
	"github.com/sahmadiut/gotunnel/internal/service"
	"github.com/spf13/cobra"
)

// detectPublicIP is injectable for deterministic unit tests.
var detectPublicIP config.PublicIPDetector = config.DetectPublicIP

func newInitCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Generate initial Edge or Exit configuration files",
	}

	cmd.AddCommand(newInitEdgeCmd())
	cmd.AddCommand(newInitExitCmd())
	return cmd
}

func checkNoOverwrite(force bool, paths ...string) error {
	if force {
		return nil
	}
	for _, p := range paths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		if _, err := os.Stat(p); err == nil {
			return fmt.Errorf("file %q already exists; pass --force to overwrite", p)
		}
	}
	return nil
}

func newInitEdgeCmd() *cobra.Command {
	var (
		name          string
		publicHost    string
		tunnelPort    uint16
		decoyTLS      string
		decoyHTTP     string
		outerSNI      string
		innerSNI      string
		ports         []string
		forwards      []string
		forwardRanges []string
		outPath       string
		force         bool
		installSvc    bool
		topology      string
		transportMode string
		peerAddr      string
	)

	cmd := &cobra.Command{
		Use:   "edge",
		Short: "Generate an Edge configuration file, ECH keys, inner TLS cert, and Join Token",
		RunE: func(cmd *cobra.Command, _ []string) error {
			instanceName := strings.TrimSpace(name)
			if instanceName == "" {
				instanceName = config.DefaultEdgeInstanceName(tunnelPort)
			}
			if err := config.ValidateInstanceName(instanceName); err != nil {
				return err
			}

			resolvedOut := strings.TrimSpace(outPath)
			if resolvedOut == "" {
				resolvedOut = config.InstanceConfigPath(config.DefaultConfigDir, instanceName)
			}
			outDir := filepath.Dir(resolvedOut)
			certPath := config.InstanceCertPath(outDir, instanceName)
			keyPath := config.InstanceKeyPath(outDir, instanceName)

			if err := checkNoOverwrite(force, resolvedOut, certPath, keyPath); err != nil {
				return err
			}

			cfg, token, err := config.BuildEdgeConfig(config.EdgeInitOptions{
				PublicHost:       publicHost,
				TunnelPort:       tunnelPort,
				DecoyTLS:         decoyTLS,
				DecoyHTTP:        decoyHTTP,
				OuterSNI:         outerSNI,
				InnerSNI:         innerSNI,
				Ports:            ports,
				Forwards:         forwards,
				ForwardRanges:    forwardRanges,
				ECHGenerator:     gtcrypto.RealECHGenerator{},
				PublicIPDetector: detectPublicIP,
				Topology:         topology,
				Transport:        transportMode,
				PeerAddr:         peerAddr,
			})
			if err != nil {
				return err
			}

			cfg.Listen.AdminSocket = config.InstanceAdminSocketPath(config.DefaultRunDir, instanceName)
			cfg.Logging.File = config.InstanceLogPath(config.DefaultLogDir, instanceName)
			cfg.TLS.CertFile = certPath
			cfg.TLS.KeyFile = keyPath

			if outDir != "" && outDir != "." {
				if err := os.MkdirAll(outDir, 0o755); err != nil {
					return fmt.Errorf("create output directory %q: %w", outDir, err)
				}
			}
			if err := gtcrypto.GenerateSelfSignedCert(cfg.TLS.InnerSNI, certPath, keyPath); err != nil {
				return fmt.Errorf("generate inner TLS certificate: %w", err)
			}
			_ = os.Chmod(keyPath, 0o600)

			if err := config.WriteYAMLFile(resolvedOut, cfg); err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Instance Name: %s\n", instanceName)
			fmt.Fprintf(out, "Public Host: %s\n", cfg.Listen.PublicHost)
			fmt.Fprintf(out, "Edge configuration written to %s\n", resolvedOut)
			fmt.Fprintf(out, "Inner TLS cert/key written to %s and %s\n", certPath, keyPath)
			if len(ports) == 0 && len(forwards) == 0 && len(forwardRanges) == 0 && tunnelPort == 443 {
				fmt.Fprintf(out, "Warning: --tunnel-port is 443 and the default forward rule also listens on 0.0.0.0:443; use a different --tunnel-port (e.g. --tunnel-port 2087) or custom --forward port.\n")
			}
			fmt.Fprintf(out, "Join Token: %s\n", token)

			if installSvc {
				mgr := configuredServiceManager(cmd)
				info, err := mgr.Install(cmdContext(cmd), service.InstallOptions{
					ConfigPath: resolvedOut,
					Name:       instanceName,
					Force:      force,
				})
				if err != nil {
					return err
				}
				fmt.Fprintf(out, "Service installed and started: %s (%s)\n", info.Name, info.UnitName)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&name, "name", "", "instance name (^[a-zA-Z0-9_-]+$; defaults to edge-<tunnel_port>)")
	cmd.Flags().StringVar(&publicHost, "public-host", "", "public hostname or IP of the Edge server (auto-detected if omitted)")
	cmd.Flags().Uint16Var(&tunnelPort, "tunnel-port", 443, "Edge tunnel listening port")
	cmd.Flags().StringVar(&decoyTLS, "decoy-tls", "", "Stage 1 L4 TLS decoy address host:port (defaults to <outer-sni>:443)")
	cmd.Flags().StringVar(&decoyHTTP, "decoy-http", "", "Stage 2 HTTP reverse-proxy decoy upstream URL")
	cmd.Flags().StringVar(&outerSNI, "outer-sni", config.DefaultOuterSNI, "outer ECH SNI")
	cmd.Flags().StringVar(&innerSNI, "inner-sni", "tunnel.internal", "inner ECH SNI")
	cmd.Flags().StringArrayVarP(&ports, "ports", "p", nil, "port shorthand rules (repeatable, comma-separated): e.g. 443,8443,2222:22,20000-20099")
	cmd.Flags().StringArrayVar(&forwards, "forward", nil, "single-port forward rule (repeatable): 'name=listen->target' or shorthand like 8443,443")
	cmd.Flags().StringArrayVar(&forwardRanges, "forward-range", nil, "port-range forward rule (repeatable): 'name=ip:start-end->host:start-end'")
	cmd.Flags().StringVarP(&outPath, "out", "o", "", "output YAML file path (defaults to /etc/gotunnel/<instance>.yaml)")
	cmd.Flags().BoolVar(&force, "force", false, "overwrite existing config, cert, or key files")
	cmd.Flags().BoolVar(&installSvc, "install", false, "immediately install, enable, and start the systemd service")
	cmd.Flags().StringVar(&topology, "topology", config.TopologyReverse, "tunnel topology (reverse|direct)")
	cmd.Flags().StringVar(&transportMode, "transport", config.TransportTLS, "underlay transport (tls|icmp|https)")
	cmd.Flags().StringVar(&peerAddr, "peer-addr", "", "Exit public host:port; required when --topology=direct")

	return cmd
}

func newInitExitCmd() *cobra.Command {
	var (
		name        string
		token       string
		poolSize    int
		fingerprint string
		tlsEngine   string
		mux         string
		outPath     string
		force       bool
		installSvc  bool
	)

	cmd := &cobra.Command{
		Use:   "exit",
		Short: "Generate an Exit configuration file from a Join Token",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.BuildExitConfig(config.ExitInitOptions{
				Token:       token,
				PoolSize:    poolSize,
				Fingerprint: fingerprint,
				TLSEngine:   tlsEngine,
				Mux:         mux,
			})
			if err != nil {
				return err
			}

			instanceName := strings.TrimSpace(name)
			if instanceName == "" {
				instanceName = config.DefaultExitInstanceName(cfg.Server.Addr)
			}
			if err := config.ValidateInstanceName(instanceName); err != nil {
				return err
			}

			resolvedOut := strings.TrimSpace(outPath)
			if resolvedOut == "" {
				resolvedOut = config.InstanceConfigPath(config.DefaultConfigDir, instanceName)
			}
			outDir := filepath.Dir(resolvedOut)
			certPath := config.InstanceCertPath(outDir, instanceName)
			keyPath := config.InstanceKeyPath(outDir, instanceName)
			overwrite := []string{resolvedOut}
			if config.IsDirect(cfg.Link.Topology) {
				overwrite = append(overwrite, certPath, keyPath)
			}
			if err := checkNoOverwrite(force, overwrite...); err != nil {
				return err
			}

			cfg.Server.AdminSocket = config.InstanceAdminSocketPath(config.DefaultRunDir, instanceName)
			cfg.Logging.File = config.InstanceLogPath(config.DefaultLogDir, instanceName)
			if config.IsDirect(cfg.Link.Topology) {
				cfg.TLS.CertFile = certPath
				cfg.TLS.KeyFile = keyPath
			}

			if outDir != "" && outDir != "." {
				if err := os.MkdirAll(outDir, 0o755); err != nil {
					return fmt.Errorf("create output directory %q: %w", outDir, err)
				}
			}
			if config.IsDirect(cfg.Link.Topology) {
				if err := gtcrypto.GenerateSelfSignedCert(cfg.TLS.InnerSNI, certPath, keyPath); err != nil {
					return fmt.Errorf("generate exit TLS certificate: %w", err)
				}
				_ = os.Chmod(keyPath, 0o600)
			}
			if err := config.WriteYAMLFile(resolvedOut, cfg); err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Instance Name: %s\n", instanceName)
			fmt.Fprintf(out, "Exit configuration written to %s\n", resolvedOut)

			if installSvc {
				mgr := configuredServiceManager(cmd)
				info, err := mgr.Install(cmdContext(cmd), service.InstallOptions{
					ConfigPath: resolvedOut,
					Name:       instanceName,
					Force:      force,
				})
				if err != nil {
					return err
				}
				fmt.Fprintf(out, "Service installed and started: %s (%s)\n", info.Name, info.UnitName)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&name, "name", "", "instance name (^[a-zA-Z0-9_-]+$; defaults to exit-<edge-host>-<port>)")
	cmd.Flags().StringVar(&token, "token", "", "GTK1 Join Token generated by 'gotunnel init edge' (required)")
	cmd.Flags().IntVar(&poolSize, "pool-size", 12, "number of persistent tunnel connections in the pool")
	cmd.Flags().StringVar(&fingerprint, "fingerprint", "chrome", "uTLS ClientHello fingerprint (chrome|firefox|safari|randomized)")
	cmd.Flags().StringVar(&tlsEngine, "tls-engine", config.TLSEngineUTLS, "TLS client engine (utls|stdlib)")
	cmd.Flags().StringVar(&mux, "mux", config.MuxSmux, "multiplexer engine (smux)")
	cmd.Flags().StringVarP(&outPath, "out", "o", "", "output YAML file path (defaults to /etc/gotunnel/<instance>.yaml)")
	cmd.Flags().BoolVar(&force, "force", false, "overwrite existing config file")
	cmd.Flags().BoolVar(&installSvc, "install", false, "immediately install, enable, and start the systemd service")
	_ = cmd.MarkFlagRequired("token")

	return cmd
}
