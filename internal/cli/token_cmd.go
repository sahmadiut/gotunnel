package cli

import (
	"fmt"

	"github.com/sahmadiut/gotunnel/internal/config"
	"github.com/spf13/cobra"
)

func newTokenCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "token",
		Short: "Inspect and validate GoTunnel Join Tokens",
	}

	decodeCmd := &cobra.Command{
		Use:   "decode <GTK1...>",
		Short: "Decode and verify a GTK1 Join Token (with masked secret)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			payload, err := config.DecodeToken(args[0])
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Version:         %d\n", payload.Version)
			fmt.Fprintf(out, "Edge Address:    %s\n", payload.Addr)
			fmt.Fprintf(out, "Secret:          %s\n", config.MaskSecret(payload.Secret))
			fmt.Fprintf(out, "Inner SNI:       %s\n", payload.InnerSNI)
			fmt.Fprintf(out, "Outer SNI:       %s\n", payload.OuterSNI)
			fmt.Fprintf(out, "ECH Config List: %s\n", payload.ECHConfigList)
			topology := payload.Topology
			if topology == "" {
				topology = config.TopologyReverse
			}
			transport := payload.Transport
			if transport == "" {
				transport = config.TransportTLS
			}
			fmt.Fprintf(out, "Topology:        %s\n", topology)
			fmt.Fprintf(out, "Transport:       %s\n", transport)
			return nil
		},
	}

	cmd.AddCommand(decodeCmd)
	return cmd
}
