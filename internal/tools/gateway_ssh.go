package tools

import (
	"context"
	"slices"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const gatewaySSHInstructionsSuffix = " Optional gateway SSH diagnostics are enabled via 7 zero-argument read-only tools returning unifi-gateway-os.v1 envelopes (unifi_device_info, unifi_uptime, unifi_memory_storage, unifi_network_interfaces, unifi_routes, unifi_wireguard_tunnels, unifi_key_processes)."

type gatewaySSHToolSpec struct {
	name        string
	group       string
	title       string
	description string
}

var gatewaySSHToolSpecs = []gatewaySSHToolSpec{
	{
		name:        "unifi_device_info",
		group:       "device_info",
		title:       "UniFi Gateway Device Info",
		description: "Read kernel and OS release details from the UniFi gateway over hardened read-only SSH.",
	},
	{
		name:        "unifi_uptime",
		group:       "uptime",
		title:       "UniFi Gateway Uptime",
		description: "Read uptime and load averages from the UniFi gateway over hardened read-only SSH.",
	},
	{
		name:        "unifi_memory_storage",
		group:       "memory_storage",
		title:       "UniFi Gateway Memory and Storage",
		description: "Read memory usage and root/data filesystem usage from the UniFi gateway over hardened read-only SSH.",
	},
	{
		name:        "unifi_network_interfaces",
		group:       "network_interfaces",
		title:       "UniFi Gateway Network Interfaces",
		description: "Read brief interface and address state from the UniFi gateway over hardened read-only SSH.",
	},
	{
		name:        "unifi_routes",
		group:       "routes",
		title:       "UniFi Gateway Routes",
		description: "Read IP routing tables and routing policy rules from the UniFi gateway over hardened read-only SSH.",
	},
	{
		name:        "unifi_wireguard_tunnels",
		group:       "wireguard_tunnels",
		title:       "UniFi Gateway WireGuard Tunnels",
		description: "Read brief WireGuard interface state from the UniFi gateway over hardened read-only SSH without keys.",
	},
	{
		name:        "unifi_key_processes",
		group:       "key_processes",
		title:       "UniFi Gateway Key Processes",
		description: "List bounded key gateway service processes over hardened read-only SSH.",
	},
}

// GatewaySSHToolNames returns the optional read-only gateway SSH diagnostic tool names.
func GatewaySSHToolNames() []string {
	names := make([]string, 0, len(gatewaySSHToolSpecs))
	for _, spec := range gatewaySSHToolSpecs {
		names = append(names, spec.name)
	}
	return slices.Clone(names)
}

func instructionsWithGatewaySSH(base string, backend Backend) string {
	if backend.GatewaySSH == nil {
		return base
	}
	return base + gatewaySSHInstructionsSuffix
}

func registerGatewaySSHTools(server *mcp.Server, backend Backend) {
	if backend.GatewaySSH == nil {
		return
	}
	for _, spec := range gatewaySSHToolSpecs {
		registerTool(server, &mcp.Tool{
			Name:        spec.name,
			Title:       spec.title,
			Description: spec.description,
			InputSchema: objectSchema(nil, nil),
			Annotations: readOnlyAnnotations(),
		}, backend, func(ctx context.Context, raw []byte) (any, error) {
			var args struct{}
			if err := decodeArgs(raw, &args); err != nil {
				return nil, err
			}
			return backend.GatewaySSH.Inspect(ctx, spec.group)
		})
	}
}
