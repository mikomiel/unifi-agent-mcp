package gatewayssh

import "slices"

const (
	// GatewayOSSchema identifies the bounded gateway OS diagnostic response envelope.
	GatewayOSSchema = "unifi-gateway-os.v1"
	// MaxOutputBytes is the maximum stdout length returned before setting truncated=true.
	MaxOutputBytes = 8192
	// OutputRefusalBytes bounds combined captured bytes per command before killing and refusing.
	OutputRefusalBytes = MaxOutputBytes + 64
)

var commandGroupOrder = []string{
	"device_info",
	"uptime",
	"memory_storage",
	"network_interfaces",
	"routes",
	"wireguard_tunnels",
	"key_processes",
}

var commandGroups = map[string][]string{
	"device_info": {
		"uname -a",
		"cat /etc/os-release",
	},
	"uptime": {
		"uptime",
		"cat /proc/loadavg",
	},
	"memory_storage": {
		"free -m",
		"df -h /",
		"df -h /mnt/data 2>/dev/null || true",
	},
	"network_interfaces": {
		"ip -br addr show",
	},
	"routes": {
		"ip route show",
		"ip -6 route show 2>/dev/null || true",
		"ip rule show",
	},
	"wireguard_tunnels": {
		"ip -br addr show type wireguard",
	},
	"key_processes": {
		"ps -eo pid,comm,args --no-headers | awk '/dnsmasq|miniupnpd|mongod|ubios-udapi-server/ && !/awk/ {print; if (++n>=40) exit}'",
	},
}

// CommandGroups returns the fixed diagnostic command group names in deterministic order.
func CommandGroups() []string {
	return slices.Clone(commandGroupOrder)
}

func lookupCommands(group string) ([]string, bool) {
	cmds, ok := commandGroups[group]
	if !ok {
		return nil, false
	}
	return slices.Clone(cmds), true
}
