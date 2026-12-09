package connectors

import "github.com/mawi-ch/AutoCert/internal/deploy"

// Builtin lists the connectors compiled into server and agent. The server registers all of them; a site-relay
// agent runs the same ones for targets in its network, so both sides always know the same types.
func Builtin() []deploy.TargetConnector {
	return []deploy.TargetConnector{
		&FortiGateConnector{},
		&FortiMailConnector{},
		&FortiPAMConnector{},
		&NetScalerConnector{},
		&SSHWebserverConnector{ServerKind: "ssh_nginx"},
		&SSHWebserverConnector{ServerKind: "ssh_apache"},
		&WinRMJEAConnector{},
		&WinRMConnector{},
		&CloudWebhookConnector{},
		&ProxmoxConnector{Kind: "proxmox_ve"},
		&ProxmoxConnector{Kind: "proxmox_pbs"},
		&VMwareConnector{Kind: "vmware_vcenter"},
		&VMwareConnector{Kind: "vmware_esxi"},
		&PaloAltoConnector{},
		&HAProxyConnector{},
		&KempConnector{},
		&SophosConnector{},
		&SynologyConnector{},
		&F5Connector{},
	}
}

// RelayMap returns the built-in connectors by type for a site-relay agent.
func RelayMap() map[string]deploy.TargetConnector {
	out := map[string]deploy.TargetConnector{}
	for _, c := range Builtin() {
		out[c.Type()] = c
	}
	return out
}
